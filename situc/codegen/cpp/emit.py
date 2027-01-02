"""The C++ backend (section 26.16).

C++ is the second backend because it is the largest population after C, and
because parts of the capability lattice that C can only document it can
enforce. Three, specifically:

  * a byte array is a `situ::span`, so its length travels with its pointer
  * an error is `[[nodiscard]]`, so ignoring one is a diagnostic
  * a sealed region's view has no public constructor, so it cannot be made
    except by the function that verifies the tag -- in C the struct is there
    for anybody determined enough to fill in

What it deliberately does not do is reinvent anything. The layout, the
propagation table and the runtime arithmetic are the same ones the C backend
uses; this emits a different surface over identical bytes. A view is a value
for the same reason it is in C -- it owns nothing, so a destructor would be a
lie about what it is -- and errors are return codes rather than exceptions
because the target may have neither unwinding nor a heap.

Header-only. Every accessor is a constant offset from a base and inlines to
nothing, so there is no translation unit worth having; `validate` is the one
function with a body and it is `inline` too.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable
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
from situc.codegen.c.names import (
	KEYWORDS, MACROS, RUNTIME_GUARD, bare_name, c_name,
	part_argument, part_name)
from situc.codegen.cpp.names import (UNWRITABLE, check_collisions, class_name,
                                     enumerator, renamed, type_word)
from situc.codegen.doc import extractable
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
	element_value, filled, with_elements, with_index, with_sums, sheltered, UnknownName, c_spelling, cpp_spelling, expand_calls, grouped, over_fields, render_delimiter,
	truths_joined, wide_shifts,
)
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.invariant import derived as derived_by
from situc.invariant import expression as invariant_expression
from situc.invariant import most_it_holds, never_stored
from situc import tally as tallies, traverse
from situc.versions import HELD
from situc.unparse import expr_to_source
from situc.traverse import (arm_remaining_strides, chain_link,
	LetSpelling,
	let_source, skipped_lead,
	let_ranges, let_split, read_lets,
	let_tokens,
	located_value, summed_width, version_readable_from,
	offset_unresolvable, unplaced, behind_a_length, behind_a_sized_pad, plain_step, plain_steps, read_through_its_struct,
	bytes_of_a_read,
	has_a_versioned_arm,
	is_behind_a_length,
	Check,
	Member,
	RESERVED_STATED,
	arguments,
	arm_members,
	fixed_tail_bytes,
	arm_of, encoding_source, in_a_region, not_written_from_here,
	version_steps, versioned_region,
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
	containment_order,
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
	invalidating_members,
	is_counted_run,
	is_own_member,
	carries_framing_depth,
	descends,
	reaches_a_cycle,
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
)
from situc.types import ScalarKind, ScalarType, lookup, pinned_shown
from situc.versions import HELD, worded
from situc.unparse import expr_to_source as unparse_expr
from situc import __version__

if TYPE_CHECKING:
	from situc.codegen.cpp.one_pass import OnePass, _Fast

	#: `_flat_derive`'s: the order, each struct derived, the deriving pass.
	_FlatSet = tuple[list[str], dict[str, _Fast], OnePass]

#: A refusal that names no member -- a member noted rather than walked, or a
#: struct that validates. Distinguished from any real id, because "nothing
#: refused" and "something refused with no name" are two different states.
_NO_CHECK_CPP = "0xFFFFFFFFu"

#: A line that leaves `validate` with a refusal, so `*which_` is written on
#: the line above it. C's copy carries the reasoning, and `return e;` is in
#: it for the reason C's says: a digit check propagates the accessor's own
#: status rather than naming a constant, so a pattern that matched only the
#: constants grouped such a member as having no id -- and `check` then
#: returned refused while leaving `*which_` at the sentinel its own comment
#: documents as "nothing refused".
#:
#: C paid for that once and this backend reproduced it exactly. What found
#: it was the test comparing the two backends' published ids: cpio_header
#: came out with two members in C++ and ten in C.
_REFUSES = re.compile(
	# `inner`: the arm a variant selects, refusing through its own validator;
	# missed, a run of elements whose only refusal was there was never
	# walked (26.1602).
	r"\s*return (?:::situ::rt::err::(?!ok\b)\w+|e|inner);\s*$")

WORD_WIDTHS = (8, 16, 32, 64)




def _is(held: str, value: int | None) -> str:
	"""That the discriminant is this case, as its arm is asked (26.2029)."""
	return traverse.selects(held, value, traverse.case_label)


def _is_not(held: str, value: int | None) -> str:
	return traverse.selects(held, value, traverse.case_label, "!")


def _spell(placement: Placement) -> str:
	"""The runtime's spelling check for a text number (26.1166)."""
	check = spelling_check(placement)
	assert check is not None
	return check[0]


def _rules(placement: Placement) -> str:
	"""`digits_spelled`'s rules argument, or nothing for `digits_minimal`."""
	check = spelling_check(placement)
	return "" if check is None or check[1] is None else f", {check[1]}u"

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


def _deeper(lines: list[str], levels: int = 2) -> list[str]:
	"""Nest emitted lines, counting the ones that carry their own newlines.

	A check helper hands back lines to be dropped into `check` at its own
	depth, and a caller that wraps one in a guard has to move all of it. One
	element is not always one line -- `_pinned_run_check` builds its table of
	wanted runs as a single joined string -- so prefixing the element
	indented the first row and left the rest at the old column.
	"""
	held: list[str] = []
	for one in lines:
		for part in one.split("\n"):
			held.append(("\t" * levels) + part if part.strip() else part)
	return held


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


def _int64_literal(value: int | None) -> str:
	"""An `int64_t` constant a compiler will accept, INT64_MIN included.

	`INT64_C(-9223372036854775808)` is not one: C++ has no negative
	literals either, so it is unary minus applied to a value that does not
	fit, and `-Werror` refuses the translation unit. The C backend carries
	the same helper for the same reason (0056).
	"""
	if value == -(1 << 63):
		return "(-INT64_C(9223372036854775807) - 1)"
	return f"INT64_C({value})"



def _saturating_sum(terms: list[str]) -> str:
	"""An extent's terms added without wrapping (26.1445).

	A length saturates at `UINT32_MAX` so it reads as past any frame, and
	`6 + nonneg(...)` then wrapped it to 5: a nested struct whose run is
	`size * 4` with a huge `size` measured five bytes and fitted, where
	Rust and Python, summing wider, said it did not. A lone term needs no
	call."""
	total = terms[0]
	for term in terms[1:]:
		total = f"situ_add_sat_u32({total}, {term})"
	return total


def _reads_bytes(term: str) -> bool:
	"""Whether an extent term reads the message, rather than only the
	caller's arguments and constants: what is left once the runtime's
	helpers, the arguments and the casts are taken out names something."""
	rest = re.sub(r"::situ::rt::\w+|\barg_\w+|static_cast<[^>]*>"
	              r"|\bstd::u?int\d+_t\b|\b\d+u?\b", "", term)
	return re.search(r"[A-Za-z_]", rest) is not None


@dataclass
class Generated:
	"""What a schema compiles to. One file: C++ needs no second one here."""

	header: str
	basename: str
	warnings: list[Diagnostic] = field(default_factory=list)

	def files(self) -> dict[str, str]:
		return {f"{self.basename}.hpp": self.header}


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		namespace: str = "situ", materialize: bool = False,
		messages: bool = False, one_pass: bool = True) -> Generated:
	# A `parameter` is an argument the caller supplies (0050), and this
	# backend used to refuse the whole schema rather than emit one. The view
	# carries it as a data member now, `at` takes it, and the two places that
	# read a member -- `_over_fields` and `_count_expression`'s bare
	# `sized_by` branch -- read that member rather than the buffer. Both,
	# because a parameter occupies nothing and so "sits" at the offset of the
	# member AFTER it: a read there compiles cleanly and measures the wrong
	# byte, which is what the refusal was standing in front of.

	# Before anything is emitted: a class a member has taken the name of is
	# renamed and aliased, and the one case where that rename has nowhere to go
	# is a diagnostic rather than a header no compiler accepts.
	# A member named like an accessor its class already has takes a
	# trailing `_`, found by reading the emission back (`mangle`).
	from situc.codegen import mangle
	schema, resolved = interior.expand(schema, resolved)
	with mangle.ahead("cpp"):
		check_collisions(schema, resolved)

	# An accessor asks a repeated measure once (26.1211), after the one-pass
	# checks, which read the methods as written.
	from situc.codegen.cpp.offset_once import rewrite
	return mangle.generated(
		schema, resolved, "cpp",
		lambda: Generated(
			header   = worded(rewrite(Emitter(
				schema, resolved, basename, namespace, materialize,
				messages, one_pass).header())),
			basename = basename),
		lambda done: done.header)


class Emitter:
	def __init__(self, schema: ast.Schema, resolved: ResolvedSchema,
			basename: str, namespace: str, materialize: bool = False,
			messages: bool = False, one_pass: bool = True) -> None:
		self._refuses_memo: dict[str, bool] = {}
		#: The runs whose count asks the version, in the struct being
		#: written (`_versioned_member`).
		self._versioned_counts: list[str] = []
		#: Each followed run's element, by name: `_followed_by` (26.1475).
		self._follows: "dict[str, traverse.Followed] | None" = None
		self._joins_by: ("dict[str, list[tuple[ResolvedStruct,"
		                 " traverse.Joined]]] | None") = None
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
		self.schema    = schema
		self.resolved  = resolved
		self.basename  = basename
		self.namespace = namespace
		#: Structs whose `required` is being rendered. `_frames_itself`
		#: renders it to see whether it emits, `_required` asks whether
		#: each arm frames, and an arm that IS the recursion asks about
		#: the struct already in flight -- a RecursionError the gate
		#: found on `test_recursion`'s `arm` shape. The C emitter's
		#: `_in_extent` is the same guard one function over (26.684).
		self._in_required: set[str] = set()
		#: Per struct, the members whose write moves a later one (12.3).
		#: One rule for four backends, asked of the decision layer.
		self._invalidating = invalidating_members(resolved.structs)
		self._from_outside: dict[str, set[str]] | None = None
		#: The structs a read from outside goes through (26.2036).
		self._passed: set[tuple[str, str]] | None = None
		#: Accessor paths this emitter actually wrote, recorded as it writes
		#: them. `validate` consults it rather than re-deriving whether an
		#: accessor exists: three backends each grew their own answer to that
		#: and each was wrong once (26.74, invariant 111). Whether *this*
		#: backend declined is not a layout fact, so it is asked of the
		#: emitter, which knows, rather than of the layout, which cannot.
		self._emitted: set[str] = set()
		self.enums     = {decl.name: decl for decl in schema.enums()}
		self.tokens    = {decl.name: decl for decl in schema.token_sets()}
		self.codecs    = {decl.name: decl for decl in schema.codecs()}
		self.markers   = {decl.name: decl for decl in schema.markers()}
		self.structs   = set(resolved.structs)
		#: Emit the second accessor family (decision 0022): the consumer's
		#: choice rather than the schema's, and off unless asked for.
		self.materialize = materialize
		#: Emit the default rendering of each message beside its id (0051).
		#: The identity is the contract and costs a constant; the text needs
		#: a locale and a budget situ cannot choose. C's copy carries the
		#: reasoning.
		self.messages = messages

	# -- the file ------------------------------------------------------

	def header(self) -> str:
		guard = f"SITU_{c_name(self.basename).upper()}_HPP"
		lines = [
			f"/* Generated by situc {__version__} from {self.basename}.situ -- do not edit.",
			" *",
			" * The operations below are exactly the ones this schema's capability",
			" * vectors support. Where one is missing, a comment says why.",
			" */",
			"",
			f"#ifndef {guard}",
			f"#define {guard}",
			"",
			'#include "situ.hpp"',
			*RUNTIME_GUARD,
			"",
			*self._codec_prototypes(),
			f"namespace {self.namespace} {{",
			*self._cycle_declarations(),
		]

		for decl in self.schema.enums():
			lines.extend(self._enum(decl))

		for token_set in self.schema.token_sets():
			lines.extend(self._tokens(token_set))


		order    = self._struct_order()
		deferred: list[str] = []
		for name in order:
			body, out_of_line = self._defer_across_cycle(
				name, order, self._counts_apart(self.resolved.structs[name]))
			lines.extend(body)
			deferred.extend(out_of_line)

		lines.extend(deferred)
		lines.extend(self._one_pass(lines))
		# Registries last: each reads the struct classes above (0070).
		from situc.codegen.cpp.registry import (policy_constants,
		                                        registry_class)
		lines.extend(policy_constants(self.schema))
		for registry in self.schema.registries():
			lines.extend(registry_class(self.schema, registry,
			                            self.resolved.structs,
			                            self.namespace))
		lines.extend(["", f"}}  /* namespace {self.namespace} */", "",
		              f"#endif /* {guard} */"])
		# Twice, because this backend documents two levels. A member sits at
		# one tab and a class at none, and running it for members alone left
		# every class undocumented -- which Doxygen said out loud the first
		# time anybody ran it: "Compound situ::flags is not documented".
		return "\n".join(
			extractable(extractable(lines, indent="\t"))) + "\n"

	def _struct_order(self) -> list[str]:
		"""Structs before the structs that contain them.

		A class has to be complete before another names it by value, which C
		sidesteps by handing out offsets rather than types. Declaration order in
		the schema is not required to respect containment, so it is sorted here
		rather than demanded of the author.

		**A cycle has no such order**, which is this backend's whole
		difficulty with mutual recursion and is why `_defer_across_cycle`
		exists: whichever of `expr` and `item` is emitted first names the
		other, and no sorting fixes that. C needs only a prototype, and Rust
		and Python need nothing at all.
		"""
		return containment_order(self.resolved.structs, sorted(self.structs),
		                         self.resolved.insides)

	def _carried_later(self, name: str, order: list[str]) -> list[str]:
		"""The structs a `known` item of `name` carries and no order puts
		first: a protobuf message holding itself, or one that holds it. A
		value is no part of its region's layout, so this is no recursion to
		`recursion_cycle`, and a read handing out the struct still names a
		class not yet defined (26.1954)."""
		return sorted({
			held.known.type_name or ""
			for entry in self.resolved.structs[name].entries
			if entry.placement.kind == "tlv"
			for held in tlv_read.typed_reads(
				entry.placement, self.schema, self.resolved.structs,
				self._tlv_tag_varint(entry.placement))
			if held.element == "struct"
			and order.index(held.known.type_name or "") > order.index(name)})

	def _cycle_declarations(self) -> list[str]:
		"""Forward declarations for the classes of every cycle.

		A body moved out of the class covers the definitions; a
		DECLARATION still names the peer in its parameter list --
		`err body(::situ::expr &out) const noexcept;` -- and a reference
		parameter needs the name to exist even where it needs no size. So
		the cycle's classes are declared before any of them is defined,
		which is what a hand-written header does and what C's prototypes
		do one language over.
		"""
		order = self._struct_order()
		named = sorted({peer
		                for name in self.structs
		                for peer in (*recursion_cycle(self.resolved.structs,
		                                              name),
		                             *self._carried_later(name, order))})
		if not named:
			return []
		return ["", "/* Declared before any is defined: these name each",
		        " * other, so no definition order puts both first. */",
		        *[f"class {class_name(self.resolved.structs[peer])};" for peer in named
		          if peer in self.resolved.structs]]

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

	def _defer_across_cycle(self, name: str, order: list[str],
			lines: list[str]) -> tuple[list[str], list[str]]:
		"""Move member bodies that name a later peer out of the class.

		A member function body defined inside a class needs every OTHER
		class it names to be complete already, and in a cycle one of them
		cannot be. So the body moves below the last class of the cycle and
		a declaration stays behind -- which is ordinary C++ and is what a
		hand-written header would do.

		Returns (what stays, what goes after every class). Only a struct in
		a cycle with a peer emitted later has anything to move, so every
		other schema's output is unchanged, byte for byte.

		The shape it parses is this emitter's own and is asserted rather
		than assumed: a member definition is a line at one tab, followed by
		a line that is exactly one tab and `{`, ending at one tab and `}`.
		Anything else is left alone.
		"""
		peers = [peer for peer in recursion_cycle(self.resolved.structs, name)
		         if peer != name and order.index(peer) > order.index(name)]
		peers += self._carried_later(name, order)
		if not peers:
			return lines, []

		spelled = {f"::{self.namespace}::{self._struct_class(peer)}" for peer in peers}
		holder  = self._struct_class(name)
		kept: list[str]  = []
		moved: list[str] = []
		i = 0
		while i < len(lines):
			line = lines[i]
			# A signature may run on, indented past the body: `all_at` takes
			# its out-parameter on a line of its own, and that is the line
			# naming the peer.
			brace = i + 1
			while brace < len(lines) and lines[brace].startswith("\t\t\t"):
				brace += 1
			if not (line.startswith("\t") and not line.startswith("\t\t")
					and brace < len(lines) and lines[brace] == "\t{"):
				kept.append(line)
				i += 1
				continue
			line = " ".join([line.rstrip(),
			                 *(one.strip() for one in lines[i + 1:brace])])

			close = brace + 1
			while close < len(lines) and lines[close] != "\t}":
				close += 1
			if close == len(lines):
				kept.append(lines[i])	# not a shape this understands
				i += 1
				continue

			block = lines[i:close + 1]
			# Whole names: `::situ::box` is the front of `::situ::boxes`.
			if not any(re.search(rf"{re.escape(peer)}\b", one)
			           for one in block for peer in spelled):
				kept.extend(block)
				i = close + 1
				continue

			kept.append(line.rstrip() + ";")
			moved.extend(["", self._out_of_line(line, holder),
			              *(one[1:] for one in lines[brace:close + 1])])
			i = close + 1
		return kept, moved

	@staticmethod
	def _out_of_line(signature: str, holder: str) -> str:
		"""`\tT f(...) const noexcept` -> `inline T holder::f(...) const noexcept`.

		`inline` because a definition inside a class body is implicitly
		inline and one outside it is not -- and this header is included
		more than once by construction, so without it the second
		translation unit is a duplicate symbol at link time rather than an
		error anybody sees while generating.
		"""
		text = signature.strip()
		head = ""
		if text.startswith("[[nodiscard]] "):
			head, text = "[[nodiscard]] ", text[len("[[nodiscard]] "):]
		text = text.removeprefix("static ")
		open_paren = text.index("(")
		start      = text.rindex(" ", 0, open_paren) + 1
		return f"{head}inline {text[:start]}{holder}::{text[start:]}"

	# -- enums ---------------------------------------------------------

	def _tokens(self, decl: ast.TokensDecl) -> list[str]:
		"""A token set: named spans of differing length, and a lookup (0055).

		A table of `{ bytes, len }` rather than `_byte_enum`'s array of
		equal-width arrays, because the lengths differ -- which is the whole
		construct. The lookup reports WHICH arm matched: a caller that has to
		compare the span itself to find out is the caller this replaces.
		"""
		arms = self.resolved.layout.env.token_sets[decl.name]
		how  = "ignoring case" if decl.case_insensitive else "byte for byte"
		lines = [
			"",
			f"/* tokens {decl.name} -- compared {how}; unknown spellings are"
			f" {decl.effective_default.value} */",
			f"namespace {type_word(decl.name)} {{",
			"\tinline constexpr std::uint32_t unknown = 0xFFFFFFFFu;",
		]
		# `bare_name`, because an arm is emitted on its own: HTTP's
		# `DELETE` is a method and `delete` is a C++ keyword, so the arm
		# names go through the same escaper every C++ accessor does. C,
		# Rust and Python dodge this by upper-casing or by carrying the
		# path in front, which is why only this backend broke.
		for index, name in enumerate(arms):
			lines.append(f"\tinline constexpr std::uint32_t {bare_name(name)}"
			             f" = {index}u;")
		lines.append("")
		# The bytes live one namespace down rather than under a suffix on
		# the arm's own name. Two reasons, and the second is the one that
		# bites: a suffix would have to be registered in `cpp/names.py`,
		# which exists to stop a STRUCT name colliding with a MEMBER
		# accessor and has nothing to say about token arms -- and an arm
		# named `helo` beside one whose name is that plus the suffix would
		# declare the same symbol twice, silently, in a construct whose
		# whole job is to hold a set of names.
		#
		# `test_the_affixes_match_the_emitter` is what found this, and it
		# reads this file as TEXT: writing the rejected spelling out here,
		# even inside a comment, is enough to make it fail.
		lines.append("")
		lines.append("\tnamespace run {")
		for name, run in arms.items():
			body = ", ".join(f"0x{byte:02X}" for byte in run)
			lines.append(f"\t\tinline constexpr std::uint8_t {bare_name(name)}"
			             f"[{len(run)}] = {{ {body} }};")
		lines.append("\t}")

		lines.extend([
			"",
			f"\t/** Which member of `{decl.name}` these bytes spell,"
			" or `unknown`.",
			"\t *",
			"\t * The length is compared first, so a prefix is not a match"
			" -- which",
			"\t * is what a `strncmp` against a literal quietly makes it.",
			"\t */",
			"\t[[nodiscard]] inline std::uint32_t which"
			"(const std::uint8_t *bytes,",
			"\t\t\tstd::uint32_t len) noexcept",
			"\t{",
			"\t\tstruct arm { const std::uint8_t *run; std::uint32_t len; };",
			"\t\tstatic constexpr arm arms[] = {",
		])
		for name, run in arms.items():
			lines.append(f"\t\t\t{{ run::{bare_name(name)}, {len(run)}u }},")
		lines.extend([
			"\t\t};",
			"",
			"\t\tfor (std::uint32_t a = 0; a < "
			"(sizeof arms / sizeof arms[0]); ++a) {",
			"\t\t\tif (arms[a].len != len) continue;",
			"",
			"\t\t\tstd::uint32_t i = 0;",
			"\t\t\tfor (; i < len; ++i) {",
		])
		if decl.case_insensitive:
			# Folded arithmetically rather than with `std::tolower`, which is
			# locale-dependent: a wire vocabulary must not move with the
			# environment the reader happens to run in.
			lines.extend([
				"\t\t\t\tstd::uint8_t got  = bytes[i];",
				"\t\t\t\tstd::uint8_t want = arms[a].run[i];",
				"",
				"\t\t\t\tif (got >= 0x41u && got <= 0x5Au)"
				" got = static_cast<std::uint8_t>(got | 0x20u);",
				"\t\t\t\tif (want >= 0x41u && want <= 0x5Au)"
				" want = static_cast<std::uint8_t>(want | 0x20u);",
				"\t\t\t\tif (got != want) break;",
			])
		else:
			lines.append("\t\t\t\tif (bytes[i] != arms[a].run[i]) break;")
		lines.extend([
			"\t\t\t}",
			"\t\t\tif (i == len) return a;",
			"\t\t}",
			"\t\treturn unknown;",
			"\t}",
			"}",
		])
		return lines

	def _byte_enum(self, decl: ast.EnumDecl) -> list[str]:
		"""A byte-run enum: named spans rather than an `enum class` (0052).

		There is no integer to enumerate, and inventing one would give the
		arm a byte order the literal does not have.
		"""
		arms  = self.resolved.layout.env.byte_enums[decl.name]
		width = decl.width or 0
		lines = [
			"",
			f"/* enum {decl.name} : {decl.backing.name}[{width}]"
			f" -- unknown values are {decl.effective_default.value} */",
			f"namespace {type_word(decl.name)} {{",
		]
		for name, run in arms.items():
			body = ", ".join(f"0x{byte:02X}" for byte in run)
			lines.append(f"\tinline constexpr std::uint8_t {enumerator(name)}[{width}]"
			             f" = {{ {body} }};")
		lines.extend([
			"",
			f"\t[[nodiscard]] inline bool is_known"
			"(const std::uint8_t *bytes) noexcept",
			"\t{",
			f"\t\tstatic constexpr const std::uint8_t *arms[] = {{",
		])
		for name in arms:
			lines.append(f"\t\t\t{enumerator(name)},")
		lines.extend([
			"\t\t};",
			"\t\tfor (const std::uint8_t *arm : arms) {",
			f"\t\t\tstd::uint32_t i = 0;",
			f"\t\t\tfor (; i < {width}u; ++i) {{",
			"\t\t\t\tif (bytes[i] != arm[i]) break;",
			"\t\t\t}",
			f"\t\t\tif (i == {width}u) return true;",
			"\t\t}",
			"\t\treturn false;",
			"\t}",
			f"}}  // namespace {type_word(decl.name)}",
		])
		return lines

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
			f"enum class {type_word(decl.name)} : {self._ctype(backing)} {{",
		]
		lines.extend(f"\t{enumerator(member.name)} = "
		             f"{exact.enumerated(values[member.name])},"
		             for member in decl.members)
		lines.append("};")

		# Section 8.7 makes `default = error` the default and says unknown
		# values are rejected on parse. Every backend emitted that as a comment
		# and validated nothing until now.
		name = type_word(decl.name)
		lines.extend([
			"",
			f"/* Whether a value names a member of {decl.name} (section 8.7). */",
			f"constexpr bool is_known({name} value) noexcept",
			"{",
			"\tswitch (value) {",
			*[f"\tcase {name}::{enumerator(member.name)}:" for member in decl.members],
			"\t\treturn true;",
			"\tdefault:",
			"\t\treturn false;",
			"\t}",
			"}",
		])
		return lines

	# -- structs -------------------------------------------------------

	def _time_constants(self, struct: ResolvedStruct) -> list[str]:
		"""What each timed member counts in, and from when (26.1165): C's
		`_UNIT_NUM`, `_UNIT_DEN` and `_EPOCH`, as members."""
		lines: list[str] = []
		for placement, spec in timed_members(self.schema, struct):
			name  = c_name(placement.name)
			scale = "month" if spec.calendar else "second"
			lines += [f"\tstatic constexpr std::uint64_t {name}_unit_num = "
			          f"{spec.numerator}u;",
			          f"\tstatic constexpr std::uint64_t {name}_unit_den = "
			          f"{spec.denominator}u;\t// of a {scale}"]
			if spec.epoch is not None:
				lines.append(f"\tstatic constexpr const char *{name}_epoch = "
				             f"\"{spec.epoch}\";")
		return [*lines, ""] if lines else []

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
		name   = class_name(struct)

		if layout.register is not None:
			return [*self._register(struct), *self._alias(struct)]

		lines = ["", *self._struct_comment(struct),
		         f"class {name} : public ::situ::rt::view {{", "public:"]
		lines.extend(self._acquire(struct))
		# The arguments this format's shape follows, which the message does
		# not carry (0050). Initialised from what `at` was given, and
		# declared below among the members so the class reads in the
		# schema's order.
		init = "".join(
			f", {self._argument_member(struct, one)}"
			f"({self._argument_local(struct, one)})"
			for one in self._arguments(struct))
		args = self._argument_signature(struct)
		lines.extend([
			"",
			f"\tconstexpr {name}() noexcept = default;",
		])
		if not args:
			lines.append(f"\texplicit constexpr {name}(situ_view_t raw) noexcept"
			             f" : ::situ::rt::view(raw) {{}}")
		else:
			lines.extend([
				f"\texplicit constexpr {name}(situ_view_t raw{args}) noexcept",
				f"\t\t: ::situ::rt::view(raw){init} {{}}",
			])
		lines.extend(self._time_constants(struct))
		lines.extend(self._dirty_constants(struct))

		for entry in own_entries(struct):
			lines.extend(self._explained(struct, entry))

		lines.extend(self._region_runs(struct))
		lines.extend(self._nested_text_values(struct))

		lines.extend(self._covered_nested_setters(struct))
		lines.extend(self._arm_accessors(struct))
		# Written before what calls one, which has to know its copies.
		walks = self._arm_spans(struct)
		lines.extend(self._offsets(struct))
		lines.extend(self._lets(struct))
		lines.extend(self._let_setters(struct))
		lines.extend(self._walked(struct))
		lines.append(WALKS_HERE)
		lines.extend(self._peek_guarded(struct, self._extent_method(struct)))
		lines.extend(self._required(struct))
		lines.extend(self._invariants(struct))
		lines.extend(self._validate(struct))
		lines.extend(self._follow_methods(struct))
		lines.extend(self._follow_copy(struct))
		lines.extend(self._join_takes(struct))
		lines.extend(self._joins(struct))
		lines.extend(self._rule_methods(struct))
		lines.extend(self._matches_methods(struct))
		lines.extend(self._elements_read(struct))
		lines.extend(self._messages(struct))
		lines.extend(self._gates(struct))
		lines.append("};")
		lines.extend(self._alias(struct))
		kept, self._uncalled[struct.name] = with_walks(lines, walks)
		return kept

	@staticmethod
	def _unwritable(name: str) -> str:
		return ("a macro" if name in MACROS else
		        "a C++ keyword" if name in KEYWORDS else
		        "a namespace this file writes with")

	def _alias(self, struct: ResolvedStruct) -> list[str]:
		"""The schema's name for a class that could not be called that.

		Emitted only where a member has taken the name (`cpp/names.py`). It is
		a namespace-scope alias rather than a base class or a subclass because
		it has to be the same type: a caller writes `situ::framed` and a
		containing class returns one, and neither is aware that anything was
		renamed.
		"""
		if not renamed(struct):
			return []

		name = c_name(struct.name)

		# No alias where the schema's name is a C++ keyword: `using class =
		# class_;` is as illegal as the class declaration it was standing in
		# for. The alias exists so a caller may write the schema's name, and a
		# keyword is the one name they cannot write whatever situ emits.
		if name in UNWRITABLE and class_name(struct) != type_word(name):
			return [
				"",
				f"/* The schema calls this `{name}`, which is"
				f" {self._unwritable(name)}; write `{type_word(name)}`.",
				f" * The class is `{class_name(struct)}` because a member of"
				f" it is called `{type_word(name)}`, and",
				" * no member may take its class's own name. */",
				f"using {type_word(name)} = {class_name(struct)};",
			]
		if name in UNWRITABLE:
			return [
				"",
				f"/* The schema calls this `{name}`, which is"
				f" {self._unwritable(name)}, so the class",
				f" * is `{class_name(struct)}` and there is no alias -- the"
				" name the schema",
				" * uses cannot be written in this language at all. Every"
				" other backend",
				" * keeps the schema's spelling; this is the one that cannot."
				" */",
			]

		return [
			"",
			f"/* `{name}` is what the schema calls this, and what to write.",
			" *",
			f" * The class is `{class_name(struct)}` because a member of it is"
			f" called `{name}` --",
			" * an accessor this schema asked for, or one every view has. C++"
			" declares a",
			" * class's own name inside the class, so no member may take it."
			" These two",
			" * names are one type. */",
			f"using {name} = {class_name(struct)};",
		]

	def _register(self, struct: ResolvedStruct) -> list[str]:
		"""A memory-mapped register (section 15).

		The whole-word read and the field composition are separate types,
		because they are separate things: a `word` is a copy of the bits and a
		register is a place on a bus. That split is what section 15's headline
		asks for -- where a field cannot be written alone, the remedy is to
		compose the whole word and write it once, and here that remedy is the
		only shape the API has.

		`with_x()` returns a new word rather than mutating, so composing reads
		as one expression and the write is visibly one transaction:

		    r.write(r.read().with_enable(1).with_mode(3));
		"""
		info = struct.layout.register
		assert info is not None

		name  = class_name(struct)
		word  = self._ctype_for_bits(info.width)
		held_as = _word_storage(struct)
		lines = [
			"",
			f"/* register {struct.name}"
			+ (f" at {info.address:#x}" if info.address is not None else "")
			+ f": {info.width} bits, {info.access_width}-bit bus access"
			+ (", volatile" if info.volatile else "")
			+ (", no read-modify-write" if info.no_rmw else "") + ". */",
			f"class {name} {{",
			"public:",
		]
		if info.address is not None:
			lines.append(f"\tstatic constexpr std::uint32_t address = {info.address:#x};")
		if info.reset is not None:
			# What the register holds after reset (26.1268).
			lines.append(f"\tstatic constexpr {word} reset = {info.reset:#x}u;")
		quiet = register_action.quiet(struct)
		if quiet:
			# The word to compose a whole word from (26.1282).
			lines.append(f"\tstatic constexpr {word} quiet = {quiet:#x}u;")
		lines.extend([
			f"\tstatic constexpr std::uint32_t width = {info.width};",
			"",
			"\t/* A word: a copy of the bits, not the register. Composing one",
			"\t * costs no bus transaction; writing it costs exactly one. */",
			"\tclass word {",
			"\tpublic:",
			f"\t\tconstexpr explicit word({word} raw) noexcept"
			f" : {held_as}(raw) {{}}",
			f"\t\tconstexpr {word} raw() const noexcept {{ return {held_as}; }}",
		])

		for entry in own_entries(struct):
			lines.extend(self._register_field(entry, word, held_as))

		lines.extend([
			"",
			"\tprivate:",
			f"\t\t{word} {held_as};",
			"\t};",
			"",
			f"\texplicit constexpr {name}(volatile std::uint8_t *block) noexcept",
			"\t\t: block_(block) {}",
			"",
		])
		held, ones = register_action.reserved_masks(struct)
		if held:
			# On the register, not the word, where a field could be named
			# `validate` (26.1280).
			lines.extend([
				"\t/* Whether `w` holds the reserved bits at their policy:",
				f"\t * {held & ~ones:#x} zero, {ones:#x} one. */",
				"\t[[nodiscard]] static constexpr ::situ::rt::err "
				"validate(word w) noexcept",
				"\t{",
				f"\t\treturn (w.raw() & {held:#x}u) == {ones:#x}u",
				"\t\t       ? ::situ::rt::err::ok : ::situ::rt::err::constraint;",
				"\t}",
				"",
			])
		lines.extend(self._register_access(struct, info, word))
		lines.extend([
			"",
			"private:",
			f"\tvolatile {word} *at() const noexcept",
			"\t{",
			f"\t\treturn reinterpret_cast<volatile {word} *>(block_ + "
			f"{info.address or 0:#x});",
			"\t}",
			"",
			"\tvolatile std::uint8_t *block_;",
			"};",
		])
		return lines

	def _register_access(self, struct: ResolvedStruct, info: object,
			word: str) -> list[str]:
		"""Read, write, and the operations that are neither."""
		# The bus moves one volatile word; the block's `endian` says how its
		# bytes become the register's value (C's `_byte_order`, 26.1257).
		from situc.codegen.c.mmio import byte_order
		order = byte_order(struct, info)  # type: ignore[arg-type]
		def ordered(value: str) -> str:
			return value if order is None else order.format(value)
		lines = [
			"\t[[nodiscard]] word read() const noexcept",
			"\t{",
			*(["\t\treturn word(*at());"] if order is None else [
			   f"\t\tconst {word} raw = *at();",
			   "",
			   f"\t\treturn word({ordered('raw')});"]),
			"\t}",
			"",
			"\tvoid write(word value) const noexcept",
			"\t{",
			f"\t\t*at() = {ordered('value.raw()')};",
			"\t}",
		]

		for entry in own_entries(struct):
			placement = entry.placement
			mode      = placement.access_mode
			if placement.kind == "reserved" or placement.scalar is None:
				continue

			name  = bare_name(local_name(struct, placement))
			if (mode is ast.AccessMode.RW
			        and placement.on_write is ast.SideEffect.NONE):
				lines.extend(self._register_update(struct, placement, name,
				                                   word))
				continue
			if placement.on_write is not ast.SideEffect.NONE:
				verb, ones, what = ("trigger", True,
				                    f"has on_write = {placement.on_write.value}:"
				                    " the write is the event")
			elif mode in (ast.AccessMode.W1C, ast.AccessMode.W1S,
			              ast.AccessMode.W0C, ast.AccessMode.W0S):
				ones = mode in (ast.AccessMode.W1C, ast.AccessMode.W1S)
				verb = ("clear" if mode in (ast.AccessMode.W1C,
				                            ast.AccessMode.W0C) else "set")
				what = (f"is {mode.value}: writing {'a one' if ones else 'a zero'}"
				        f" {verb}s it, so this is not an assignment")
			else:
				continue
			# Each sibling at the value that leaves it alone (26.1270).
			held = register_action.action(struct, placement.name, ones)
			body = ([f"\t\t*at() = {ordered(f'static_cast<{word}>({held.ones:#x}u)')};"]
			        if not held.read else
			        ["\t\tconst word now = read();",
			         f"\t\twrite(word(static_cast<{word}>((now.raw() & {held.keep:#x}u)"
			         f" | {held.ones:#x}u)));"])
			lines.extend([
				"",
				f"\t/* {placement.path} {what}.",
				*(f"\t * {line}" for line in register_action.note(held)),
				"\t */",
				f"\tvoid {verb}_{name}() const noexcept",
				"\t{",
				*body,
				"\t}",
			])
		return lines

	def _register_update(self, struct: ResolvedStruct, placement: Placement,
			name: str, word: str) -> list[str]:
		"""Assign one field, every other left as it is (26.1271)."""
		held = register_action.update(struct, placement.name)
		if held is None:
			return []
		start = (f"static_cast<{word}>((read().raw() & {held.keep:#x}u)"
		         f" | {held.ones:#x}u)" if held.read
		         else f"static_cast<{word}>({held.ones:#x}u)")
		return [
			"",
			f"\t/* Assign {placement.name} and leave every other field as it is:",
			"\t * `write(read().with_x(v))` would write each pending",
			"\t * write-one-to-clear flag back, and clear it. */",
			f"\tvoid update_{name}({self._field_ctype(placement)} value) "
			"const noexcept",
			"\t{",
			f"\t\twrite(word({start}).with_{name}(value));",
			"\t}",
		]

	def _register_field(self, entry: Resolved, word: str,
	                    held_as: str) -> list[str]:
		"""A field's getter and composer, if its access mode admits them."""
		placement = entry.placement
		scalar    = placement.scalar

		if placement.kind == "reserved":
			return ["",
			        f"\t\t/* {placement.path} is reserved: no accessor, and its",
			        "\t\t * bits are carried through a compose untouched. */"]
		if scalar is None:
			return []

		name  = bare_name(placement.path.rsplit(".", 1)[-1])
		mode  = placement.access_mode or ast.AccessMode.RW
		shift = placement.offset_bits or 0
		mask  = (1 << scalar.bits) - 1
		ctype = self._field_ctype(placement)
		lines = ["", f"\t\t/* {placement.path}: {mode.value},"
		         f" bits {shift}..{shift + scalar.bits - 1} */"]

		if mode.readable:
			raw = f"({held_as} >> {shift}u) & {mask:#x}u"
			cast = (f"static_cast<{ctype}>({raw})" if placement.type_name in self.enums
			        else f"static_cast<{ctype}>({raw})")
			lines.extend([
				f"\t\t[[nodiscard]] constexpr {ctype} {name}() const noexcept",
				"\t\t{",
				f"\t\t\treturn {cast};",
				"\t\t}",
			])
		else:
			lines.append(f"\t\t/* No {name}(): the mode is"
			             f" {mode.value}, so a read returns nothing the field holds. */")

		if mode.writable and mode.is_assignment:
			value = ("static_cast<std::uint32_t>(value)"
			         if placement.type_name in self.enums else "value")
			lines.extend([
				f"\t\t[[nodiscard]] constexpr word with_{name}({ctype} value)"
				f" const noexcept",
				"\t\t{",
				f"\t\t\treturn word(static_cast<{word}>(",
				f"\t\t\t\t({held_as} & ~static_cast<{word}>({mask:#x}u << {shift}u))",
				f"\t\t\t\t| ((static_cast<{word}>({value}) & {mask:#x}u)"
				f" << {shift}u)));",
				"\t\t}",
			])
		elif mode.writable:
			lines.append(f"\t\t/* No with_{name}(): `{mode.value}` is not an"
			             f" assignment. See the register's own method. */")
		else:
			lines.append(f"\t\t/* No with_{name}(): the mode is {mode.value}. */")
		return lines

	def _ctype_for_bits(self, bits: int) -> str:
		return f"std::uint{_storage_width(bits)}_t"

	# -- obligations (sections 14.2 and 16.1) ---------------------------

	def _dirty_constants(self, struct: ResolvedStruct) -> list[str]:
		"""One bit per obligation over this struct's bytes.

		Scoped constants rather than the C backend's macros: the numbering is
		shared with C (`traverse.obligations`) but the spelling need not be,
		and a macro named after a member is exactly the sort of thing that
		collides with a member somewhere else in a translation unit.
		"""
		held = obligations(self.schema, struct)
		if not held:
			return []

		lines = ["",
		         "\t/* Dirty bits. A covered write sets one; the message refuses",
		         "\t * to be transmittable until it is cleared -- a tag by being",
		         "\t * recomputed and finalized, a derived field by its recompute. */"]
		lines.extend(
			f"\tstatic constexpr std::uint32_t dirty_{c_name(one.local)}"
			f" = {hex(1 << one.bit)}u;"
			for one in held)
		lines.append(
			f"\tstatic constexpr std::uint32_t dirty_mask = {hex(dirty_mask(held))}u;")
		return lines

	def _invariants(self, struct: ResolvedStruct) -> list[str]:
		"""A derived field, and the one thing allowed to write it.

		The lattice has already refused the plain setter -- `mutate` is
		Immutable -- so without this the schema could state a relationship and
		never satisfy it.

		`recompute_x()` takes the message, as every covered write here does:
		it clears a dirty bit, and the bit lives on the message rather than on
		the view.
		"""
		lines: list[str] = []

		for decl in derived_by(self.schema, struct):
			field = decl.derived.partition(".")[2]
			entry = next((e for e in struct.entries
			              if e.placement.path == f"{struct.name}.{field}"), None)
			if entry is None or entry.placement.scalar is None:
				continue

			name  = c_name(field)
			right, asked = traverse.derived_from(
				self.schema, self.resolved.structs, struct, decl)
			walked = self._shared_walks(struct, asked, set())
			value = invariant_expression(
				struct, right, self,
				lambda: self._size_term(struct, struct.name),
				self._same_reads(struct, asked))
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
					f"\t/* No recompute_{name}(): `{field}` {why}.",
					"\t * The refusal to write it directly still stands. */",
				])
				continue
			if value is None:
				lines.extend([
					"",
					f"\t/* No recompute_{name}(): this backend cannot evaluate",
					f"\t * `{unparse_expr(decl.expr)}` at run time. The refusal to",
					"\t * write the field directly still stands, so the invariant",
					"\t * cannot be broken -- only left unsatisfiable here. */",
				])
				continue

			scalar = entry.placement.scalar
			most   = most_it_holds(struct, decl, entry.placement)
			stored = (f"static_cast<{self._ctype(scalar)}>"
			          f"({value if most is None else 'situ_value'})")

			lines.extend([
				"",
				f"\t/* {decl.derived} == {unparse_expr(decl.expr)}",
				"\t *",
				f"\t * Writing anything the right side reads sets dirty_{name},",
				"\t * and the message refuses to be transmittable until this",
				"\t * recomputes (section 16.1). */",
				f"\tvoid recompute_{name}(::situ::rt::message &owner) noexcept",
				"\t{",
				*walked,
				# C's: one that does not fit is left stale.
				*([f"\t\tconst std::uint64_t situ_value = {value};",
				   "",
				   f"\t\tif (situ_value > {most}u) {{",
				   "\t\t\treturn;",
				   "\t\t}"] if most is not None else []),
				*([f"\t\tif (!({fits})) {{", "\t\t\treturn;", "\t\t}"]
				  if fits is not None else []),
				"\t\t" + self._store(
					scalar, entry.placement, stored,
					None if fits is None else
					self._offset_expression(struct, entry.placement)),
				f"\t\towner.clear_dirty(dirty_{name});",
				"\t}",
				"",
				f"\t[[nodiscard]] bool {name}_is_stale("
				"const ::situ::rt::message &owner) const noexcept",
				"\t{",
				f"\t\treturn owner.is_stale(dirty_{name});",
				"\t}",
			])

		return lines

	# -- invariant.Terms, in C++ ----------------------------------------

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
		return self._length_expression(struct, placement)

	def count(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._count_expression(struct, placement)

	def value(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""What a sibling holds, for a bound that names one."""
		if not traverse.holds_one_number(placement):
			return None
		if traverse.bounds_from_inside(struct, placement):
			inside = self._over_fields(struct, local_name(struct, placement))
			return f"static_cast<std::int64_t>({inside})"
		if not is_own_member(struct, placement):
			return None
		# A parameter is the caller's argument (0050), not a member the
		# view holds bytes for: reading it through the getter named an
		# accessor no backend emits (26.798).
		if placement.parameter:
			return (f"static_cast<std::int64_t>("
			        f"this->{self._argument_member(struct, placement)})")
		if placement.since:
			late = self._over_fields(struct, local_name(struct, placement))
			return f"static_cast<std::int64_t>({late})"
		name = bare_name(local_name(struct, placement))
		if placement.varint is not None:
			name = f"{name}_value"
		return f"static_cast<std::int64_t>(this->{name}())"

	def element_value(self, struct: ResolvedStruct, run: Placement,
			index: int, member: Placement) -> str | None:
		"""A bound reading one element of a run -- `[max = n[0].f]`.

		An ordinary load rather than a walk: `element_target` has already
		refused a variable stride and a bit-packed member, so element `k`
		sits at a computable offset and the two constants fold into one.

		Whether the run HOLDS `k + 1` elements is not asked here.
		`_attr_checks` emits that refusal beside the comparison, because a
		message whose run is too short is malformed rather than a message
		whose bound is satisfied.
		"""
		base = self._offset_expression(struct, run)
		if base is None or run.element_bits is None:
			return None
		assert member.scalar is not None and member.offset_bits is not None
		at = f"({base}) + {index * (run.element_bits // 8) + member.offset_bits // 8}u"
		return (f"static_cast<std::int64_t>"
		        f"({self._load(member.scalar, member, at)})")

	def bound_literal(self, value: int) -> str:
		"""Plain, because a bound is compared against a widened value."""
		return str(value)


	def _struct_comment(self, struct: ResolvedStruct) -> list[str]:
		layout = struct.layout
		if layout.is_fixed_size:
			return [f"/* struct {struct.name}: {layout.size_bytes} bytes, fixed. */"]

		return [
			f"/* struct {struct.name}: {layout.size_bytes} bytes and up, so its",
			" * extent is the caller's to establish -- a length it knows from the",
			" * frame this arrived in. That is the one bounds check, and",
			" * everything below trusts it. */",
		]

	def _arguments(self, struct: ResolvedStruct) -> list[Placement]:
		"""The `parameter`s this struct takes, in declaration order (0050).

		Scalars by construction: `wellformed.check_parameters` refuses a
		struct-typed one, so the callers below may ask for a C++ type
		without a second guard for a case the front end has already closed.
		"""
		return [held for held in own_members(struct)
		        if held.parameter and held.scalar is not None]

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
		refused  = "depth" if limit < declared else "constraint"
		return [
			"\t\t{",
			f"\t\t\tconst std::uint32_t at = {start};",
			"\t\t\tsitu_view_t whole;",
			"",
			"\t\t\tif (at < raw_.limit && situ_view_sub("
			"::situ::rt::view::raw(), at,",
			"\t\t\t\t\tsitu_remaining_u32(raw_.limit, at), &whole)"
			" == SITU_OK",
			f"\t\t\t\t\t&& ::{self.namespace}::"
			f"{self._struct_class(nested)}(whole"
			f"{self._child_args(struct, placement)}).nesting()"
			f" > {min(declared, limit)}u) {{",
			*([f"\t\t\t\treturn ::situ::rt::err::{refused};"]
			  if not self._loops(self.resolved.structs[nested]) else
			  ["\t\t\t\t/* Unless it loops (26.1254). */",
			   f"\t\t\t\treturn ::{self.namespace}::"
			   f"{self._struct_class(nested)}(whole).loops()",
			   "\t\t\t\t\t? ::situ::rt::err::constraint"
			   " : ::situ::rt::err::depth;"]),
			"\t\t\t}",
			"\t\t}",
		]

	def _step_over(self, placement: Placement, goal: str) -> list[str]:
		"""C's: past every element the size of this one at once (26.1990)."""
		if not traverse.one_size(self.resolved.structs, placement):
			return ["\t\t\tat += size;", "\t\t\tn  += 1;"]
		return [
			"",
			"\t\t\t/* Every element is as long as this one. */",
			"\t\t\tconst std::uint32_t whole ="
			" situ_remaining_u32(raw_.limit, at) / size;",
			"\t\t\tconst std::uint32_t by    ="
			f" whole < {goal} - n ? whole : {goal} - n;",
			"",
			"\t\t\tat += by * size;",
			"\t\t\tn  += by;",
		]

	def _steps(self, placement: Placement, at: str = "at",
			limit: str = "raw_.limit", size: str = "size",
			n: str = "n") -> tuple[str, str]:
		"""Whether an element may start at `at`, and whether one of `size`
		ends the walk: `traverse.passes_empty`."""
		if not traverse.passes_empty(self.resolved.structs, placement):
			return f"{at} < {limit}", f"{size} == 0u"
		return (f"{at} <= {limit}",
		        f"({size} == 0u && {n} >= std::uint64_t{{{limit}}} * 8u"
		        f" + {traverse.EMPTIES}u)")

	def _child_args(self, struct: ResolvedStruct,
			placement: Placement, index: str | None = None) -> str:
		"""What this member hands its type, as trailing arguments (0068).

		Rendered in the PARENT, in the order the child declares its
		parameters -- which is the order its constructor and `required`
		take them. Empty for a member whose type takes none. `index` is the
		element's own, where a run may hand it on (26.1897).
		"""
		if not placement.arguments:
			return ""
		inner = self.resolved.structs[placement.type_name or ""]
		given = dict(placement.arguments)
		found = ""
		each  = None if index is None else f"static_cast<std::int64_t>({index})"
		for held in self._arguments(inner):
			source = given[held.name]
			assert held.scalar is not None
			# Held to the parameter's range where the type alone does not
			# say it fits (26.904).
			bounds = handed_range(struct, held, source)
			# `remaining` from the member's start, signed: C's copy says why
			# (26.993).
			extra  = None
			start  = self._offset_expression(struct, placement)
			if start is not None and re.search(r"\bremaining\b", source):
				room  = self._framed(
					struct, placement,
					f"situ_remaining_u32(raw_.limit, {start})")
				extra = {"remaining": f"static_cast<std::int64_t>({room})"}
			plain = self._over_fields(struct, source, extra=extra) \
				if bounds is None else ""
			# `offset(s)` is `std::int64_t` and never below zero; handed to
			# a holder's `u64` start it is cast, as C's is (26.1606).
			if bounds is None and re.search(r"\boffset\(", source) \
					and not held.scalar.signed:
				plain = f"static_cast<{self._ctype(held.scalar)}>({plain})"
			found += ", " + (
				plain
				if bounds is None else
				f"static_cast<{self._ctype(held.scalar)}>(situ_clamp_i64("
				f"{self._over_fields(struct, exact.handed(self.resolved, struct, source), bounded=True, extra=extra)},"
				f" {bounds[0]}, {bounds[1]}))")
		return traverse.at_index(found, each, placement)

	def _argument_signature(self, struct: ResolvedStruct) -> str:
		"""What `at`, `required` and the constructor add for them.

		Undefaulted: a default argument is a guess, and situ does not know
		the caller's block size -- a view built on the wrong one reads the
		wrong bytes confidently.

		The trailing underscore separates the function's local from the
		DATA MEMBER, which is `arg_<name>` -- `_argument_member` below, and
		the shape `: ::situ::rt::view(raw), arg_n(arg_n_)` needs two names.

		**It used to be there for a different hazard and that one is
		closed.** These functions' own locals are `owner`, `offset`,
		`length`, `out`, `data`, `have` and `need`, and a schema may
		declare `parameter u8 length`; the underscore kept the two apart.
		Since 26.706 the prefix does that, and measured over all seven
		names the header compiles with the underscore removed. So the
		underscore is now a convention against a confusing shadow rather
		than a defence, and `test_an_argument_does_not_collide_with_the_
		factory` says so.
		"""
		return "".join(
			f", {self._ctype(one.scalar)} {self._argument_local(struct, one)}"
			for one in self._arguments(struct) if one.scalar is not None)

	def _argument_values(self, struct: ResolvedStruct) -> str:
		"""Handing them on, wherever a view of these same bytes is built.

		A view without them would answer a different question about the same
		message, so `at` and `required` pass what they were given rather
		than letting the member default.
		"""
		return "".join(f", {self._argument_local(struct, one)}"
		               for one in self._arguments(struct))

	def _argument_held(self, struct: ResolvedStruct) -> str:
		"""The same, from the members of a view or a gate that holds them."""
		return "".join(f", {self._argument_member(struct, one)}"
		               for one in self._arguments(struct))

	def _struct_class(self, name: str) -> str:
		"""What a struct a schema REFERENCES is called in this backend.

		`class_name`'s answer and not `c_name`'s, and the gap between them
		is the whole of 26.709: a struct whose own name is a C++ keyword is
		emitted as `class int_` and was referenced as `::situ::int` from
		every other struct holding one, so the header did not compile. The
		suffix was applied where the class is DECLARED and not where it is
		USED.

		Unqualified on purpose. Every caller already writes its own
		`::{namespace}::` where it needs one, and a helper carrying the
		qualifier too would double it at those sites -- which is 26.695's
		trap, where the pre-qualified string contains the bare one and a
		replace over both produced `::situ::::situ::adv_report`.

		Falls back to `c_name` for a name that resolves to no struct, which
		is an enum or a type this backend emits no class for.
		"""
		held = self.resolved.structs.get(name)
		return class_name(held) if held is not None else c_name(name)

	def _argument_local(self, struct: ResolvedStruct, held: Placement) -> str:
		"""The function-local spelling: the member's name and one underscore.
		Separate from `_argument_member` so the two cannot drift apart."""
		return self._argument_member(struct, held) + "_"

	def _argument_member(self, struct: ResolvedStruct, held: Placement) -> str:
		"""The data member's spelling: the schema's own name, prefixed.

		Prefixed as C's argument is, and for C's reason rather than one of
		C++'s own -- `traverse.argument_spelling` carries which names break
		which backend. C++ is the one that did not need it: `required`
		takes `data` and `have`, and a parameter of either name reaches the
		body as `data_`, so nothing shadowed. It is prefixed anyway so that
		a caller holding one value for four backends learns one spelling of
		it, which is the reason `argument_name` was moved to `traverse` in
		the first place.
		"""
		return traverse.argument_spelling(
			local_name(struct, held), bare_name)

	def _acquire(self, struct: ResolvedStruct) -> list[str]:
		"""The factory. Fixed-size structs know their own extent; the rest are
		told it, because nothing in the bytes says where the frame ends."""
		layout = struct.layout
		name   = class_name(struct)
		args   = self._argument_signature(struct)
		values = self._argument_values(struct)

		if layout.is_fixed_size:
			return [
				f"\tstatic constexpr std::uint32_t size_bytes = {layout.size_bytes};",
				"",
				"\t[[nodiscard]] static ::situ::rt::err at(::situ::rt::message &owner,",
				f"\t\t\tstd::uint32_t offset{args},"
				f" ::{self.namespace}::{name} &out) noexcept",
				"\t{",
				"\t\tsitu_view_t raw;",
				# `[fills_frame]`: the rest of the message (26.1063); see C.
				*(["\t\tconst situ_msg_t *const whole = owner.raw();",
				   "\t\tif (offset > whole->size"
				   " || whole->size - offset < size_bytes) {",
				   "\t\t\treturn ::situ::rt::err::bounds;",
				   "\t\t}",
				   "\t\tconst situ_err_t e = situ_view_at(whole, offset,"
				   " whole->size - offset, &raw);"]
				  if traverse.takes_its_frame(self.schema, struct) else
				  ["\t\tconst situ_err_t e = situ_view_at(owner.raw(), offset,"
				   " size_bytes, &raw);"]),
				"",
				"\t\tif (e == SITU_OK) {",
				f"\t\t\tout = ::{self.namespace}::{name}(raw{values});",
				"\t\t}",
				"\t\treturn static_cast<::situ::rt::err>(e);",
				"\t}",
			]

		return [
			f"\tstatic constexpr std::uint32_t size_min = {layout.size_bytes};",
			"",
			"\t/* The one bounds check, and the minimum is part of it: every",
			"\t * constant-offset accessor below trusts that the fixed members",
			"\t * are here (20.2), which a shorter frame does not carry. C and",
			"\t * Rust refused one from the start and this did not, so a"
			" 55-byte",
			"\t * `packet` was a view here and an error there -- found by"
			" handing",
			"\t * random bytes to all four and diffing what they said. */",
			"\t[[nodiscard]] static ::situ::rt::err at(::situ::rt::message &owner,",
			f"\t\t\tstd::uint32_t offset, std::uint32_t length{args},"
			f" ::{self.namespace}::{name} &out) noexcept",
			"\t{",
			"\t\tif (length < size_min) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			"\t\tsitu_view_t raw;",
			"\t\tconst situ_err_t e = situ_view_at(owner.raw(), offset,"
			" length, &raw);",
			"",
			"\t\tif (e == SITU_OK) {",
			f"\t\t\tout = ::{self.namespace}::{name}(raw{values});",
			"\t\t}",
			"\t\treturn static_cast<::situ::rt::err>(e);",
			"\t}",
		]

	def _gates(self, struct: ResolvedStruct) -> list[str]:
		"""Sealed regions, as a type that cannot be made without verifying.

		Section 14.3 asks that a sealed interior be unreachable before its tag
		verifies. C gets close: the accessors take a struct nobody but `_open`
		is supposed to fill in, and anybody determined enough can fill it in
		anyway. C++ can close it.

		The gate has no public constructor and no public factory. The only way
		to obtain one is to be handed it, inside a callback that runs only on
		the verified branch -- so there is no expression a caller can write
		that names a gate object outside that branch. Not discouraged: absent.

		A region carrying `[allow_unverified_read]` gets none of this. The
		schema has said in as many words that it wants the interior before the
		tag verifies, and a gate that opened on `true` would be the ceremony
		with none of the substance -- so `_waived_region` emits the interior
		as ordinary members instead, beside the region itself.

		This backend built the gate regardless until now, which made the
		header say the opposite of what the capability map says about the same
		bytes: `stage = TransformTime` there, "opens only once the tag has
		verified" here. A comment that contradicts the map is worse than no
		comment, because a reader has no way to tell which one is stale.
		"""
		regions = [entry.placement for entry in struct.entries
		           if entry.placement.kind == "sealed"
		           and not entry.placement.unverified_ok
		           # The element type's of a run, or the nested struct's.
		           and not traverse.gated_by_its_own_type(entry.placement)]
		if not regions:
			return []

		lines: list[str] = []
		for region in regions:
			lines.extend(self._arm_measures(struct, region))
			lines.extend(self._gate(struct, region))
			lines.extend(self._sealed_range(struct, region))
		return lines

	def _arm_measures(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""How long each arm is that the clear fields choose, which is how
		long the region is (26.1524)."""
		lines: list[str] = []
		for member in interior.measured_arms(struct, region,
		                                     self.resolved.structs):
			inner = f"::{self.namespace}::{self._struct_class(member.type_name or '')}"
			name  = bare_name(local_name(struct, member))
			lines += [
				"",
				f"\t/** How many bytes {member.path} takes where it is the arm",
				"\t * chosen: what places the members after the region. */",
				f"\t[[nodiscard]] std::uint32_t {name}_extent() const noexcept",
				"\t{",
				f"\t\tconst std::uint32_t at = "
				f"{self._offset_expression(struct, member)};",
				"\t\tsitu_view_t element;",
				"\t\tif (situ_view_sub(raw_, at, situ_remaining_u32(raw_.limit, at),"
				" &element) != SITU_OK) {",
				"\t\t\treturn 0u;",
				"\t\t}",
				f"\t\treturn {inner}(element).extent();",
				"\t}",
			]
		return lines

	def _sealed_range(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""C's `<region>_range`: where the ciphertext lies (26.1194)."""
		if region.delimiters:
			return []
		length = (f"{region.size_bits // 8}u"
		          if region.is_fixed_size and region.size_bits
		          else self._region_length(struct, region))
		base = self._offset_expression(struct, region)
		if length is None or base is None:
			return []
		name = bare_name(local_name(struct, region))
		return ["",
		        f"\t/** Where {region.path} lies: its offset and length. */",
		        f"\t[[nodiscard]] ::situ::rt::err {name}_range("
		        "std::uint32_t &offset,",
		        "\t\t\tstd::uint32_t &len) const noexcept",
		        "\t{",
		        f"\t\tconst std::uint32_t at = {base};",
		        f"\t\tconst std::uint32_t n  = {length};",
		        "\t\tif (situ_remaining_u32(raw_.limit, at) < n) {",
		        "\t\t\treturn ::situ::rt::err::bounds;",
		        "\t\t}",
		        "\t\toffset = at;",
		        "\t\tlen    = n;",
		        "\t\treturn ::situ::rt::err::ok;",
		        "\t}"]

	def _gate(self, struct: ResolvedStruct, region: Placement) -> list[str]:
		name    = bare_name(local_name(struct, region))
		holder  = f"{name}_gate"
		# Scalars only for now. A variable-length member inside a sealed region
		# needs its length read through the gate's own view, which is the next
		# piece rather than this one.
		inside  = [entry for entry in struct.entries
		           if entry.placement.sealed_by == region.name
		           and entry.placement.kind == "field"
		           # Not a field of an element of a run: the element type has
		           # its own accessors and the walk is how a caller reaches
		           # one. Emitted here it read element zero at the region's
		           # base, under a name that reads as the run's field.
		           and "[]" not in entry.placement.path
		           and entry.placement.scalar is not None
		           # `_is_run`, not the two spellings it knew: a member sized
		           # by arithmetic has neither, so it appeared here *and* in
		           # `rest` below once that learned the third -- two accessors
		           # of one name (26.188).
		           and not _is_run(entry.placement)]

		rest    = [entry.placement for entry in struct.entries
		           if entry.placement.sealed_by == region.name
		           and entry.placement.kind == "field"
		           # `data_sized`: see the note in the Python emitter. A
		           # length written as arithmetic over a field has neither an
		           # `array_count` nor a `sized_by` (26.188).
		           and _is_run(entry.placement)]
		secret  = [placement.path for placement in rest
		           if any(attr.name == "secret" for attr in placement.attrs)]
		skipped = [placement.path for placement in rest
		           if placement.path not in secret]
		# And whatever reached neither list, which this dropped in silence
		# (26.574). A varint has no `scalar` and is not a run, so it fell
		# between `inside` and `rest` and the gate said nothing about it --
		# and `test_the_backends_refuse_the_same_members` reads a NOTE to
		# know a member was declined, so a silent drop counts as an accessor
		# this backend emitted. Python had the same fault and lost it in
		# 26.570; this is that fix arriving here.
		placed  = ({entry.placement.path for entry in inside}
		           | {placement.path for placement in rest})
		unnamed = [entry.placement.path for entry in struct.entries
		           if entry.placement.sealed_by == region.name
		           and entry.placement.kind == "field"
		           and "[]" not in entry.placement.path
		           and entry.placement.path not in placed]

		lines = [
			"",
			f"\t/* {region.path}, sealed by {region.codec or 'a codec'}"
			f" and covered by {', '.join(region.covered_by) or 'a tag'}.",
			"\t *",
			"\t * This type has no public constructor and no public factory. A",
			f"\t * caller reaches the interior through with_{name}() below, which",
			"\t * runs the callback only once the tag has verified -- so there is",
			"\t * no expression that names one of these outside that branch.",
			"\t * Parsing attacker-controlled plaintext before authenticating it",
			"\t * is not discouraged here; it cannot be written. */",
			f"\tclass {holder} {{",
			"\tpublic:",
		]

		for entry in inside:
			lines.extend(self._gated_accessor(struct, entry))

		if not inside:
			lines.append("\t\t/* Nothing in this region has a scalar accessor. */")
		for path in unnamed:
			lines.extend(["",
			              f"\t\t/* {path}: not emitted by this backend inside",
			              "\t\t * a gate, so it has no accessor here. */"])
		for path in secret:
			lines.extend(["",
			              f"\t\t/* {path} is [secret]: no debug accessor is",
			              "\t\t * generated for it at all (section 14.6). */"])
		for placement in rest:
			if placement.path in secret:
				continue
			lines.extend(self._gated_span(struct, placement))
		lines.extend(self._inside(struct, region))
		# The view the gate was opened over, whose clear fields the tag
		# covers too: a reply matched behind the gate reads its key from
		# one value (26.1122). Not where a member owns the name.
		if "view" not in {
				self._gate_name(struct, entry.placement) for entry in inside}:
			# Qualified only where a member of the gate hides the class.
			outer = class_name(struct)
			if outer == "inside" or outer in {
					self._gate_name(struct, entry.placement)
					for entry in struct.entries
					if entry.placement.sealed_by == region.name}:
				outer = f"::{self.namespace}::{outer}"
			lines.extend([
				"",
				"\t\t/* The view this gate was opened over. */",
				f"\t\t[[nodiscard]] {outer} view() const noexcept",
				"\t\t{",
				f"\t\t\treturn {outer}(raw_{self._argument_held(struct)});",
				"\t\t}",
			])

		checked = self._gate_check(struct, region)
		lines.extend([
			"",
			"\tprivate:",
			f"\t\tfriend class {class_name(struct)};",
			f"\t\texplicit constexpr {holder}(situ_view_t raw"
			f"{self._argument_signature(struct)}) noexcept : raw_(raw)"
			+ "".join(f", {self._argument_member(struct, one)}"
			          f"({self._argument_local(struct, one)})"
			          for one in self._arguments(struct)) + " {}",
			*checked,
			"",
			"\t\tsitu_view_t raw_;",
			# What the view was read with, which places the region and sizes
			# it as it does outside (26.1539).
			*(f"\t\t{self._ctype(one.scalar)}"
			  f" {self._argument_member(struct, one)};"
			  for one in self._arguments(struct) if one.scalar is not None),
			"\t};",
			"",
			f"\t/* Runs `fn` over the sealed interior, and only if `verified`.",
			"\t *",
			"\t * The result is whatever the callback needs it to be: it may",
			"\t * capture. What it may not do is outlive the check, because the",
			"\t * gate it is handed cannot be copied out of the namespace it has",
			"\t * no constructor in. */",
			"\ttemplate <typename F>",
			f"\t[[nodiscard]] ::situ::rt::err with_{name}(bool verified,"
			f" F &&fn) const",
			"\t{",
			"\t\tif (!verified) {",
			"\t\t\treturn ::situ::rt::err::tag;",
			"\t\t}",
			"",
			*([
				"\t\t/* What the interior declares, asked before the callback",
				"\t\t * sees it: the tag says who sent it, not that it is well",
				"\t\t * formed (26.1465). */",
				f"\t\tif (const ::situ::rt::err err = {holder}(raw(){self._argument_held(struct)}).check_(nullptr);",
				"\t\t\t\terr != ::situ::rt::err::ok) {",
				"\t\t\treturn err;",
				"\t\t}",
			] if checked else []),
			f"\t\tfn({holder}(raw(){self._argument_held(struct)}));",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		])
		return lines

	def _inside(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""The interior as the struct `situc.interior` declared for it, as a
		member of the gate, or of the view where the gate is waived."""
		held = self.resolved.insides.get(region.path)
		base = self._offset_expression(struct, region)
		if held is None or base is None:
			return []
		length = (f"{region.size_bits // 8}u"
		          if region.is_fixed_size and region.size_bits
		          else self._region_length(struct, region))
		inner = f"::{self.namespace}::{self._struct_class(held)}"
		size  = (length if length is not None
		         else "situ_remaining_u32(raw_.limit, at)")
		if region.path in self.resolved.opened:
			base, size = "0u", "raw_.limit"
		called = "inside"
		if region.unverified_ok:
			called = f"{bare_name(local_name(struct, region))}_inside"
		else:
			base, size = self._in_gate(struct, base), self._in_gate(struct, size)
		lines = [
			f"\t\t/* All of {region.path} as one struct, whose own accessors",
			"\t\t * read what the gate's do not: nested structs, runs of them,",
			"\t\t * variants and delimited members (26.1524). */",
			f"\t\t[[nodiscard]] ::situ::rt::err {called}({inner} &out)"
			" const noexcept",
			"\t\t{",
			"\t\t\tsitu_view_t sub;",
			f"\t\t\tconst std::uint32_t at = {base};",
			f"\t\t\tconst situ_err_t e = situ_view_sub(raw_, at, {size}, &sub);",
			"\t\t\tif (e == SITU_OK) {",
			f"\t\t\t\tout = {inner}(sub);",
			"\t\t\t}",
			"\t\t\treturn static_cast<::situ::rt::err>(e);",
			"\t\t}",
		]
		return ["", *(line[1:] if region.unverified_ok else line
		              for line in lines)]

	def _gate_check(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""The interior's own constraints, asked through the gate (26.1465).

		C's `<region>_check` is the model: the checks a waived region's
		members get, written against this gate's members, each id numbered
		after `check`'s. Private, and the view is its friend, so the only
		caller is `with_<region>` -- and no member of the interior can take
		the name, as a public `check` could collide with one (0062).
		"""
		taken = len([member for member, _ in self._check_groups(struct)
		             if member])
		prefix = c_name(local_name(struct, region)) + "_"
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
		calls = re.compile(rf"\b(this->)?{re.escape(prefix)}(\w+)\(")
		lines = [""]
		for member, _ in groups:
			lines.append(f"\t\tstatic constexpr std::uint32_t check_{member}"
			             f" = {taken}u;")
			taken += 1
		lines.extend([
			"",
			"\t\t[[nodiscard]] ::situ::rt::err check_(std::uint32_t *which_)"
			" const noexcept",
			"\t\t{",
			"\t\t\tstd::uint32_t sink;",
			"",
			"\t\t\tif (which_ == nullptr) {",
			"\t\t\t\twhich_ = &sink;",
			"\t\t\t}",
			f"\t\t\t*which_ = {_NO_CHECK_CPP};",
		])
		for _, group in groups:
			lines.extend("\t" + calls.sub(r"\1\2(", line) for line in group)
		if held is not None:
			lines.extend([
				f"\t\t\t::{self.namespace}::{self._struct_class(held)} within;",
				"\t\t\tif (const ::situ::rt::err err = inside(within);",
				"\t\t\t\t\terr != ::situ::rt::err::ok) {",
				"\t\t\t\treturn err;",
				"\t\t\t}",
				"\t\t\treturn within.validate();",
				"\t\t}",
			])
			return lines
		lines.extend(["\t\t\treturn ::situ::rt::err::ok;", "\t\t}"])
		return lines

	def _waived_region(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""A sealed region the schema has already given away.

		`[allow_unverified_read]` is the one construct in this language whose
		purpose is to surrender a guarantee, so there is nothing left here to
		enforce: no gate class, no `with_<region>` opener, and the interior
		reached as ordinary members of the ordinary view. That is what the
		attribute asks for, and it is what the capability map already records
		-- the interior comes out `TransformTime`, not `VerifyGated`.

		The members go through `_member` untouched, which is the whole point:
		a waived member is exactly a member nothing gates. One under a tag
		keeps the setter that takes the message and marks the bit (14.2),
		because the waiver gives up the stage gate and nothing else.

		What is left of the gate is the comment, so it is written loudly and
		beside the region rather than left to a map nobody has open at the
		call site.
		"""
		name   = bare_name(local_name(struct, region))
		inside = [entry for entry in struct.entries
		          if entry.placement.sealed_by == region.name
		          and entry.placement.kind == "field"
		          # A field of an *element* of a run belongs to the element
		          # type, which has accessors of its own, and the walk beside
		          # the region is how a caller reaches one. The gate makes the
		          # same exclusion for the same reason.
		          and "[]" not in entry.placement.path
		          and not self._walked_here(entry.placement)]

		lines = [
			"",
			f"\t/* {region.path}, sealed by {region.codec or 'a codec'}"
			f" and covered by {', '.join(region.covered_by) or 'a tag'}.",
			"\t *",
			"\t * The schema wrote `[allow_unverified_read]` over it, so the"
			" stage gate",
			"\t * of section 14.3 is waived: there is no gate class here and"
			" no",
			f"\t * with_{name}(). The accessors below are ordinary members of"
			" this view,",
			"\t * and every one of them reads bytes nobody has authenticated.",
			"\t *",
			"\t * The attribute is the whole of the permission and this note"
			" is the",
			"\t * whole of what stands in for the gate. Take it off and the"
			" interior",
			"\t * is unreachable until the tag verifies, which is the"
			" strongest claim",
			"\t * this backend makes about anything. */",
		]

		lines.extend(self._inside(struct, region))
		for entry in inside:
			if any(attr.name == "secret" for attr in entry.placement.attrs):
				lines.extend([
					"",
					f"\t/* {entry.placement.path} is [secret]: no debug"
					" accessor is",
					"\t * generated for it at all (section 14.6). The waiver"
					" is about the",
					"\t * stage gate and says nothing about secrecy. */",
				])
				continue
			# Inside a struct arm: the arm's sub-view is the way in, as
			# it is for a plain arm's struct (26.763).
			if not_the_gates_to_read(struct, entry.placement):
				continue
			# An ARM is its arm family's, guarded as a plain arm is: the
			# member path read it wherever the discriminant pointed, and
			# wrote it there too (26.760).
			found = arm_of(struct, entry.placement)
			if found is not None:
				lines.extend(self._arm_member(struct, found[0], found[1],
				                              entry.placement))
				continue
			lines.extend(self._member(struct, entry))

		return lines

	def _in_gate(self, struct: ResolvedStruct, text: str) -> str:
		"""One expression, moved from the struct's vocabulary into the gate's.

		Everything the expression machinery renders is written for the
		enclosing class: `situ_base(raw_)` and `limit()` from the view it derives from,
		and a member call for every field an expression names. None of those
		resolve inside the gate, which is a nested class and has no enclosing
		object -- so the header did not compile the moment an interior member's
		offset depended on anything but a constant.

		Three sites each patched the two spellings they had met -- `situ_base(raw_)`
		everywhere, `limit()` in two of the three -- and the rest went through
		untouched: `label_span()`, `n_len()`, `n_value()`, and `limit()` in the
		site that had not been told. Four symptoms, one cause, and a fifth was
		one schema away.

		So the rewrite happens once, from a list the struct itself supplies.
		The gate's `raw_` *is* the enclosing view -- `with_` hands it `raw()` --
		so an outer object built from it answers exactly what the enclosing
		object would, and the accessors keep their meaning rather than being
		re-derived here.
		"""
		owner = f"{class_name(struct)}(raw_{self._argument_held(struct)})"

		# The accessor names this struct emits, from its members rather than
		# from a list somebody keeps current: a stem per member, and the
		# suffixes an expression can name it through. Anything outside this set
		# is a runtime helper (`situ_advance_u32`, `static_cast`) and is left
		# alone, which is why the set is derived rather than guessed at.
		# The *outer* members only. A name an interior expression could also
		# mean -- one of the gate's own accessors -- must not be prefixed:
		# `n()` inside the gate is the gate's `n()` where the region declares
		# one, and reaching for the enclosing object would be reaching for a
		# member that is not there.
		# But for a text number the region holds, whose `_value` the
		# enclosing class has and no accessor of the gate (26.1840).
		stems = {bare_name(local_name(struct, held))
		         for held in own_members(struct)} \
			| {bare_name(local_name(struct, entry.placement))
			   for entry in struct.entries
			   if entry.placement.sealed_by is not None
			   and entry.placement.radix is not None}
		if not stems:
			return text

		pattern = "|".join(re.escape(stem)
		                   for stem in sorted(stems, key=len, reverse=True))
		# The view's `situ_base(raw_)` and `limit()` were rewritten to `raw_` here, and
		# are not any more, because every site emits `situ_base(raw_)` directly now.
		# The reason is the one this comment used to hedge against: a member
		# named `base` hides the inherited method in *every* accessor body and
		# not only inside a gate, so the arithmetic silently became a call on
		# the member. `raw_` is protected and no accessor is named for it, so
		# the spelling cannot be hidden at all (26.80).
		# `this->` is stripped rather than kept, and the two mechanisms exist
		# for one reason between them. A leaf names a member of the ENCLOSING
		# class with `this->` so that a local of the same name cannot capture
		# it (26.499); inside the gate `this` is the nested class, so the
		# qualifier has to give way to the object this rewrite supplies.
		# Kept in the pattern rather than removed beforehand, because a bare
		# call and a qualified one are the same member and must rewrite alike.
		# The view's own `raw()` is this gate's `raw_` too (26.1831).
		text = text.replace("::situ::rt::view::raw()", "raw_")
		return re.sub(
			rf"(?:this->)?\b(?:{pattern})"
			rf"(?:_span|_value|_len|_offset|_count|_extent)?\(\)",
			lambda hit: f"{owner}.{hit.group(0).removeprefix('this->')}",
			text)

	@staticmethod
	def _read_by_its_own(placement: Placement) -> list[str]:
		"""Said of a member `not_the_gates_to_read` names."""
		return ["", f"\t\t/* {placement.path}: read by the view of what"
		        " holds it: an arm", "\t\t * that may not be there, a"
		        " struct the message places, digits", "\t\t * or a scan"
		        " (26.763, 26.1830, 26.1840). */"]

	def _gated_span(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A byte run inside a sealed region.

		Its length is read through the gate's own view: the field that sizes it
		is plaintext at the same offsets, so the arithmetic is the struct's and
		only the view it is read through differs.
		"""
		if not_the_gates_to_read(struct, placement):
			return self._read_by_its_own(placement)
		scalar = placement.scalar
		if scalar is not None and indexed_elements(placement):
			return self._gated_elements(struct, placement, scalar)
		if scalar is None or scalar.bits != BITS_PER_BYTE:
			return ["", f"\t\t/* {placement.path}: element type"
			        f" {placement.type_name} is not reachable through the gate. */"]

		name  = self._gate_name(struct, placement)
		start = self._offset_expression(struct, placement)
		count = (str(placement.array_count) if placement.array_count is not None
		         else self._count_expression(struct, placement))
		# `u8 x[remaining]` inside the region: what the frame leaves after
		# the run starts, which is how C, Rust and Python read it. The count
		# path has no field to read for `remaining`, so this declined the
		# member where the other three gave it a reader (26.752).
		if count is None and placement.sized_by == "remaining" \
				and start is not None:
			count = self._frame_less(struct, placement,
			                         f"situ_remaining_u32(raw_.limit, {start})")

		if start is None or count is None:
			return ["", f"\t\t/* {placement.path}: this backend cannot resolve"
			        f" its extent. */"]

		# Rendered for the enclosing class, then moved into the gate's
		# vocabulary in one pass. This patched `situ_base(raw_)` and left `limit()`
		# alone, so a run whose offset is clamped to the frame named a member
		# function of the view with no object to call it on.
		start = self._in_gate(struct, start)
		count = self._in_gate(struct, count)

		# Clamped to what the frame actually holds, which every other run in
		# this backend already is and this one was not. `_count_expression`
		# is the length the DATA declares, and a `::situ::rt::bytes` is a
		# bare pointer and size with nothing to check it: over a 100-byte
		# frame whose length field said 60000, `plaintext()` handed back a
		# span of 60000, and reading its last byte is a heap overflow ~60KB
		# past the allocation -- through the documented API, driven entirely
		# by a wire field. C, Rust and Python all answered 33 for the same
		# bytes; this backend was the only one that did not, and the gated
		# spelling was the one the differential never compared (26.320).
		return [
			"",
			f"\t\t/* {placement.path}:"
			f" {placement.array_count or sized_shown(placement)}"
			f" bytes, reached through the gate. */",
			f"\t\t[[nodiscard]] ::situ::rt::bytes {name}() const noexcept",
			"\t\t{",
			f"\t\t\treturn ::situ::rt::bytes(situ_base(raw_) + ({start}),",
			f"\t\t\t\tsitu_min_u32({count},",
			f"\t\t\t\t\tsitu_remaining_u32(raw_.limit, ({start}))));",
			"\t\t}",
		]

	def _gated_elements(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType) -> list[str]:
		"""A run of values wider than a byte inside a sealed region.

		The span above is not available to it -- the element is
		ValueConverted -- so it is the count and the indexed getter, read
		through the gate's own view. This backend declined it with a note,
		which was honest and left the interior unreadable; C emitted an
		indexed getter taking a plain view, which is the stage gate of 14.3
		with a hole in it.
		"""
		name  = self._gate_name(struct, placement)
		start = self._offset_expression(struct, placement)
		length = (str(traverse.fixed_run_bytes(placement))
		          if placement.array_count is not None
		          else self._length_expression(struct, placement))
		if start is None or length is None:
			return ["", f"\t\t/* {placement.path}: this backend cannot resolve"
			        f" its extent. */"]

		# Built in the enclosing class's vocabulary and moved into the gate's
		# once, at the end. Transforming the pieces first and then embedding
		# them is what produced `situ_base(raw_).base` here and needed a third
		# `replace` to undo -- a rewriter reading its own output (invariant
		# 53).
		load   = self._in_gate(struct, self._run_element(
			scalar, placement, f"({start})"))
		held   = self._in_gate(struct, self._elements_here(
			struct, placement,
			f"situ_min_u32({length},\n"
			f"\t\t\t\tsitu_remaining_u32(raw_.limit, {start}))"))

		return [
			"",
			f"\t\t/* {placement.path}: {scalar.name} elements, reached through",
			"\t\t * the gate and by index -- the bytes are not the values. */",
			"\t\t[[nodiscard]] std::uint32_t "
			f"{name}_count() const noexcept",
			"\t\t{",
			f"\t\t\treturn {held};",
			"\t\t}",
			f"\t\t[[nodiscard]] {self._ctype(scalar)} {name}"
			"(std::uint32_t index) const noexcept",
			"\t\t{",
			f"\t\t\treturn index < {name}_count() ? {load}"
			f" : static_cast<{self._ctype(scalar)}>(0);",
			"\t\t}",
		]

	def _gate_name(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""What an interior member is called on the gate class.

		The member's local name with the region's stripped, which is the same
		derivation C spells out in full -- `situ_s_body_run_a_get` -- and the
		same one the differential drivers ask for. This took the *last* path
		component, which is the same answer for a member of the region and a
		different one for anything deeper: a field of an element of a run
		inside the region came out as `a()`, with nothing left to say which
		run it belongs to, and two runs in one region would have collided on
		it. The driver asked for `run_a()` and the header had no such member.
		"""
		local  = bare_name(local_name(struct, placement))
		region = c_name(placement.sealed_by or "")
		if region and local.startswith(f"{region}_"):
			return local[len(region) + 1:]
		return local

	def _gated_arm(self, struct: ResolvedStruct, placement: Placement,
			variant: Placement | None, arm: Arm | None) -> list[str]:
		"""One arm member inside a sealed region, through the gate.

		The plain arm's shape -- an out-parameter and `err::version` -- and
		its two questions, asked of the gate's view: is this the arm
		present, and is it in the frame. It asked neither, so it read where
		the arm sits whatever the discriminant said, and past a message the
		frame accepted holding the shorter arm (26.760). A scalar at a
		constant offset only; C's copy carries why.

		And a member present from a VERSION, with no arm (26.764): the
		same two questions with the version field asked first. It read
		its offset in a message older than it, past the frame.
		"""
		name   = self._gate_name(struct, placement)
		ctype  = self._field_ctype(placement)
		scalar = placement.scalar
		region = placement.path.rsplit(".", 2)[0] + "."
		inside = {held.name: self._gate_name(struct, held)
		          for held in struct.layout.placements
		          if held.path.startswith(region)
		          and "." not in held.path[len(region):]
		          and held.scalar is not None and held.array_count is None
		          and held.sized_by is None and held.radix is None
		          and held.varint is None}
		declined = ["", f"\t\t/* {placement.path}: an arm of this shape has",
		            "\t\t * no gated accessor in this backend. */"]
		if scalar is None or placement.array_count is not None \
				or placement.sized_by is not None or data_sized(placement) \
				or placement.delimiters or placement.offset_bits is None \
				or placement.type_name in self.resolved.structs \
				or (variant is not None and placement.since):
			return declined
		if variant is not None and arm is not None:
			try:
				held = over_fields(list(inside), variant.discriminant or "",
				                   lambda one: f"this->{inside[one]}()")
			except UnknownName:
				# Chosen by a field outside the region, which is plaintext and
				# read as the gate reads any: C and Rust did (26.1834).
				held = self._in_gate(struct, self._disc(struct, variant))
			if arm.value is None:
				matched = matched_values(variant)
				if not matched:
					return declined
				test = " || ".join(_is(held, one.value)
				                   for one in matched)
			else:
				test = _is_not(held, arm.value)
			what = f"present when the discriminant selects `{arm_label(arm)}`"
		else:
			version = self._version_in_gate(struct, placement)
			if version is None:
				return declined
			test = f"{version} < {placement.since}u"
			what = f"present from version {placement.since}"
		width = (placement.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE
		start = placement.offset_bytes
		load  = self._in_gate(
			struct, self._raw_load(scalar, placement,
			                       f"situ_base(raw_) + ({start})"))
		if placement.type_name in self.enums:
			load = f"static_cast<{ctype}>({load})"
		return [
			"",
			f"\t\t/** {placement.path}, {what}.",
			"\t\t */",
			f"\t\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out)"
			" const noexcept",
			"\t\t{",
			f"\t\t\tif ({test}) {{",
			"\t\t\t\treturn ::situ::rt::err::version;",
			"\t\t\t}",
			f"\t\t\tif (!situ_in_bounds(raw_, {start}, {width}u)) {{",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			f"\t\t\tout = {load};",
			"\t\t\treturn ::situ::rt::err::ok;",
			"\t\t}",
		]

	def _version_in_gate(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""The version field read through the gate, or None.

		It is outside the region and plaintext, at a constant offset (19.4),
		so it is read where it sits in the gate's own view.
		"""
		if not placement.since or not placement.version_field:
			return None
		field = next((held for held in struct.layout.placements
		              if held.path == f"{struct.name}.{placement.version_field}"),
		             None)
		if field is None or field.scalar is None or field.offset_bits is None:
			return None
		return self._in_gate(struct, self._raw_load(
			field.scalar, field, f"situ_base(raw_) + ({field.offset_bytes})"))

	def _gated_accessor(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar
		assert scalar is not None

		name  = self._gate_name(struct, placement)
		ctype = self._field_ctype(placement)

		if any(attr.name == "secret" for attr in placement.attrs):
			return ["",
			        f"\t\t/* {name} is [secret]: no debug accessor is generated"
			        f" for it",
			        "\t\t * at all (section 14.6). */"]

		if not_the_gates_to_read(struct, placement):
			return self._read_by_its_own(placement)
		found = arm_of(struct, placement)
		if found is not None:
			return self._gated_arm(struct, placement, *found)
		if placement.since:
			return self._gated_arm(struct, placement, None, None)

		# Not `offset_bytes`: a scalar behind a variable-length member *inside*
		# the region has an offset the message decides, and asking for a
		# constant one crashed the compiler. Dropping such members instead
		# left them unreachable in three backends while C read them through
		# the gate -- and read them at the wrong place, which is how the
		# offset itself turned out to be wrong.
		where = (str(placement.offset_bytes) if placement.offset_bits is not None
		         else self._offset_expression(struct, placement))
		if where is None:
			return ["", f"\t\t/* {placement.path}: this backend cannot resolve",
			        "\t\t * where it starts. */"]
		# The offset is written for the enclosing class -- `label_span()` for a
		# member behind a delimited one, `n_value()` for a text driver -- and
		# none of those resolve in a nested class. One pass moves the whole
		# expression into the gate's vocabulary, at the end: transforming
		# `where` and then embedding it in the load rewrote what the first
		# pass had written, and produced `s(raw_).s(raw_).label_span()`.
		load  = self._in_gate(
			struct, self._raw_load(scalar, placement, f"situ_base(raw_) + ({where})"))
		where = self._in_gate(struct, where)
		if placement.type_name in self.enums:
			load = f"static_cast<{ctype}>({load})"

		# Bounded where the offset is the message's, as every other dynamic
		# read is. The gate says the bytes have been authenticated; it does
		# not say the frame is long enough for what a length field claims.
		width = max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
		body  = ([f"\t\t\treturn {load};"] if placement.offset_bits is not None
		         else [
			f"\t\t\treturn situ_in_bounds(raw_, {where}, {width})",
			f"\t\t\t\t? {load}",
			f"\t\t\t\t: static_cast<{ctype}>(0);",
		])
		return [
			"",
			f"\t\t[[nodiscard]] {ctype} {name}() const noexcept",
			"\t\t{",
			*body,
			"\t\t}",
		]

	def _frame_less(self, struct: ResolvedStruct, placement: Placement,
			room: str) -> str:
		"""A `[remaining]` run's room, less what it leaves after it."""
		if placement.tail_source is not None:
			left = self._over_fields(struct, placement.tail_source)
			room = f"situ_remaining_u32({room}, static_cast<std::uint32_t>({left}))"
		if placement.tail_bytes:
			room = f"situ_remaining_u32({room}, {placement.tail_bytes}u)"
		return room

	def _rule_start(self, struct: ResolvedStruct, run: Placement,
			accessor: str) -> str:
		"""Where a rule's run starts: a `while` run has no `_offset` here,
		its walk finding where it starts, so a rule over one where the data
		places it asks the chain (26.1577: GIF's blocks, behind a colour
		table its screen sizes). Nor has one a delimiter ends (26.2012)."""
		if run.offset_bits is not None:
			return f"{run.offset_bits // 8}u"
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
		other three: the statement form next door is what a caller reads
		when the cost matters.
		"""
		walk = self._walk(struct)
		if walk is not None:
			for index, held in enumerate(walk[1]):
				if held.path == placement.path:
					return f"walked_({index}u)"

		if traverse.out_of_the_parents_reach(
				struct, self.resolved.structs, placement):
			return None		# its own struct places it (26.1393)
		chain = self._chain_expression(struct, placement)
		if chain is None or not placement.skip:
			return chain

		local = bare_name(local_name(struct, placement))
		return (f"situ_advance_u32({chain}, {local}_lead({chain}),"
		        " raw_.limit)")

	def _alignment(self, struct: ResolvedStruct,
			other: Placement) -> str | None:
		"""What `other` aligns the running offset to, where it does."""
		pad = pad_alignment(other)
		if pad is not None:
			return f"{pad}u"
		arms = arm_alignments(struct, other)
		if arms is None or other.discriminant is None:
			return None
		held  = self._disc(struct, other)
		chain = "1u"
		for arm, unit in reversed(arms):
			# Not an arm that answers what the chain already does: C's
			# carries the reasoning (duplicateValueTernary).
			if arm.value is not None and f"{unit}u" == chain:
				continue
			chain = (f"{unit}u" if arm.value is None
			         else f"({_is(held, arm.value)} ? {unit}u : {chain})")
		return chain

	def _chain_expression(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""Where a member starts, as a C++ expression.

		The same walk the C backend does: everything before the first
		variable-length member contributes a constant, and each variable one
		contributes its own length, read from the field that drives it. That
		field always has a static offset, because a size expression may only
		name a field declared before it.
		"""
		if placement.from_end is not None:
			return f"situ_from_end_u32(raw_.limit, {placement.from_end}u)"
		if placement.offset_bits is not None:
			return str(placement.offset_bits // BITS_PER_BYTE)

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
					terms.append(f"{other}u")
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

		# Saturating, term by term, for the reason `situ_advance_u32` exists:
		# one of these is a length the message chose, and `at + by` in
		# `std::uint32_t` wraps to an offset inside the frame pointing at the
		# wrong bytes. C's runtime is this backend's too, so it is the same
		# function rather than a second one that agrees today.
		folded = str(leading) if noted is None else noted[0]
		for term in terms:
			if isinstance(term, tuple):
				folded = f"situ_align_up_u32({folded}, {term[1]}, raw_.limit)"
			else:
				folded = f"situ_advance_u32({folded}, {term}, raw_.limit)"
		return folded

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

		local = bare_name(local_name(struct, placement))
		return chain[:-1] + [
			f"\t\tat = situ_advance_u32(at, {local}_lead(at), raw_.limit);",
			"\t\treturn at;",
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
		the expression costs far more than the terms in it. An expression
		cannot hold a running total; this is the same sum written as
		statements, with each span given the offset already reached.
		"""
		if placement.offset_bits is not None:
			return None		# a constant; nothing to accumulate

		walk = self._walk(struct)
		if walk is not None and not placement.skip \
				and any(held.path == placement.path for held in walk[1]):
			expression = self._offset_expression(struct, placement)
			# Two lines, as the rest of this function's answers end: a caller
			# drops the last and goes on from `at`.
			return [f"\t\tconst std::uint32_t at = {expression};",
			        "\t\treturn at;"]

		parts = preceding_parts(struct, placement)
		if parts is None:
			return None

		lines = ["\t\tstd::uint32_t at = 0;"]
		noted = self._from_noted(struct, placement, parts)
		if noted is not None:
			lines = [f"\t\tconst std::uint32_t noted = {noted[0]};",
			         "\t\tstd::uint32_t at = noted;"]
			parts = noted[2]
		for other in parts:
			if isinstance(other, int):
				# Clamped even though a constant term is not a length the
				# message chose, because the HAZARD IS THE SUM rather than
				# the term: `situ_advance_u32` keeps `at <= limit` as an
				# invariant, and a bare `at += 2` breaks it at exactly the
				# point where the term before it saturated. That is how
				# `at` reached 11 in a 9-byte view (26.675). C has always
				# clamped every term and says so at its own call site.
				if other:
					lines.append(f"\t\tat = situ_advance_u32(at, {other}u,"
					             " raw_.limit);")
				continue
			unit = self._alignment(struct, other)
			if unit is not None:
				lines.append(f"\t\tat = situ_align_up_u32(at, {unit}, raw_.limit);")
				continue
			length = self._length_expression(struct, other, running="at")
			if length is None:
				return None
			if noted is not None:
				length = self._beside(struct, noted[1], length)
			# Saturating: a term is a length the message chose, and `at + by`
			# in `std::uint32_t` wraps to an offset that is inside the frame
			# and points at the wrong bytes. C's runtime is this one's too, so
			# the arithmetic is the same function (26.27).
			lines.append(f"\t\tat = situ_advance_u32(at, {length}, raw_.limit);")
		return [*lines, "\t\treturn at;"]

	# -- delimited members (section 8.6) --------------------------------

	def _delimiter_array(self, placement: Placement) -> str:
		"""The name of the local holding the delimiter bytes.

		This used to be a compound literal written inline at the call site --
		`(const std::uint8_t[]){0x3A}` -- on the reasoning that a `static
		constexpr` member "would need an out-of-line definition before C++17".
		Both halves were wrong. A compound literal is C99 and only a *GNU
		extension* in C++: gcc under `-pedantic-errors` says "ISO C++ forbids
		compound-literals" and clang says "compound literals are a
		C99-specific feature", so every header with a delimited scan failed to
		be the C++17 section 22 claims. And the objection did not apply anyway,
		because a `static constexpr` data member is implicitly inline from
		C++17, which is the standard this backend targets.

		A function-local `static constexpr` is the conforming form and needs no
		definition at any standard. `_delimiter_decl` emits it beside its use,
		so the storage argument still holds: one array with static storage
		duration per function, initialised at compile time.
		"""
		assert placement.delimiters
		# Every alternative, not the first: two members whose sets begin with
		# the same byte would otherwise name one array and get whichever
		# declaration the compiler saw last. `_` between them, which no hex
		# pair can produce, so the name is unambiguous rather than merely
		# unlikely to collide.
		return "situ_delim_" + "_".join(
			"".join(f"{byte:02x}" for byte in one)
			for one in placement.delimiters)

	def _delimiter_decl(self, placement: Placement, indent: str) -> str:
		"""The declaration `_delimiter_array` names, at `indent`.

		`static` so it is not rebuilt on the stack each call, and `constexpr`
		so the bytes are the compiler's rather than an initialiser that runs.

		With several alternatives it is a table of them plus their lengths,
		which is what `situ_scan_any` takes. One alternative emits exactly
		what it always did, so every schema written before the alternation
		compiles to the same bytes.
		"""
		array = self._delimiter_array(placement)
		if len(placement.delimiters) == 1:
			return (f"{indent}static constexpr std::uint8_t "
			        f"{array}[] = {{"
			        + ", ".join(f"0x{byte:02X}"
			                    for byte in placement.delimiter) + "};")
		if byte_set(placement):
			# One byte each: the set `situ_scan_bytes` reads (26.1230).
			return (f"{indent}static constexpr std::uint8_t "
			        f"{array}[] = {{"
			        + ", ".join(f"0x{one[0]:02X}"
			                    for one in placement.delimiters) + "};")

		lines = [
			f"{indent}static constexpr std::uint8_t {array}_{i}[] = {{"
			+ ", ".join(f"0x{byte:02X}" for byte in one) + "};"
			for i, one in enumerate(placement.delimiters)
		] + [
			f"{indent}static constexpr const std::uint8_t *const {array}[] = {{"
			+ ", ".join(f"{array}_{i}"
			            for i in range(len(placement.delimiters))) + "};",
			f"{indent}static constexpr std::uint8_t {array}_len[] = {{"
			+ ", ".join(f"{len(one)}" for one in placement.delimiters) + "};",
		]
		return "\n".join(lines)

	def _record_names(self, placement: Placement) -> list[str]:
		"""What `_delimiter_decl` calls each terminator of a run of records."""
		array = self._delimiter_array(placement)
		if len(placement.delimiters) == 1:
			return [array]
		return [f"{array}_{i}" for i in range(len(placement.delimiters))]

	def _record_decl(self, placement: Placement, indent: str) -> str:
		"""The terminators a run of records compares, one array each.

		Not `_delimiter_decl`'s table and lengths, which `situ_scan_any`
		takes and a record walk does not: unused, `-Werror` refuses them.
		"""
		if len(placement.delimiters) == 1:
			return self._delimiter_decl(placement, indent)
		array = self._delimiter_array(placement)
		return "\n".join(
			f"{indent}static constexpr std::uint8_t {array}_{i}[] = {{"
			+ ", ".join(f"0x{byte:02X}" for byte in one) + "};"
			for i, one in enumerate(placement.delimiters))

	def _record_guard(self, placement: Placement, at: str = "at") -> str:
		"""How far a record run's walk may go: see C's `_record_prologue`."""
		delims = tuple(placement.delimiters)
		if record_simple(delims, record_open(placement)):
			return f"{at} + {len(delims[0])}u <= raw_.limit"
		return f"{at} < raw_.limit"

	def _record_match(self, placement: Placement, at: str = "at",
			only: int | None = None, lead: tuple[int, ...] = ()) -> str:
		"""Whether one of the terminators stands at `at`, or the `only`th.

		Past the element's lead where it has one, stepping `at` over it on
		a match: see C's (26.995).
		"""
		delims = tuple(placement.delimiters)
		names  = self._record_names(placement)
		if lead:
			set_ = ", ".join(f"0x{one:02X}u" for one in lead)
			test = " || ".join(
				f"({at} + lead + {len(delims[i])}u <= raw_.limit && situ_scan("
				f"situ_base(raw_) + {at} + lead, {len(delims[i])}u,"
				f" {names[i]}, {len(delims[i])}u) == 0u)"
				for i in range(len(delims)))
			return (f"[&]() noexcept {{ static constexpr std::uint8_t set[] = "
			        f"{{{set_}}}; const std::uint32_t lead = situ_skip("
			        f"situ_base(raw_) + {at}, situ_remaining_u32(raw_.limit,"
			        f" {at}), set, {len(lead)}u); if ({test}) {{ {at} += lead;"
			        " return true; } return false; }()")
		simple = record_simple(delims, record_open(placement))
		if simple and only is None:
			width = len(delims[0])
			return (f"situ_scan(situ_base(raw_) + {at}, {width}u, {names[0]},"
			        f" {width}u) == 0u")
		chosen = range(len(delims)) if only is None else [only]
		return "\n\t\t\t    || ".join(
			f"({at} + {len(delims[i])}u <= raw_.limit && situ_scan("
			f"situ_base(raw_) + {at}, {len(delims[i])}u, {names[i]},"
			f" {len(delims[i])}u) == 0u)" for i in chosen)

	def _record_took(self, placement: Placement, indent: str,
			at: str = "at") -> list[str]:
		"""Step past the terminator the walk stopped at: see C's."""
		if not placement.delimiter_consumed:
			return []
		delims = tuple(placement.delimiters)
		if record_simple(delims, record_open(placement)):
			# Where it stands, not merely where there is room: see C's.
			width = len(delims[0])
			return [f"{indent}if ({at} + {width}u <= raw_.limit"
			        f" && {self._record_match(placement, at)}) {{",
			        f"{indent}\t{at} += {width}u;",
			        f"{indent}}}"]
		ranked = sorted(range(len(delims)), key=lambda i: -len(delims[i]))
		lines: list[str] = []
		for n, i in enumerate(ranked):
			lines += [f"{indent}{'} else ' if n else ''}if "
			          f"({self._record_match(placement, at, i)}) {{",
			          f"{indent}\t{at} += {len(delims[i])}u;"]
		return [*lines, f"{indent}}}"]

	def _scan_expression(self, placement: Placement, data: str,
			limit: str, took: str | None = None) -> str:
		delim = placement.delimiter
		assert delim is not None
		array = self._delimiter_array(placement)

		quote  = (f"{placement.delimiter_quote}u"
		          if placement.delimiter_quote is not None else "SITU_NO_BYTE")
		escape = (f"{placement.delimiter_escape}u"
		          if placement.delimiter_escape is not None else "SITU_NO_BYTE")
		relaxed = (placement.delimiter_quote is not None
		           or placement.delimiter_escape is not None)

		if len(placement.delimiters) > 1:
			assert took is not None, "the caller has to name a `took`"
			if byte_set(placement):
				return (f"situ_scan_bytes({data}, {limit}, {array}, "
				        f"{len(placement.delimiters)}u, &{took})")
			# Several alternatives and an escaping form: C's fifth scan
			# (26.955).
			if relaxed:
				return (f"situ_scan_any_relaxed({data}, {limit}, {array}, "
				        f"{array}_len, {len(placement.delimiters)}u, "
				        f"{quote}, {escape}, &{took})")
			return (f"situ_scan_any({data}, {limit}, {array}, {array}_len, "
			        f"{len(placement.delimiters)}u, &{took})")

		if not relaxed:
			return f"situ_scan({data}, {limit}, {array}, {len(delim)}u)"

		return (f"situ_scan_relaxed({data}, {limit}, {array}, {len(delim)}u, "
		        f"{quote}, {escape})")

	def _scan_limit(self, struct: ResolvedStruct, placement: Placement,
			start: str) -> str:
		"""How far the scan may run: to the cap, to the end of the variant
		whose arm this is, or to the end of the frame (26.1900)."""
		room = self._framed(struct, placement,
		                    f"situ_remaining_u32(raw_.limit, {start})")
		return room if placement.delimiter_cap is None else \
			f"situ_min_u32({placement.delimiter_cap}u, {room})"

	def _delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The same three questions the C backend answers, as methods.

		`len()` is the content, `span()` is content plus delimiter -- what the
		next member's offset is computed from -- and `terminated()` is neither.
		Named identically to the C accessors on purpose: a reader moving
		between the two headers for one schema should not have to learn a
		second vocabulary for the same three numbers.
		"""
		assert placement.delimiters
		name  = bare_name(local_name(struct, placement))
		delim = placement.delimiter
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the scan starts. */"]

		# Saturating. `start` is a sum of length fields the message chooses,
		# so it can exceed the frame -- `u16 n` claiming 65535 in a ten-byte
		# view puts the scan base past the end, and an unsaturating
		# subtraction then hands `scan` about four billion bytes to search.
		# Measured as an AddressSanitizer SEGV before this line changed; the
		# C backend has been saturating here since the `[remaining]` fix and
		# these three were not.
		limit = self._scan_limit(struct, placement, start)

		# The same two, over a base the caller hands in. Every loop that sums
		# offsets has the running total and called the plain form, which
		# re-derives the base by rescanning everything before this member --
		# so a sum over M members cost far more than the M scans it added up.
		# Measured on an eight-member record: 620ms, against 45ms in C once C
		# had this.
		limit_at = self._scan_limit(struct, placement, "at")

		# With `[trim]` the framing and the value are different numbers: the
		# scan says where the next member starts, and the value is what is
		# left after the whitespace at either end. Without it they are one.
		scan = f"{name}_raw_len" if placement.trimmed else f"{name}_len"

		many     = len(placement.delimiters) > 1
		consumed = placement.delimiter_consumed
		lines = [
			"",
			f"\t/* {placement.path} runs to the first "
			+ " or ".join(render_delimiter(one)
			              for one in placement.delimiters) + ". */",
			f"\t[[nodiscard]] std::uint32_t {name}_offset() const noexcept",
			"\t{",
			*(self._offset_body(struct, placement) or [f"\t\treturn {start};"]),
			"\t}",
			f"\t[[nodiscard]] std::uint32_t {scan}_from(std::uint32_t at)"
			" const noexcept",
			"\t{",
			self._delimiter_decl(placement, "\t\t"),
		] + ([
			"\t\tstd::uint32_t took = 0;",
			"",
			f"\t\treturn {self._scan_expression(placement, 'situ_base(raw_) + at', limit_at, 'took')};",
		] if many else [
			f"\t\treturn {self._scan_expression(placement, 'situ_base(raw_) + at', limit_at)};",
		]) + [
			"\t}",
		] + ([
			"\t/* How long the alternative that matched is. With several the",
			"\t * span's delimiter is a property of the message rather than",
			"\t * of the schema, so it is read rather than written as a",
			"\t * constant. The span takes both from one scan (26.1232). */",
			f"\t[[nodiscard]] std::uint32_t {name}_took_from"
			"(std::uint32_t at) const noexcept",
			"\t{",
			self._delimiter_decl(placement, "\t\t"),
			"\t\tstd::uint32_t took = 0;",
			"",
			f"\t\t(void){self._scan_expression(placement, 'situ_base(raw_) + at', limit_at, 'took')};",
			"\t\treturn took;",
			"\t}",
		] if many else []) + [
			f"\t[[nodiscard]] std::uint32_t {scan}() const noexcept",
			"\t{",
			f"\t\treturn {scan}_from({name}_offset());",
			"\t}",
			f"\t[[nodiscard]] bool {name}_terminated_from(std::uint32_t at)"
			" const noexcept",
			"\t{",
			f"\t\treturn {scan}_from(at) < ({limit_at});",
			"\t}",
			f"\t[[nodiscard]] bool {name}_terminated() const noexcept",
			"\t{",
			f"\t\treturn {name}_terminated_from({name}_offset());",
			"\t}",
			f"\t[[nodiscard]] std::uint32_t {name}_span_from(std::uint32_t at)"
			" const noexcept",
			"\t{",
			# `before` adds nothing; see the C backend.
			# One scan for both halves: C's 26.1232.
			(f"\t\treturn {scan}_from(at);" if not consumed else
			 self._delimiter_decl(placement, "\t\t")
			 + "\n\t\tstd::uint32_t took = 0;\n\t\tconst std::uint32_t end = "
			 + self._scan_expression(placement, 'situ_base(raw_) + at',
			                         limit_at, 'took')
			 + ";\n\t\treturn end + took;"
			 if many else
			 f"\t\tconst std::uint32_t end = {scan}_from(at);\n"
			 f"\t\treturn end + (end < ({limit_at}) ? {len(delim)}u : 0u);"),
			"\t}",
			f"\t[[nodiscard]] std::uint32_t {name}_span() const noexcept",
			"\t{",
			f"\t\treturn {name}_span_from({name}_offset());",
			"\t}",
		]

		# The set the schema states, passed rather than known: `[trim]` used
		# to remove HTTP's OWS wherever it appeared, so a format that calls
		# CR and LF whitespace kept them in the value.
		ws    = placement.trim_set
		set_  = f"{name}_trim_set"
		table = ", ".join(f"0x{byte:02X}u" for byte in ws)
		trim  = f"{set_}, {len(ws)}u"

		if placement.trimmed:
			lines.extend([
				"\t/* `[trim]`: the whitespace at either end is framing rather",
				"\t * than value, so the span above is unchanged. The set is",
				"\t * this schema's `whitespace`, or space and tab where it",
				"\t * states none. */",
				f"\tstatic constexpr std::uint8_t {set_}[] = {{{table}}};",
				"",
				f"\t[[nodiscard]] std::uint32_t {name}_len() const noexcept",
				"\t{",
				f"\t\treturn situ_trim_len(situ_base(raw_) + {name}_offset(),"
				f" {scan}(), {trim});",
				"\t}",
			])

		value_at = (f"situ_base(raw_) + {name}_offset()" if not placement.trimmed else
		            f"situ_base(raw_) + {name}_offset() + situ_trim_start("
		            f"situ_base(raw_) + {name}_offset(), {scan}(), {trim})")

		if placement.radix is None:
			lines.extend([
				f"\t[[nodiscard]] ::situ::rt::const_bytes {name}() const noexcept",
				"\t{",
				f"\t\treturn ::situ::rt::const_bytes({value_at}, {name}_len());",
				"\t}",
				"",
				f"\t/* Whether {placement.path} is a given token, compared "
				+ ("folding ASCII case." if placement.case_insensitive
				   else "byte for byte."),
				"\t *",
				"\t * The length is checked first, so a prefix is not a match --",
				"\t * which is what a `strncmp` against a literal makes it. */",
				f"\t[[nodiscard]] bool {name}_eq(::situ::rt::const_bytes other)"
				" const noexcept",
				"\t{",
				f"\t\treturn {'situ_ascii_ci_eq' if placement.case_insensitive else 'situ_bytes_eq'}"
				f"({value_at}, {name}_len(),",
				"\t\t\tother.data(), static_cast<std::uint32_t>(other.size()))"
				" != 0;",
				"\t}",
			])
			return lines

		return lines + self._text_number(struct, placement, value_at)

	def _text_number(self, struct: ResolvedStruct, placement: Placement,
			value_at: str) -> list[str]:
		"""A number written as digits, read through something that can fail.

		`err` and an out-parameter rather than the value, alone among the
		getters here: every other conversion is total, and a decimal parse is
		not. `[[nodiscard]]` is what stops the error being dropped, which is
		one of the three things this backend enforces that C can only
		document.
		"""
		assert placement.radix is not None
		scalar = placement.scalar
		assert scalar is not None

		name  = bare_name(local_name(struct, placement))
		ctype = self._ctype(scalar)
		limit = (1 << scalar.bits) - 1

		if placement.scaled:
			return self._scaled_number(placement, name, ctype, value_at)

		# A signed text number takes the other parse: an optional leading
		# `-`, then digits, and never a `+` or a `-0`. Only the delimited
		# form can be signed -- a fixed-width one is refused -- so the two
		# fixed-width sites in this backend stay unsigned by construction.
		if scalar.signed:
			held = "\t\tstd::int64_t value"
			signs = (f", {placement.radix_signs}u" if placement.radix_signs
			         else "")
			call = (f"situ_parse_int{'_signs' if signs else ''}({value_at},"
			        f" {name}_len(), {placement.radix}u,"
			        f" {_int64_literal(placement.radix_min)},"
			        f" {_int64_literal(placement.radix_max)}{signs}, &value)")
			span = f"{placement.radix_min}..{placement.radix_max}"
		else:
			held = "\t\tstd::uint64_t value"
			call = (f"{_uint_parser(placement)}({value_at}, {name}_len(),"
			        f" {placement.radix}u, {limit}u, &value)")
			span = f"0..{limit}"

		return [
			f"\t/* Digits, in the range of {scalar.name} ({span}). The only",
			"\t * getter here that can fail, which is what",
			"\t * `repr = TextConverted` means. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out) const noexcept",
			"\t{",
			f"{held};",
			"",
			f"\t\tif ({call} != 0) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
			f"\t\tout = static_cast<{ctype}>(value);",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			f"\t/* The same digits where an error cannot be returned: the offset",
			"\t * arithmetic after this field is not fallible. `validate`",
			"\t * refuses a frame whose digits are not digits, so a validated",
			"\t * one always parses here. */",
			f"\t[[nodiscard]] {ctype} {name}_value() const noexcept",
			"\t{",
			f"{held} = 0;",
			"",
			f"\t\t(void){call};",
			f"\t\treturn static_cast<{ctype}>(value);",
			"\t}",
		]


	def _scaled_number(self, placement: Placement, name: str, ctype: str,
			value_at: str) -> list[str]:
		"""A decimal with a point and an exponent, read as an exact pair.

		Three members where an integer text number has two, because the
		value is two numbers: there is no single one to return, and a
		`double` would be this header choosing a rounding for every caller
		(0056). `value = significand * 10^exponent`, exactly.
		"""
		call = (f"situ_parse_scaled({value_at}, {name}_len(),"
		        f" {_int64_literal(placement.radix_min)},"
		        f" {_int64_literal(placement.radix_max)}, &value, &scale)")
		span = f"{placement.radix_min}..{placement.radix_max}"

		return [
			f"\t/* An exact decimal: `{name}_significand() * 10 ^",
			f"\t * {name}_exponent()`, with the significand in the range of",
			f"\t * {ctype} ({span}).",
			"\t *",
			"\t * No `double`, and not for want of a parser: rounding is"
			" where four",
			"\t * backends drift, `strtod` answers differently under"
			" different",
			"\t * locales, and whoever wants a float should own the error"
			" (0056). */",
			f"\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out,"
			" std::int32_t &power) const noexcept",
			"\t{",
			"\t\tstd::int64_t value;",
			"\t\tstd::int32_t scale;",
			"",
			f"\t\tif ({call} != 0) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
			f"\t\tout   = static_cast<{ctype}>(value);",
			"\t\tpower = scale;",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			"\t/* The same digits where an error cannot be returned, which is",
			"\t * the bargain every other infallible accessor here makes:",
			"\t * `validate` refuses a frame these cannot parse. */",
			f"\t[[nodiscard]] {ctype} {name}_significand() const noexcept",
			"\t{",
			"\t\tstd::int64_t value = 0;",
			"\t\tstd::int32_t scale = 0;",
			"",
			f"\t\t(void){call};",
			"\t\t(void)scale;",
			f"\t\treturn static_cast<{ctype}>(value);",
			"\t}",
			f"\t[[nodiscard]] std::int32_t {name}_exponent() const noexcept",
			"\t{",
			"\t\tstd::int64_t value = 0;",
			"\t\tstd::int32_t scale = 0;",
			"",
			f"\t\t(void){call};",
			"\t\t(void)value;",
			"\t\treturn scale;",
			"\t}",
		]

	def _run_index(self, struct: ResolvedStruct, placement: Placement,
			walk: list[str], cond: str | None, inner: str) -> list[str]:
		"""The second family for a run: element offsets, resolved once (0022).

		The C backend's shape, because this one shares its constraint: a view
		is a value, nothing allocates, and the storage has to be the
		caller's. `max N` bounds the array, so a run without one gets a note
		saying what to add. Python needs no cap for the same feature, its
		list being the language's -- one decision, a different construct in
		each.
		"""
		if not self.materialize:
			return []

		cap = placement.repeat_cap or placement.delimiter_cap
		name = bare_name(local_name(struct, placement))
		if cap is None:
			return [
				"",
				f"\t/* No index for {placement.path}: the run has no `max`, so",
				"\t * how many offsets to hold is not a number this knows and",
				"\t * the array would have to be allocated. Add `max N`. */",
			]

		return [
			"",
			f"\t/* Where each element of {placement.path} starts.",
			"\t *",
			"\t * The map calls this run `access = Sequential`: reaching",
			"\t * element N means reading the N-1 before it, so the indexed",
			"\t * accessor above walks from the base on every call. Building",
			"\t * this is one pass; every lookup after it is arithmetic. */",
			f"\tstruct {name}_index {{",
			"\t\tstd::uint32_t count;",
			"\t\t/* One more than `count`: the last is where the run ends, so",
			"\t\t * an element's size is the gap to its neighbour. */",
			f"\t\tstd::uint32_t start[{cap}u + 1u];",
			"\t};",
			"",
			f"\t[[nodiscard]] {name}_index {name}_indexed() const noexcept",
			"\t{",
			f"\t\t{name}_index out{{}};",
			"",
			*walk,
			"\t\t\tout.start[n] = at;",
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			*([] if cond is None else [
				f"\t\t\tif (!({cond})) {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
			]),
			f"\t\t\tif (n == {cap}u) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t}",
			"",
			"\t\tout.count = n;",
			"\t\tout.start[n] = at;",
			"\t\treturn out;",
			"\t}",
			"",
			"\t/* Element `index`, in constant time. Arithmetic rather than a",
			"\t * walk -- calling the walking accessor here would build an",
			"\t * index and then ignore it. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_at("
			f"const {name}_index &idx,",
			f"\t\t\tstd::uint32_t index, ::{self.namespace}::{inner} &out)"
			" const noexcept",
			"\t{",
			"\t\tif (index >= idx.count) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"\t\tsitu_view_t raw;",
			"\t\tconst auto e = situ_view_sub(::situ::rt::view::raw(), idx.start[index],",
			"\t\t\tidx.start[index + 1u] - idx.start[index], &raw);",
			"\t\tif (e != SITU_OK) {",
			"\t\t\treturn static_cast<::situ::rt::err>(e);",
			"\t\t}",
			f"\t\tout = ::{self.namespace}::{inner}(raw{self._child_args(struct, placement, index='index')});",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]

	def _repeat_while(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run ending after the element that fails a condition (8.6.6)."""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element):
			return ["", f"\t/* No accessors for {placement.path}: one"
			        f" `{placement.type_name}` has no",
			        "\t * extent this backend can compute. */"]

		name  = bare_name(local_name(struct, placement))
		inner = self._struct_class(placement.type_name or "")
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the run starts. */"]

		cap  = ("" if placement.repeat_cap is None
		        else f" && n < {placement.repeat_cap}u")

		# The `_at` form takes a depth and has to spend it, or the parameter
		# is unused -- which `-Wunused-parameter` says out loud and which
		# means the run restarts the counter one level down (26.112). The
		# counted run's emitter threaded it and this one declared it.
		deep = descends(self.resolved.structs, struct, placement.type_name or "")

		# The walk an extent makes asks the element about itself from what
		# measuring it found, or the question measures it again (26.909).
		found = self._reads(element) if deep else []

		def walk_from(base: str, depth: str | None = None) -> list[str]:
			step = ("element.extent()" if depth is None
			        else f"element.extent_marked_at({depth} + 1, read)"
			        if found
			        else f"element.extent_at({depth} + 1)")
			return [
			*([f"\t\tstd::uint32_t read[{len(found)}];"]
			  if found and depth is not None else []),
			f"\t\tstd::uint32_t at = {base};",
			"\t\tstd::uint32_t n  = 0;",
			"",
			f"\t\twhile (at < raw_.limit{cap}) {{",
			"\t\t\tsitu_view_t raw;",
			"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, situ_remaining_u32(raw_.limit, at), &raw)"
			" != SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tconst ::{self.namespace}::{inner} element(raw{self._child_args(struct, placement, index='n')});",
			f"\t\t\tconst std::uint32_t size = {step};",
			"\t\t\tif (size == 0u || size > situ_remaining_u32(raw_.limit, at)) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			]

		walk  = walk_from(start)
		from_ = walk_from("start", "depth" if deep else None)
		tail = [
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			f"\t\t\tif (!({self._element_cond(element, placement)})) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t}",
		]
		asked = [one.replace(self._element_cond(element, placement),
		                     self._element_cond(element, placement, True))
		         for one in tail] if found else tail
		spans = [
			f"\t[[nodiscard]] std::uint32_t {name}_span_from_at"
			"(std::uint32_t start, std::uint32_t depth) const noexcept",
			"\t{",
			*from_, *asked,
			"\t\t(void)n;",
			"\t\treturn at - start;",
			"\t}",
		] if deep else [
			f"\t[[nodiscard]] std::uint32_t {name}_span_from"
			"(std::uint32_t start) const noexcept",
			"\t{",
			*from_, *tail,
			"\t\t(void)n;",
			"\t\treturn at - start;",
			"\t}",
		]

		ended = [
			"",
			"\t/* Whether the last element read says the run is over: a frame",
			"\t * that stops first cut it short. */",
			f"\t[[nodiscard]] bool {name}_ended() const noexcept",
			"\t{",
			*[line.replace("break;", "return false;") for line in walk],
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			f"\t\t\tif (!({self._element_cond(element, placement)})) {{",
			"\t\t\t\treturn true;",
			"\t\t\t}",
			"\t\t}",
			"\t\t(void)n;",
			# `| end`: leaving the loop is reaching the frame's end.
			("\t\treturn true;" if placement.repeat_or_end
			 else "\t\treturn false;" if placement.repeat_cap is None
			 else f"\t\treturn n >= {placement.repeat_cap}u;"),
			"\t}",
		] if asks_its_end(placement) else []

		return [
			*ended,
			"",
			f"\t/* {placement.path} is a run of `{placement.type_name}` ending",
			f"\t * after the element for which `{placement.repeat_while}` is",
			"\t * false. That element is part of the run: the condition is",
			"\t * asked about it once it has been read. */",
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			*walk, *tail,
			"\t\treturn n;",
			"\t}",
			"",
			f"\t[[nodiscard]] ::situ::rt::err {name}(std::uint32_t index,"
			f" ::{self.namespace}::{inner} &out) const noexcept",
			*(while_body := [
				"\t{",
				*walk,
				"\t\t\tif (n == index) {",
				"\t\t\t\tsitu_view_t found;",
				"\t\t\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(), at,"
				" size, &found);",
				"",
				"\t\t\t\tif (e == SITU_OK) {",
				f"\t\t\t\t\tout = ::{self.namespace}::{inner}(found{self._child_args(struct, placement, index='n')});",
				"\t\t\t\t}",
				"\t\t\t\treturn static_cast<::situ::rt::err>(e);",
				"\t\t\t}",
				*tail,
				"\t\treturn ::situ::rt::err::bounds;",
				"\t}",
			]),
			*self._cursor_of(name, f"::{self.namespace}::{inner}", while_body),
			"",
			"\t/* The walk, from a base the caller already knows: the same",
			"\t * helper every delimited member has, for the same reason. */",
			*spans,
			*self._marked_copy(struct, spans),
			"",
			*( [
				f"\t[[nodiscard]] std::uint32_t {name}_span() const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from({start});",
				"\t}",
			] if not descends(self.resolved.structs, struct, placement.type_name or "") else [
				# The element names itself, so the walk descends and the
				# depth travels with it. Four entry points: the `_at` forms
				# carry the counter and the plain ones start it at zero.
				f"\t[[nodiscard]] std::uint32_t {name}_span_from"
				"(std::uint32_t start) const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from_at(start, 0);",
				"\t}",
				"",
				f"\t[[nodiscard]] std::uint32_t {name}_span_at"
				"(std::uint32_t depth) const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from_at({start}, depth);",
				"\t}",
				"",
				f"\t[[nodiscard]] std::uint32_t {name}_span() const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from_at({start}, 0);",
				"\t}",
			] ),
			*self._run_index(struct, placement, walk,
			                 self._element_cond(element, placement), inner),
		]

	def _element_cond(self, element: ResolvedStruct,
			placement: Placement, marked: bool = False,
			adds: bool = False) -> str:
		"""The condition over `element`, whose accessors are methods.

		With `adds`, what the element adds to its run's sum, each field held
		to what a size's is (26.1979).

		Plus `remaining`, which is not a field of the element and is the
		only thing that can stop a stream with no count and no sentinel: a
		WOZ2 file is a header, a checksum over the rest, and chunks to the
		end. `situc wire` accepted `while (remaining > 0)` and every backend
		died on it with `UnknownName` -- a traceback where every other
		refusal situ gives is a diagnostic (reported by respec, 26.253).

		A `while` asks about the element just read, so at the point the
		condition runs `at` has advanced past it: `remaining` is the bytes
		after the element, which is exactly the question "is there another
		one". Every walk this condition is pasted into -- the count, the
		indexed accessor, the span and the index -- does `at += size` before
		asking, so the one cursor answers for all four.

		C spells it against `view.limit` from `_over_fields`, which is
		shared with size expressions and so takes the name as a parameter.
		This rewriter serves the repeat-while and nothing else, so the name
		is written here: `remaining` means nothing in a size expression, and
		a name that resolves everywhere is a name that resolves where it
		should not.
		"""
		names = [local_name(element, entry.placement)
		         for entry in element.entries
		         if (entry.placement.scalar is not None
		             or entry.placement.varint is not None)
		         # Each accessor on the way hands on what its member takes.
		         and plain_steps(element, entry.placement, handed=True)]

		# The same enum problem `_over_fields` has, in the other rewriter:
		# `next_header == 43` over an `enum class` does not compile, and
		# `example/ipv6ext` is exactly that. Two rewriters, one rule.
		# By the path and not the last of it: an element's own `t` was read as
		# the `t` of a struct it holds (26.1397).
		by_name = {local_name(element, entry.placement): entry.placement
		           for entry in element.entries}
		noted = [held.path for held in self._reads(element)] if marked else []

		def where(held: Placement) -> str | None:
			return (f"read[{noted.index(held.path)}]"
			        if held.path in noted else None)

		def read(name: str) -> str:
			if name == "remaining":
				return "situ_remaining_u32(raw_.limit, at)"
			held = by_name.get(name)
			if held is not None and "." in name:
				return self._through_accessors(element, held, "element")
			# A varint's accessor reports a truncated encoding through an
			# out parameter; `_value` is the read that cannot fail.
			if held is not None and (held.varint is not None
			                         or held.radix is not None):
				return f"element.{bare_name(name)}_value()"
			# A label of bytes is the word an arm compares (26.1970).
			if held is not None and traverse.run_word(
					self.resolved.layout.env.byte_enums, held) is not None:
				return f"element.{bare_name(name)}_word()"
			if held is not None and held.type_name in self.enums \
					and held.scalar is not None:
				# Behind a variable member there is no offset to load at, and
				# the accessor is what finds it: the same bytes, as the enum.
				# Where a mark holds the offset, still the accessor, which
				# `_reading_marks` turns into its bounded `_from`: a raw load
				# at the mark read one byte past an element cut off before
				# its separator -- ASan, `example/json`'s `after_element`
				# (26.1202), where a plain `u8` had always gone this way.
				if held.offset_bits is None:
					return (f"static_cast<{self._ctype(held.scalar)}>"
					        f"(element.{bare_name(name)}())")
				return f"({self._load(held.scalar, held, where(held), on='element')})"
			# `bare_name`, matching the DECLARATION. `cpp/names.py` names
			# every accessor with it so a member called `int` becomes
			# `int_()`, and these four call sites said `c_name` -- so the
			# class declared `int_()` and the read asked for `int()`,
			# *"expected primary-expression before `(`"*. Latent only
			# because `edges.situ`'s `struct keywords` holds `int`, `class`
			# and four more with nothing sizing a member by them (26.700).
			return f"element.{bare_name(name)}()"

		source = (placement.tally_each if adds else placement.repeat_while) or ""
		lets   = self._lets_named(element, source)
		names += lets
		known  = [*names, "remaining"]
		if adds:
			def held_to(name: str) -> str:
				signed = (lets[name][1] if name in lets
				          else traverse.is_signed(by_name[name]))
				return f"::situ::rt::leaf_{'i' if signed else 'u'}({read(name)})"
			consts = {name: value for name, value
			          in self.resolved.layout.env.named_constants.items()
			          if name not in by_name}
			return filled(wide_shifts(expand_calls(over_fields(
				[*names, *consts],
				constants_written(placement.tally_each or "", consts),
				lambda name: str(consts[name]) if name in consts
				else held_to(name)), cpp_spelling), "std::int64_t{{{}}}",
				"static_cast<std::int64_t>({})"), {})
		rendered = (over_fields(known, placement.repeat_while or "", read)
		            if placement.repeat_ast is None else
		            exact.condition(self.schema, self.resolved, element,
		                            placement.repeat_ast,
		                            lambda name: over_fields(known, name, read),
		                            exact.cpp_cast))
		return (self._reading_marks(element, rendered, "element", "read")
		        if marked else rendered)

	def _through_accessors(self, struct: ResolvedStruct,
			placement: Placement, view: str) -> str:
		"""A nested member's value over a view in hand, each struct on the way
		by that view's own accessor, and zero where one does not fit."""
		signed = placement.varint_signed or (
			placement.scalar is not None and placement.scalar.signed)
		kind   = "std::int64_t" if signed else "std::uint64_t"
		*steps, last = local_name(struct, placement).split(".")
		lines: list[str] = []
		for depth, step in enumerate(steps):
			nested = self.resolved.find(f"{struct.name}.{step}")
			assert nested is not None
			struct = self.resolved.structs[nested.placement.type_name or ""]
			lines.append(f" ::{self.namespace}::{class_name(struct)} in{depth};"
			             f" if ({view}.{bare_name(step)}(in{depth})"
			             " != ::situ::rt::err::ok) { return 0; }")
			view = f"in{depth}"
		value = (f"{view}.{bare_name(last)}_value()"
		         if placement.varint is not None or placement.radix is not None
		         else f"{view}.{bare_name(last)}_word()"
		         if traverse.run_word(self.resolved.layout.env.byte_enums,
		                              placement) is not None
		         else f"static_cast<{kind}>({view}.{bare_name(last)}())")
		return (f"[&]() noexcept -> {kind} {{{''.join(lines)}"
		        f" return {value}; }}()")

	def _record_run(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of records, ending where the terminator would be an element.

		Walked, not indexed, exactly as in C and for the same reason: a view
		is a value and nothing here allocates. What C++ adds is that `at()`
		returns `[[nodiscard]] err`, so an out-of-range index cannot be
		ignored into a use of an uninitialised view.
		"""
		assert placement.delimiters
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element) \
				or not has_computable_extent(self.resolved.structs, element):
			return ["", f"\t/* No accessors for {placement.path}: one"
			        f" `{placement.type_name}` has no",
			        "\t * extent this backend can compute, so the run cannot be"
			        " walked. */"]

		name  = bare_name(local_name(struct, placement))
		delims = tuple(placement.delimiters)
		inner = self._struct_class(placement.type_name or "")
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the run starts. */"]


		# A run of a RECURSIVE record needs the depth counter the other two
		# run emitters already carry (26.428). `_repeat_while` and
		# `_variable` both branch on `is_recursive` and emit the `_at`
		# forms; this one never learned to, so `extent_at` called a
		# `{name}_span_at` nothing declared and the generated C++ did not
		# compile at all. Rust had the same hole for the same reason.
		deep = descends(self.resolved.structs, struct, placement.type_name or "")
		lead = traverse.element_lead(self.resolved.structs, placement)

		def walk_from(base: str, depth: str | None = None) -> list[str]:
			return traverse.capped_walk([
			self._record_decl(placement, "\t\t"),
			f"\t\tstd::uint32_t at = {base};",
			"\t\tstd::uint32_t n  = 0;",
			"",
			f"\t\twhile ({self._record_guard(placement)}) {{",
			f"\t\t\tif ({self._record_match(placement, lead = lead)}) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"",
			"\t\t\tsitu_view_t raw;",
			"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, situ_remaining_u32(raw_.limit, at), &raw)"
			" != SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			(f"\t\t\tconst std::uint32_t size = "
			 f"::{self.namespace}::{inner}(raw{self._child_args(struct, placement, index='n')}).extent();"
			 if depth is None else
			 f"\t\t\tconst std::uint32_t size = "
			 f"::{self.namespace}::{inner}(raw{self._child_args(struct, placement, index='n')})"
			 f".extent_at({depth} + 1);"),
			"\t\t\tif (size == 0u || size > situ_remaining_u32(raw_.limit, at)) {",
			"\t\t\t\t/* A zero-extent element would walk here forever, and",
			"\t\t\t\t * one running past the limit was never in this frame. */",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			], placement, "std::uint32_t at = ",
				"const std::uint32_t run_end = at + situ_min_u32(CAPu, situ_remaining_u32(raw_.limit, at));",
				"raw_.limit", "run_end")

		walk  = walk_from(start)
		from_ = walk_from("start", "depth" if deep else None)
		spans = [
			f"\t[[nodiscard]] std::uint32_t {name}_span_from"
			+ ("(std::uint32_t start) const noexcept" if not deep else
			   "_at(std::uint32_t start, std::uint32_t depth)"
			   " const noexcept"),
			"\t{",
			*from_,
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			"\t\t}",
			"\t\t(void)n;",
			"",
			*(["\t\t/* The terminator belongs to this member. Where the run ran",
			   "\t\t * out of buffer instead there is none to count. */"]
			  if placement.delimiter_consumed else
			  ["\t\t/* `before`: the terminator is the next member's. */"]),
			*traverse.capped_tests(self._record_took(placement, "\t\t"),
			                       placement, "raw_.limit", "run_end"),
			"\t\treturn at - start;",
			"\t}",
		]

		ended = [
			"",
			"\t/* Whether the terminator stands where the walk ends: a frame",
			"\t * that runs out first was cut short. */",
			f"\t[[nodiscard]] bool {name}_ended() const noexcept",
			"\t{",
			*[line.replace("break;", "return true;", 1) if index == walk.index(
				"\t\t\t\tbreak;") else line.replace("break;", "return false;")
			  for index, line in enumerate(walk)],
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			"\t\t}",
			"\t\t(void)n;",
			"\t\treturn false;",
			"\t}",
		] if must_be_terminated(placement) else []

		return [
			*ended,
			"",
			f"\t/* {placement.path} is a run of `{placement.type_name}`, ending",
			f"\t * where {' or '.join(render_delimiter(one) for one in delims)} stands in for one. Walked, not",
			"\t * indexed: there is nowhere to keep a table of offsets. */",
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			*walk,
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			"\t\t}",
			"\t\treturn n;",
			"\t}",
			"",
			f"\t[[nodiscard]] ::situ::rt::err {name}(std::uint32_t index,"
			f" ::{self.namespace}::{inner} &out) const noexcept",
			*(record_body := [
				"\t{",
				*walk,
				"\t\t\tif (n == index) {",
				"\t\t\t\tsitu_view_t found;",
				"\t\t\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(), at, size,"
				" &found);",
				"",
				"\t\t\t\tif (e == SITU_OK) {",
				f"\t\t\t\t\tout = ::{self.namespace}::{inner}(found{self._child_args(struct, placement, index='n')});",
				"\t\t\t\t}",
				"\t\t\t\treturn static_cast<::situ::rt::err>(e);",
				"\t\t\t}",
				"\t\t\tat += size;",
				"\t\t\tn  += 1;",
				"\t\t}",
				"\t\treturn ::situ::rt::err::bounds;",
				"\t}",
			]),
			*self._cursor_of(name, f"::{self.namespace}::{inner}", record_body),
			"",
			"\t/* The walk, from a base the caller already knows -- the same",
			"\t * helper every delimited member has. Everything that",
			"\t * accumulates offsets holds `at` already, and the plain",
			"\t * `_span` re-resolves it by rescanning every member before",
			"\t * the run. */",
			*spans,
			*self._marked_copy(struct, spans),
			"",
			*( [
				f"\t[[nodiscard]] std::uint32_t {name}_span() const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from({start});",
				"\t}",
			] if not deep else [
				# The element names itself, so the walk descends and the
				# depth travels with it. The plain forms start it at zero
				# for a caller with no business knowing it exists -- the
				# same four entry points `_repeat_while` emits.
				f"\t[[nodiscard]] std::uint32_t {name}_span_from"
				"(std::uint32_t start) const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from_at(start, 0);",
				"\t}",
				"",
				f"\t[[nodiscard]] std::uint32_t {name}_span_at"
				"(std::uint32_t depth) const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from_at({start}, depth);",
				"\t}",
				"",
				f"\t[[nodiscard]] std::uint32_t {name}_span() const noexcept",
				"\t{",
				f"\t\treturn {name}_span_from_at({start}, 0);",
				"\t}",
			]),
		]

	def _required(self, struct: ResolvedStruct) -> list[str]:
		"""Framing: is a whole message here, and if not how many bytes? (20.3)

		Static, because it is asked of bytes rather than of a message that has
		already been acquired -- there is nothing to be a member of yet. The
		length expressions are member functions, so it builds a temporary over
		the prefix and reads through that: the class is a view and a view is
		two words, so the temporary is free.
		"""
		if struct.layout.register is not None:
			return []

		name = class_name(struct)

		# Two functions rather than one. The length expressions below are
		# member calls -- `situ_base(raw_)` is `this->situ_base(raw_)` -- so the work has to
		# happen on an object, and framing is asked of bytes that are not one
		# yet. So: an instance method over a view, and a static that makes the
		# view. `framed` is worth having on its own, being "is what I already
		# hold a complete message?".
		head = [
			"",
			"\t/* How many bytes a whole one needs, given the ones this view",
			"\t * holds.",
			"\t *",
			"\t * ok        a complete one is present; `need` is its length",
			"\t * truncated not yet; `need` is a lower bound on the total */",
			"\t[[nodiscard]] ::situ::rt::err framed(std::uint32_t &need)"
			" const noexcept",
			"\t{",
			"\t\tconst std::uint32_t have = raw_.limit;",
		]
		# The arguments too, where the struct takes any (0050): how far a
		# message reaches can follow one, and a framer that could not be told
		# would answer about a different message. `framed` needs nothing --
		# it is a member function, and reads the members `at` filled in --
		# but `required` builds the view itself and so has to be given them.
		# Same order and spelling as `at`, so a caller holding both hands
		# them on rather than remembering two shapes.
		args   = self._argument_signature(struct)
		values = self._argument_values(struct)
		tail = [
			"",
			"\t/* The same question asked of bytes that are not a view yet,"
			" which is",
			"\t * the shape a stream reader wants. */",
			"\t[[nodiscard]] static ::situ::rt::err required("
			"const std::uint8_t *data,",
			f"\t\t\tstd::uint32_t have{args},"
			" std::uint32_t &need) noexcept",
			"\t{",
			# Qualified, because this function's own parameter is called
			# `data` and a struct a schema calls `data` is hidden by it --
			# `data{ ... }` then names the pointer, and the error is a
			# conversion from `const uint8_t*` rather than anything about
			# a name (26.709).
			f"\t\treturn ::{self.namespace}::{name}{{ situ_view_t{{",
			# `nullptr` owner: no message yet, these bytes have merely
			# arrived. `situ_view_check` reads an absent owner as "nothing
			# can have moved under this", which is exactly true here.
			"\t\t\tconst_cast<std::uint8_t *>(data), have, 0u, nullptr }"
			f"{values} }}"
			".framed(need);",
			"\t}",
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
			body = [f"\t\tstd::uint32_t at = {base}u;", "",
			        *([f"\t\tif (have < {version_readable_from(field)}u) {{",
			           "\t\t\tneed = at;",
			           "\t\t\treturn ::situ::rt::err::truncated;", "\t\t}"]
			          if not field.parameter else []),
			        "\t\tconst auto version = static_cast<std::uint64_t>("
			        f"{self._version_of(struct, field)});", ""]
			for since, end in after:
				body.extend([f"\t\tif (version >= {since}u) {{",
				             f"\t\t\tat = {end}u;", "\t\t}"])
			return [*head, *body, "\t\tneed = at;",
			        "\t\treturn have >= at ? ::situ::rt::err::ok",
			        "\t\t                  : ::situ::rt::err::truncated;",
			        "\t}", *tail]

		if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
			return [*head,
			        "\t\tneed = size_bytes;",
			        "\t\treturn have >= size_bytes ? ::situ::rt::err::ok",
			        "\t\t                          : ::situ::rt::err::truncated;",
			        "\t}", *tail]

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
			steps.extend(["", f"\t\tif (have < {floor}u) {{",
			              f"\t\t\tneed = {floor}u;",
			              "\t\t\treturn ::situ::rt::err::truncated;", "\t\t}"])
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
					steps.append(f"\t\t{cursor} = situ_need_u32({cursor}, {held}u);")
				steps.extend(self._gap_step(cursor, gaps, index))
				continue
			if placement.kind == "indexed":
				return self._unframeable(struct, "an `indexed` region reaches"
				        " wherever its furthest element ends, which its offset"
				        " table does not say")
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
					f"\t\t/* {placement.path}: a pad reads nothing. Its",
					f"\t\t * length is the bytes from its own base to the next",
					f"\t\t * multiple of {pad}, and `at` is a total rather than",
					"\t\t * an offset (0043). */",
					"\t\t{",
					f"\t\t\tconst std::uint32_t len ="
					f" situ_pad_to_u32({cursor}, {pad}u);",
					"",
					"\t\t\tat = situ_need_u32(at, len);",
					*([f"\t\t\t{ahead} = situ_need_u32({ahead}, len);"]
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
			ready = (f"{early}u" if early is not None
			         and not is_run(placement, self.structs)
			         else cursor or "at")
			# A cursor still at zero makes `have < pos` dead (26.1074);
			# the C emitter carries the reasoning.
			known = ("0u" if cursor is not None and gaps
			         and index == 0 and gaps[0] == 0 else None)
			if ready == cursor and known is not None:
				ready = known
			# And before a nested struct's bytes arrive, its own floor
			# is owed already: it needs no reading (26.946). `at` holds it
			# from the start, and gives it back here (26.952).
			floor = floors[index]
			# The opening total less this member's floor, where it is still
			# that: zero makes `need < at` a question with one answer (26.1092).
			at_is_zero = index == 0 and constant + sum(floors) - floor == 0
			steps.extend([
				"",
				f"\t\t/* {placement.path}: reading its length means reading",
				"\t\t * bytes that have to be here first. */",
				*([f"\t\tif (have < {ready}) {{",
				   "\t\t\tneed = at;",
				   "\t\t\treturn ::situ::rt::err::truncated;",
				   "\t\t}"] if ready != "0u" else []),
				*([f"\t\tif (at < UINT32_MAX) {{",
				   f"\t\t\tat -= {floor}u; /* its own length goes in below */",
				   "\t\t}"] if floor else []),
			])
			# A counted run of variable-size elements is framed the same
			# way, and was not -- see `_framing_walk` (26.557).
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
			# than has arrived, which is what the delimiter branch
			# answers and for the same reason. A run of them is its own
			# case, `_span_min`.
			if placement.varint is not None \
					and not is_varint_run(placement):
				width = bare_name(local_name(struct, placement))
				steps.extend([
					f"\t\tif ({width}_len() == 0u) {{",
					f"\t\t\t/* {placement.path}: mid-varint, so one more",
					"\t\t\t * byte and ask again. */",
					*(["\t\t\tneed = situ_need_u32(have, 1u);"] if cursor is None else [
						f"\t\t\tneed = situ_need_u32(at, (have > {cursor} ?"
						f" have - {cursor} : 0u) + 1u);"]),
					*([] if at_is_zero else [
					"\t\t\t/* ... and never below the total the walk has",
					"\t\t\t * already accounted. The two are different",
					"\t\t\t * quantities and neither bounds the other, so",
					"\t\t\t * `framed`'s six fell to five the moment its",
					"\t\t\t * fourth byte arrived (26.726). */",
					"\t\t\tif (need < at) {",
					"\t\t\t\tneed = at;",
					"\t\t\t}"]),
					"\t\t\treturn ::situ::rt::err::truncated;",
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
				steps.extend(self._awaited(struct, placement, cursor,
				                           at_is_zero))
			# The cursor advances only where a LATER variable member
			# reads it; the last one's store is dead, which Rust's
			# `-D warnings` refuses outright and the other three take in
			# silence.
			ahead = cursor if index + 1 < len(variable) else None
			handed = (self._nested_framing(struct, placement, cursor,
			                               ahead, ready, known)
			          or self._variant_framing(struct, placement, cursor,
			                                   ahead, ready, known))
			if handed is not None:
				steps.extend(handed)
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

			if cursor is None:
				steps.append(f"\t\tat = situ_need_u32(at, {length});")
			else:
				steps.extend([
					"\t\t{",
					f"\t\t\tconst std::uint32_t len = {length};",
					"",
					"\t\t\tat = situ_need_u32(at, len);",
					*([f"\t\t\t{ahead} = situ_need_u32({ahead}, len);"]
					  if ahead else []),
					"\t\t}",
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
				f"\t\t/* The members `{struct.name}`'s version adds (19.4). */",
				*([f"\t\tif (have < {'at' if ends is None else f'{ends}u'}) {{",
				   "\t\t\tneed = at;",
				   "\t\t\treturn ::situ::rt::err::truncated;",
				   "\t\t}"] if ends != 0 else []),
				"\t\tat = situ_need_u32(at, "
				f"{self._version_tail(struct, brought)});",
			]

		return self._bounded_framing(struct, [
			*head,
			f"\t\tstd::uint32_t at = {constant + sum(floors)}u;",
			*([f"\t\tstd::uint32_t {cursor} = {gaps[0]}u;"]
			  if cursor and gaps and uses_local(steps, cursor)
			  else []),
			"",
			# No floor from `size_min`: see the C backend's note at the
			# same site. It is derived from the declared
			# constraints and this function is handed unvalidated bytes,
			# so the two disagree for a message that violates a `[min]`
			# and the walk is the only number computed from what arrived
			# (26.693).
			*steps,
			"",
			"\t\tneed = at;",
			"\t\treturn have >= at ? ::situ::rt::err::ok",
			"\t\t                  : ::situ::rt::err::truncated;",
			"\t}",
			*tail,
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
		version = self._over_fields(struct, field.name)
		return [
			*(["",
			   f"\t\t/* The version decides whether `{arm.path.rsplit('.', 1)[0]}`"
			   " is there (19.4). */",
			   f"\t\tif (have < {ends}u) {{",
			   "\t\t\tneed = at;",
			   "\t\t\treturn ::situ::rt::err::truncated;",
			   "\t\t}"] if first else [""]),
			f"\t\tif ({version} >= {arm.since}u) {{",
			*[f"\t{line}" if line else line for line in body],
			"\t\t}",
			*gap,
		]

	def _bounded_framing(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""`framed` and `required` carrying the depth, for a recursive struct.

		C's `_required_at` (26.1174): each level of the cycle is a call, so
		a hostile message nested a frame per byte until the stack ran out,
		where `validate` refuses it at the format's bound. `framed_at` and
		`required_at` take the depth and refuse past the bound; `framed` and
		`required` start it at zero, so a caller sees no change.
		"""
		if not is_recursive(self.resolved.structs, struct.name):
			return lines
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		refused  = "depth" if limit < declared else "constraint"
		signed   = ("\t[[nodiscard]] ::situ::rt::err framed(std::uint32_t &need)"
		            " const noexcept")
		have     = "\t\tconst std::uint32_t have = raw_.limit;"
		asked    = "\t[[nodiscard]] static ::situ::rt::err required(" \
		           "const std::uint8_t *data,"
		if not all(lines.count(line) == 1 for line in (signed, have, asked)):
			return lines
		top = lines.index(asked)
		while top > 0 and lines[top - 1].startswith("\t/*") \
				or top > 0 and lines[top - 1].startswith("\t *"):
			top -= 1
		start = top
		end   = lines.index("\t}", lines.index(asked)) + 1
		call  = lines[start:end]
		at    = [line.replace("required(", "required_at(")
		             .replace("std::uint32_t &need) noexcept",
		                      "std::uint32_t &need, std::uint32_t depth) noexcept")
		             .replace(".framed(need);", ".framed_at(need, depth);")
		         for line in call if not line.startswith("\t/*")
		         and not line.startswith("\t *")]
		out: list[str] = []
		for line in lines[:start]:
			if line == signed:
				out.append("\t[[nodiscard]] ::situ::rt::err framed_at("
				           "std::uint32_t &need, std::uint32_t depth)"
				           " const noexcept")
			elif line == have:
				out.extend([
					line,
					"",
					f"\t\t/* `{struct.name}` nests at most {min(declared, limit)}"
					" deep and each level is a",
					"\t\t * call: past the bound the message is refused,"
					" which no further",
					"\t\t * byte can change, and the stack stays bounded"
					" (20.1, 26.1174). */",
					f"\t\tif (depth > {min(declared, limit)}u) {{",
					"\t\t\tneed = have;",
					f"\t\t\treturn ::situ::rt::err::{refused};",
					"\t\t}",
				])
			else:
				out.append(line)
		return [
			*out,
			"",
			f"\t/* As `framed_at`, from the top: `{refused}` where the message"
			" nests",
			"\t * past its bound. */",
			signed,
			"\t{",
			"\t\treturn framed_at(need, 0u);",
			"\t}",
			*call,
			"",
			"\t/* `required` one level of the cycle down (26.1174). */",
			*at,
			*lines[end:],
		]

	def _framed_call(self, struct: ResolvedStruct,
			inner: ResolvedStruct) -> tuple[str, str]:
		"""The `required` a framing step calls, and the depth it hands on:
		C's `_framed_call`, through the same `descends` (26.1174)."""
		call = f"::{self.namespace}::{class_name(inner)}::required"
		if is_recursive(self.resolved.structs, struct.name) \
				and carries_framing_depth(self.resolved.structs, inner) \
				and descends(self.resolved.structs, struct, inner.name):
			return f"{call}_at", ", depth + 1u"
		return call, ""

	def _refusal_passed(self, inner: ResolvedStruct, indent: str) -> list[str]:
		"""C's `_refusal_passed`: a nested refusal handed up (26.1174)."""
		if not reaches_a_cycle(self.resolved.structs, inner.name):
			return []
		return [f"{indent}if (e == ::situ::rt::err::constraint"
		        " || e == ::situ::rt::err::depth) {",
		        f"{indent}\tneed = have;",
		        f"{indent}\treturn e;",
		        f"{indent}}}"]

	def _frames_itself(self, struct: ResolvedStruct) -> bool:
		"""Whether `required` is emitted for this struct at all.

		Asked by rendering it: the decline has many causes and a
		predicate listing them would be a second copy of `_required`'s
		own branches.
		"""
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
		return any("static ::situ::rt::err required(" in line
		           for line in rendered)

	def _nested_framing(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None,
			ahead: str | None = None,
			checked: str | None = None,
			known: str | None = None) -> list[str] | None:
		"""Framing a nested struct: through its own `required` (26.684).

		The C emitter's `_nested_framing` carries the reasoning.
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

		call, deeper = self._framed_call(struct, inner)
		return [
			"",
			f"\t\t/* {placement.path}: a nested `{inner.name}` frames",
			"\t\t * itself. Its EXTENT shrinks when the bytes run out, so",
			"\t\t * adding that reported a complete message (26.684). */",
			"\t\t{",
			"\t\t\tstd::uint32_t part = 0;",
			"",
			*self._framing_guard(cursor, cursor, checked, known),
			f"\t\t\tconst ::situ::rt::err e = {call}(",
			f"\t\t\t\tsitu_base(raw_) + {cursor},",
			f"\t\t\t\tsitu_remaining_u32(have, {cursor})"
			f"{self._child_args(struct, placement)}, part{deeper});",
			*self._refusal_passed(inner, "\t\t\t"),
			"\t\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\t\tneed = situ_need_u32(at, part);",
			"\t\t\t\treturn ::situ::rt::err::truncated;",
			"\t\t\t}",
			"\t\t\tat = situ_need_u32(at, part);",
			*([f"\t\t\t{ahead} = situ_need_u32({ahead}, part);"]
			  if ahead else []),
			"\t\t}",
		]

	@staticmethod
	def _framing_guard(operand: str, cursor: str, checked: str | None,
			known: str | None) -> list[str]:
		"""`have < operand`, unless it cannot be true or was just asked --
		the C emitter's `_framing_guard` (26.1074)."""
		value = known if operand == cursor and known is not None else operand
		if value == "0u" or value == checked:
			return []
		return [f"\t\t\tif (have < {value}) {{",
		        "\t\t\t\tneed = at;",
		        "\t\t\t\treturn ::situ::rt::err::truncated;",
		        "\t\t\t}"]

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

		# What the arm hands its type travels with the call, as in C's: the
		# four other `required` sites here pass it (26.904).
		chosen = traverse.discriminant_readable_from(
			struct, placement, self.resolved.layout.env.named_constants)
		plan: list[tuple[object, str | None, str, str, str, list[str]]] = []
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
				called, deeper = self._framed_call(struct, inner)
				plan.append((arm, called, "",
				             self._child_args(struct, member), deeper,
				             self._refusal_passed(inner, "\t\t\t\t")))
			elif member.is_fixed_size:
				plan.append((arm, None,
				             f"{member.size_bits // BITS_PER_BYTE}u", "", "",
				             []))
			elif member.delimiters and inner is None:
				# A run to a delimiter, waited for as a member's is (26.2107).
				awaited[id(arm)] = self._awaited(struct, member, cursor)
				plan.append((arm, None, bare_name(local_name(
					struct, member)) + "_span()", "", "", []))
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
				# as C's own reads require: this backend's in `required` are not
				# checked, and the three answer alike.
				plan.append((arm, None, f"({sized})", "", "", []))
			else:
				return None
		if not awaited and not any(call for _, call, _, _, _, _ in plan):
			return None

		disc  = self._disc(struct, placement)
		# Guarded where the discriminant ends rather than where the
		# variant begins: the arm is chosen from it, and an arm with no
		# bytes yet answers its floor (26.946).
		opens = f"{chosen}u" if chosen is not None else cursor
		# A peeked discriminant behind a lead has to have arrived, as in
		# C's (`traverse.peeked_at_the_cursor`).
		peeked = (traverse.peeked_at_the_cursor(struct, placement)
		          if chosen is None else None)
		reach  = f"situ_need_u32({cursor}, {peeked}u)"
		guard  = ([f"\t\t\tif (have < {reach}) {{",
		           f"\t\t\t\tneed = {reach} > at ? {reach} : at;",
		           "\t\t\t\treturn ::situ::rt::err::truncated;",
		           "\t\t\t}"] if peeked else
		          self._framing_guard(opens, cursor, checked, known))
		lines = [
			"",
			f"\t\t/* {placement.path}: the arm the discriminant selects",
			"\t\t * frames itself -- reported by bbq-predictor against a",
			"\t\t * variant arm, whose extent shrank (26.684). */",
			"\t\t{",
			"\t\t\tstd::uint32_t part = 0;",
			"\t\t\t::situ::rt::err e = ::situ::rt::err::ok;",
			"",
			*guard,
		]
		opened = False
		for case, call, size, handed, deeper, passed in plan:
			value = getattr(case, "value", None)
			if value is None:
				head = "\t\t\t} else {" if opened else "\t\t\t{"
			else:
				head = (f"\t\t\t}} else if ({disc} == {traverse.case_label(value)}) {{"
				        if opened else
				        f"\t\t\tif ({disc} == {traverse.case_label(value)}) {{")
			lines.append(head)
			opened = True
			if call is None:
				lines.extend(f"\t\t{line}"
				             for line in awaited.get(id(case), ()))
				lines.append(f"\t\t\t\tpart = {size};")
			else:
				lines.extend([
					f"\t\t\t\te = {call}(situ_base(raw_) + {cursor},",
					"\t\t\t\t\tsitu_remaining_u32(have,"
					f" {cursor}){handed}, part{deeper});",
					*passed,
					"\t\t\t\tif (e != ::situ::rt::err::ok) {",
					"\t\t\t\t\tneed = situ_need_u32(at, part);",
					"\t\t\t\t\treturn ::situ::rt::err::truncated;",
					"\t\t\t\t}",
				])
		lines.extend([
			"\t\t\t}",
			"\t\t\t(void)e;",
			"\t\t\tat = situ_need_u32(at, part);",
			*([f"\t\t\t{ahead} = situ_need_u32({ahead}, part);"]
			  if ahead else []),
			"\t\t}",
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
		return [f"\t\t{cursor} = situ_need_u32({cursor}, {gap}u);"]

	def _awaited(self, struct: ResolvedStruct, placement: Placement,
			cursor: str | None, at_is_zero: bool = False) -> list[str]:
		"""`required` of a run its delimiter ends, until that is here: a
		member's, and an arm's, which was its extent, and that stops with the
		bytes (26.2107)."""
		name_of = bare_name(local_name(struct, placement))
		most    = traverse.capped_scan(placement, cursor)
		unspent = traverse.unspent(placement)
		return [
			f"\t\tif (!{name_of}_terminated()"
			+ (f" && have - {cursor} < {most}u" if most is not None
			   else "") + ") {",
			"\t\t\t/* The delimiter is not in what we have, and how"
			" much more",
			"\t\t\t * is the sender's to know. One byte is the honest"
			" bound. */",
			*(["\t\t\tneed = have + 1u;"] if cursor is None else [
				"\t\t\tneed = situ_need_u32(at, situ_remaining_u32(have, "
				+ (f"situ_need_u32({cursor}, {unspent}u)" if unspent
				   else cursor) + "));",
				"\t\t\tif (need <= have) {",
				"\t\t\t\tneed = situ_need_u32(have, 1u);",
				"\t\t\t}"] if unspent is not None else [
				f"\t\t\tneed = situ_need_u32(at, (have > {cursor} ?"
				f" have - {cursor} : 0u) + 1u);"]),
			*([] if at_is_zero else [
			"\t\t\t/* ... and never below the total the walk has",
			"\t\t\t * already accounted. The two are different",
			"\t\t\t * quantities and neither bounds the other, so",
			"\t\t\t * `framed`'s six fell to five the moment its",
			"\t\t\t * fourth byte arrived (26.726). */",
			"\t\t\tif (need < at) {",
			"\t\t\t\tneed = at;",
			"\t\t\t}"]),
			"\t\t\treturn ::situ::rt::err::truncated;",
			"\t\t}",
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
		So a record run was declined and, worse, a `while` run was *accepted*:
		two bytes of a nine-byte reply came back complete (26.31).

		The element's own `required` is what separates them, being the same
		question one level down.
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or not frameable(self.resolved.structs, element):
			return None

		inner = class_name(element)
		called, deeper = self._framed_call(struct, element)
		passed = self._refusal_passed(element, "\t\t\t")
		call  = f"\t\t\tconst ::situ::rt::err e = {called}("
		read  = [
			# The guard above covers reading the LENGTH; this covers using
			# it. `at` has since been advanced by a length the message
			# chose, so `have - at` underflows and `situ_base(raw_) + at`
			# is past the end: with `n = 8` in a two-byte message the
			# varint reader walked from outside the buffer (26.678).
			#
			# Saturating too, so the two defences are independent -- the
			# subtraction cannot wrap even if a later edit moves the guard.
			"\t\t\tif (have < pos) {",
			"\t\t\t\tneed = at;",
			"\t\t\t\treturn ::situ::rt::err::truncated;",
			"\t\t\t}",
			call + "situ_base(raw_) + pos,",
			f"\t\t\t\tsitu_remaining_u32(have, pos){self._child_args(struct, placement, index='n')}, part{deeper});",
			*passed,
			"\t\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\t\tneed = situ_need_u32(at, part);",
			"\t\t\t\treturn ::situ::rt::err::truncated;",
			"\t\t\t}",
		]
		cap     = placement.repeat_cap if placement.repeat_while else None
		counted = is_counted_run(self.resolved.structs, placement)
		# The count once, at the head of the walk: read in the loop, a count
		# placed behind another run -- bitcoin's outputs, behind the inputs
		# -- walked that run for every element (26.1218).
		asked   = bare_name(local_name(struct, placement)) + "_count()"
		count   = "total"
		# THE STRUCTURAL MINIMUM, not `SIZE_MIN` (26.724). `SIZE_MIN` is
		# `layout.size_bytes` and is derived from the declared constraints,
		# so quoting it for the elements this walk has not reached made the
		# total FALL as bytes arrived: the element ahead completes and is
		# re-counted at its own honest bound, which is lower than a `[min]`
		# says. `framing_floor` is what each unreached element will itself
		# report once reached, which is what makes the total monotone --
		# 26.693's rule in the one place that still broke it. Written as the
		# VALUE rather than the constant, so the emitted comment names the
		# figure's origin and a mutual cycle cannot put a declaration after
		# the function reading it.
		minimum = f"{traverse.owed_floor(self.resolved.structs, placement, element)}u"
		body    = ["\t\t\tstd::uint32_t part = 0;"]

		# A run that ends at a sum adds as it frames, its count being a walk
		# of its own (26.1979).
		summed: list[str] = []
		if placement.tally_each is not None:
			held = tallies.parts(placement.size_expr or "")
			assert held is not None
			asked  = self._tally_goal(struct, held[1])
			count  = "(sum < total ? n + 1u : n)"
			summed = ["\t\t\tsitu_view_t raw;",
			          "\t\t\tif (situ_view_sub(::situ::rt::view::raw(), pos,"
			          " part, &raw) != SITU_OK) {",
			          "\t\t\t\tbreak;",
			          "\t\t\t}",
			          f"\t\t\tconst ::{self.namespace}::{inner} element(raw"
			          f"{self._child_args(struct, placement, index='n')});",
			          "\t\t\tsum += ::situ::rt::nonneg("
			          f"{self._element_cond(element, placement, adds=True)});"]
		each  = traverse.hands_its_index(placement)
		empty = [] if not traverse.may_be_empty(
			self.resolved.structs, element.name) else [
			f"\t\t\tif ({self._steps(placement, limit='have', size='part')[1]}) {{",
			"\t\t\t\tneed = situ_need_u32(have, 1u);",
			"\t\t\t\treturn ::situ::rt::err::truncated;",
			"\t\t\t}",
		] if traverse.passes_empty(self.resolved.structs, placement) else [
			"\t\t\t// An element of no bytes is followed by itself: the run ends",
			"\t\t\t// here, as every walk of it does (26.1592).",
			"\t\t\tif (part == 0u) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
		]
		if placement.repeat_while is not None:
			body.extend([
				"\t\t\tsitu_view_t raw;",
				"",
				*read,
				# A whole element of nothing never advances: the run ends
				# there, as C's does (found 2026-11-24, a spin).
				"\t\t\tif (part == 0u"
				" || situ_view_sub(::situ::rt::view::raw(), pos, part, &raw)"
				" != SITU_OK) {",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				f"\t\t\tconst ::{self.namespace}::{inner} element(raw{self._child_args(struct, placement, index='n')});",
				"\t\t\tat  = situ_need_u32(at, part);",
				"\t\t\tpos = situ_need_u32(pos, part);",
				"",
				"\t\t\t/* The condition is asked about the element just"
				" read, which",
				"\t\t\t * is the whole difference from a delimiter -- and"
				" only once",
				"\t\t\t * that element is known to be entirely here. */",
				f"\t\t\tif (!({self._element_cond(element, placement)})) {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				*([] if cap is None and not each else ["\t\t\tn += 1;"]),
				*([] if cap is None else [
					f"\t\t\tif (n == {cap}u) {{",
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
			# of five declared elements came back COMPLETE (26.557).
			body.extend([
				"",
				f"\t\t\tif (n >= {count}) {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"\t\t\tif (have < pos) {",
				"\t\t\t\t/* Each element still owed is at least its floor",
				"\t\t\t\t * once the count is read (26.946). */",
				"\t\t\t\tneed = situ_need_u32(at,",
				f"\t\t\t\t        situ_need_mul_u32({count} - n, {minimum}));",
				"\t\t\t\treturn ::situ::rt::err::truncated;",
				"\t\t\t}",
				call + "situ_base(raw_) + pos,",
				f"\t\t\t\tsitu_remaining_u32(have, pos){self._child_args(struct, placement, index='n')}, part{deeper});",
				*passed,
				"\t\t\tif (e != ::situ::rt::err::ok) {",
				"\t\t\t\t/* The element is short, so its own lower bound is"
				" part",
				"\t\t\t\t * of this run's -- and so is a minimum for each"
				" element",
				"\t\t\t\t * the count still promises after it -- the"
				" STRUCTURAL",
				"\t\t\t\t * minimum, every value constraint ignored, so"
				" that it",
				"\t\t\t\t * agrees with what each of those elements will"
				" itself",
				"\t\t\t\t * report once reached (26.724). */",
				"\t\t\t\tneed = situ_need_u32(at, part);",
				"\t\t\t\tneed = situ_need_u32(need,",
				f"\t\t\t\t        situ_need_mul_u32({count} - n - 1u,",
				f"\t\t\t\t                          {minimum}));",
				"\t\t\t\treturn ::situ::rt::err::truncated;",
				"\t\t\t}",
				*empty,
				*summed,
				"\t\t\tat  = situ_need_u32(at, part);",
				"\t\t\tpos = situ_need_u32(pos, part);",
				"\t\t\tn += 1;",
			])

		else:
			delim = placement.delimiter
			assert delim is not None
			array = self._delimiter_array(placement)
			capped = traverse.capped_framing(placement)
			short  = ["\t\t\t\tneed = at > have ? at : situ_need_u32(have, 1u);"] \
				if capped is not None and capped.open_end else None
			ends   = [
				f"\t\t\tif (run_end - pos < {len(delim) if capped.simple else 1}u) {{",
				"\t\t\t\tbreak;", "\t\t\t}"] if capped is not None else []
			inside = "" if capped is None or capped.simple \
				else f"run_end - pos >= {len(delim)}u && "
			fits   = ["\t\t\t/* It does not fit in what the run has left, so it"
			          " is",
			          "\t\t\t * not the run's. */",
			          "\t\t\tif (part > run_end - pos) {",
			          "\t\t\t\tbreak;", "\t\t\t}"] \
				if capped is not None else []
			at_short = read.index("\t\t\tif (e != ::situ::rt::err::ok) {")
			read = [*read[:at_short], *fits, *read[at_short:]]
			if short is not None:
				read = [*read[:-3], *short, *read[-2:]]
			body.extend([
				"",
				*ends,
				f"\t\t\tif ({inside}have < pos + {len(delim)}u) {{",
				*(short or [f"\t\t\t\tneed = at + {len(delim)}u;"]),
				"\t\t\t\treturn ::situ::rt::err::truncated;",
				"\t\t\t}",
				"",
				self._delimiter_decl(placement, "\t\t\t"),
				"\t\t\t/* The terminator only terminates where an element"
				" would start.",
				"\t\t\t * It belongs to this member, as a delimiter does. */",
				f"\t\t\tif ({inside}situ_scan(situ_base(raw_) + pos, {len(delim)}u, {array},"
				f" {len(delim)}u) == 0u) {{",
				# `at` always; the cursor only where something reads it after this
				# break, and Rust's `-D warnings` says so outright.
				f"\t\t\t\tat = situ_need_u32(at, {len(delim)}u);",
				# The cursor too, where a member after the run reads it:
				# framed from the terminator itself, `tail` read its
				# atom one byte early in all four (26.757).
				*([f"\t\t\t\tpos = situ_need_u32(pos, {len(delim)}u);"] if ahead else []),
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"",
				*read,
				*empty,
				"\t\t\tat  = situ_need_u32(at, part);",
				"\t\t\tpos = situ_need_u32(pos, part);",
				*(["\t\t\tn += 1;"] if each else []),
			])

		# WHERE THIS ELEMENT STARTS, which is not the running total
		# (26.685). `at` is the sum of every fixed member including the
		# ones AFTER this run, so passing it as the element's offset read
		# each element that many bytes late -- `withtail { u8 n; one d[n];
		# u16 t; }` answered complete at five bytes of six.
		# The CALLER's cursor where there is one (26.684): `required`
		# derives every member's offset now, so the walk advances that
		# rather than opening a second one from a base expression -- a
		# call naming an offset accessor some members do not have.
		own = cursor is None
		if own:
			base = self._offset_expression(struct, placement)
			if base is None:
				return None	# no base, so no cursor, so no walk
		loop = ["\t\tfor (;;) {", *body, "\t\t}"]
		loop = ["\t\t{",
		        *([f"\t\t\tstd::uint32_t pos = {base};"] if own else []),
		        *([f"\t\t\tconst std::uint32_t run_end = situ_need_u32(pos,"
		           f" {placement.delimiter_cap}u);"]
		          if traverse.capped_framing(placement) is not None else []),
		        *(["\t\t\tstd::uint32_t n = 0;"]
		          if cap is not None or counted or each else []),
		        *([f"\t\t\tconst std::uint32_t total = {asked};"]
		          if counted else []),
		        *(["\t\t\tstd::uint64_t sum = 0;"] if summed else []),
		        *[f"\t{line}" if line else line for line in loop],
		        "\t\t}"]

		return [
			"",
			f"\t\t/* {placement.path}: a run of `{element.name}`, framed one",
			"\t\t * element at a time. The walk the accessors use stops at"
			" the end",
			"\t\t * of the bytes as readily as at the end of the run; this"
			" asks each",
			"\t\t * element whether it is whole. */",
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
			f"\t/* No `required`: {reason}.",
			"\t * Framing such a message is the layer below's job. */",
		]

	def _no_element_extent(self, element: ResolvedStruct) -> bool:
		"""Whether a run of `element` cannot be walked, one having no length."""
		return not self._extent_terms(element) \
			or not has_computable_extent(self.resolved.structs, element)

	@staticmethod
	def _extent_over_a_copy(struct: ResolvedStruct, padded: int) -> list[str]:
		"""`extent`, and the head of the function it measures with: over the
		view, or over a copy that reads zero past a frame cut short of what
		the lengths are read from."""
		return [
			"\t[[nodiscard]] std::uint32_t extent() const noexcept",
			"\t{",
			f"\t\tif (!situ_in_bounds(raw_, 0u, {padded}u)) {{",
			f"\t\t\tstd::uint8_t padded[{padded}];",
			f"\t\t\treturn {class_name(struct)}(situ_view_padded("
			f"raw_, padded, {padded}u)).extent_padded_();",
			"\t\t}",
			"\t\treturn extent_padded_();",
			"\t}",
			"\t[[nodiscard]] std::uint32_t extent_padded_() const noexcept",
			"\t{",
		]

	def _extent_terms(self, struct: ResolvedStruct,
			depth: str | None = None) -> list[str] | None:
		"""The lengths one instance of a variable struct sums to, or None.

		The arithmetic and the refusals are shared (traverse.extent_parts);
		what is left here is rendering one length in C++.
		"""
		# A fixed-size element still has an extent: it is the size. Only
		# variable structs reach `extent_parts`, which says so by returning
		# None for a fixed one -- so a `while` run over `struct e { u8 k; u8
		# pad; }` got no walk at all, and every member after the run went on
		# calling the span function nobody emitted. C computes this from the
		# size directly and was the only backend that built such a schema.
		if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
			return [str(int(struct.layout.size_bytes))]
		# A struct whose length is its VERSION's (19.4, 26.766): it summed
		# every member whatever the message's version said, so a nested
		# version-1 struct pushed what follows it to where a version-3 one
		# ends. The members every version carries, then each `[since]`
		# step the version reaches -- and the short-frame floor every
		# extent here has, the version field being inside it.
		by_version = version_steps(struct)
		if by_version is not None:
			field, base, after = by_version
			chain = f"{base}u"
			for since, end in after:
				chain = (f"(static_cast<std::uint64_t>("
				         f"{self._version_of(struct, field)}) >= {since}u ? {end}u"
				         f" : {chain})")
			return [f"(!situ_in_bounds(raw_, 0u, {base}u) ? {base}u : {chain})"]

		# The view, and not a sum: a walked run stops at a cut element, and a
		# view narrowed to it would hide it from `validate` (26.907). Never
		# less than what it holds in front of its tail, or a parent handed
		# back a view its fixed getters read past (26.1374).
		if ends_in_the_frame(self.resolved.structs, struct, always=True):
			least = struct.layout.size_bytes
			front, held = before_the_rest(self.resolved.structs, struct)
			sized = [self._length_expression(struct, one) for one in held]
			if sized and None not in sized:
				return [str(front), *map(str, sized)]
			# And the tail this message's version carries behind that, for
			# which the frame has no room (26.1950): `_extent_method` adds
			# it, but where the struct recurses.
			tail = versioned_tail(self.resolved.structs, struct)
			if tail is not None:
				return [str(least),
				        f"(raw_.limit < {least}u ? 0u : raw_.limit - {least}u)"
				        if least else "raw_.limit",
				        *([self._version_tail(struct, tail)] if is_recursive(
					        self.resolved.structs, struct.name) else [])]
			return [f"(raw_.limit < {least}u ? {least}u : raw_.limit)"
			        if least else "raw_.limit"]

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
			terms.append(self._version_tail(struct, tail))
		return terms

	def _version_of(self, struct: ResolvedStruct,
			field: Placement) -> str:
		"""What a version field holds, an argument's name where it is one."""
		return self._argument_member(struct, field) if field.parameter \
			else f"this->{bare_name(field.name)}()"

	def _version_tail(self, struct: ResolvedStruct,
			tail: tuple[Placement, int, tuple[tuple[int, int], ...]]) -> str:
		"""The bytes of the `[since]` tail this message's version carries.

		`versioned_tail` takes the tail out of the constant and this puts
		back what the version reaches (26.768), newest step first.
		"""
		field, _, steps = tail
		read  = f"static_cast<std::uint64_t>({self._version_of(struct, field)})"
		chain = "0u"
		carried = 0
		for since, added in steps:
			carried += added
			chain = f"({read} >= {since}u ? {carried}u : {chain})"
		return chain

	def _extent_method(self, struct: ResolvedStruct) -> list[str]:
		"""How many bytes one instance occupies, for a run that walks them."""
		# A run walks them and a nested member sizes its view from one. Gated
		# on the run alone, the nested case reached for `size_bytes` instead.
		# A run walks them, a `while` run walks them, a nested member sizes its
		# view from one, and an `indexed` region narrows an offset to one. All
		# four read the same method -- and the fourth was missing, so an
		# indexed region reported an extent it could not compute when the
		# extent was simply not emitted.
		# A *count*-driven run of these walks them too, and this did not name
		# it: `adv_report reports[num]`, where each report carries its own
		# `data[data_length]`, got no `extent()` -- and the accessor that
		# walks such a run then called a method nothing emits (26.36). It
		# classifies as VARIABLE, because a count of elements and a byte
		# length look alike until you ask what the element is.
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

		terms = self._extent_terms(struct)
		if terms is None:
			# A pad has no term to sum, and the cursor below needs none.
			if self._cursor(struct) is None:
				return []
			terms = []

		head = [
			"",
			f"\t/* How many bytes one `{struct.name}` occupies. A run of these is",
			"\t * walked, and the walk needs to know where each one ends. */",
		]
		if not is_recursive(self.resolved.structs, struct.name):
			# The lengths below are read OUT OF the fixed prefix, so the
			# prefix has to be here before any of them is touched. C gained
			# this guard when libFuzzer found `adv_report` reading seven
			# bytes past a five-byte element; this backend did not, and it
			# is the one that reads on quietly. Its own
			# `write_multiple_request::extent` read `*(base + 4)` of a frame
			# that did not contain byte 4, reached from `validate` through a
			# variant arm -- found the first minute this backend was ever
			# fuzzed (26.325).
			#
			# The struct's own minimum, not zero: a sentinel meaning "no
			# element" cannot also be a length, which is the correction 26.322
			# records. `view_sub` refuses it exactly as before.
			#
			# Only where a term reads the bytes, as in C: a length that is
			# the caller's argument alone is readable with none of them here
			# (26.1182).
			# And every getter the lengths call at a static offset, by the
			# scalar's own width: WebSocket's `masked` sits in the byte
			# after the fixed one, and a one-byte tail read past the buffer
			# (26.1220, C's same guard).
			reach = int(terms[0]) if terms[0].isdigit() else 0
			whole = ends_in_the_frame(self.resolved.structs, struct,
			                          always=True)
			tail  = (versioned_tail(self.resolved.structs, struct) if whole
			         else None)
			later = [self._version_tail(struct, tail)] if tail else []
			said  = " + ".join([*terms[1:], *later])
			for one in struct.layout.placements:
				if one.offset_bits is None or one.scalar is None \
						or "." in one.path[len(struct.name) + 1:]:
					continue
				if re.search(rf"(?:\bthis->|(?<![\w.>]))"
				             rf"{bare_name(local_name(struct, one))}\(\)", said):
					width = max(one.scalar.bits, fixed_span_bits(one))
					reach = max(reach, (one.offset_bits + width + 7) // 8)
			deeper = traverse.nested_reach(self.schema, struct)
			reach  = max(reach, deeper)
			floor = ([f"\t\tif (!situ_in_bounds(raw_, 0u, {max(reach, 1)}u)) {{"
			          if terms[0].isdigit() else
			          f"\t\tif (!situ_in_bounds(raw_, 0u, {terms[0]}u)) {{",
			          # Its least, as C's and for its reason (26.2043).
			          "\t\t\treturn " + (
				          f"{max(int(terms[0]), struct.layout.size_bytes)}u;"
				          if terms[0].isdigit() else f"{terms[0]}u;"),
			          "\t\t}",
			          ""]
			         if len(terms) > 1 and (terms[0] != "0" or deeper)
			         and any(_reads_bytes(term) for term in terms[1:]) else [])
			# Short of those bytes, measured over a copy reading zero past
			# the frame, as Rust and Python read, and as C does (26.1449).
			padded = (traverse.padded_reach(struct, max(reach, 1))
			          if floor and terms[0].isdigit() else None)
			# What stands in front of a tail that takes the rest: the view
			# is the extent wherever it holds that much.
			if len(terms) > 1 and whole:
				least = struct.layout.size_bytes
				if padded is not None:
					floor = []
				if floor:
					floor[1] = (f"\t\t\treturn raw_.limit < {least}u"
					            f" ? {least}u : raw_.limit;")
				front = (["\t[[nodiscard]] std::uint32_t extent() const noexcept",
				          "\t{"] if padded is None else
				         self._extent_over_a_copy(struct, padded))
				return [*head, *front,
				        *floor,
				        "\t\tconst std::uint32_t front ="
				        f" {_saturating_sum(terms)};",
				        "\t\treturn " + _saturating_sum([
					        "front < raw_.limit ? raw_.limit : front",
					        *later]) + ";",
				        "\t}"]
			if padded is not None:
				return [*head, *self._extent_over_a_copy(struct, padded),
				        f"\t\treturn {_saturating_sum(terms)};",
				        "\t}"]
			return [*head,
			        "\t[[nodiscard]] std::uint32_t extent() const noexcept",
			        "\t{",
			        *floor,
			        f"\t\treturn {_saturating_sum(terms)};",
			        "\t}"]

		# A struct that names itself (0054). The body carries the depth so
		# the recursion is bounded by the schema rather than by the message's
		# own length -- without it a three-byte node nests 21845 deep in a
		# 64 KB message, and 20.1's bounded stack is what the bound is for.
		#
		# Zero at the limit stops the walk rather than refusing, because this
		# returns a length and has no error channel. The refusal belongs in
		# `validate`; this is a stack backstop, safe for the reason a text
		# number's `_value` is safe -- a validated frame never reaches it.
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
		deep  = self._extent_terms(struct, depth="depth")
		sums  = deep or terms
		# The plain form's floor, for its reason: a walk hands this whatever
		# remains of the frame, and `validate` reached past a one-byte
		# message through `all_fits` here (26.901).
		deeper = traverse.nested_reach(self.schema, struct)
		reach  = max(int(sums[0]) if sums[0].isdigit() else 0, deeper)
		floor = ([f"\t\tif (!situ_in_bounds(raw_, 0u, {reach or sums[0]}u)) {{",
		          f"\t\t\treturn {sums[0]}u;",
		          "\t\t}"]
		         if len(sums) > 1 and (sums[0] != "0" or deeper) else [])
		return [*head,
		        "\t[[nodiscard]] std::uint32_t extent_at(std::uint32_t depth)"
		        " const noexcept",
		        "\t{",
		        f"\t\tif (depth >= {limit}u) {{",
		        "\t\t\treturn raw_.limit;\t/* `[depth]`/`[limit]`: the rest (26.1127) */",
		        "\t\t}",
		        *floor,
		        f"\t\treturn {_saturating_sum(sums)};",
		        "\t}",
		        "",
		        "\t[[nodiscard]] std::uint32_t extent() const noexcept",
		        "\t{",
		        "\t\treturn extent_at(0);",
		        "\t}"]

	def _peek_guarded(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""An extent's lines with each read of this struct's own peeks
		guarded: the field where its bytes are here, zero where they are
		not, as the Rust and Python getters answer. C's `_peek_guarded`
		says why the whole extent is not guarded instead."""
		own = f"{struct.name}."
		for held in (entry.placement for entry in struct.entries):
			if not (held.peek and held.offset_bits is not None
			        and held.size_bits is not None
			        and held.path.startswith(own)
			        and "." not in held.path[len(own):]):
				continue
			reach  = -(-(held.offset_bits + held.size_bits) // BITS_PER_BYTE)
			getter = f"this->{bare_name(held.name)}()"
			safe   = (f"(situ_in_bounds(raw_, 0u, {reach}u) ? {getter}"
			          " : 0u)")
			lines  = [line.replace(getter, safe) for line in lines]
		return lines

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
		body  = [f"\t\tmarks[{index}] = raw_.limit;"
		         for index in range(len(reads))]
		body.extend([f"\t\tif (depth >= {limit}u) {{",
		             "\t\t\treturn raw_.limit;\t/* `[depth]`/`[limit]`: the rest (26.1127) */",
		             "\t\t}"])
		deeper = traverse.nested_reach(self.schema, struct)
		if (parts[0] or deeper) and parts[1]:
			body.extend([f"\t\tif (!situ_in_bounds(raw_, 0u, {max(parts[0], deeper)}u)) {{",
			             f"\t\t\treturn {parts[0]}u;",
			             "\t\t}"])
		body.extend([f"\t\tstd::uint32_t extent = {parts[0]}u;",
		             "\t\tstd::uint32_t at = 0u;"])
		if any(step.kind in ("term", "pad") for step in steps):
			body.append("\t\tstd::uint32_t term;")
		for step in steps:
			if step.kind == "advance":
				body.append(f"\t\tat = situ_advance_u32(at, {step.size}u,"
				            " raw_.limit);")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = bare_name(local_name(struct, member)) + "_lead"
					where = f"situ_advance_u32(at, {lead}(at), raw_.limit)"
				body.append(f"\t\tmarks[{index}] = {where};")
				continue
			# A pad's length is how far `at` is from the next multiple, which
			# only the cursor knows: it has no expression, and `0` here left
			# the padding out of the sum `at` had just moved past.
			if step.kind == "pad":
				# Held to the frame, as C's says (26.1902).
				body.extend([f"\t\tterm = situ_align_up_u32(at, {step.size}u,"
				             " raw_.limit) - at;",
				             "\t\textent = situ_add_sat_u32(extent, term);",
				             "\t\tat += term;"])
				continue
			rendered = self._length_expression(struct, member, "at",
			                                   depth="depth")
			assert rendered is not None, "`_cursor` asked"
			length = self._reading_marks(struct, rendered)
			for one in self._measures.get(member.path, ()):
				length = re.sub(rf"(?<![\w.>]){one}\(\)",
				                f"{one}_from(at)", length)
			# A length that says where it starts says the same thing.
			if member.offset_bits is None:
				length = length.replace(
					self._offset_expression(struct, member) or "\0", "at")
			body.extend([f"\t\tterm = {length};",
			             "\t\textent = situ_add_sat_u32(extent, term);",
			             f"\t\tat = situ_align_up_u32(at, {step.size}u,"
			             " raw_.limit);" if step.kind == "pad" else
			             "\t\tat = situ_advance_u32(at, term, raw_.limit);"])
		body.append("\t\treturn extent;")
		lines = [*head,
		         ("\t[[nodiscard]] std::uint32_t extent_marked_at(std::uint32_t"
		          " depth, std::uint32_t *marks) const noexcept" if reads
		          else "\t[[nodiscard]] std::uint32_t extent_at(std::uint32_t"
		               " depth) const noexcept"),
		         "\t{", *body, "\t}"]
		if reads:
			lines.extend(["",
			              "\t[[nodiscard]] std::uint32_t extent_at(std::uint32_t"
			              " depth) const noexcept",
			              "\t{",
			              f"\t\tstd::uint32_t marks[{len(reads)}];",
			              "",
			              "\t\treturn extent_marked_at(depth, marks);",
			              "\t}"])
		return [*lines, "",
		        "\t[[nodiscard]] std::uint32_t extent() const noexcept",
		        "\t{", "\t\treturn extent_at(0);", "\t}"]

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
		body = [f"\t\tstd::uint32_t marks[{len(reads)}];",
		        "\t\tstd::uint32_t at = 0u;", "",
		        *[f"\t\tmarks[{index}] = raw_.limit;"
		          for index in range(len(reads))]]
		for step in steps:
			if step.kind == "advance":
				body.append(f"\t\tat = situ_advance_u32(at, {step.size}u,"
				            " raw_.limit);")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = bare_name(local_name(struct, member)) + "_lead"
					where = f"situ_advance_u32(at, {lead}(at), raw_.limit)"
				body.append(f"\t\tmarks[{index}] = {where};")
				continue
			if step.kind == "pad":
				body.append(f"\t\tat = situ_align_up_u32(at, {step.size}u,"
				            " raw_.limit);")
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
			length = self._reading_marks(struct, rendered)
			if member.offset_bits is None:
				length = length.replace(
					self._offset_expression(struct, member) or "\0", "at")
			body.append(f"\t\tat = situ_advance_u32(at, {length}, raw_.limit);")
		return ["", "\t/* Where the fields the lengths read are, in one pass. */",
		        "\t[[nodiscard]] std::uint32_t walked_(std::uint32_t index)"
		        " const noexcept",
		        "\t{", *body, "\t\treturn marks[index];", "\t}"]

	def _reading_marks(self, struct: ResolvedStruct, text: str,
			held: str = "", marks: str = "marks") -> str:
		"""`text` with each read behind the recursion taken from `marks`,
		and each helper that makes one handed them."""
		on = rf"\b{held}\." if held else r"(?<![\w.>])(?:this->)?"
		to = f"{held}." if held else ""
		for index, member in enumerate(self._reads(struct)):
			name = bare_name(local_name(struct, member))
			# By name as well, since a walk can be emitted ahead of the element
			# it asks about.
			for one in {*self._measures.get(member.path, ()), f"{name}_value"}:
				text = re.sub(rf"{on}{one}\(\)",
				              f"{to}{one}_from({marks}[{index}])", text)
			text = re.sub(rf"{on}{name}\(\)",
			              f"{to}{name}_from({marks}[{index}])", text)
			# A count reads its field where it sits rather than through the
			# accessor, so what it names is the offset.
			if not held:
				text = text.replace(
					self._offset_expression(struct, member) or "\0",
					f"{marks}[{index}]")
		for helper in self._marked.get(struct.name, ()):
			text = re.sub(rf"{on}{helper}\(\)",
			              f"{to}{helper}_marked({marks})", text)
			text = re.sub(rf"{on}{helper}\(",
			              f"{to}{helper}_marked({marks}, ", text)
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
		call = f"{bare_name(local_name(struct, placement))}_offset()"
		# Not where it is declared, which is the one place it is not a call.
		text = re.sub(rf"(?<!uint32_t ){re.escape(call)}", base,
		              "\n".join(lines))
		held = {found.group(1): found for found in re.finditer(
			r"^\t\[\[nodiscard\]\] [^\n(]*?(\w+)\(([^)\n]*)\) const noexcept\n"
			r"\t\{\n.*?^\t\}$", text, re.M | re.S)}
		names: set[str] = set()
		while True:
			more = {name for name, found in held.items()
			        if name not in names and (base in found.group(0) or any(
			            re.search(rf"(?<![\w.>]){one}\(", found.group(0))
			            for one in names))}
			if not more:
				break
			names |= more
		copies = []
		for name in held:
			if name not in names or re.search(rf"\b{name}_from\(",
			                                  "\n".join(lines)):
				continue
			taken = held[name].group(2)
			body = held[name].group(0).replace(base, "known").replace(
				f"{name}({taken})",
				f"{name}_from(std::uint32_t known"
				+ (f", {taken})" if taken else ")"), 1)
			for one in names:
				body = re.sub(rf"(?<![\w.>]){one}\(\)", f"{one}_from(known)",
				              body)
				body = re.sub(rf"(?<![\w.>]){one}\((?!std::uint32_t known)",
				              f"{one}_from(known, ", body)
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
		name  = bare_name(local_name(struct, placement))
		found = re.search(rf"^\t\[\[nodiscard\]\] std::uint32_t"
		                  rf" {name}_span_from\(.*?^\t\}}$",
		                  "\n".join(copies), re.M | re.S)
		if found is None:
			return []
		copy = self._marked_copy(
			struct, found.group(0).replace(
				f"{name}_count()",
				f"static_cast<std::uint32_t>({count})").split("\n"))
		return ["", *copy] if copy else []

	@staticmethod
	def _cursor_of(name: str, out_type: str, body: list[str]) -> list[str]:
		"""A run's `_next`, derived from its walking accessor's body (0060).

		The C backend's derivation, for the same reason: every walking
		accessor opens `at = <base>; n = 0` and hands out the element at
		`n == index`, so resumed from the cursor the same lines re-read the
		element handed out last -- where a `while` run asks whether it
		ended -- and hand out the next. Nothing is emitted for a body
		without each of those lines exactly once.
		"""
		yields = "\t\t\tif (n == index) {"
		starts = [line for line in body
		          if line.startswith("\t\tstd::uint32_t at = ")]
		counts = [line for line in body if line == "\t\tstd::uint32_t n  = 0;"]
		if len(starts) != 1 or len(counts) != 1 or body.count(yields) != 1:
			return []

		base  = starts[0].removeprefix("\t\tstd::uint32_t at = ") \
		                 .removesuffix(";")
		lines = []
		for line in body:
			if line == starts[0]:
				lines.extend([
					"\t\tconst std::uint32_t index = cursor.n;",
					f"\t\tstd::uint32_t at = index == 0u ? {base} : cursor.at;",
				])
			elif line == counts[0]:
				lines.append("\t\tstd::uint32_t n  = index == 0u ? 0u : index - 1u;")
			elif line.startswith("\t\tconst std::uint32_t run_end = at + "):
				# A `max` is measured from the run's start, where `at` is
				# on the first call alone (26.2073).
				ended = line.removeprefix("\t\tconst std::uint32_t run_end = ")
				lines.extend(["\t\tif (index == 0u) {",
				              f"\t\t\tcursor.total = {ended}", "\t\t}",
				              "\t\tconst std::uint32_t run_end = cursor.total;"])
			elif line == yields:
				lines.extend([
					yields,
					"\t\t\t\tcursor.at = at;",
					"\t\t\t\tcursor.n  = index + 1u;",
				])
			elif re.fullmatch(r"\t\tif \(index >= .+\) \{", line) \
					and not any("cursor.total" in one for one in lines):
				# The count once per pass, on the cursor (26.1224).
				counted = line.removeprefix("\t\tif (index >= ") \
					.removesuffix(") {")
				lines.extend(["\t\tif (index == 0u) {",
				              f"\t\t\tcursor.total = {counted};", "\t\t}",
				              "\t\tif (index >= cursor.total) {"])
			else:
				lines.append(line)
		return [
			"",
			"\t/* The element after the one `cursor` last handed out, or the",
			"\t * first for a value-initialised cursor; `bounds` once the run is",
			"\t * over. A pass over the whole run is linear, where one over the",
			"\t * indexed accessor walks from the start every call. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_next(::situ::rt::cursor &cursor,",
			f"\t\t\t{out_type} &out) const noexcept",
			*lines,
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
		found = re.search(r"std::uint32_t (\w+)\((\)?)", held)
		assert found is not None
		self._marked.setdefault(struct.name, []).append(found.group(1))
		return held.replace(
			found.group(0),
			f"std::uint32_t {found.group(1)}_marked(const std::uint32_t *marks"
			+ (")" if found.group(2) else ", "), 1).split("\n")

	def _size_term(self, struct: ResolvedStruct, path: str) -> str | None:
		"""`size(member)` or `size(s)`: `traverse.size_term` (26.981).

		A variant is measured as the struct's own extent measures it, with a
		run in an arm walked: `[fills_frame]` over one stopped the compiler
		(26.1869). A `tlv` region has the rest of the frame: C said it had no
		bytes, and the others stopped (26.2097)."""
		return traverse.size_term(
			self.resolved, struct, path,
			lambda one, held: f"situ_remaining_u32(raw_.limit, {self._offset_expression(one, held)})"
			if held.kind == "tlv" else self._length_expression(one, held)
			if held.kind == "variant" else self.size(one, held))

	def _tally_goal(self, struct: ResolvedStruct, goal: str) -> str:
		"""The number a run's sum ends at (26.1979)."""
		return f"::situ::rt::nonneg({self._over_fields(struct, goal, bounded=True)})"

	def _tally_call(self, struct: ResolvedStruct, run: str, goal: str,
			start: str | None = None) -> str:
		"""How many elements of `run` add up to `goal` (26.1979)."""
		member = traverse.member_named(struct, run)
		name   = bare_name(local_name(struct, member))
		start  = start or self._offset_expression(struct, member)
		if start is None:
			raise UnknownName(run)
		return (f"static_cast<std::int64_t>({name}_tally({start},"
		        f" {self._tally_goal(struct, goal)}))")

	def _tally_walk(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The walk behind it: C's `_tally_walk` says what it answers."""
		element = self.resolved.structs.get(placement.type_name or "")
		if placement.tally_each is None or element is None:
			return []
		name  = bare_name(local_name(struct, placement))
		inner = f"::{self.namespace}::{self._struct_class(element.name)}"
		return [
			"",
			f"\t/* How many elements of `{placement.name}` add up to `goal`, by",
			f"\t * `{placement.size_shown}`: one more than the frame holds",
			"\t * where it ends first. */",
			f"\t[[nodiscard]] std::uint32_t {name}_tally(std::uint32_t start,"
			" std::uint32_t goal) const noexcept",
			"\t{",
			"\t\tstd::uint32_t at  = start;",
			"\t\tstd::uint32_t n   = 0;",
			"\t\tstd::uint64_t sum = 0;",
			"",
			"\t\twhile (at < raw_.limit && sum < goal) {",
			"\t\t\tsitu_view_t raw;",
			"",
			"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, situ_remaining_u32(raw_.limit, at), &raw)",
			"\t\t\t\t\t!= SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"",
			f"\t\t\tconst {inner} element(raw{self._child_args(struct, placement, index='n')});",
			(f"\t\t\tconst std::uint32_t size = {inner}::size_bytes;"
			 if element.layout.is_fixed_size else
			 "\t\t\tconst std::uint32_t size = element.extent();"),
			"",
			"\t\t\tif (size == 0u || size > situ_remaining_u32(raw_.limit, at)) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t\tat  += size;",
			"\t\t\tn   += 1;",
			"\t\t\tsum += ::situ::rt::nonneg("
			f"{self._element_cond(element, placement, adds=True)});",
			"\t\t}",
			"\t\treturn sum < goal ? n + 1u : n;",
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
		big    = int(member.endian is ast.Endian.BIG)
		return (f"(static_cast<std::int64_t>(situ_sum_run(situ_base(raw_) + "
		        f"({start}), {count}, {width}u, {big}, "
		        f"situ_remaining_u32(raw_.limit, {start}))))")

	def _element(self, struct: ResolvedStruct, source: str,
			index: str) -> tuple[str, bool]:
		"""One element of a run, `table[k].length`, and whether it is signed
		(26.1895)."""
		read  = elements.of_text(source, struct.name, self.resolved.structs)
		where = ("0" if read.arm is not None else
		         self._over_fields(struct, index, bounded=True))
		return self._element_of(struct, read, where), read.signed

	@staticmethod
	def _element_name(read: "elements.ElementRead") -> str:
		return c_name(".".join(elements.spelled(read))) + "_element_at_"

	def _elements_read(self, struct: ResolvedStruct) -> list[str]:
		"""What structs holding this one read of its runs and arms, which only
		it can find (26.1939)."""
		lines: list[str] = []
		for read in elements.read_from_outside(struct.name,
		                                       self.resolved.structs):
			kind = "std::int64_t" if read.signed else "std::uint64_t"
			lines += [
				"",
				f"\t/* `{'.'.join(elements.spelled(read))}` as a struct holding"
				" this one reads it. */",
				f"\t[[nodiscard]] {kind} {self._element_name(read)}("
				+ ("std::int64_t situ_nth" if read.arm is None else "")
				+ ") const noexcept",
				"\t{",
				"\t\treturn " + self._element_of(
					struct, read, "situ_nth" if read.arm is None else "0") + ";",
				"\t}",
			]
		return lines

	def _element_of(self, struct: ResolvedStruct,
			read: "elements.ElementRead", where: str) -> str:
		if read.through:
			# As the holder's struct reads it, over its own view, and 0 where
			# the frame does not hold it (26.1939).
			holder = read.through[0]
			start  = self._offset_expression(struct, holder)
			least  = traverse.least_bytes(self.resolved.structs, holder)
			child  = self.resolved.structs[holder.type_name]
			kind   = "std::int64_t" if read.signed else "std::uint64_t"
			below  = replace(read, through=read.through[1:])
			which  = where if read.arm is None else ""
			floor  = (f"situ_remaining_u32(raw_.limit, ({start})) < {least}u"
			          " || " if least else "")
			return (f"[&]() noexcept -> {kind} {{ situ_view_t one;"
			        f" if ({floor}situ_view_sub(::situ::rt::view::raw(),"
			        f" ({start}), situ_remaining_u32(raw_.limit, ({start})),"
			        " &one) != SITU_OK) { return 0; }"
			        f" return ::{self.namespace}::{class_name(child)}(one)"
			        f".{self._element_name(below)}({which}); }}()")
		start = self._offset_expression(struct, read.run)
		room  = f"situ_remaining_u32(raw_.limit, {start})"
		if read.arm is not None:
			# A run of the one arm chosen; C's copy says more (26.1896).
			count = f"({self._arm_present(struct, read.run, read.arm)}) ? 1u : 0u"
			if read.run.size_expr is not None:
				room = (f"situ_min_u32({room},"
				        f" {self._length_expression(struct, read.run)})")
		else:
			count = str(self._count_expression(struct, read.run))
		load  = (f"situ_element_u64(situ_base(raw_) + ({start}),"
		         f" {room}, {where}, {count},"
		         f" {read.stride}u, {read.first}u, {read.width}u,"
		         f" {int(read.big)})")
		return element_value(load, read.shift, read.bits, read.signed,
		                     read.width, "UINT64_C({})",
		                     "static_cast<std::int64_t>({})")

	def _disc(self, struct: ResolvedStruct, variant: Placement,
			bounded: bool = False,
			extra: dict[str, str] | None = None) -> str:
		"""A variant's discriminant, as C++. `switch (remaining)` (26.1125)
		reads the bytes from the variant's start to the end of the view, as
		a size does (26.986); C's copy says more."""
		source = variant.discriminant or ""
		if "remaining" in source:
			at = next(one for one in struct.layout.placements
			          if one.path == variant.path)
			start = self._offset_expression(struct, at)
			assert start is not None, variant.path
			extra = {**(extra or {}), "remaining":
			         f"situ_remaining_u32(raw_.limit, {start})"}
		text = grouped(source, self._over_fields(struct, source, bounded, extra))
		text = traverse.numbered(variant, text, lambda part: self._over_fields(
			struct, part, bounded, extra))
		if not traverse.signed_discriminant(struct, variant):
			return text
		return f"static_cast<std::int64_t>({text})"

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
			struct, placement, f"situ_remaining_u32(raw_.limit, {start})")}

	def _framed(self, struct: ResolvedStruct, placement: Placement,
			room: str) -> str:
		"""`remaining` for a member: an arm's ends where its variant does."""
		variant = traverse.framing_variant(struct, placement)
		return room if variant is None else \
			f"situ_min_u32({room}, {self._length_expression(struct, variant)})"

	def _let_reads(self, struct: ResolvedStruct) -> dict[str, str]:
		"""Each `let` of the struct as its getter, for a `when` that reads one
		(26.1102): a let is a value of the view as a field is, computed modulo
		2^64 and held to its width by that getter alone."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		return {let.name: f"this->{bare_name(let.name)}()"
		        for let in (decl.lets if decl is not None else ())}

	def _lets_named(self, struct: ResolvedStruct, source: str
			) -> dict[str, tuple[str, bool]]:
		"""Each `let` of `struct` that `source` names, as its getter, and
		whether it is signed: C's says why (26.2027)."""
		return {let.name: (
			f"this->{bare_name(let.name)}()",
			let.type_ref.scalar is not None and let.type_ref.scalar.signed)
			for let in traverse.lets_named(self.schema, struct.name, source)}

	def _over_fields(self, struct: ResolvedStruct, source: str,
			bounded: bool = False,
			extra: dict[str, str] | None = None) -> str:
		"""`bounded` holds every leaf to `SITU_LEAF_MAX` and widens it to
		`std::int64_t`, which a size expression asks for. C's copy carries
		the reasoning: signed throughout, and inside 64 bits.

		`extra` names leaves the caller supplies as C++ expressions rather
		than as fields of `struct`, which a tlv value size needs: its leaves
		are the tag's decoded parts, held on the item rather than read from
		the buffer. Only where the caller says so, for C's reason -- a name
		that resolves everywhere is a name that resolves where it should
		not."""
		counted = tallies.parts(source)
		if counted is not None:
			return self._tally_call(struct, *counted)
		source = truths_joined(source)
		if bounded:
			source = exact.sized(self.resolved, struct, source)
		if "sum(" in source or "size(" in source:
			source, sums = with_sums(
				source, lambda run: self._sum_run(struct, run),
				lambda path: self._size_term(struct, path))
			extra = {**(extra or {}), **sums}
		signs: dict[str, tuple[str, bool]] = {}
		if "[" in source:
			source, signs = with_elements(
				source, lambda text, index: self._element(struct, text, index))
		# `offset(s)` in a `when`: this view's distance from its message's
		# start, through the owner (26.1045). See the C backend.
		source, extra = with_index(source, extra)
		source, here = traverse.with_offset_self(source, struct.name)
		if here:
			extra = {**(extra or {}), traverse.HERE:
			         "(raw_.owner != nullptr ? static_cast<std::int64_t>"
			         "(situ_base(raw_) - raw_.owner->base) : 0)"}

		def leaf(text: str, signed: bool = False) -> str:
			if not bounded:
				return text
			helper = "leaf_i" if signed else "leaf_u"
			return f"::situ::rt::{helper}({text})"

		# An enum-typed field's getter hands back an `enum class`, which has
		# no implicit conversion -- `k() != 1u` does not compile. So an
		# expression over one reads the backing bytes, which is what the
		# expression means anyway: a discriminant is compared against
		# numbers, and section 8.7 admits values no member names.
		#
		# Every use of this was wrong for an enum discriminant -- the extent
		# chain, the `default: error` check, the arm guards -- so a schema
		# with `case K.a:` did not compile at all. No C++ test had one, and
		# neither did Rust, which had the same bug in its own spelling.
		#
		# Keyed by the *local path* rather than the name, and including the
		# scalars of nested structs. Keyed by name over every entry, a nested
		# member of the same name won -- entries are in layout order and the
		# deeper one comes last -- and the dotted paths themselves were left
		# unrewritten, which in C++ is a member function call
		# (`at file.pixel_offset`, in `example/bmp`).
		by_name = readable_by_name(struct)
		lets = self._lets_named(struct, source)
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
		          if name not in by_name}
		source = constants_written(source, {
			name: value for name, value in consts.items()
			if name not in (extra or {})})

		def read(name: str) -> str:
			if name in signs:
				return leaf(name, signs[name][1])
			if extra is not None and name in extra:
				# `sum()` and `offset(s)` arrive signed; `leaf_u` takes
				# them unsigned, and clang called the implicit conversion
				# a sign change (26.1235). The cast says it out loud.
				if bounded:
					return leaf(f"static_cast<std::uint64_t>({extra[name]})")
				return extra[name]
			if name in lets:
				return leaf(*lets[name])
			if name in consts:
				return str(consts[name])
			held = by_name[name]
			# A parameter is the argument the caller gave `at`, held on the
			# view as a data member (0050). A read at its offset would read
			# the member AFTER it, since a parameter occupies nothing -- so
			# `body[n + 1]` measured the first byte of `body` itself. The
			# first of the two places this backend reads a member by name;
			# `_count_expression`'s bare `sized_by` branch is the other, and
			# a fix to one of them alone leaves `body[n]` still wrong.
			if held.parameter:
				return leaf(self._argument_member(struct, held),
				            traverse.is_signed(held))
			# By the struct's own read, over the struct's own view (26.920).
			through = read_through_its_struct(struct, held)
			if through is not None:
				start = self._offset_expression(struct, through)
				if start is None:
					raise UnknownName(name)
				child = class_name(self.resolved.structs[through.type_name or ""])
				signed = traverse.is_signed(held)
				kind  = "std::int64_t" if signed else "std::uint64_t"
				# Below the first level, by the view in hand (26.1393) and
				# what is left of it (26.2036).
				steps = name.split(".")[1:]
				owner = self.resolved.structs[through.type_name or ""]
				found = (f"::{self.namespace}::{child}(one"
				         f"{self._child_args(struct, through)})")
				below = ""
				for depth, step in enumerate(steps[:-1]):
					nested = self.resolved.find(f"{owner.name}.{step}")
					assert nested is not None
					owner = self.resolved.structs[
						nested.placement.type_name or ""]
					below += (f" ::{self.namespace}::{class_name(owner)}"
					          f" in{depth}; if (!{found}.{bare_name(step)}"
					          f"_rest(in{depth})) {{ return 0; }}")
					found = f"in{depth}"
				inner = bare_name(steps[-1])
				value = (f"{found}.{inner}_value()"
				         if held.varint is not None or held.radix is not None
				         else f"{found}.{inner}_word()"
				         if traverse.run_word(
					         self.resolved.layout.env.byte_enums, held) is not None
				         else f"static_cast<{kind}>({found}.{inner}())")
				least = traverse.least_bytes(self.resolved.structs, through)
				floor = (f"situ_remaining_u32(raw_.limit, ({start})) < {least}u"
				         " || " if least else "")
				return leaf(f"[&]() noexcept -> {kind} {{ situ_view_t one;"
				            f" if ({floor}situ_view_sub(::situ::rt::view::raw(), ({start}),"
				            f" situ_remaining_u32(raw_.limit, ({start})), &one)"
				            f" != SITU_OK) {{ return 0; }}{below}"
				            f" return {value}; }}()", signed)
			if "." in name:
				# A label of bytes is read as the word it is (26.1970).
				held = traverse.run_word_placement(
					self.resolved.layout.env.byte_enums, held) or held
				# Its offset counts from a struct the message places, so the
				# read starts there, and answers zero where the frame stops
				# short, as any read at such an offset does (26.916).
				nest = behind_a_length(struct, name)
				if nest is not None:
					start = self._offset_expression(struct, nest[0])
					if start is None or held.scalar is None:
						raise UnknownName(name)
					at    = f"({start}) + {nest[1]}u"
					width = bytes_of_a_read(held, held.scalar)
					load  = self._load(held.scalar, held, at)
					if held.scalar.is_bit_packed:
						load = load.replace("(situ_base(raw_), ",
						                    f"(situ_base(raw_) + ({start}), ")
					return leaf(f"(situ_remaining_u32(raw_.limit, {at})"
					            f" >= {width}u ? {load} : 0)",
					            traverse.is_signed(held))
			# A text number is digits, not bytes of an integer: reading it
			# where it sits parses eight ASCII characters as a binary
			# integer, which is a plausible number nobody wrote.
				if held.radix is not None:
					return leaf(f"this->{bare_name(name)}_value()",
					            traverse.is_signed(held))
				assert held.scalar is not None
				return leaf(f"({self._load(held.scalar, held, None)})",
				            traverse.is_signed(held))
			if held.since is not None and held.scalar is not None:
				return leaf(self._versioned_read(struct, held),
				            traverse.is_signed(held))
			# A byte-run enum a variant switches on: its whole run, as the
			# word each case was folded to (26.1468). Its scalar is `u8`,
			# and the branch below read the first byte alone.
			if traverse.run_word(self.resolved.layout.env.byte_enums,
			                     held) is not None:
				return leaf(f"this->{bare_name(name)}_word()")
			if held.type_name in self.enums and held.scalar is not None:
				# The backing bytes, because the getter hands back an `enum
				# class` and nothing compares that to a number. At a dynamic
				# offset there is no constant to read them at -- a
				# discriminant behind a delimited member is exactly that --
				# and asking the placement for one asserted out of the
				# compiler.
				#
				# At a dynamic offset, through the GETTER cast to its backing
				# type rather than a load of its bytes. The load was not
				# bounds-checked, and `situ_advance_u32` clamps an offset to
				# the frame's limit -- so a discriminant the frame does not
				# reach was read at `base[limit]`, one byte past the view, and
				# an arm accessor answered `ok` off whatever byte that was.
				# The getter checks and answers zero, which is what C, Rust
				# and Python read there. Found by the composed sweep, in every
				# arm behind a nested-struct count (26.747).
				if held.offset_bits is None:
					if self._offset_expression(struct, held) is None:
						raise UnknownName(name)
					return leaf(f"static_cast<{self._ctype(held.scalar)}>("
					            f"this->{bare_name(name)}())",
					            traverse.is_signed(held))
				return leaf(f"({self._load(held.scalar, held, None)})",
				            traverse.is_signed(held))
			# A varint's own getter reports a truncated encoding; `_value` is
			# the read that cannot fail, which is what the count form uses --
			# and a text number's getter reports one too, which only the
			# nested branch above knew about.
			if held.varint is not None or held.radix is not None:
				return leaf(f"this->{bare_name(name)}_value()",
				            traverse.is_signed(held))
			# `this->` because this is a member of the class being emitted
			# and `framed()` declares locals named `at`, `n` and `have`: a
			# schema member of any of those names is captured by the local
			# and the header stops compiling. The `_value()` leaves above
			# need no qualifier, no emitter local ending in `_value`
			# existing to capture one (26.499, 26.501).
			return leaf(f"this->{bare_name(name)}()",
			            traverse.is_signed(held))

		return filled(wide_shifts(expand_calls(
			over_fields([*by_name, *consts, *lets, *(extra or {}), *signs], source,
			            sheltered(read, ("::situ::rt::leaf_u(",
			                             "::situ::rt::leaf_i("), signs)),
			cpp_spelling), "std::int64_t{{{}}}",
			"static_cast<std::int64_t>({})"), signs)

	def _nested_text_values(self, struct: ResolvedStruct) -> list[str]:
		"""The non-failing read of a *nested* text number.

		A member of a nested struct can drive a length -- `u8
		name[header.namesize]` in a cpio entry -- and an expression over it
		names a helper on *this* class. Nothing emitted it.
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
				last  = placement.path.rsplit(".", 1)[1]
				asked = ""
				steps = []
				# Each is of no fixed size, holding one that is not, so its
				# accessor fills a view and says whether it could.
				for depth, step in enumerate(within):
					steps += [
						f"\t\t::{self.namespace}::{type_word(step.type_name or '')}"
						f" held{depth};",
						f"\t\tif ({asked}{bare_name(step.path.rsplit('.', 1)[1])}"
						f"(held{depth}) != ::situ::rt::err::ok) {{",
						"\t\t\treturn 0;",
						"\t\t}"]
					asked = f"held{depth}."
				name = bare_name(local_name(struct, placement))
				lines.extend([
					"",
					f"\t/* {placement.path}, as its own view reads it, where an",
					"\t * error cannot be returned: a field there counts the",
					"\t * digits. */",
					f"\t[[nodiscard]] {self._field_ctype(placement)}"
					f" {name}_value() const noexcept",
					"\t{",
					*steps,
					f"\t\treturn {asked}{bare_name(last)}_value();",
					"\t}",
				])
				continue
			# Nested *or* the struct's own. Restricting this to nested
			# members assumed the fixed-width form beside it emitted its own
			# `_value`, and it does not: `decimal u32 n[4]; u16 d[n]` named a
			# helper nothing defined. Every text driver in `example/` is
			# either delimited or nested, which are the two forms that had it.
			if scalar is None or placement.array_count is None:
				continue

			# AND AT A DYNAMIC OFFSET TOO (26.572). This read
			# `offset_bits is not None` above and the body below could only
			# express a constant, so the fix that added this covered the
			# static case and left the other -- for the same reason it was
			# needed at all, that no schema here had the shape. `check()`
			# names `<field>_value()` whichever offset the field has, so
			# `vlen lead; decimal u32 n[4] [max = 4]` put a call to a method
			# nobody defines in the header, and g++ refused it.
			at = self._offset_expression(struct, placement)
			if at is None:
				continue

			name  = bare_name(local_name(struct, placement))
			ctype = self._field_ctype(placement)
			limit = (1 << scalar.bits) - 1
			value_fits = self._fits(struct, placement,
			                        placement.array_count)
			# Behind a gate it is the open's check that reads it, and what
			# the region's own lengths are worked out from (26.1524).
			gated = traverse.behind_the_gate(placement)
			if gated:
				lines.append("private:")
			first = len(lines)
			lines.extend([
				"",
				f"\t/* {placement.path}, where an error cannot be returned:",
				"\t * the offset arithmetic after it is not fallible, and",
				"\t * `validate` refuses a frame whose digits are not"
				" digits. */",
				f"\t[[nodiscard]] {ctype} {name}_value() const noexcept",
				"\t{",
				"\t\tstd::uint64_t value = 0;",
				"",
				# The bounds check this comment's C sibling promises and
				# did not keep (26.714). Zero where the digits are not
				# there, which is what a failed parse already gives.
				*([f"\t\tif (!{value_fits}) {{",
				   f"\t\t\treturn static_cast<{ctype}>(0);",
				   "\t\t}",
				   ""] if value_fits is not None else []),
				f"\t\t(void){_uint_parser(placement)}(situ_base(raw_) + ({at}),"
				# `u`, as every other parse site writes it: a `u64` text
				# number's limit is 2^64 - 1, which without a suffix is a
				# constant too large for any signed type and an error
				# under -pedantic-errors. ustar's `size` is the first
				# `u64` text number to frame a member (26.948).
				f" {placement.array_count}u, {placement.radix}u, {limit}u,"
				" &value);",
				f"\t\treturn static_cast<{ctype}>(value);",
				"\t}",
			])
			lines.extend(self._measured_from(struct, placement, lines[first:]))
			if gated:
				lines.append("public:")
		return lines

	def _versioned_read(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""A `[since]` scalar as a length or a choice reads it: its value,
		and zero where the frame stops before it (26.1792).

		Its getter has an error to hand back and an expression nowhere to
		put one. What reads it is `[since]` its version or a later one
		(append-only), and asks the version first."""
		scalar = placement.scalar
		assert scalar is not None
		start  = (str(placement.offset_bytes)
		          if placement.offset_bits is not None
		          else self._offset_expression(struct, placement))
		if start is None:
			raise UnknownName(placement.name)
		width  = max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
		return (f"(situ_in_bounds(::situ::rt::view::raw(), {start}, {width}u)"
		        f" ? {self._load(scalar, placement, start)}"
		        f" : {self._ctype(scalar)}{{}})")

	def _fits(self, struct: ResolvedStruct, placement: Placement,
			bytes_: int) -> str | None:
		"""Whether a fixed-size member at a *dynamic* offset is in the view.

		None where the question does not arise: a statically placed member is
		inside the frame by the bounds check that acquired the view (20.2). A
		member placed after a variable-length region is not, and
		`example/packet` put its tag 65 kilobytes past a 62-byte one.
		"""
		# A parameter is in no frame: its value is the caller's (26.1616).
		if placement.parameter:
			return None
		if traverse.out_of_the_parents_reach(
				struct, self.resolved.structs, placement) \
				and plain_steps(struct, placement, handed=True):
			# Asked of the struct that places it (26.1393).
			first, *steps = local_name(struct, placement).split(".")
			outer = self.resolved.find(f"{struct.name}.{first}")
			assert outer is not None
			start = self._offset_expression(struct, outer.placement)
			if start is None:
				return None
			least = traverse.least_bytes(self.resolved.structs,
			                             outer.placement)
			owner = self.resolved.structs[outer.placement.type_name or ""]
			room  = f"situ_remaining_u32(raw_.limit, ({start}))"
			below = (" situ_view_t one; if ("
			         + (f"{room} < {least}u || " if least else "")
			         + f"situ_view_sub(::situ::rt::view::raw(), ({start}),"
			         f" {room}, &one) != SITU_OK) {{ return false; }}")
			found = (f"::{self.namespace}::{class_name(owner)}(one"
			         f"{self._child_args(struct, outer.placement)}).")
			for depth, step in enumerate(steps[:-1]):
				nested = self.resolved.find(f"{owner.name}.{step}")
				assert nested is not None
				owner  = self.resolved.structs[nested.placement.type_name or ""]
				below += (f" ::{self.namespace}::{class_name(owner)} in{depth};"
				          f" if (!{found}{bare_name(step)}_rest(in{depth}))"
				          " { return false; }")
				found  = f"in{depth}."
			return (f"[&]() noexcept -> bool {{{below}"
			        f" return {found}{bare_name(steps[-1])}_in_frame(); }}()")
		if placement.offset_bits is not None:
			return None
		start = self._offset_expression(struct, placement)
		if start is None:
			return None
		return f"situ_in_bounds(::situ::rt::view::raw(), {start}, {bytes_}u)"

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
		room  = f"situ_remaining_u32(raw_.limit, {base})"
		count = (str(placement.array_count)
		         if placement.array_count is not None
		         else f"{bare_name(local)}_count()")
		test  = (f"{room} != 0 && {room} < {least}"
		         if placement.sized_by == "remaining"
		         else f"{room} / {least} < {count}")
		return [
			f"\t\t/* {placement.path}: no `{element.name}` can be measured,"
			" and each is",
			f"\t\t * {least} bytes at least (26.1382). */",
			f"\t\tif ({test}) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
		]

	def _run_fits_call(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`check`'s call to a counted run's `_fits`, or nothing.

		Keyed on the same shape the definition is, so the two cannot drift.
		A LITERAL count declares no length of its own and reaches none of
		the branches below, so the predicate was emitted for `pieces.two`
		and never called -- found by the walker disagreeing (26.676).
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
		member = bare_name(local_name(struct, placement))
		return [
			f"\t\t/* {placement.path}: every element the count declares is",
			"\t\t * in the frame. No span check can see this -- a span is"
			" how",
			"\t\t * far the run REACHED (26.676). */",
			f"\t\tif (!{member}_fits()) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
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
		width = bare_name(local_name(struct, placement)) + "_len()"
		return [
			f"\t\t/* {placement.path}: a varint whose bytes run out before",
			"\t\t * it ends is not one (26.778). */",
			f"\t\tif ({width} == 0u) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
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
			f"\t\t/* {placement.path}: the arm the discriminant selects",
			"\t\t * has to fit the frame (26.777). */",
			f"\t\tif (situ_remaining_u32(raw_.limit, {base}) < ({length})) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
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
				reads = self._over_fields(struct, member.version_field)
				newer = f"{reads} >= {member.since}u"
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
				f"\t\t/* {member.path}: the run as the arm's frame ends it,",
				"\t\t * before its elements (26.1683). */",
				f"\t\tif ({when}) {{",
				"\t\t\tconst std::uint32_t arm_end = situ_advance_u32("
				f"{base}, {length}, raw_.limit);",
				"",
				*[re.sub(r"\braw_\.limit\b", "arm_end", line)
				  for line in walk],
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
		         else f"situ_remaining_u32(raw_.limit, {base})")
		lines: list[str] = []
		for arm, member, most in found:
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\t/* {member.path}: its declared cap, {member.remaining_cap}"
				" elements (26.1803). */",
				f"\t\tif (({when}) && ({room}) > {most}u) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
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
				f"\t\t/* {placement.path}: the arm is whole {stride}-byte elements */",
				f"\t\tif (({when}) && ({length}) % {stride}u != 0u) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			])
		for arm, member, fixed in windows:
			when = self._arm_present(struct, placement, arm)
			needs = (str(fixed) if fixed is not None
			         else self._raw_length_expression(struct, member))
			if needs is None:
				continue
			lines.extend([
				f"\t\t/* {member.path}: the arm is inside the size the variant"
				" states */",
				f"\t\tif (({when}) && ({length}) < ({needs})) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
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
					f"\t\t/* {member.path}: every record the count declares",
					"\t\t * is in the frame. No accessor walks a run in an",
					"\t\t * arm, so this does (26.689). */",
					f"\t\tif ({when}) {{",
					*walk,
					"\t\t}",
				])
				continue
			walk = self._arm_ended_walk(struct, member, base, tail)
			if walk is not None:
				lines.extend([
					f"\t\t/* {member.path}: what follows the variant is in",
					"\t\t * the frame, after the run as far as it reaches",
					"\t\t * (26.785). */",
					f"\t\tif ({when}) {{",
					*walk,
					"\t\t}",
				])
				continue
			if member.is_fixed_size and member.size_bits == 0:
				continue		# nothing to fit
			if member.is_fixed_size:
				length = f"{member.size_bits // BITS_PER_BYTE}u"
			else:
				rendered = self._length_expression(struct, member)
				if rendered is None:
					continue
				length = rendered
			lines.extend([
				f"\t\t/* {member.path}: the arm the discriminant selects",
				"\t\t * has to fit the frame (26.777, 26.689). */",
				f"\t\tif (({when}) && situ_remaining_u32(raw_.limit, {base})"
				f" < ({length}){f' + {tail}u' if tail else ''}) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			])
		return lines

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
		inner = self._struct_class(element.name)
		head: list[str] = []
		scan: list[str] = []
		if member.repeat_while is not None:
			cap   = ("" if member.repeat_cap is None
			         else f" && n < {member.repeat_cap}u")
			loop  = f"\t\t\twhile (at < raw_.limit{cap}) {{"
			after = [
				f"\t\t\t\tif (!({self._element_cond(element, member)})) {{",
				*(["\t\t\t\t\tfound = true;"] if ended else []),
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
				"\t\t\t}",
			]
		else:
			head  = [self._record_decl(member, "\t\t\t")]
			loop  = f"\t\t\twhile ({self._record_guard(member)}) {{"
			scan  = [
				f"\t\t\t\tif ({self._record_match(member, lead = traverse.element_lead(self.resolved.structs, member))}) {{",
				*(["\t\t\t\t\tfound = true;"] if ended else []),
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
			]
			after = [
				"\t\t\t}",
				*self._record_took(member, "\t\t\t"),
			]
		return traverse.capped_walk([
			*head,
			f"\t\t\tstd::uint32_t at = {base};",
			"\t\t\tstd::uint32_t n  = 0;",
			*(["\t\t\tbool found = false;"] if ended else []),
			"",
			loop,
			*scan,
			"\t\t\t\tsitu_view_t raw;",
			"\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at,"
			" situ_remaining_u32(raw_.limit, at), &raw) != SITU_OK) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tconst ::{self.namespace}::{inner} element(raw{self._child_args(struct, member, index='n')});",
			"\t\t\t\tconst std::uint32_t size = element.extent();",
			"\t\t\t\tif (size == 0u"
			" || size > situ_remaining_u32(raw_.limit, at)) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			"\t\t\t\tat += size;",
			"\t\t\t\tn  += 1;",
			*after,
			"\t\t\t(void)n;",
			*(["\t\t\tif (!found"
			   + ("" if member.repeat_cap is None
			      else f" && n < {member.repeat_cap}u")
			   # `| end`: reaching the frame's end ended it too (26.927).
			   + (" && at < raw_.limit" if member.repeat_or_end else "")
			   + ") {",
			   "\t\t\t\treturn ::situ::rt::err::constraint;",
			   "\t\t\t}"] if ended else [] if spans else [
				f"\t\t\tif (situ_remaining_u32(raw_.limit, at) < {tail}u) {{",
				"\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t}",
			]),
		], member, "std::uint32_t at = ",
			"const std::uint32_t run_end = at + situ_min_u32(CAPu,"
			" situ_remaining_u32(raw_.limit, at));",
			"raw_.limit", "run_end")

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
		inner = self._struct_class(element.name)
		each  = traverse.hands_its_index(member)
		more, none = self._steps(member)
		return [
			*([f"\t\t\tstd::uint32_t at = {base};",
			   *([] if cap is None and not each
			     else ["\t\t\tstd::uint32_t n  = 0;"]),
			   "",
			   "\t\t\twhile (at < raw_.limit) {"] if to_end else
			  [f"\t\t\tconst std::uint32_t total = {count};",
			   f"\t\t\tstd::uint32_t at = {base};",
			   "\t\t\tstd::uint32_t n  = 0;",
			   "",
			   "\t\t\twhile (n < total) {"]),
			"\t\t\t\tsitu_view_t raw;",
			"",
			# The declared cap: bytes left behind N elements (26.1802).
			*([] if cap is None else [
				f"\t\t\t\tif (n == {cap}u) {{",
				"\t\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t\t}",
			]),
			("\t\t\t\tif (at >= raw_.limit" if more == "at < raw_.limit"
			 else f"\t\t\t\tif (!({more})") + " || situ_view_sub("
			"::situ::rt::view::raw(), at,",
			"\t\t\t\t\t\tsitu_remaining_u32(raw_.limit, at), &raw)"
			" != SITU_OK) {",
			"\t\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t\t}",
			f"\t\t\t\tconst {inner} element(raw{self._child_args(struct, member, index='n')});",
			f"\t\t\t\tconst std::uint32_t size = element.{step};",
			"",
			("\t\t\t\tif (size == 0) {" if none == "size == 0u"
			 else f"\t\t\t\tif ({none}) {{"),
			("\t\t\t\t\treturn ::situ::rt::err::bounds;"
			 if cap is not None or none != "size == 0u"
			 or never_empty(self.resolved.structs, member)
			 else "\t\t\t\t\tbreak;"),
			"\t\t\t\t}",
			"\t\t\t\tif (size > situ_remaining_u32(raw_.limit, at)) {",
			"\t\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t\t}",
			"\t\t\t\tat += size;",
			*([] if to_end and cap is None and not each
			  else ["\t\t\t\tn  += 1;"]),
			"\t\t\t}",
			*([] if not tail else [
				f"\t\t\tif (situ_remaining_u32(raw_.limit, at) < {tail}u) {{",
				"\t\t\t\treturn ::situ::rt::err::bounds;",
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
			f"\t\t/* {path}: the extent its codec gives the interior has to",
			"\t\t * fit the frame (26.776). */",
			f"\t\tif (situ_remaining_u32(raw_.limit, {base}) < ({length})) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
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
				name = bare_name(local_name(struct, member))
				held = (f"::{self.namespace}::"
				        f"{self._struct_class(member.type_name or '')}")
				lines += [
					f"\t\t/* {member.path}: a nested struct whose own extent",
					"\t\t * the frame has to hold (26.1071). */",
					"\t\t{",
					f"\t\t\t{held} _held;",
					f"\t\t\tif (const ::situ::rt::err e = this->{name}(_held);"
					" e != ::situ::rt::err::ok) {",
					"\t\t\t\treturn e;",
					"\t\t\t}",
					"\t\t}",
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
		name  = bare_name(local_name(struct, placement))
		ctype = "std::int64_t" if placement.varint_signed else "std::uint64_t"
		run   = is_varint_run(placement)
		read  = (f"{name}_at({name}_count() - 1u, spelled)" if run
		         else f"{name}(spelled)")
		return [
			f"\t\t/* {placement.path}: `{placement.varint}` is `minimal`, so a"
			" longer",
			"\t\t * spelling of the value is refused (26.1572). */",
			"\t\t{",
			f"\t\t\t{ctype} spelled = 0;",
			(f"\t\t\tif ({name}_count() != 0u && {read}" if run
			 else f"\t\t\tif ({read}") + " == ::situ::rt::err::constraint) {",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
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
				f"\t\t/* {placement.path}: its declared cap (26.1822). */",
				f"\t\tif ({room} > {cap}u) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			])
		stride = remaining_stride(self.resolved.structs, placement)
		if stride is not None:
			lines.extend([
				f"\t\t/* {placement.path}: whole {stride}-byte elements (26.1822). */",
				f"\t\tif ({room} % {stride}u != 0u) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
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
					f"\t\t/* {placement.path}: its declared cap (26.681). */",
					f"\t\tif (situ_remaining_u32(raw_.limit, {at})"
					f" > {run_cap}u) {{",
					"\t\t\treturn ::situ::rt::err::bounds;",
					"\t\t}",
				]
		# And what the frame leaves is whole elements, which the count's
		# division cannot see: `u16 v[remaining]` over three bytes was one
		# element and a byte nobody read (26.736).
		stride = remaining_stride(self.resolved.structs, placement)
		at     = self._offset_expression(struct, placement)
		if stride is not None and at is not None:
			run_fits = run_fits + [
				f"\t\t/* {placement.path}: whole {stride}-byte elements"
				" (26.736). */",
				f"\t\tif (situ_remaining_u32(raw_.limit, {at}) % {stride}u"
				" != 0u) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			]
		# And a `[remaining]` run of varints is whole varints to the frame's
		# end: its count stops where the frame does, so the 26.735 test
		# below cannot fail, and what can be wrong is the last element, cut
		# short (26.742).
		if walks_to_the_frame_end(placement) and at is not None:
			span = f"{bare_name(local_name(struct, placement))}_span()"
			run_fits = run_fits + [
				f"\t\t/* {placement.path}: whole varints, the last not cut"
				" short (26.742). */",
				f"\t\tif (situ_remaining_u32(raw_.limit, {at}) != {span}) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			]
			most = traverse.cap_count(self.resolved.structs, placement)
			if most is not None:
				count = f"{bare_name(local_name(struct, placement))}_count()"
				run_fits = run_fits + [
					f"\t\t/* {placement.path}: and no more than its declared"
					" cap (26.1802). */",
					f"\t\tif ({count} > {most}u) {{",
					"\t\t\treturn ::situ::rt::err::bounds;",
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
		# variable-length region has an offset the message chose, so whether
		# the frame contains it is not something the acquiring check settled.
		run_fits = run_fits + self._region_fits(struct, placement)
		run_fits = run_fits + self._variant_fits(struct, placement)
		run_fits = run_fits + self._arm_run_elements(struct, placement)
		run_fits = run_fits + self._arm_tails(struct, placement)
		run_fits = run_fits + self._varint_whole(struct, placement)

		# A run of varints the schema counts, whose last the struct's
		# minimum does not cover (26.1679).
		if varints_the_schema_counts(placement) and at is not None:
			least = f"{bare_name(local_name(struct, placement))}_span_min()"
			run_fits = run_fits + [
				f"\t\t/* {placement.path}: every varint the schema counts is",
				"\t\t * in the frame, the last not cut short (26.1679). */",
				f"\t\tif (situ_remaining_u32(raw_.limit, {at}) < {least}) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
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
				f"\t\t/* {placement.path}: its offset is a sum of lengths the",
				"\t\t * message chose, so the frame is not known to contain"
				" it. */",
				f"\t\tif (!{fits}) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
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
		room = declared if pinned is None else f"{pinned}u"
		lines = [
			f"\t\t/* {placement.path}: the length the message declares has to",
			"\t\t * fit the frame it is in. */",
			f"\t\tif (situ_remaining_u32(raw_.limit, {start}) < ({room})) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
		]

		# And every varint the count declares, which the test above cannot
		# see for the same reason: `_span` is how far the walk reached, and
		# the walk stops at the frame. `_span_min` is more than the frame
		# holds exactly where the walk stopped early (26.735).
		if is_varint_run(placement) and not walks_to_the_frame_end(placement):
			least = f"{bare_name(local_name(struct, placement))}_span_min()"
			lines += [
				f"\t\t/* {placement.path}: and every varint the count declares",
				"\t\t * is in the frame (26.735). */",
				f"\t\tif (situ_remaining_u32(raw_.limit, {start}) < {least}) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			]

		# And whether every element the count declares is inside the frame,
		# which the test above cannot see: it holds the frame against how
		# far the walk REACHED, and a walk that gave up early reaches less
		# (26.676).
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is not None
				and is_counted_run(self.resolved.structs, placement)
				and steps_over(self.resolved.structs, placement, element)):
			member = bare_name(local_name(struct, placement))
			lines += [
				f"\t\t/* {placement.path}: and every element the count",
				"\t\t * declares is in the frame, which the comparison above",
				"\t\t * cannot see -- it holds the frame against how far the",
				"\t\t * walk REACHED (26.676). */",
				f"\t\tif (!{member}_fits()) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			]
		return run_fits + lines + self._within_pin(placement, declared, pinned)

	def _within_pin(self, placement: Placement, declared: str,
			pinned: int | None) -> list[str]:
		"""A length the message declares is within its `[size = N]` (0039)."""
		if pinned is None:
			return []
		return [
			f"\t\t/* and within the {pinned} bytes `[size]` pins it to,"
			" which the",
			"\t\t * frame check does not cover (0039). */",
			f"\t\tif (({declared}) > {pinned}u) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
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
			traverse.case_label)
		if found is None:
			return []
		test, said = found
		return [
			f"\t\t/* {placement.path}: {said} */",
			f"\t\tif ({test}) {{",
			"\t\t\treturn ::situ::rt::err::version;",
			"\t\t}",
		]

	def _stated_size(self, struct: ResolvedStruct, source: str) -> str:
		"""A variant's own size, each field widened before the arithmetic as
		a run's is. It was computed in the fields' types: `body[n * 65536]`
		of a `u32` wrapped to nothing and C++ took the message every other
		reader refuses (26.1536)."""
		wide = self._over_fields(struct, source, bounded=True)
		if traverse.stays_whole(struct, source):
			# Said whole where it can be, for `framed` (26.651).
			wide = wide.replace("::situ::rt::leaf_u(", "::situ::rt::saturate_i64(")
		return f"::situ::rt::nonneg({wide})"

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
			return None if traverse.a_variant_chosen_inside(
				struct, placement) else self._stated_size(
				struct, placement.size_expr)

		if not placement.arm_cases or placement.discriminant is None:
			return None

		held    = self._disc(struct, placement)
		refused = held if traverse.takes_what_remains(placement) else "0u"
		chain   = refused
		for arm, member in reversed(arm_members(struct, placement)):
			if member is None and arm.opaque:
				member = traverse.rest_as_a_run(placement)
			if member is None:
				# `error`: the zero above, or under a `default` that holds
				# something that value's own (26.1911).
				if arm.value is not None and chain != refused:
					chain = (f"({_is(held, arm.value)}"
					         f" ? {refused} : {chain})")
				continue
			since   = member.since
			carried = member.name.startswith(HELD)
			member  = traverse.as_a_member(struct, member)
			if member.located is not None:
				length = "0u"	# placed from the message, not in the frame
			elif member.is_fixed_size:
				length = f"{member.size_bits // BITS_PER_BYTE}u"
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
				# which is what `_span` answers (26.423). `_length_expression`
				# has no delimiter case, so this returned None and every
				# member after such a variant reported that its offset could
				# not be resolved -- in this backend only, C having named the
				# span accessor here all along. Measured on `edges`: one
				# declined member, and the differential driver named it and
				# did not compile.
				# At an offset the schema states no form is handed one
				# (26.2110).
				length = (f"{bare_name(local_name(struct, member))}_span()"
				          if running is None
				          or placement.offset_bits is not None else
				          f"{bare_name(local_name(struct, member))}"
				          f"_span_from({running})")
			else:
				# The depth travels into the arm too, or a tagged tree
				# restarts the counter at every level of itself.
				# Unbounded where `required` asks (26.651, 26.1685).
				rendered = self._length_expression(struct, member, running,
				                                   depth=depth,
				                                   leaf_bounded=leaf_bounded)
				if rendered is None:
					return None
				length = f"({rendered})"

			# An arm the message's version predates is ABSENT, and frames
			# as no bytes: the holder's answer to the versioned arm
			# (26.947). The accessor already treats it so (26.424).
			if since is not None and member.version_field:
				version = self._over_fields(struct, member.version_field)
				length = f"({version} >= {since}u ? {length} : 0u)"
			if arm.value is not None and length == chain:
				continue		# the two branches would agree; C's says why
			chain = (length if arm.value is None
			         else f"({_is(held, arm.value)} ? {length} : {chain})")
		return chain

	def _arm_span(self, struct: ResolvedStruct, variant: Placement,
			member: Placement, running: str | None = None) -> str | None:
		"""How far an arm's run of records reaches, from where the variant
		starts: `running`, where the caller has it."""
		start = running if running is not None \
			else self._offset_expression(struct, variant)
		if start is None:
			return None
		if member.sized_by == "remaining":
			return f"situ_remaining_u32(raw_.limit, {start})"
		return f"{bare_name(local_name(struct, member))}_span_from({start})"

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
			name = bare_name(local_name(struct, member))
			lines = [
				f"\t/* How far `{member.path}` reaches from `start`, its",
				"\t * records walked. */",
				f"\t[[nodiscard]] std::uint32_t {name}_span_from"
				"(std::uint32_t start) const noexcept",
				"\t{",
				*[line.replace("return ::situ::rt::err::bounds;", "break;")[1:]
				  for line in walk],
				"\t\treturn at - start;",
				"\t}",
			]
			called = f"{name}_span_from"
			lines  = self._peek_guarded(struct, lines)
			found.append((called, ["", *lines]))
			copy = self._marked_copy(struct, lines)
			if copy:
				found.append((f"{called}_marked", ["", *copy]))
		return {"": found}

	def _region_length(self, struct: ResolvedStruct,
			region: Placement) -> str | None:
		"""How many bytes a coded or sealed region occupies, at runtime.

		Its interior extent put through the codec's expansion -- the same rule
		the solver applies and the only one available, the region's bytes
		being the transform's output.

		Only C had this, so the other three could place nothing after such a
		region: `example/packet`'s tag sits after the sealed region and
		reported that its offset could not be resolved.
		"""
		rule = region_extent(struct, region,
		                     self.codecs.get(region.type_name), self.resolved.structs)
		if rule is None:
			return None

		terms = [str(rule.constant)]
		wides = [f"static_cast<std::int64_t>({rule.constant})"]
		for member in rule.variable:
			length = self._length_expression(struct, member)
			if length is None:
				return None
			terms.append(f"({length})")
			wides.append(f"static_cast<std::int64_t>({length})")
		# The `[since]` tail the message's version carries (26.774).
		if rule.version is not None:
			for since, added in rule.steps:
				term = (f"(static_cast<std::uint64_t>("
				        f"{self._version_of(struct, rule.version)}) >= {since}u"
				        f" ? {added}u : 0u)")
				terms.append(term)
				wides.append(f"static_cast<std::int64_t>{term}")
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
			return inner if not rule.variable else f"::situ::rt::nonneg({wide})"
		# The arithmetic kinds in 64 bits, clamped once -- 14.2b. Each
		# length above is already clamped, which makes it as large as
		# `UINT32_MAX`, and the clamp saturates there rather than at
		# `LEAF_MAX`: so a `ratio` codec doubling a clamped length
		# computed `2147483648 * 2` in 32-bit arithmetic, which is
		# exactly 2^32 and therefore exactly ZERO, and a `coded` body
		# read as empty. A clamp bounds only the arithmetic it encloses
		# (26.646).
		if rule.kind == "add":
			return f"::situ::rt::nonneg({wide} + {rule.add})"
		if rule.kind == "ratio":
			# `wide` is a SUM, so it is parenthesised: `2 + n * 2`
			# doubled only the variable part of `u8 c[n]; u16 x;` and
			# the region was two bytes short of what C and Python say
			# (26.773).
			return (f"::situ::rt::nonneg((({wide}) * {rule.out})"
			        f" / {rule.into})")
		# Whole groups only, so a partial one still costs a full group.
		return (f"::situ::rt::nonneg((({wide} + {rule.group_in - 1})"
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
		return f"situ_min_u32({found}, {pin}u)"

	def _raw_length_expression(self, struct: ResolvedStruct,
			placement: Placement, running: str | None = None,
			depth: str | None = None,
			leaf_bounded: bool = True) -> str | None:
		"""How many bytes a member occupies -- its lead included.

		The span rather than the size, because this is what every offset
		chain and every extent sums.
		"""
		if placement.skip:
			local = bare_name(local_name(struct, placement))
			# The depth rides through a lead as it does in C: a stride that
			# starts its own count measures past `[depth]` where C stops.
			deep  = "_at" if descends(self.resolved.structs, struct,
			                          placement.type_name or "") else ""
			carry = (depth or "0") if deep else ""
			if running is not None:
				return (f"{local}_stride_from{deep}({running}"
				        f"{', ' + carry if deep else ''})")
			return f"{local}_stride{deep}({carry})"
		return self._content_length_expression(struct, placement, running,
		                                       depth, leaf_bounded)

	def _content_length_expression(self, struct: ResolvedStruct,
			placement: Placement, running: str | None = None,
			depth: str | None = None,
			leaf_bounded: bool = True) -> str | None:
		"""How many bytes a variable-length member occupies, at run time."""
		# The rest of a variant whose size this view cannot read (26.1840).
		if traverse.framed_inside(struct, placement):
			return None
		# A `tlv` region that names its `end` is walked to it (26.1261).
		if placement.kind == "tlv" and placement.tlv_grammar is not None \
				and placement.tlv_grammar.end is not None:
			return f"{bare_name(local_name(struct, placement))}_len()"
		# A pad at an offset the data decides, as C's says (26.928).
		if placement.pad_to is not None and placement.offset_bits is None:
			start = running if running is not None else \
				self._offset_expression(struct, placement)
			if start is None:
				return None
			return (f"(situ_align_up_u32({start}, {placement.pad_to}u,"
			        f" raw_.limit) - ({start}))")

		# An `indexed` region's count counts entries, and an entry is an
		# `offset_type` wide (`traverse.index_entry_bytes`). Asking the
		# *element* for a width finds a struct with no fixed one and gives up,
		# so the region had no length here and `validate` had no check.
		entry = index_entry_bytes(placement)
		if entry is not None:
			table = self._count_expression(struct, placement,
						       leaf_bounded=leaf_bounded)
			if table is None:
				return None
			return f"situ_need_mul_u32({table}, {entry}u)"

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
		# named `<arm>_span()`, which nothing defines, so `framed()` did not
		# compile for `vrec run[n + 1]` in an arm. C declines the same member
		# for the same reason; the gap is one gap in four backends rather
		# than four answers to one schema.
		if arm_of(struct, placement) is not None \
				and (placement.repeat_while is not None
				     or placement.delimiters
				     or is_counted_run(self.resolved.structs, placement)):
			return None

		# A size that is arithmetic over a field rather than a reference to
		# one. `sized_by` holds a path and holds nothing for this, so the
		# member fell through to the scalar case and this backend handed back
		# one byte and called it the field.
		if is_counted_run(self.resolved.structs, placement):
			# Of elements nobody can measure it has no span either, and the
			# member behind it called one (26.1382).
			if not steps_over(self.resolved.structs, placement,
			                  self.resolved.structs[placement.type_name or ""]):
				return None
			name = bare_name(local_name(struct, placement))
			# Inside a recursive extent's `_at` body the span carries the
			# depth on, or the counter restarts one level down and bounds
			# nothing (26.112).
			# `_at` only where the ELEMENT recurses; see the C backend.
			deep = depth is not None and descends(self.resolved.structs, struct, placement.type_name or "")
			if running is not None:
				return (f"{name}_span_from_at({running}, {depth})" if deep
				        else f"{name}_span_from({running})")
			return (f"{name}_span_at({depth})" if deep
			        else f"{name}_span()")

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
				                            bounded=True,
				                            extra=self._remaining_from(struct, placement))
			except UnknownName:
				return None
			# Said whole where `required` asks and 64 bits hold it, as
			# `_stated_size` says a variant's (26.651, 26.1685).
			if not leaf_bounded and traverse.stays_whole(
					struct, placement.size_expr):
				counted = counted.replace("::situ::rt::leaf_u(",
				                          "::situ::rt::saturate_i64(")
			return f"::situ::rt::nonneg({traverse.run_bytes(placement, counted)})"
		# A delimited member's extent is not a closed form: it is wherever the
		# delimiter turns out to be, and `_span()` is the member's own answer.
		# The same call serves a byte array and a run of records -- one name
		# for "how far this member reaches", whichever it is.
		if placement.delimiters or placement.repeat_while is not None:
			name = bare_name(local_name(struct, placement))
			# Every kind that reaches here has the `_from` form now: a byte
			# array's scan, a record run's walk and a `while` run's. The runs
			# were the exception, and it cost a rescan of everything before
			# the run on every accumulating pass over it.
			# Inside a recursive extent's `_at` body the span carries the
			# depth on, or the counter restarts one level down and bounds
			# nothing (26.112) -- but only where the ELEMENT recurses, since
			# that is what makes the `_at` form exist. A delimited byte run
			# has none, and asking for one named a function nothing defines.
			deep = depth is not None and descends(self.resolved.structs, struct, placement.type_name or "")
			if running is not None:
				return (f"{name}_span_from_at({running}, {depth})" if deep
				        else f"{name}_span_from({running})")
			return (f"{name}_span_at({depth})" if deep
			        else f"{name}_span()")

		# A nested struct with no single size. Without this the sum treated
		# it as zero bytes wide and placed whatever follows on top of it.
		inner = self.resolved.structs.get(placement.type_name or "")
		if (inner is not None and not inner.layout.is_fixed_size
				and placement.kind == "field"
				and placement.array_count is None
				and placement.sized_by is None):
			if not has_computable_extent(self.resolved.structs, inner):
				return None		# and so nothing after it can be placed
			name = bare_name(local_name(struct, placement))
			if depth is None or not descends(self.resolved.structs, struct, placement.type_name or ""):
				# The offset the caller has accumulated. Gated on
				# non-recursive, which is when `_extent_from` is emitted.
				if running is not None and not descends(self.resolved.structs, struct, placement.type_name or ""):
					return f"{name}_extent_from({running})"
				return f"{name}_extent()"
			if running is not None:
				return f"{name}_extent_from_at({running}, {depth})"
			return f"{name}_extent_at({depth})"

		if placement.kind in ("coded", "sealed"):
			return self._region_length(struct, placement)

		if placement.varint is not None:
			if not self._reads_varint(placement):
				return None
			# A RUN's length is its span. This returned the single
			# element's `_len`, so `required` reported the header plus the
			# first varint and every member after the run was placed on
			# top of it (26.683).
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
			return f"{bare_name(local_name(struct, placement))}_{which}()"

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
			                    f"situ_remaining_u32(raw_.limit, {start})")
			return f"({self._frame_less(struct, placement, room)})"
		if placement.sized_by is None:
			return None

		count = self._count_expression(struct, placement,
						       leaf_bounded=leaf_bounded)
		if count is None:
			return None

		if traverse.bit_run(placement):
			# In 64 bits, and saturated as a product is (26.1837).
			whole = traverse.run_bytes(
				placement, f"static_cast<std::int64_t>({count})")
			return f"::situ::rt::nonneg({whole})"
		element = self._element_bytes(placement)
		if element is None:
			return None
		if element == 1:
			return f"({count})"
		# Saturating for `required`, as C's twin says at length: a count
		# times a width wrapped in `std::uint32_t`, and `pickle_wstring`
		# answered 2578195176 where Rust and Python saturate at 4294967295
		# (26.743). And for the accessors, whose count held to
		# `SITU_LEAF_MAX` still wraps past two bytes an element (26.1677).
		return f"situ_need_mul_u32({count}, {element}u)"

	def _count_expression(self, struct: ResolvedStruct,
			placement: Placement,
			leaf_bounded: bool = True) -> str | None:
		"""The value of the field that sizes a member, read and bounded.

		`_count_read` finds it and says whether it came out of the
		message; this clamps it when it did. One clamp, at the exit
		(14.2b). The reading branches each ended in a
		`static_cast<std::uint32_t>`, which is a narrowing cast and not
		a bound -- the same shape that let C answer a truncated
		1364443822 where Python and Rust answered 637019603630 (26.646).
		"""
		counted, from_data = self._count_read(struct, placement,
		                                      leaf_bounded=leaf_bounded)
		if counted is None or not from_data:
			return counted
		return f"::situ::rt::nonneg({counted})"

	def _count_read(self, struct: ResolvedStruct,
			placement: Placement,
			leaf_bounded: bool = True) -> tuple[str | None, bool]:
		"""The count itself, and whether a message supplied it."""
		def leaf(text: str, signed: bool = False) -> str:
			"""The leaf bound, where the caller asked for one.

			`leaf_bounded` False is `required`'s, and it drops the bound
			without dropping the clamp: the result then saturates at the
			TYPE's maximum rather than the leaf's (26.651).
			"""
			# A sibling call rather than a bare cast: see
			# `situ_saturate_i64` in the C runtime for why (26.651).
			if not leaf_bounded:
				if signed:
					return f"static_cast<std::int64_t>({text})"
				return f"::situ::rt::saturate_i64({text})"
			return f"::situ::rt::leaf_{'i' if signed else 'u'}({text})"

		# A count the SCHEMA gives. `sized_by` and `size_expr` are the two
		# the message carries, and `T x[2]` carries neither -- so every
		# caller that walks a run asked for the count, got None, and fell
		# back to "the frame is the bound", walking past the two elements
		# the schema asked for (26.267). The fifth place this question has
		# been spelled one way short.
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
				# `bounded` holds each leaf to `LEAF_MAX` and widens the
				# arithmetic to `std::int64_t`; the caller clamps the
				# sum. No stride multiplication, unlike the length path:
				# this is elements, not bytes.
				return (self._over_fields(struct, placement.size_expr,
				                          bounded=leaf_bounded,
				                          extra=self._remaining_from(struct, placement)), True)
			except UnknownName:
				return (None, False)

		# `x[remaining]` over elements of ONE size: the bytes left are
		# known and so is the stride, so the count is a division rather
		# than the walk beside it. The lookup below finds no member
		# called `remaining`, answers None, and the caller declines the
		# accessor on a stated reason -- that one element cannot be
		# measured from its own bytes -- which is false for a fixed-size
		# one. Fixed in all four backends at once, the walking form
		# having been fixed for variable elements and this shape left
		# behind (26.638).
		if placement.sized_by == "remaining" and placement.type_name:
			inner = self.resolved.structs.get(placement.type_name)
			if (inner is not None and inner.layout.is_fixed_size
					and placement.array_count is None):
				at = c_name(local_name(struct, placement))
				# Guarded like the other three -- C tests the base,
				# Python clamps with `max`, Rust uses `saturating_sub`.
				# The offset accessor saturates at the view, so the
				# subtraction cannot wrap today; the guard is for the
				# day one of them stops saturating, and an unsigned wrap
				# here answers a very large count rather than zero.
				# Derived from the frame rather than from a leaf, and
				# guarded above. Nothing for the clamp to do.
				return (f"({at}_offset() < raw_.limit"
				        f" ? (situ_remaining_u32(raw_.limit, {at}_offset())) / "
				        f"{type_word(placement.type_name)}::size_bytes : 0u)", False)

		driver = traverse.driver_of(self.resolved, struct, placement)
		if driver is None:
			return (None, False)

		# A `[stream]` driver is the argument the caller gave `at`, held on
		# the view (0050). The second of the two places a member is read by
		# name, and the one every other backend missed first: `_over_fields`
		# above covers `body[n + 1]` and this covers the bare `body[n]`,
		# which looks the driver up and reads it where it sits -- and a
		# parameter sits at the offset of the member after it.
		# Caller-supplied rather than read, and bounded all the same: a
		# caller passing 2^40 would have this and Python disagree for
		# the reason a lying varint did.
		if driver.placement.parameter:
			member = self._argument_member(struct, driver.placement)
			return (leaf(member), True)

		# Of a sealed region, and placed by the message (26.1833).
		if only_the_gate_reads(driver.placement):
			return (None, False)

		# A field of a struct the message places: the expression reads it
		# where it is, and a constant offset here is not one (26.916).
		if is_behind_a_length(struct, driver.placement):
			return (leaf(self._over_fields(
				struct, local_name(struct, driver.placement)),
				traverse.is_signed(driver.placement)), True)

		# A varint driver has no scalar and no constant offset, so neither the
		# guard above nor the load below applies to it. It was refused by the
		# `scalar is None` check, which is why a length-prefixed field -- the
		# thing a varint is usually for -- could not be sized by one.
		if driver.placement.varint is not None:
			if not self._reads_varint(driver.placement):
				return (None, False)
			name = bare_name(local_name(struct, driver.placement))
			return (leaf(f"{name}_value()", traverse.is_signed(driver.placement)), True)

		if driver.placement.scalar is None:
			return (None, False)
		if driver.placement.since is not None:
			return (leaf(self._versioned_read(struct, driver.placement),
			             traverse.is_signed(driver.placement)), True)

		# A text driver's value is digits, not bits, and it has no fixed
		# offset either -- it is behind the scans of everything before it.
		# Both of the checks below would have refused it for the wrong reason.
		if driver.placement.radix is not None:
			name = bare_name(local_name(struct, driver.placement))
			return (leaf(f"{name}_value()", traverse.is_signed(driver.placement)), True)

		if driver.placement.offset_bits is None:
			# The driver is itself behind a variable-length member, so there
			# is no constant to read it at -- but its own accessor knows where
			# it is, and this backend has always emitted one. Reading at a
			# static offset was the only thing tried, so the member it sizes
			# was dropped from the class with a note, which is the whole of
			# what "cannot resolve yet" meant.
			#
			# Calling the accessor rather than inlining the load, which is
			# what the text-number branch above already does, and what C++
			# allows and C does not: a member function may call one declared
			# after it.
			#
			# `this->`, because `required` declares a local named `len` and
			# a size read sits in its initialiser: a member of that name
			# was captured by the declaration it was initialising (26.501).
			name = bare_name(local_name(struct, driver.placement))
			return (leaf(f"this->{name}()", traverse.is_signed(driver.placement)), True)

		# The address as a separate name rather than a nested f-string: an
		# expression split across lines inside `{...}` is PEP 701, which is
		# Python 3.12, and this project's floor is 3.11 (section 22).
		address = f"situ_base(raw_) + {driver.placement.offset_bytes}"
		load    = self._raw_load(driver.placement.scalar, driver.placement,
		                         address)
		if driver.placement.scalar.is_bcd:
			# The number its digits state and not its bytes (26.1396).
			load = self._load(driver.placement.scalar, driver.placement)
		# A signed scalar can drive a count, and `leaf_u` over a
		# negative one reads 1.8e19 rather than something too small.
		return (leaf(load, traverse.is_signed(driver.placement)), True)

	def _run_element(self, scalar: ScalarType, placement: Placement,
			start: str) -> str:
		"""Element `index` of a run beginning `start` bytes in.

		A bit run's is found by eights, which are `bits` whole bytes whatever
		the width, and only the last few are counted in bits (26.1837).
		"""
		if not traverse.bit_run(placement):
			return self._load(scalar, placement,
			                  f"{start} + index * {scalar.bits // BITS_PER_BYTE}")
		lead = (placement.offset_bits or 0) % BITS_PER_BYTE
		return self._load(scalar, placement,
		                  f"{start} + (index >> 3) * {scalar.bits}u",
		                  bits=(f"{lead}u + " if lead else "")
		                       + f"(index & 7u) * {scalar.bits}u")

	def _elements_here(self, struct: ResolvedStruct, placement: Placement,
			size: str) -> str:
		"""How many elements of a run `size` bytes hold: for a bit run no more
		than were counted, its last byte having room for others (26.1837)."""
		assert placement.scalar is not None
		width = placement.scalar.bits
		if not traverse.bit_run(placement):
			return f"{size} / {width // BITS_PER_BYTE}u"
		fit   = (f"static_cast<std::uint32_t>(static_cast<std::uint64_t>({size})"
		         f" * 8u / {width}u)")
		count = (None if placement.sized_by == "remaining" else
		         self._count_expression(struct, placement))
		return fit if count is None else f"situ_min_u32({count},\n\t\t\t{fit})"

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

	def _variable(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A member whose extent the data decides: a counted array, or the rest."""
		name   = bare_name(local_name(struct, placement))
		start  = self._offset_expression(struct, placement)
		length = self._length_expression(struct, placement)

		nested = self.resolved.structs.get(placement.type_name or "")

		# The length is the *member's* total extent, which a walk does not
		# need: it steps element by element. Asking for it first refused a
		# run of variable-size records before the branch that walks them ever
		# ran -- and `_element_bytes` has no answer for an element with no
		# single size, which is the whole shape (26.36).
		wanted = length is None and (nested is None
		                             or nested.layout.is_fixed_size)
		if start is None or wanted:
			return ["", f"\t/* {placement.path}: sized by"
			        f" `{sized_shown(placement)}`, which this backend"
			        " cannot resolve"
			        f" yet. */"]
		lines  = ["",
		          f"\t/* {placement.path}: offset and extent both from the data. */",
		          f"\t[[nodiscard]] std::uint32_t {name}_offset() const noexcept",
		          "\t{",
		          *(self._offset_body(struct, placement)
		            or [f"\t\treturn {start};"]),
		          "\t}"]

		if nested is None:
			# An element wider than a byte is the same array `x[4]` is, with
			# its count in the message rather than in the schema -- and the
			# constant-count emitter three functions down refuses to hand back
			# bytes for exactly the reason this did: they are not the values.
			if indexed_elements(placement):
				# Not None here: the refusal above only lets a missing length
				# through for a variable-size struct element, which this is not.
				assert length is not None
				lines.extend(self._variable_elements(struct, placement, length))
				return lines

			# Clamped to what the view holds. The length is a field, so it is
			# whatever the message says: `u8 opts[hdr.length]` with a `u16`
			# length claims up to 65535 bytes, and this handed out a raw
			# pointer and that number. `validate` reports the message as
			# malformed; this is what keeps a caller who skipped it safe.
			lines.extend([
				f"\t[[nodiscard]] ::situ::rt::bytes {name}() const noexcept",
				"\t{",
				f"\t\treturn ::situ::rt::bytes(situ_base(raw_) + {name}_offset(),",
				f"\t\t\tsitu_min_u32({length},",
				f"\t\t\t\tsitu_remaining_u32(raw_.limit, {name}_offset())));",
				"\t}",
			])
			return lines

		count = self._count_expression(struct, placement)
		inner = (f"::{self.namespace}::"
		         f"{self._struct_class(placement.type_name or '')}")

		# `[remaining]` says how many *bytes* are left, not how many elements
		# are in them, and an element with no single size has no stride to
		# divide the one by to get the other -- so there is no count here that
		# is not the walk itself. This pasted the Python `None` it came back
		# as straight into the header, where `return None;` is not an
		# identifier in any language.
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
				f"\t/* No {name}_count(): one `{placement.type_name}` cannot be",
				"\t * measured from its own bytes, so a run of them can neither",
				"\t * be counted nor walked. */",
			]

		# ...and where the count *is* the walk, the walks below stop at the
		# frame rather than calling it. A stopping rule that walks would make
		# every step of a walk a walk of its own.
		lines += self._tally_walk(struct, placement)
		total = f"{name}_count()"
		# A run that ends at a sum adds as it steps, in place of counting by
		# a walk of its own and then taking it again (26.1980).
		so_far, adding = "n", []
		if placement.tally_each is not None:
			held = tallies.parts(placement.size_expr or "")
			assert held is not None
			total, so_far = self._tally_goal(struct, held[1]), "sum"
			adding = ["\t\t\tsum += ::situ::rt::nonneg("
			          f"{self._element_cond(nested, placement, adds=True)});"]
		bound = "" if count is None else f"n < {name}_count() && "
		cap   = traverse.cap_count(self.resolved.structs, placement)
		each  = traverse.hands_its_index(placement)
		more, none = self._steps(placement)
		zero  = "size == 0" if none == "size == 0u" else none

		told = [
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			f"\t\treturn {count};",
			"\t}",
		]
		spanning = [
			f"\t[[nodiscard]] std::uint32_t {name}_span_from"
			+ ("(std::uint32_t start) const noexcept"
			   if not descends(self.resolved.structs, struct, placement.type_name or "")
			   else "_at(std::uint32_t start, std::uint32_t depth)"
			        " const noexcept"),
			"\t{",
			"\t\tstd::uint32_t at = start;",
			# The count once: asked in the loop's condition it was read for
			# every element, and bitcoin's outputs' count, behind the
			# inputs, walked them each time (26.1218). `n` only beside
			# it: unread, clang called it set but not used (26.1235).
			*([*(["\t\tstd::uint64_t sum = 0;"] if adding else []),
			   *(["\t\tstd::uint32_t n  = 0;"] if each or not adding else []),
			   f"\t\tconst std::uint32_t total = {total};"]
			  if bound else ["\t\tstd::uint32_t n  = 0;"] if each else []),
			"",
			f"\t\twhile ({f'{so_far} < total && ' if bound else ''}{more}) {{",
			"\t\t\tsitu_view_t raw;",
			"",
			"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, situ_remaining_u32(raw_.limit, at), &raw)",
			"\t\t\t\t\t!= SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"",
			f"\t\t\tconst {inner} element(raw{self._child_args(struct, placement, index='n')});",
			("\t\t\tconst std::uint32_t size = element.extent();"
			 if not descends(self.resolved.structs, struct, placement.type_name or "")
			 else "\t\t\tconst std::uint32_t size ="
			      " element.extent_at(depth + 1);"),
			"",
			f"\t\t\tif ({zero} || size > situ_remaining_u32(raw_.limit, at)) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			*(self._step_over(placement, "total")
			  if each or bound and not adding else ["\t\t\tat += size;"]),
			*adding,
			"\t\t}",
			"\t\treturn at - start;",
			"\t}",
		]
		lines.extend(
			[
				f"\t/* How many elements are here: `{placement.sized_by}` gives",
				"\t * the bytes that are left, and only the walk says how many",
				"\t * elements fit in them. */",
				f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
				"\t{",
				f"\t\tstd::uint32_t at = {name}_offset();",
				"\t\tstd::uint32_t n  = 0;",
				"",
				"\t\twhile (at < raw_.limit) {",
				"\t\t\tsitu_view_t raw;",
				"",
				"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, situ_remaining_u32(raw_.limit, at), &raw)",
				"\t\t\t\t\t!= SITU_OK) {",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"",
				f"\t\t\tconst {inner} element(raw{self._child_args(struct, placement, index='n')});",
				"\t\t\tconst std::uint32_t size = element.extent();",
				"",
				f"\t\t\tif ({zero} || size > situ_remaining_u32(raw_.limit, at)) {{",
				"\t\t\t\t/* A zero-extent element would walk here forever,",
				"\t\t\t\t * and one past the limit was never in this frame. */",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"\t\t\tat += size;",
				"\t\t\tn  += 1;",
				"\t\t}",
				"\t\treturn n;",
				"\t}",
			] if count is None else [*told, *self._marked_copy(struct, told)])

		# An element with no single size is walked rather than indexed: there
		# is no stride to multiply. Same walk a terminated run uses, with the
		# count as the stopping rule -- which is what an HCI advertising
		# report is, `num` reports each carrying its own data (26.36).
		if not nested.layout.is_fixed_size:
			# A counted run of elements that end in their frame is walked, as
			# the other three walk it: the first takes the rest, and a second
			# is refused. Declined, the members behind it still called the
			# span that nobody emitted, and the header did not compile
			# (26.1376).
			if not has_computable_extent(self.resolved.structs, nested):
				return lines + [
					"",
					f"\t/* No {name}_at(): one `{placement.type_name}` cannot"
					" be measured",
					"\t * from its own bytes, so a run of them cannot be"
					" walked. */",
				]
			return lines + [
				"",
				# WHAT IT COSTS, because the capability map does not say.
				# `access=Sequential` is honest about the class and reads
				# like a constant: reaching element `index` walks `index`
				# elements, so a loop over all of them is quadratic. Measured
				# in C on 1024 four-byte elements, 6.56 ms against 0.0056 ms
				# for a cursor -- 1177 times (0060).
				*(["\t/** Element `index`. An argument says how long each is,",
				   "\t * so the first one's size finds any of them. */"]
				  if traverse.one_size(self.resolved.structs, placement) else [
				f"\t/** Element `index` of a run whose elements have no single",
				"\t * size: walked, because there is no stride to index by.",
				"\t *",
				"\t * O(index). A loop calling this for every element is",
				"\t * O(n^2); walk the run with the cursor below instead",
				f"\t * ({name}_next, 0060).",
				"\t */"]),
				f"\t[[nodiscard]] ::situ::rt::err {name}_at(std::uint32_t index,",
				f"\t\t\t{inner} &out) const noexcept",
				*(counted_body := [
					"\t{",
					f"\t\tstd::uint32_t at = {name}_offset();",
					"\t\tstd::uint32_t n  = 0;",
					"",
					*([] if count is None else [
						f"\t\tif (index >= {name}_count()) {{",
						"\t\t\treturn ::situ::rt::err::bounds;",
						"\t\t}",
						"",
					]),
					f"\t\twhile ({more}) {{",
					"\t\t\tsitu_view_t raw;",
					"",
					"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, situ_remaining_u32(raw_.limit, at), &raw)",
					"\t\t\t\t\t!= SITU_OK) {",
					"\t\t\t\tbreak;",
					"\t\t\t}",
					"",
					f"\t\t\tconst {inner} element(raw{self._child_args(struct, placement, index='n')});",
					"\t\t\tconst std::uint32_t size = element.extent();",
					"",
					f"\t\t\tif ({zero} || size > situ_remaining_u32(raw_.limit, at)) {{",
					"\t\t\t\t/* A zero-extent element would walk here forever,",
					"\t\t\t\t * and one past the limit was never in this frame. */",
					"\t\t\t\tbreak;",
					"\t\t\t}",
					"\t\t\tif (n == index) {",
					"\t\t\t\tsitu_view_t narrowed;",
					"\t\t\t\tconst situ_err_t e =",
					"\t\t\t\t\tsitu_view_sub(::situ::rt::view::raw(), at, size, &narrowed);",
					"",
					"\t\t\t\tif (e == SITU_OK) {",
					f"\t\t\t\t\tout = {inner}(narrowed{self._child_args(struct, placement, index='n')});",
					"\t\t\t\t}",
					"\t\t\t\treturn static_cast<::situ::rt::err>(e);",
					"\t\t\t}",
					*self._step_over(placement, "index"),
					"\t\t}",
					"\t\treturn ::situ::rt::err::bounds;",
					"\t}",
				]),
				*self._cursor_of(name, inner, counted_body),
				"",
				"\t/* How far the whole run reaches: the walk above with no",
				"\t * index to stop at. It is what places every member after",
				"\t * the run, and nothing emitted it -- so those members were",
				"\t * declined as having an offset this could not resolve,",
				"\t * which was true only because this was missing. */",
				*spanning,
				*self._marked_copy(struct, spanning),
				# Whether every declared element is inside the frame, which
				# `check` asks and a span cannot answer -- a span is summed
				# into the enclosing extent, so an unsatisfiable value there
				# wraps when added (26.676). A zero extent is a `[depth]`
				# cap or a degenerate element rather than a short frame, so
				# the walk stopping there answers yes and leaves the message
				# to the nesting guard.
				#
				# And for a `[remaining]` run, with no count: it walks to
				# the end of the frame, and an element that runs past it is
				# the answer no (26.736).
				*([
					"",
					f"\t/* Whether every one of `{name}`'s declared elements"
					" is inside",
					"\t * the frame. `check` asks this; a span cannot answer"
					" it, being",
					"\t * summed into the enclosing extent (26.676). A zero"
					" extent is a",
					"\t * `[depth]` cap or a degenerate element rather than a"
					" short",
					"\t * frame, so stopping there answers yes and leaves it"
					" to the",
					"\t * nesting guard. */",
					f"\t[[nodiscard]] bool {name}_fits"
					+ ("(std::uint32_t depth) const noexcept"
					   if descends(self.resolved.structs, struct, placement.type_name or "")
					   else "() const noexcept"),
					"\t{",
					*([f"\t\tstd::uint32_t at = {name}_offset();",
					   *([] if cap is None and not each else [
						"\t\tstd::uint32_t n  = 0;"]),
					   "",
					   "\t\twhile (at < raw_.limit) {",
					   "\t\t\tsitu_view_t raw;",
					   "",
					   # At most `max N` elements (26.1802).
					   *([] if cap is None else [
						f"\t\t\tif (n == {cap}u) {{",
						"\t\t\t\treturn false;",
						"\t\t\t}"])] if count is None else
					  [f"\t\tconst std::uint32_t total = {name}_count();",
					   f"\t\tstd::uint32_t at = {name}_offset();",
					   "\t\tstd::uint32_t n  = 0;",
					   "",
					   "\t\twhile (n < total) {",
					   "\t\t\tsitu_view_t raw;",
					   "",
					   "\t\t\tif (at >= raw_.limit) {" if more == "at < raw_.limit"
					   else f"\t\t\tif (!({more})) {{",
					   "\t\t\t\treturn false;",
					   "\t\t\t}"]),
					"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at,",
					"\t\t\t\t\tsitu_remaining_u32(raw_.limit, at), &raw)"
					" != SITU_OK) {",
					"\t\t\t\treturn false;",
					"\t\t\t}",
					f"\t\t\tconst {inner} element(raw{self._child_args(struct, placement, index='n')});",
					("\t\t\tconst std::uint32_t size = element.extent();"
					 if not descends(self.resolved.structs, struct, placement.type_name or "") else
					 "\t\t\tconst std::uint32_t size ="
					 " element.extent_at(depth + 1);"),
					"",
					f"\t\t\tif ({zero}) {{",
					("\t\t\t\treturn false;"
					 if cap is not None or zero != "size == 0"
					 or never_empty(self.resolved.structs, placement)
					 else "\t\t\t\treturn true;"),
					"\t\t\t}",
					"\t\t\tif (size > situ_remaining_u32(raw_.limit, at)) {",
					"\t\t\t\treturn false;",
					"\t\t\t}",
					*(["\t\t\tat += size;"]
					  if count is None and cap is None and not each
					  else self._step_over(placement, "total")),
					"\t\t}",
					"\t\treturn true;",
					"\t}",
					*([] if not descends(self.resolved.structs, struct, placement.type_name or "") else [
						"",
						f"\t[[nodiscard]] bool {name}_fits() const noexcept",
						"\t{",
						f"\t\treturn {name}_fits(0u);",
						"\t}",
					]),
				]),
				*( ["",
				    f"\t[[nodiscard]] std::uint32_t {name}_span()"
				    " const noexcept",
				    "\t{",
				    f"\t\treturn {name}_span_from({name}_offset());",
				    "\t}"]
				   if not descends(self.resolved.structs, struct, placement.type_name or "")
				   else
				   # The element names itself, so the walk descends and the
				   # depth travels with it. The plain forms start it at zero
				   # for a caller with no business knowing it exists.
				   ["",
				    f"\t[[nodiscard]] std::uint32_t {name}_span_from"
				    "(std::uint32_t start) const noexcept",
				    "\t{",
				    f"\t\treturn {name}_span_from_at(start, 0);",
				    "\t}",
				    "",
				    f"\t[[nodiscard]] std::uint32_t {name}_span_at"
				    "(std::uint32_t depth) const noexcept",
				    "\t{",
				    f"\t\treturn {name}_span_from_at({name}_offset(),"
				    " depth);",
				    "\t}",
				    "",
				    f"\t[[nodiscard]] std::uint32_t {name}_span()"
				    " const noexcept",
				    "\t{",
				    f"\t\treturn {name}_span_from_at({name}_offset(), 0);",
				    "\t}"] ),
			]

		lines.extend([
			"",
			f"\t/* Element `index`, or an error past the end. The count is",
			"\t * checked as well as the extent: bytes after the array are",
			"\t * inside the view and are not elements. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_at(std::uint32_t index,",
			f"\t\t\t{inner} &out) const noexcept",
			"\t{",
			f"\t\tif (index >= {name}_count()) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			"\t\tsitu_view_t raw;",
			f"\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(),",
			f"\t\t\tsitu_element_u32({name}_offset(), index,"
			f" {inner}::size_bytes),",
			f"\t\t\t{inner}::size_bytes, &raw);",
			"",
			"\t\tif (e == SITU_OK) {",
			f"\t\t\tout = {inner}(raw{self._child_args(struct, placement, index='index')});",
			"\t\t}",
			"\t\treturn static_cast<::situ::rt::err>(e);",
			"\t}",
		])
		if placement.tally_each is not None:
			# Its count is a walk, and `_at` holds an index to it (26.1984).
			lines.extend([
				"",
				"\t/* The element after the one `cursor` last handed out, or the",
				"\t * first for a value-initialised cursor; `bounds` once the"
				" run is",
				"\t * over. `_at` counts the run on every call, and this once, so"
				" a",
				"\t * pass over the whole run is linear. */",
				f"\t[[nodiscard]] ::situ::rt::err {name}_next("
				"::situ::rt::cursor &cursor,",
				f"\t\t\t{inner} &out) const noexcept",
				"\t{",
				"\t\tconst std::uint32_t index = cursor.n;",
				"\t\tconst std::uint32_t at = index == 0u"
				f" ? {name}_offset()",
				f"\t\t\t: cursor.at + {inner}::size_bytes;",
				"\t\tsitu_view_t raw;",
				"",
				"\t\tif (index == 0u) {",
				f"\t\t\tcursor.total = {name}_count();",
				"\t\t}",
				"\t\tif (index >= cursor.total",
				"\t\t    || situ_view_sub(::situ::rt::view::raw(), at,",
				f"\t\t\t\t{inner}::size_bytes, &raw) != SITU_OK) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"\t\tcursor.at = at;",
				"\t\tcursor.n  = index + 1u;",
				f"\t\tout = {inner}(raw{self._child_args(struct, placement, index='index')});",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			])
		return lines

	def _codec_prototypes(self) -> list[str]:
		"""Decoders this header calls, at file scope with C linkage.

		The implementation is C whichever tier it came from (decision 0017),
		so the declaration has to say so -- and it cannot go inside the class
		that calls it, because a linkage specification is not allowed in a
		block.
		"""
		# Every coded member, not only the undelimited ones: a region found by
		# scanning has a decode too, and this list decided which prototypes
		# existed for it to call.
		wanted = sorted({
			held.codec for struct in self.resolved.structs.values()
			for held in own_members(struct)
			if held.codec and self._decodes(held)})

		# The tier-1 ones too, under the symbol their `impl` binds and with
		# the ABI of 13.2a. Same reason as the derived: a linkage
		# specification is not allowed in a block, so it cannot go inside the
		# class that calls it.
		tier_one = sorted({
			symbol for struct in self.resolved.structs.values()
			for held in own_members(struct)
			if region_decodes(held)
			and (symbol := decoder_symbol(self.schema,
			                              held.codec or "")) is not None})

		# 0053's computed checksums. `gen-derived` emits C for these too,
		# and the same rule sends the declaration here: the first version
		# put it inside the class, where a linkage specification is not
		# allowed -- which this function's own docstring already said.
		# Not the ones no helper calls any more. A codec the schema asks
		# situ to derive and that nothing writes had its declaration here
		# and its call withheld below, which advertises a symbol with no
		# provider -- harmless to the linker while nothing calls it, and a
		# promise the header cannot keep (26.368).
		checksums = sorted({
			held.tag_codec for struct in self.resolved.structs.values()
			for held in own_members(struct) if held.tag_codec}
			- self._underivable_codecs())

		if not wanted and not tier_one and not checksums:
			return []

		# `bits` or `len` after the kernel's own unit: a `table` decoder counts
		# bits, COBS counts bytes, and the parameter name is what a reader of
		# this header has to go on.
		def counted(name: str) -> str:
			codec = self.codecs.get(name)
			return "bits" if codec is not None and decode_counts_bits(codec) \
				else "len"

		# And the scattered pair (13.2b), for a region whose `covers` clause
		# sends it there instead. Keyed on the clause rather than the codec:
		# the same codec may be reached both ways by two different schemas.
		scattered = sorted({
			symbol for struct in self.resolved.structs.values()
			for held in own_members(struct)
			if held.codec and held.kind == "coded" and held.coded_covers
			and (symbol := extern_symbol(self.schema, held.codec)) is not None})

		# The codec's OWN return width, not a guess. Declaring
		# `std::uint32_t` for a codec that returns `uint16_t` is a
		# declaration disagreeing with its definition across a translation
		# unit, which no compiler can catch and no test would name: IPv4's
		# checksum came back as 0xffffb861 with the right value in the low
		# half and garbage above it.
		return ['extern "C" {', *[
			line for name in checksums for line in (
				f"{self._codec_word(name)} situ_{c_name(name)}"
				"(const std::uint8_t *data, std::uint32_t len);",
				f"{self._codec_word(name)} situ_{c_name(name)}_holed"
				"(const std::uint8_t *data, std::uint32_t len,"
				" std::uint32_t hole_at, std::uint32_t hole_len,"
				" std::uint8_t fill);",
				f"{self._codec_word(name)} situ_{c_name(name)}_bits"
				"(const std::uint8_t *data, std::uint32_t bit_at,"
				" std::uint32_t bit_len);",
				# The third tier, and the only one a `prefix(...)` can
				# reach: `_spans` takes two buffers, so the prefix the
				# caller built is summed before the message's own bytes
				# without either being copied into the other. The plain
				# form and `_holed` take one buffer and cannot express it.
				f"{self._codec_word(name)} situ_{c_name(name)}_spans"
				"(const std::uint8_t *a, std::uint32_t alen,"
				" const std::uint8_t *b, std::uint32_t blen,"
				" std::uint32_t hole_at, std::uint32_t hole_len,"
				" std::uint8_t fill);")], *[
			line for name in wanted for line in (
				f"uint32_t situ_{c_name(name)}_decode(const std::uint8_t *in,"
				f" std::uint32_t {counted(name)}, std::uint8_t *out);",
				# The pair, as C's header declares it: a builder writes
				# a region through the encoder (26.998).
				f"uint32_t situ_{c_name(name)}_encode(const std::uint8_t *in,"
				f" std::uint32_t {counted(name)}, std::uint8_t *out);")], *[
			f"situ_err_t {symbol}_decode(const std::uint8_t *in,"
			" std::uint32_t in_len,"
			f" std::uint8_t *out, std::uint32_t out_cap,"
			" std::uint32_t *out_len);"
			for symbol in tier_one if symbol not in scattered], *[
			line for symbol in scattered for line in (
				f"situ_err_t {symbol}_encode_spans(const situ_span_t *spans,"
				" std::uint32_t count);",
				f"situ_err_t {symbol}_decode_spans(const situ_span_t *spans,"
				" std::uint32_t count);")], "}", ""]

	def _decodes(self, placement: Placement) -> bool:
		"""Whether a DERIVED decode accessor is emitted for this region.

		Not merely whether one is. A codec whose `impl` binds an extern
		symbol decodes through that symbol under the tier-1 ABI, and
		`_decode_accessor` returns `_extern_decode` before it ever asks the
		kernel -- so the derived prototype this gates is one nothing calls.

		`checksums` above already drops a symbol with no provider, for the
		same reason and in 26.368's words: "harmless to the linker while
		nothing calls it, and a promise the header cannot keep". That
		argument reaches here and had not been carried across. C declares
		neither, this backend and Rust declared both (26.138, 26.513).
		"""
		if extern_symbol(self.schema, placement.codec or "") is not None:
			return False
		codec = self.codecs.get(placement.codec or "")
		return codec is not None and decodes_here(codec)

	def _indexed_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""An offset table, then the elements it reaches (section 9.3).

		The region answered `REGION` in the shared classifier and this backend
		emitted "not in the static subset yet" -- the fallthrough note, for the
		last construct no backend reached into.

		Insertion is still not an operation, for the reason it never was: every
		offset after the insertion point would have to move.
		"""
		table = placement.index_table
		if table is None:
			return []

		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the region starts. */"]

		name    = bare_name(local_name(struct, placement))
		count   = self._count_expression(struct, placement)
		width   = table.entry_bits // BITS_PER_BYTE
		element = self.resolved.structs.get(table.element or "")

		# The same hazard the run count above carries, in the other place a
		# count reaches the output: `_count_expression` answers None where it
		# cannot read the driving field, and every accessor below reads
		# `_count()`. No schema here has an index table whose count it cannot
		# read, which is why this had never pasted a `None` -- and is not a
		# reason to leave the paste there.
		if count is None:
			return ["", f"\t/* {placement.path}: this backend cannot read the",
			        "\t * field that says how many entries the table has. */"]

		lines = [
			"",
			f"\t/* {placement.path} is an offset table of {width}-byte entries,",
			"\t * then the elements it reaches. Element N is one read of entry"
			" N plus",
			"\t * a base, whatever the elements weigh -- which is why `access`"
			" stays",
			"\t * Random through a region whose elements need not be the same"
			" size.",
			"\t *",
			"\t * Insertion is not an operation here: every offset after the",
			"\t * insertion point would have to move. */",
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			f"\t\treturn {count};",
			"\t}",
			"",
			"\t/* The offset held in entry `index`, as written -- measured from",
			f"\t * {self._index_base_noun(table)}. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_offset(std::uint32_t index,",
			"\t\t\tstd::uint32_t &out) const noexcept",
			"\t{",
			f"\t\tconst std::uint32_t at = situ_element_u32({start}, index,"
			f" {width}u);",
			"",
			f"\t\tif (index >= {name}_count()) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\tif (!situ_in_bounds(::situ::rt::view::raw(), at, {width}u)) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			f"\t\tout = {self._index_entry_read(placement, width)};",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]
		lines.extend(self._index_element(struct, placement, table, name,
		                                 element, start))
		return lines

	def _index_entry_read(self, placement: Placement, width: int) -> str:
		"""One table entry, in the region's byte order.

		Which may not be static -- 26.833, as in the field reads.
		"""
		if width == 1:
			return "static_cast<std::uint32_t>(situ_base(raw_)[at])"
		if placement.marker is not None:
			predicate = self._marker_predicate(placement)
			bits      = width * 8
			return (f"static_cast<std::uint32_t>({predicate}"
			        f" ? situ_get_le{bits}(situ_base(raw_) + at)"
			        f" : situ_get_be{bits}(situ_base(raw_) + at))")
		order = _order_suffix(placement.endian)
		return (f"static_cast<std::uint32_t>"
		        f"(situ_get_{order}{width * 8}(situ_base(raw_) + at))")

	def _index_base_noun(self, table: IndexTable) -> str:
		if table.base == "message":
			return "the start of the *message*"
		if table.base == "member":
			return f"the start of `{table.base_member}`"
		return "the start of this region"

	def _index_element(self, struct: ResolvedStruct, placement: Placement,
			table: IndexTable, name: str, element: ResolvedStruct | None,
			start: str) -> list[str]:
		"""`at`: a view over the element an entry reaches.

		Emitted only where the element's extent is computable. An offset with
		no length is a position and not a frame.
		"""
		if element is None or (not element.layout.is_fixed_size
		                       and self._no_element_extent(element)):
			held = table.element or placement.type_name
			return ["", f"\t/* No `{name}_at`: one `{held}` has no extent this"
			        " backend can",
			        "\t * compute, so an entry gives a position and not a view."
			        " The offsets",
			        "\t * are still readable above. */"]

		inner  = self._struct_class(element.name)
		origin = (self._index_member_base(struct, table)
		          if table.base == "member" else start)

		if table.base == "message":
			return [
				"",
				"\t/* A view over element `index`. Its offset is measured from"
				" the",
				"\t * start of the *message*, so the message is taken as well:"
				" only it",
				"\t * knows where offset zero is. */",
				f"\t[[nodiscard]] ::situ::rt::err {name}_at("
				f"const situ_msg_t *msg,",
				f"\t\t\tstd::uint32_t index, ::{self.namespace}::{inner} &out) const noexcept",
				"\t{",
				"\t\tstd::uint32_t found = 0;",
				f"\t\tconst ::situ::rt::err e = {name}_offset(index, found);",
				"",
				"\t\tsitu_view_t raw;",
				"",
				"\t\tif (e != ::situ::rt::err::ok) {",
				"\t\t\treturn e;",
				"\t\t}",
				# C's says why the varying one is measured first (26.1917).
				*([f"\t\tconst std::uint32_t size ="
				   f" ::{self.namespace}::{inner}::size_bytes;"]
				  if element.layout.is_fixed_size else [
				   "\t\tif (found > msg->size",
				   "\t\t\t|| situ_view_at(msg, found, msg->size - found,"
				   " &raw) != SITU_OK) {",
				   "\t\t\treturn ::situ::rt::err::bounds;",
				   "\t\t}",
				   f"\t\tconst std::uint32_t size = ::{self.namespace}::{inner}"
				   f"(raw{self._child_args(struct, placement)}).extent();"]),
				"\t\tif (situ_view_at(msg, found, size, &raw) != SITU_OK) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				f"\t\tout = ::{self.namespace}::{inner}(raw"
				f"{self._child_args(struct, placement)});",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]

		return [
			"",
			"\t/* A view over element `index`, whose offset is measured from",
			f"\t * {self._index_base_noun(table)}. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_at(std::uint32_t index,",
			f"\t\t\t::{self.namespace}::{inner} &out) const noexcept",
			"\t{",
			"\t\tstd::uint32_t found = 0;",
			f"\t\tconst ::situ::rt::err e = {name}_offset(index, found);",
			"\t\tsitu_view_t raw;",
			"",
			"\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\treturn e;",
			"\t\t}",
			f"\t\tconst std::uint32_t start = {origin} + found;",
			*self._index_element_extent(
				element, self._child_args(struct, placement)),
			"\t}",
		]

	def _index_member_base(self, struct: ResolvedStruct,
			table: IndexTable) -> str:
		found = self.resolved.find(f"{struct.name}.{table.base_member}")
		if found is None:
			return "0"
		return self._offset_expression(struct, found.placement) or "0"

	def _index_element_extent(self, element: ResolvedStruct,
			args: str = "") -> list[str]:
		"""Narrow to one element, measuring it first where it varies."""
		inner = self._struct_class(element.name)

		if element.layout.is_fixed_size:
			return [
				f"\t\tif (situ_view_sub(::situ::rt::view::raw(), start,"
				f" ::{self.namespace}::{inner}::size_bytes, &raw)",
				"\t\t\t\t!= SITU_OK) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				f"\t\tout = ::{self.namespace}::{inner}(raw{args});",
				"\t\treturn ::situ::rt::err::ok;",
			]

		return [
			"",
			"\t\t/* The extent is in the element's own bytes, so it takes a"
			" view to",
			"\t\t * read and a view is what it decides. Measure over the rest"
			" of the",
			"\t\t * region, then narrow. */",
			"\t\tif (start > raw_.limit) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"\t\tif (situ_view_sub(::situ::rt::view::raw(), start, situ_remaining_u32(raw_.limit, start), &raw)",
			"\t\t\t\t!= SITU_OK) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\tif (situ_view_sub(::situ::rt::view::raw(), start,",
			f"\t\t\t\t::{self.namespace}::{inner}(raw{args}).extent(), &raw) != SITU_OK) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\tout = ::{self.namespace}::{inner}(raw{args});",
			"\t\treturn ::situ::rt::err::ok;",
		]

	def _tlv_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of tag-length-value items, walked as the schema describes them.

		The region answered `REGION` in the shared classifier and this backend
		emitted "not in the static subset yet" -- the fallthrough note, for the
		one construct section 9.7 makes the conformance gate.

		The item is a nested struct rather than a class: it is a cursor into
		bytes somebody else owns, and giving it the view's interface would
		suggest it were a frame of its own.
		"""
		grammar = placement.tlv_grammar
		if grammar is None or not grammar.walkable:
			return ["", f"\t/* No accessors for {placement.path}: the region"
			        " says how its items are",
			        "\t * tagged and not how long their values are, so a walk"
			        " has nowhere to",
			        "\t * put the second item. */"]

		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the region starts. */"]

		name  = bare_name(local_name(struct, placement))
		item  = f"{name}_item"

		lines = self._tlv_item_type(placement, grammar, item)
		lines.extend(self._tlv_read(struct, placement, grammar, item, name))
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

		C's `_write`, whose copy carries the reasoning, as a static member:
		it reads no view, and the tag's encoder is derived from
		`tag_decode` and held to the reader's own expressions.
		"""
		tag_varint = self._tlv_tag_varint(placement)
		refused = tlv_write.writer_refusal(placement, grammar, tag_varint)
		if refused is not None:
			return ["", f"\t/* No `{name}_write`: {refused}. */"]

		u32 = "std::uint32_t"
		u64 = "std::uint64_t"
		constraint = "::situ::rt::err::constraint"
		bounds = "::situ::rt::err::bounds"
		width = tlv_write.tag_bits(placement, tag_varint)
		found, _ = tlv_write.components(grammar, width)
		simple = not grammar.tag_decode
		handed = {one.name for one in found}
		params = (f"{u64} tag" if simple else
		          ", ".join(f"{u32} {part_argument(one.name)}" for one in found))
		lines = [
			"",
			f"\t/* Write one item of `{placement.path}` at `out`: the tag",
			"\t * composed from its parts, the value's extent where its rule",
			"\t * writes one, and the value; `written` is the item's length.",
			"\t * `bounds` where `cap` cannot hold it, `constraint` where a",
			"\t * part does not fit its bits or the value is not one its rule",
			"\t * accepts. Parts carried from item to item are the caller's. */",
			f"\t[[nodiscard]] static ::situ::rt::err {name}_write("
			f"std::uint8_t *out, {u32} cap,",
			f"\t\t{params},",
			f"\t\tconst std::uint8_t *value, {u32} value_len,"
			f" {u32} &written) noexcept",
			"\t{",
		]
		# An extended part (26.1262), as C's writer puts one. Each local's
		# name is built once: they are not members, and the affix census
		# reads every interpolation as though it named one.
		plans = tlv_write.extensions(grammar, found, width)
		inner = {one.name: part_argument(one.name) for one in found}
		held: dict[str, tuple[str, str, str]] = {}
		for plan in plans:
			value = part_argument(plan.part)
			in_tag, extra, wide_of = ("situ_tag_" + value, "situ_ext_" + value,
			                          "situ_wide_" + value)
			held[plan.part] = (in_tag, extra, wide_of)
			inner[plan.part] = in_tag
			reserved = [f"{value} >= {plan.direct}u"] + [
				f"{value} == {label}u" for label in plan.labels]
			lines += [f"\t\t{u32} {in_tag} = {value};",
			          f"\t\t{u64} {extra} = 0u;",
			          f"\t\t{u32} {wide_of} = 0u;",
			          f"\t\tif ({' || '.join(reserved)}) {{"]
			for index, (label, wide, bias) in enumerate(plan.cases):
				lines += [
					f"\t\t\t{'if' if index == 0 else '} else if'}"
					f" (static_cast<{u64}>({value}) >= {bias}u"
					f" && static_cast<{u64}>({value}) - {bias}u <="
					f" {(1 << 8 * wide) - 1}u) {{",
					f"\t\t\t\t{in_tag}  = {label}u;",
					f"\t\t\t\t{extra}  = static_cast<{u64}>({value})"
					f" - {bias}u;",
					f"\t\t\t\t{wide_of} = {wide}u;",
				]
			lines += ["\t\t\t} else {",
			          "\t\t\t\treturn ::situ::rt::err::constraint;",
			          "\t\t\t}", "\t\t}"]
		if not simple:
			composed = " | ".join(
				f"(static_cast<{u64}>({inner[one.name]}) << {one.shift})"
				if one.shift else f"static_cast<{u64}>({inner[one.name]})"
				for one in found)
			lines.append(f"\t\tconst {u64} tag = {composed};")
		lines += [f"\t\t{u32} at = 0u;", "", "\t\twritten = 0u;"]
		if width < 64:
			lines += [f"\t\tif (tag > {(1 << width) - 1}u) {{",
			          f"\t\t\treturn {constraint};", "\t\t}"]
		back = [f"static_cast<{u32}>({part.source}) != {inner[part.name]}"
		        for part in grammar.tag_decode if part.name in handed]
		if back:
			lines += [f"\t\tif ({' || '.join(back)}) {{",
			          f"\t\t\treturn {constraint};", "\t\t}"]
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
		lines += [f"\t\tconst {u32} {derived[part.name]} ="
		          f" static_cast<{u32}>({part.source});"
		          for part in grammar.tag_decode if part.name in derived]
		leaves = {one: part_argument(one) for one in handed} | derived
		lines.append("")
		lines += self._tlv_put_fixed_or_varint(placement, tag_varint, width,
		                                       "tag", "\t\t", tag=True)
		little = placement.endian is ast.Endian.LITTLE
		for plan in plans:
			_, extra, wide_of = held[plan.part]
			lines += [
				f"\t\tif ({wide_of} > cap - at) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				f"\t\tfor ({u32} situ_i = 0u; situ_i < {wide_of}; situ_i++) {{",
				f"\t\t\tconst {u32} situ_shift = 8u * ("
				+ ("situ_i" if little else f"{wide_of} - 1u - situ_i")
				+ ");",
				f"\t\t\tout[at + situ_i] = static_cast<std::uint8_t>("
				f"{extra} >> situ_shift);",
				"\t\t}",
				f"\t\tat = at + {wide_of};",
			]
		lines.append("")
		if grammar.selector is None:
			lines += self._tlv_put_length(grammar.length_type or "u8", "\t\t",
			                              placement)
		else:
			lines.append(f"\t\tswitch ({leaves[grammar.selector]}) {{")
			for rule in grammar.rules:
				if rule.label is None:
					continue
				lines.append(f"\t\tcase {rule.label}u:")
				lines += self._tlv_put_rule(struct, rule, tag_varint,
				                            placement, leaves)
			default = next((rule for rule in grammar.rules
			                if rule.label is None), None)
			lines.append("\t\tdefault:")
			if default is None:
				lines.append(f"\t\t\treturn {constraint};")
			else:
				lines += self._tlv_put_rule(struct, default, tag_varint,
				                            placement, leaves)
			lines.append("\t\t}")
		lines += [
			"",
			"\t\tif (value_len > cap - at) {",
			f"\t\t\treturn {bounds};",
			"\t\t}",
			f"\t\tfor ({u32} situ_i = 0u; situ_i < value_len; situ_i++) {{",
			"\t\t\tout[at + situ_i] = value[situ_i];",
			"\t\t}",
			"\t\twritten = at + value_len;",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]
		for item, values in tlv_write.named(grammar, found):
			args = ", ".join(f"{value}u" for value in values)
			lines += [
				"",
				f"\t/* Write one `{item}` item: `{name}_write` with the parts",
				"\t * the schema's `known` entry states. */",
				f"\t[[nodiscard]] static ::situ::rt::err {name}_write_"
				f"{c_name(item)}(std::uint8_t *out, {u32} cap,",
				f"\t\tconst std::uint8_t *value, {u32} value_len,"
				f" {u32} &written) noexcept",
				"\t{",
				f"\t\treturn {name}_write(out, cap, {args}, value, value_len,"
				" written);",
				"\t}",
			]
		lines += self._tlv_put_typed(placement, grammar, name)
		return lines

	def _tlv_put_typed(self, placement: Placement, grammar: TlvGrammar,
			name: str) -> list[str]:
		"""C's `_tlv_put_typed`: a `known` item written from its value."""
		u32 = "std::uint32_t"
		tag_varint = self._tlv_tag_varint(placement)
		constraint = "return ::situ::rt::err::constraint;"
		bounds     = "return ::situ::rt::err::bounds;"
		lines: list[str] = []
		for one in tlv_write.typed(placement, self.schema,
		                           self.resolved.structs, tag_varint):
			held   = one.held
			known  = held.known
			called = f"{name}_put_{c_name(known.name)}"
			ctype  = self._typed_ctype(held)
			if not held.run:
				lines += [
					"",
					f"\t/* Write one `{known.name}` item holding `value`, one",
					f"\t * `{known.type_name}`: `constraint` where the type has"
					" no",
					"\t * spelling for it. */",
					f"\t[[nodiscard]] static ::situ::rt::err {called}("
					f"std::uint8_t *out, {u32} cap,",
					f"\t\t{ctype} value, {u32} &written) noexcept",
					"\t{",
					"\t\tstd::uint8_t situ_held["
					f"{16 if held.element == 'varint' else held.width}];",
					*self._typed_put(held, placement, "value", "situ_held",
					                 "sizeof situ_held", "\t\t",
					                 ["\t\t\twritten = 0u;",
					                  f"\t\t\t{constraint}"]),
					f"\t\treturn {name}_write_{c_name(known.name)}(out, cap,"
					" situ_held, situ_used, written);",
					"\t}",
				]
				continue
			lines += [
				"",
				f"\t/* Write one `{known.name}` item holding the `count`",
				f"\t * `{known.type_name}` at `values`, one after another. */",
				f"\t[[nodiscard]] static ::situ::rt::err {called}("
				f"std::uint8_t *out, {u32} cap,",
				f"\t\tconst {ctype} *values, {u32} count, {u32} &written)"
				" noexcept",
				"\t{",
				f"\t\tconst std::uint64_t tag = {one.tag}u;",
				f"\t\t{u32} value_len = 0u;",
				f"\t\t{u32} at = 0u;",
				"",
				"\t\twritten = 0u;",
				*([f"\t\tif (count > cap / {held.width}u) {{",
				   f"\t\t\t{bounds}", "\t\t}",
				   f"\t\tvalue_len = count * {held.width}u;"]
				  if held.element == "scalar" else [
				   f"\t\tfor ({u32} situ_i = 0u; situ_i < count; situ_i++) {{",
				   "\t\t\tconst std::uint64_t situ_raw ="
				   f" {self._typed_raw(held, 'values[situ_i]')};",
				   f"\t\t\tconst {u32} situ_used = "
				   f"situ_{varint_stem(held.varint)}_len("
				   f"{varint_measure(held.varint, 'situ_raw', 'u')});",
				   "",
				   *self._typed_fits(held, "\t\t\t", [f"\t\t\t\t{constraint}"]),
				   "\t\t\tif (situ_used > cap - value_len) {",
				   f"\t\t\t\t{bounds}", "\t\t\t}",
				   "\t\t\tvalue_len = value_len + situ_used;",
				   "\t\t}"]),
				*self._tlv_put_fixed_or_varint(
					placement, tag_varint,
					tlv_write.tag_bits(placement, tag_varint), "tag", "\t\t",
					tag=True),
				*self._tlv_put_length(one.length_type, "\t\t", placement),
				"\t\tif (value_len > cap - at) {",
				f"\t\t\t{bounds}",
				"\t\t}",
				f"\t\tfor ({u32} situ_i = 0u; situ_i < count; situ_i++) {{",
				*self._typed_put(held, placement, "values[situ_i]", "out + at",
				                 "cap - at", "\t\t\t",
				                 [f"\t\t\t\t{constraint}"]),
				"\t\t\tat = at + situ_used;",
				"\t\t}",
				"\t\twritten = at;",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]
		return lines

	def _typed_raw(self, held: TypedRead, value: str) -> str:
		"""`value` as the 64 bits its varint spells."""
		assert held.varint is not None
		if held.enum is not None and held.scalar is not None:
			value = f"static_cast<{self._ctype(held.scalar)}>({value})"
		if held.varint.transform is ast.VarintTransform.ZIGZAG:
			return f"situ_zigzag_encode({value})"
		if held.scalar is not None and held.scalar.signed:
			value = f"static_cast<std::int64_t>({value})"
		return f"static_cast<std::uint64_t>({value})"

	@staticmethod
	def _typed_fits(held: TypedRead, indent: str,
			refuse: list[str]) -> list[str]:
		"""A number past what its varint may hold, refused."""
		assert held.varint is not None
		if held.varint.max_bits >= 64:
			return []
		return [f"{indent}if (situ_raw > {(1 << held.varint.max_bits) - 1}u) {{",
		        *refuse, f"{indent}}}"]

	def _typed_put(self, held: TypedRead, placement: Placement, value: str,
			into: str, room: str, indent: str,
			refuse: list[str]) -> list[str]:
		"""`value` spelled at `into`, `situ_used` bytes of it."""
		if held.element == "varint":
			assert held.varint is not None
			return [
				f"{indent}const std::uint64_t situ_raw ="
				f" {self._typed_raw(held, value)};",
				f"{indent}const std::uint32_t situ_used = situ_"
				f"{varint_stem(held.varint)}_put({into}, {room},"
				f" situ_raw{varint_put_tail(held.varint, 'u')});",
				"",
				*self._typed_fits(held, indent, refuse),
				f"{indent}if (situ_used == 0u) {{", *refuse, f"{indent}}}",
			]
		assert held.scalar is not None
		if held.element == "number":
			little = placement.endian is ast.Endian.LITTLE
			return [
				f"{indent}const auto situ_raw ="
				f" static_cast<std::uint64_t>({value});",
				f"{indent}std::uint32_t situ_used = 0u;",
				"",
				f"{indent}while (situ_used < {held.width}u"
				" && situ_raw >> (8u * situ_used) != 0u) {",
				f"{indent}\tsitu_used++;",
				f"{indent}}}",
				f"{indent}for (std::uint32_t situ_i = 0u; situ_i < situ_used;"
				" situ_i++) {",
				f"{indent}\t{into}[situ_i] = static_cast<std::uint8_t>("
				"situ_raw >> (8u * "
				+ ("situ_i" if little else "(situ_used - 1u - situ_i)") + "));",
				f"{indent}}}",
			]
		stored = self._store(held.scalar,
		                     tlv_read.element_placement(placement, held),
		                     value, "0")
		return [
			f"{indent}const std::uint32_t situ_used = {held.width}u;",
			"",
			f"{indent}{stored.replace('situ_base(raw_) + 0', into)}",
		]

	def _tlv_put_fixed_or_varint(self, placement: Placement,
			declared: ast.VarintDecl | None, width: int, value: str,
			indent: str, tag: bool = False) -> list[str]:
		"""`value` at `out + at`: a varint by its encoding, or `width` bits
		in the region's order."""
		bounds = "::situ::rt::err::bounds"
		if tag and placement.tlv_tag_bits is None or not tag \
				and declared is not None:
			tail = varint_put_tail(declared, "u") if declared else ""
			return [
				f"{indent}{{",
				f"{indent}\tconst std::uint32_t used = situ_{varint_stem(declared)}"
				f"_put(out + at, cap - at, {value}{tail});",
				"",
				f"{indent}\tif (used == 0u) {{",
				f"{indent}\t\treturn {bounds};",
				f"{indent}\t}}",
				f"{indent}\tat = at + used;",
				f"{indent}}}",
			]
		wide = (width + 7) // BITS_PER_BYTE
		little = _order_suffix(placement.endian) != "be"
		suffix = {2: "16", 4: "32", 8: "64"}.get(wide)
		if wide == 1:
			put = [f"{indent}out[at] = static_cast<std::uint8_t>({value});"]
		elif suffix is not None:
			put = [f"{indent}situ_put_{_order_suffix(placement.endian)}{suffix}"
			       f"(out + at, static_cast<std::uint{suffix}_t>({value}));"]
		else:
			put = [f"{indent}out[at + {i}u] = static_cast<std::uint8_t>("
			       f"{value} >> {8 * i if little else 8 * (wide - 1 - i)});"
			       for i in range(wide)]
		return [f"{indent}if (cap - at < {wide}u) {{",
		        f"{indent}\treturn {bounds};",
		        f"{indent}}}",
		        *put,
		        f"{indent}at = at + {wide}u;"]

	def _tlv_put_length(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: the value's length in T, ahead of it."""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)
		if declared is not None:
			bits = declared.max_bits
		else:
			scalar = lookup(length_type)
			bits = 8 * ((scalar.bits + 7) // 8 if scalar is not None else 1)
		bound = ([f"{indent}if (value_len > {(1 << bits) - 1}u) {{",
		          f"{indent}\treturn ::situ::rt::err::constraint;",
		          f"{indent}}}"] if bits < 32 else [])
		return [*bound, *self._tlv_put_fixed_or_varint(
			placement, declared, bits, "value_len", indent)]

	def _tlv_put_rule(self, struct: ResolvedStruct, rule: ValueRule,
			tag_varint: ast.VarintDecl | None, placement: Placement,
			leaves: dict[str, str]) -> list[str]:
		"""One arm of the writer's dispatch: the value held to its rule."""
		refuse = ["\t\t\t\treturn ::situ::rt::err::constraint;", "\t\t\t}"]
		if rule.kind == "fixed":
			return [f"\t\t\tif (value_len != {rule.size}u) {{", *refuse,
			        "\t\t\tbreak;"]
		if rule.kind == "computed":
			assert rule.source is not None
			rendered = self._over_fields(struct, rule.source, bounded=True,
			                             extra=leaves)
			return [f"\t\t\tif (static_cast<std::uint32_t>"
			        f"(::situ::rt::nonneg({rendered})) != value_len) {{",
			        *refuse, "\t\t\tbreak;"]
		if rule.kind == "self_delimiting":
			return [
				"\t\t\t{",
				"\t\t\t\tstd::uint64_t carried = 0;",
				f"\t\t\t\tif (situ_{varint_stem(tag_varint)}_get(value,"
				f" value_len, {varint_limits(tag_varint, 'u')}, &carried)"
				" != value_len || value_len == 0u) {",
				"\t\t\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t\t\t}",
				"\t\t\t}",
				"\t\t\tbreak;",
			]
		if rule.kind == "error":
			return ["\t\t\treturn ::situ::rt::err::constraint;"]
		return [*self._tlv_put_length(rule.length_type or "u8", "\t\t\t",
		                              placement),
		        "\t\t\tbreak;"]

	def _tlv_tag_varint(self, placement: Placement) -> ast.VarintDecl | None:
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
			f"{indent}\treturn ::situ::rt::err::constraint;",
			f"{indent}}}",
		]

	def _tlv_tag_read(self, placement: Placement, tag_varint: ast.VarintDecl | None) -> list[str]:
		"""The tag, read as the type the schema named (26.664).

		A declared varint by its own encoding; a scalar as that scalar, in
		the region's byte order. C's copy carries the reasoning.
		"""
		bits = placement.tlv_tag_bits
		if bits is None:
			return [
				f"\t\tused = situ_{varint_stem(tag_varint)}_get(situ_base(raw_)"
				f" + at, situ_remaining_u32(raw_.limit, at),"
				f" {varint_limits(tag_varint, 'u')}, &tag);",
				"\t\tif (used == 0u) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				*self._tlv_spelled(tag_varint, "tag", "\t\t"),
			]

		width  = (bits + 7) // 8
		suffix = {2: "16", 4: "32", 8: "64"}.get(width)
		order  = _order_suffix(placement.endian)
		if suffix is None and width > 1:
			# A `u24` tag read its first byte alone (26.1168).
			def composed(little: bool) -> str:
				return "(" + " | ".join(
					f"(static_cast<std::uint64_t>(situ_base(raw_)[at + {i}u])"
					f" << {8 * i if little else 8 * (width - 1 - i)})"
					for i in range(width)) + ")"
			if placement.marker is not None:
				predicate = self._marker_predicate(placement)
				read = (f"static_cast<std::uint64_t>({predicate}"
				        f" ? {composed(True)} : {composed(False)})")
			else:
				read = (f"static_cast<std::uint64_t>"
				        f"({composed(order == 'le')})")
		elif suffix is None:
			read = "static_cast<std::uint64_t>(situ_base(raw_)[at])"
		elif placement.marker is not None:
			# 26.833, as in the field reads: no static answer here.
			predicate = self._marker_predicate(placement)
			read = (f"static_cast<std::uint64_t>({predicate}"
			        f" ? situ_get_le{suffix}(situ_base(raw_) + at)"
			        f" : situ_get_be{suffix}(situ_base(raw_) + at))")
		else:
			read = (f"static_cast<std::uint64_t>"
			        f"(situ_get_{order}{suffix}(situ_base(raw_) + at))")
		return [
			f"\t\tif (situ_remaining_u32(raw_.limit, at) < {width}u) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\ttag  = {read};",
			f"\t\tused = {width}u;",
		]

	def _tlv_item_type(self, placement: Placement, grammar: TlvGrammar,
			item: str) -> list[str]:
		"""One item's extent and what its tag decoded to."""
		parts = [f"\t\tstd::uint32_t {part_name(part.name)};"
		         f"\t/* {part.source} */" for part in grammar.tag_decode]
		parts += [f"\t\tstd::uint32_t {part_name(part.name)};"
		          f"\t/* carried: {part.source} */"
		          for part in grammar.tag_running]

		return [
			"",
			f"\t/* One item of {placement.path}, and where the next one starts.",
			"\t *",
			"\t * The decoded parts are named by the schema; a backend"
			" inventing its own",
			"\t * would be describing protobuf rather than this region. */",
			f"\tstruct {item} {{",
			"\t\tsitu_view_t   view;",
			"\t\tstd::uint32_t at;",
			"\t\tstd::uint32_t next;",
			"\t\tstd::uint64_t tag;\t/* the raw tag, as read */",
			*parts,
			"\t\tstd::uint32_t value_at;",
			"\t\tstd::uint32_t value_len;",
			"\t};",
		]

	def _tlv_held(self, placement: Placement, part: TagPart) -> str:
		"""A part as the 32 bits an item has for it: C's, and its reason."""
		grammar = placement.tlv_grammar
		assert grammar is not None
		cast = f"static_cast<std::uint32_t>({part.source})"
		if part.name in tlv_wide_parts(grammar, self._tlv_tag_varint(placement),
		                               placement.tlv_tag_bits):
			return f"({part.source}) > 0xFFFFFFFFu ? 0xFFFFFFFFu : {cast}"
		return cast

	def _tlv_carried(self, struct: ResolvedStruct, grammar: TlvGrammar,
			part: TagPart) -> str:
		"""One carried value, over `previous` and this item's own parts.

		Bounded leaves and one clamp (14.2b): the parts come off a tag the
		message chose, and a sum over a region's worth of them is where a
		32-bit accumulator would wrap. C's copy carries the reasoning.
		"""
		leaves = {one.name: f"out.{part_name(one.name)}"
		          for one in grammar.tag_decode}
		leaves["previous"] = f"{c_name(part.name)}_in"
		return "::situ::rt::nonneg(" + self._over_fields(
			struct, part.source, bounded=True, extra=leaves) + ")"

	def _tlv_read(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str, name: str) -> list[str]:
		"""Read the item at `at`: its tag, its parts, and where its value ends."""
		tag_varint = self._tlv_tag_varint(placement)
		assigned = ["view", "at", "tag"] + [part_name(part.name)
		                                    for part in grammar.tag_decode] \
		                                 + [part_name(part.name)
		                                    for part in grammar.tag_running]
		width    = max(len(each) for each in assigned)
		stored   = [f"\t\tout.{each.ljust(width)} = {value};" for each, value in
		            (("view", "::situ::rt::view::raw()"), ("at", "at"), ("tag", "tag"))]
		stored  += [f"\t\tout.{part_name(part.name).ljust(width)}"
		            f" = {self._tlv_held(placement, part)};"
		            for part in grammar.tag_decode]
		# Parts extended from the bytes after the tag, before the carried
		# values that sum them (C's `_tlv_extensions`, 26.1262).
		little = placement.endian is ast.Endian.LITTLE
		for part, cases in grammar.extend:
			field = f"out.{part_name(part)}"
			for index, (label, wide, bias) in enumerate(cases):
				read = " | ".join(
					f"(static_cast<std::uint{64 if wide >= 4 else 32}_t>("
					f"situ_base(raw_)[at + used"
					f" + {i}u]) << {8 * i if little else 8 * (wide - 1 - i)}u)"
					for i in range(wide))
				stored += [
					f"\t\t{'if' if index == 0 else '} else if'} ({field} == {label}u) {{",
					f"\t\t\tif (situ_remaining_u32(raw_.limit, at + used) < {wide}u) {{",
					"\t\t\t\treturn ::situ::rt::err::bounds;",
					"\t\t\t}",
					# The largest an item has room for, past it (26.1955).
					*([f"\t\t\tconst std::uint64_t more = {read};",
					   f"\t\t\t{field} = more > {0xFFFFFFFF - bias}u ? 0xFFFFFFFFu",
					   f"\t\t\t\t: static_cast<std::uint32_t>(more) + {bias}u;"]
					  if wide >= 4 else
					  [f"\t\t\t{field} = ({read}) + {bias}u;"]),
					f"\t\t\tused = used + {wide}u;",
				]
			if cases:
				stored.append("\t\t}")
		stored  += [f"\t\tout.{part_name(part.name).ljust(width)}"
		            f" = static_cast<std::uint32_t>"
		            f"({self._tlv_carried(struct, grammar, part)});"
		            for part in grammar.tag_running]

		lines = [
			"",
			f"\t/* Read the item at `at`. `bounds` where the region ends or an",
			"\t * item runs past it; `constraint` for a wire type this schema",
			"\t * does not describe. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_read(std::uint32_t at,"
			+ "".join(f" std::uint32_t {c_name(part.name)}_in,"
			          for part in grammar.tag_running)
			+ f" {item} &out) const noexcept",
			"\t{",
			"\t\tstd::uint64_t tag  = 0;",
			"\t\tstd::uint32_t used = 0;",
			"\t\tstd::uint32_t size = 0;",
			"",
			"\t\tif (at >= raw_.limit) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			*self._tlv_tag_read(placement, tag_varint),
			"",
			# The tag `end` names closes the region (26.1261).
			*([f"\t\tif (tag == {grammar.end}u) {{",
			   "\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t}"] if grammar.end is not None else []),
			*stored,
			"\t\tat += used;",
			"",
		]

		lines.extend(self._tlv_value_extent(struct, grammar, tag_varint,
		                                    placement))
		lines.extend([
			"",
			"\t\tif (size > situ_remaining_u32(raw_.limit, at)) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			"\t\tout.value_at  = at;",
			"\t\tout.value_len = size;",
			"\t\tout.next      = at + size;",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		])
		if grammar.end is not None:
			reading = [line.replace("return ::situ::rt::err::bounds;",
			                        "return 0u;")
			           for line in self._tlv_tag_read(placement, tag_varint)]
			lines += [
				"",
				f"\t/* The length of `{placement.name}`'s end tag at `at`, or 0",
				"\t * where the bytes there are not it. */",
				f"\t[[nodiscard]] std::uint32_t {name}_end_len(std::uint32_t at)"
				" const noexcept",
				"\t{",
				"\t\tstd::uint64_t tag  = 0;",
				"\t\tstd::uint32_t used = 0;",
				"",
				*reading,
				f"\t\treturn tag == {grammar.end}u ? used : 0u;",
				"\t}",
			]
		return lines

	def _tlv_value_extent(self, struct: ResolvedStruct, grammar: TlvGrammar,
			tag_varint: ast.VarintDecl | None, placement: Placement) -> list[str]:
		"""Where the value ends, dispatched as the schema dispatches it."""
		if grammar.selector is None:
			return self._tlv_prefixed_size(grammar.length_type or "u8",
			                               "\t\t", placement)

		lines = [f"\t\tswitch (out.{part_name(grammar.selector)}) {{"]
		for rule in grammar.rules:
			if rule.label is None:
				continue
			lines.append(f"\t\tcase {rule.label}u:")
			lines.extend(self._tlv_one_rule(struct, grammar, rule, tag_varint,
			                                placement))

		default = next((rule for rule in grammar.rules if rule.label is None),
		               None)
		lines.append("\t\tdefault:")
		if default is None or default.kind == "error":
			lines.extend([
				"\t\t\t/* `default: error`: a wire type this schema does not",
				"\t\t\t * describe, so where the value ends is not knowable. */",
				"\t\t\treturn ::situ::rt::err::constraint;",
			])
		else:
			lines.extend(self._tlv_one_rule(struct, grammar, default,
			                                tag_varint, placement))
		lines.append("\t\t}")
		return lines

	def _tlv_one_rule(self, struct: ResolvedStruct, grammar: TlvGrammar,
			rule: ValueRule, tag_varint: ast.VarintDecl | None,
			placement: Placement) -> list[str]:
		if rule.kind == "fixed":
			return [f"\t\t\tsize = {rule.size}u;", "\t\t\tbreak;"]

		if rule.kind == "computed":
			# The tag's own parts are the leaves, read where the dispatch
			# reads them. Bounded leaves, signed arithmetic, one clamp
			# (14.2b): a part is whatever the tag said.
			assert rule.source is not None
			rendered = self._over_fields(
				struct, rule.source, bounded=True,
				extra = {part.name: f"out.{part_name(part.name)}"
				         for part in grammar.tag_decode})
			return [f"\t\t\tsize = static_cast<std::uint32_t>"
			        f"(::situ::rt::nonneg({rendered}));",
			        "\t\t\tbreak;"]
		if rule.kind == "error":
			return ["\t\t\treturn ::situ::rt::err::constraint;"]
		if rule.kind == "self_delimiting":
			return [
				"\t\t\t{",
				"\t\t\t\tstd::uint64_t carried = 0;",
				f"\t\t\t\tused = situ_{varint_stem(tag_varint)}_get(situ_base(raw_)"
				f" + at, situ_remaining_u32(raw_.limit, at),"
				f" {varint_limits(tag_varint, 'u')}, &carried);",
				"\t\t\t\tif (used == 0u) {",
				"\t\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t\t}",
				*self._tlv_spelled(tag_varint, "carried", "\t\t\t\t"),
				"\t\t\t\tsize = used;",
				"\t\t\t}",
				"\t\t\tbreak;",
			]
		return [*self._tlv_prefixed_size(rule.length_type or "u8", "\t\t\t",
		                                 placement),
		        "\t\t\tbreak;"]

	def _tlv_prefixed_size(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: a length in T, then that many bytes."""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)

		if declared is not None:
			return [
				f"{indent}{{",
				f"{indent}\tstd::uint64_t length = 0;",
				f"{indent}\tused = situ_{varint_stem(declared)}_get(situ_base(raw_)"
				f" + at, situ_remaining_u32(raw_.limit, at),"
				f" {varint_limits(declared, 'u')}, &length);",
				f"{indent}\tif (used == 0u) {{",
				f"{indent}\t\treturn ::situ::rt::err::bounds;",
				f"{indent}\t}}",
				f"{indent}\tat += used;",
				f"{indent}\tif (length > static_cast<std::uint64_t>"
				f"(situ_remaining_u32(raw_.limit, at))) {{",
				f"{indent}\t\treturn ::situ::rt::err::bounds;",
				f"{indent}\t}}",
				*self._tlv_spelled(declared, "length", indent + "\t"),
				f"{indent}\tsize = static_cast<std::uint32_t>(length);",
				f"{indent}}}",
			]

		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		suffix = {2: "16", 4: "32", 8: "64"}.get(width)
		order  = _order_suffix(placement.endian)
		if suffix is None and width > 1:
			# `length_type = u24` read its first byte alone (26.1168).
			def composed(little: bool) -> str:
				return "(" + " | ".join(
					f"(static_cast<std::uint64_t>(situ_base(raw_)[at + {i}u])"
					f" << {8 * i if little else 8 * (width - 1 - i)})"
					for i in range(width)) + ")"
			if placement.marker is not None:
				predicate = self._marker_predicate(placement)
				read = (f"static_cast<std::uint32_t>({predicate}"
				        f" ? {composed(True)} : {composed(False)})")
			else:
				read = (f"static_cast<std::uint32_t>"
				        f"({composed(order == 'le')})")
		elif suffix is None:
			read = "static_cast<std::uint32_t>(situ_base(raw_)[at])"
		elif placement.marker is not None:
			# 26.833: the length prefix is in the region's order too, and
			# that order may be in the data.
			predicate = self._marker_predicate(placement)
			read = (f"static_cast<std::uint32_t>({predicate}"
			        f" ? situ_get_le{suffix}(situ_base(raw_) + at)"
			        f" : situ_get_be{suffix}(situ_base(raw_) + at))")
		else:
			read = (f"static_cast<std::uint32_t>"
			        f"(situ_get_{order}{suffix}(situ_base(raw_) + at))")
		return [
			f"{indent}{{",
			f"{indent}\tif (situ_remaining_u32(raw_.limit, at) < {width}u) {{",
			f"{indent}\t\treturn ::situ::rt::err::bounds;",
			f"{indent}\t}}",
			f"{indent}\tsize = {read};",
			f"{indent}\tat += {width}u;",
			f"{indent}}}",
		]

	def _tlv_cursor(self, grammar: TlvGrammar, item: str, name: str,
			start: str, admitted: tuple[int, ...] | None = None,
			single: tuple[int, ...] = (), ordered: bool = False,
			typed: tuple[TypedTag, ...] = ()) -> list[str]:
		"""`first`, `next` and `count`: the region walked from its own start."""
		deep = any(one.bound is not None for one in typed)
		# The tag `find` matches on, decision 0023's part or the raw tag,
		# held against every tag `known` names (26.738).
		keyed   = (f"item.{part_name(grammar.identity)}" if grammar.identity
		           else "item.tag")
		unknown = " && ".join(f"{keyed} != {tag}u" for tag in admitted or ())
		seeds  = "".join("0, " for _ in grammar.tag_running)
		onward = "".join(f"held.{part_name(part.name)}, "
		                 for part in grammar.tag_running)
		return [
			"",
			"\t/* The first item, or `bounds` if the region is empty.",
			*(["\t *",
			   "\t * The carried values start at zero, which is what makes"
			   " the first",
			   "\t * item's own delta its first number. */"]
			  if grammar.tag_running else ["\t */"]),
			f"\t[[nodiscard]] ::situ::rt::err {name}_first({item} &out)"
			" const noexcept",
			"\t{",
			f"\t\treturn {name}_read({start}, {seeds}out);",
			"\t}",
			"",
			"\t/* The item after this one. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_next({item} &item)"
			" const noexcept",
			"\t{",
			*([f"\t\tconst {item} held = item;",
			   "",
			   f"\t\treturn {name}_read(held.next, {onward}item);"]
			  if grammar.tag_running else
			  [f"\t\treturn {name}_read(item.next, item);"]),
			"\t}",
			"",
			"\t/* How many items are present. A walk: nothing in the region",
			"\t * records a count. */",
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			f"\t\t{item} item{{}};",
			"\t\tstd::uint32_t n = 0;",
			f"\t\t::situ::rt::err e = {name}_first(item);",
			"",
			"\t\twhile (e == ::situ::rt::err::ok) {",
			"\t\t\tn += 1;",
			f"\t\t\te = {name}_next(item);",
			"\t\t}",
			"\t\treturn n;",
			"\t}",
			"",
			# What `check` asks and the count cannot say: the walk stops at
			# the first item it cannot read, so a cut item and a `default:
			# error` arm both read as the region ending there (26.737).
			"\t/* Whether the items fill the region exactly: `ok` where the",
			"\t * walk ends at the region's end, and otherwise the error that",
			"\t * stopped it -- `bounds` for an item the frame cuts short,",
			"\t * `constraint` for one the schema says is an error"
			+ (", or" if admitted or single or ordered else ". */"),
			*(["\t * for a tag outside `known`, which `unknown = error`"
			   + (" refuses, or" if single or ordered else " refuses. */")]
			  if admitted else []),
			*(["\t * for a second item with a tag `duplicate_tags = error`"
			   + (" admits once, or" if ordered else " admits once. */")]
			  if single else []),
			*(["\t * for an item out of `ordering = ascending` order. */"]
			  if ordered else []),
			f"\t[[nodiscard]] ::situ::rt::err {name}_whole() const noexcept"
			if not deep else
			f"\t[[nodiscard]] ::situ::rt::err {name}_whole_within("
			"std::uint32_t situ_deep) const noexcept",
			"\t{",
			f"\t\t{item} item{{}};",
			f"\t\tstd::uint32_t end = {start};",
			*[f"\t\tstd::uint32_t seen_{tag} = 0;" for tag in single],
			*(["\t\tstd::uint64_t last = 0;"] if ordered else []),
			f"\t\t::situ::rt::err e = {name}_first(item);",
			"",
			"\t\twhile (e == ::situ::rt::err::ok) {",
			*([f"\t\t\tif ({unknown}) {{",
			   "\t\t\t\treturn ::situ::rt::err::constraint;",
			   "\t\t\t}"] if admitted else []),
			*[line for tag in single for line in (
				f"\t\t\tif ({keyed} == {tag}u && ++seen_{tag} > 1u) {{",
				"\t\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t\t}")],
			*([f"\t\t\tif (static_cast<std::uint64_t>({keyed}) < last) {{",
			   "\t\t\t\treturn ::situ::rt::err::constraint;",
			   "\t\t\t}",
			   f"\t\t\tlast = static_cast<std::uint64_t>({keyed});"]
			  if ordered else []),
			*[line for one in typed
			  for line in self._typed_check(one, keyed,
			                                    grammar.selector)],
			"\t\t\tend = item.next;",
			f"\t\t\te   = {name}_next(item);",
			"\t\t}",
			*([f"\t\tif (end < raw_.limit && {name}_end_len(end) != 0u) {{",
			   "\t\t\treturn ::situ::rt::err::ok;",
			   "\t\t}"] if grammar.end is not None else []),
			"\t\treturn end >= raw_.limit ? ::situ::rt::err::ok : e;",
			"\t}",
			*(["",
			   f"\t[[nodiscard]] ::situ::rt::err {name}_whole() const noexcept",
			   "\t{",
			   f"\t\treturn {name}_whole_within(0u);",
			   "\t}"] if deep else []),
			*([
			"",
			f"\t/* How many bytes `{name}` occupies, its end tag included:",
			"\t * what places a member after it (26.1261). */",
			f"\t[[nodiscard]] std::uint32_t {name}_len() const noexcept",
			"\t{",
			f"\t\t{item} item{{}};",
			f"\t\tconst std::uint32_t begin = {start};",
			"\t\tstd::uint32_t end = begin;",
			f"\t\t::situ::rt::err e = {name}_first(item);",
			"",
			"\t\twhile (e == ::situ::rt::err::ok) {",
			"\t\t\tend = item.next;",
			f"\t\t\te   = {name}_next(item);",
			"\t\t}",
			"\t\tif (begin > raw_.limit) {",
			"\t\t\treturn 0u;",
			"\t\t}",
			f"\t\tif (end < raw_.limit && {name}_end_len(end) != 0u) {{",
			f"\t\t\treturn end + {name}_end_len(end) - begin;",
			"\t\t}",
			"\t\treturn situ_remaining_u32(raw_.limit, begin);",
			"\t}",
			] if grammar.end is not None else []),
		]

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
			asked = ("validate()" if typed.bound is None
			         else "validate_within(situ_deep + 1u)")
			return [
				f"\t\t\tif ({keyed} == {typed.tag}u{wired}) {{",
				*([f"\t\t\t\tif (situ_deep >= {typed.bound}u) {{",
				   "\t\t\t\t\treturn ::situ::rt::err::"
				   + ("constraint;" if typed.malformed else "depth;"),
				   "\t\t\t\t}"] if typed.bound is not None else []),
				"\t\t\t\tsitu_view_t situ_one;",
				"",
				"\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(),"
				" item.value_at, item.value_len, &situ_one) != SITU_OK) {",
				"\t\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t\t}",
				f"\t\t\t\tconst ::situ::rt::err situ_held = ::{self.namespace}::"
				f"{self._struct_class(typed.struct)}(situ_one).{asked};",
				"\t\t\t\tif (situ_held != ::situ::rt::err::ok) {",
				"\t\t\t\t\treturn situ_held;",
				"\t\t\t\t}",
				"\t\t\t}"]
		if typed.most is not None:
			return [f"\t\t\tif ({keyed} == {typed.tag}u"
			        f" && item.value_len > {typed.most}u) {{",
			        "\t\t\t\treturn ::situ::rt::err::constraint;",
			        "\t\t\t}"]
		lines = [f"\t\t\tif ({keyed} == {typed.tag}u) {{",
		         f"\t\t\t\tif (item.value_len % {width}u != 0u) {{",
		         "\t\t\t\t\treturn ::situ::rt::err::constraint;",
		         "\t\t\t\t}"]
		if typed.struct is not None:
			lines += [
				"\t\t\t\tfor (std::uint32_t situ_k = 0; situ_k <"
				f" item.value_len; situ_k += {width}u) {{",
				"\t\t\t\t\tsitu_view_t situ_one;",
				"",
				"\t\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(),"
				f" item.value_at + situ_k, {width}u, &situ_one) != SITU_OK) {{",
				"\t\t\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t\t\t}",
				f"\t\t\t\t\tconst ::situ::rt::err situ_held = ::{self.namespace}::"
				f"{self._struct_class(typed.struct)}(situ_one).validate();",
				"\t\t\t\t\tif (situ_held != ::situ::rt::err::ok) {",
				"\t\t\t\t\t\treturn situ_held;",
				"\t\t\t\t\t}",
				"\t\t\t\t}"]
		return lines + ["\t\t\t}"]

	def _tlv_by_name(self, grammar: TlvGrammar, item: str,
			name: str) -> list[str]:
		"""`find`, and one accessor per tag the schema names."""
		if not grammar.known:
			return []

		keyed = (f"item.{part_name(grammar.identity)}" if grammar.identity
		         else "static_cast<std::uint32_t>(item.tag)")
		named = (f"the part `{grammar.identity}` decodes to" if grammar.identity
		         else "the raw tag")

		lines = [
			"",
			f"\t/* The first item whose tag is `tag`, matched against {named}",
			"\t * (decision 0023). O(n): the region is walked from the start,",
			"\t * which is what `access = Sequential` costs. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_find(std::uint32_t tag,"
			f" {item} &item) const noexcept",
			"\t{",
			f"\t\t::situ::rt::err e = {name}_first(item);",
			"",
			"\t\twhile (e == ::situ::rt::err::ok) {",
			f"\t\t\tif ({keyed} == tag) {{",
			"\t\t\t\treturn ::situ::rt::err::ok;",
			"\t\t\t}",
			f"\t\t\te = {name}_next(item);",
			"\t\t}",
			"\t\treturn e;",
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
				f"\t/* `{known.name}`: {described}. */",
				f"\t[[nodiscard]] ::situ::rt::err {bare_name(known.name)}"
				f"({item} &item) const noexcept",
				"\t{",
				f"\t\treturn {name}_find({known.tag}u, item);",
				"\t}",
			])

		return lines

	def _tlv_typed(self, placement: Placement, grammar: TlvGrammar, item: str,
			name: str) -> list[str]:
		"""A `known` item's value, read as its `type` (`situc.tlv_read`)."""
		keyed = (f"item.{part_name(grammar.identity)}" if grammar.identity
		         else "item.tag")
		lines: list[str] = []
		for held in tlv_read.typed_reads(
				placement, self.schema, self.resolved.structs,
				self._tlv_tag_varint(placement)):
			known  = held.known
			called = f"{name}_{'next' if held.run else 'value'}_{c_name(known.name)}"
			ctype  = self._typed_ctype(held)
			said   = known.type_name
			taken  = (f"const {item} &item, ::situ::rt::cursor &cursor,"
			          f" {ctype} &out" if held.run
			          else f"const {item} &item, {ctype} &out")
			unlike = [f"{keyed} != {known.tag}u"]
			if held.wires is not None:
				tests = " && ".join(
					f"item.{part_name(grammar.selector or '')} != {label}u"
					for label in held.wires)
				unlike.append(f"({tests})" if len(held.wires) > 1 else tests)
			lines += [
				"",
				*([f"\t/* The next `{said}` in the value of a `{known.name}`",
				   "\t * item: the first for a new cursor, `bounds` once the value",
				   "\t * is over. `constraint` where the item is not one of these,",
				   "\t * or its value ends inside an element. */"] if held.run else
				  [f"\t/* The value of a `{known.name}` item, one `{said}`.",
				   "\t * `constraint` where the item is not one of these, or its",
				   "\t * value is not exactly one. */"]),
				f"\t[[nodiscard]] ::situ::rt::err {called}({taken}) const noexcept",
				"\t{",
				*(["\t\tconst std::uint32_t at = cursor.at;"] if held.run else []),
				f"\t\tif ({' || '.join(unlike)}) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
				*(["\t\tif (at >= item.value_len) {",
				   "\t\t\treturn ::situ::rt::err::bounds;",
				   "\t\t}"] if held.run else []),
				*self._typed_value(held, placement),
				"\t}",
			]
		return lines

	def _typed_ctype(self, held: TypedRead) -> str:
		"""What a typed read hands out; an enum's is its number, as a
		member's getter hands it."""
		if held.element == "struct":
			return (f"::{self.namespace}::"
			        f"{self._struct_class(held.known.type_name or '')}")
		if held.scalar is not None:
			return self._ctype(held.scalar)
		assert held.varint is not None
		return ("std::int64_t"
		        if held.varint.transform is ast.VarintTransform.ZIGZAG
		        else "std::uint64_t")

	def _typed_value(self, held: TypedRead,
			placement: Placement) -> list[str]:
		"""The body: the value held to its extent, and read."""
		at    = "item.value_at + at" if held.run else "item.value_at"
		room  = "item.value_len - at" if held.run else "item.value_len"
		ctype = self._typed_ctype(held)
		wrong = ["\t\t\treturn ::situ::rt::err::constraint;", "\t\t}"]
		done  = "\t\treturn ::situ::rt::err::ok;"

		def on(width: str) -> list[str]:
			return ([f"\t\tcursor.at = at + {width};",
			         "\t\tcursor.n  = cursor.n + 1u;"] if held.run else [])

		if held.element == "varint":
			assert held.varint is not None
			value = ("situ_zigzag_decode(raw)" if held.varint.transform
			         is ast.VarintTransform.ZIGZAG else "raw")
			return [
				"\t\tstd::uint64_t raw = 0;",
				f"\t\tconst std::uint32_t used ="
				f" situ_{varint_stem(held.varint)}_get(situ_base(raw_) + {at},"
				f" {room}, {varint_limits(held.varint, 'u')}, &raw);",
				"\t\tif (used == 0u"
				+ ("" if held.run else " || used != item.value_len") + ") {",
				*wrong,
				*self._tlv_spelled(held.varint, "raw", "\t\t"),
				f"\t\tout = static_cast<{ctype}>({value});",
				*on("used"), done]

		if held.element == "struct":
			short = (f"{room} < {held.width}u" if held.run or held.fills
			         else f"item.value_len != {held.width}u")
			return [
				*([f"\t\tif ({short}) {{", *wrong] if held.width else []),
				"\t\tsitu_view_t one;",
				f"\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(),"
				f" {at}, {f'{held.width}u' if held.run else 'item.value_len'},"
				" &one);",
				"\t\tif (e != SITU_OK) {",
				"\t\t\treturn static_cast<::situ::rt::err>(e);",
				"\t\t}",
				f"\t\tout = {ctype}(one);",
				*on(f"{held.width}u"), done]

		assert held.scalar is not None
		one = tlv_read.element_placement(placement, held)
		if held.element == "number":
			order = _bit_assembly(one.endian)
			raw   = (f"situ_bits_get_{order}(situ_base(raw_) + item.value_at,"
			         " 0, item.value_len * 8u)")
			if held.scalar.signed:
				raw = f"situ_sign_extend({raw}, item.value_len * 8u)"
			return [
				f"\t\tif (item.value_len > {held.width}u) {{", *wrong,
				f"\t\tout = item.value_len == 0u ? static_cast<{ctype}>(0)"
				f" : static_cast<{ctype}>({raw});", done]
		return [
			(f"\t\tif ({room} < {held.width}u) {{" if held.run
			 else f"\t\tif (item.value_len != {held.width}u) {{"), *wrong,
			f"\t\tout = {self._load(held.scalar, one, at)};",
			*on(f"{held.width}u"), done]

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
			return [f"\t * `{codec}` has no `impl`, so there is nothing to"
			        f" call yet."]

		unit = ("bits" if decode_counts_bits(self.codecs.get(codec))
		        else "bytes")
		return [f"\t * Decode the bytes above by calling `{symbol}` from"
		        f" the C runtime;",
		        f"\t * its count is in {unit} (decision 0017)."]

	def _coded_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The encoded bytes of a coded region, and the decode beside them.

		A region with no delimiter answered `REGION` in the shared classifier
		and this backend emitted nothing, so the bytes on the wire were
		unreachable -- odd for a treat-as-bytes region, and true only of that
		case: the scan path emits a pointer for the delimited one.
		"""
		name  = bare_name(local_name(struct, placement))
		start = self._offset_expression(struct, placement)
		# A size the message states is the extent, `remaining` included
		# (26.1503): a PNG zTXt's text runs to its chunk's end.
		if start is None or placement.size_bits % BITS_PER_BYTE \
				or (placement.size_max_bits is None
				    and traverse.stated_region(placement) is None):
			return ["", f"\t/* No accessor for {placement.path}: its encoded",
			        f"\t * extent is {placement.codec}'s to report.",
			        *self._undecoded_note(placement), "\t */"]

		# The interior's extent through the codec's expansion
		# (`traverse.region_extent`), not the region's minimum: a region whose
		# interior the data sizes reported zero bytes, in all four backends
		# and with no refusal (26.35). A fixed interior is unaffected -- its
		# minimum is its extent.
		size = self._region_length(struct, placement)
		if size is None:
			return ["", f"\t/* No accessor for {placement.path}: its encoded",
			        f"\t * extent is {placement.codec}'s to report.",
			        *self._undecoded_note(placement), "\t */"]

		lines = [
			"",
			f"\t/* {placement.path} is `{placement.codec}` output: the bytes on",
			"\t * the wire rather than the value. What they mean is behind the",
			"\t * transform (13.5), which is what `stage = TransformTime`"
			" says. */",
			f"\t[[nodiscard]] ::situ::rt::bytes {name}() const noexcept",
			"\t{",
			# Clamped like every other length the message decides: the
			# interior is sized by fields an attacker fills in, and a span is
			# a pointer that carries one.
			f"\t\treturn ::situ::rt::bytes(situ_base(raw_) + ({start}),",
			f"\t\t\tsitu_min_u32({size},"
			f" situ_remaining_u32(raw_.limit, {start})));",
			"\t}",
		]

		return lines + self._decode_accessor(struct, placement, f"({size})")

	def _coded_delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A region found by scanning and then decoded (section 13.6).

		Scan first, decode second, and the order is the protocol's: a stuffing
		code protects its own terminator, so the sequence is unambiguous in the
		encoded bytes and would not be in the decoded ones. This backend
		emitted the bytes and said nothing at all about the transform, so a
		reader had no way to know they were not the value.
		"""
		name    = bare_name(local_name(struct, placement))
		decoded = self._decode_accessor(struct, placement, f"{name}_len()")

		about = ([("\t * The decoded bytes are below: the transform is derived"
		           " from the"),
		          f"\t * kernel, so the length is {placement.codec}'s to report"
		          " and not this",
		          "\t * header's to guess."] if decoded else
		         [("\t * There is no accessor for the decoded bytes: the"
		           " transform is the"),
		          f"\t * caller's to run, and its length is {placement.codec}'s"
		          " to report",
		          "\t * rather than this header's to guess."])

		return [
			"",
			f"\t/* {placement.path} is `{placement.codec}` output, and the"
			" bytes above",
			"\t * are the encoded form.",
			"\t *",
			*about,
			"\t *",
			"\t * The scan runs on the encoded bytes, which is the order the",
			"\t * format specifies -- a stuffing code protects its own",
			"\t * terminator, so the sequence is unambiguous here and would",
			"\t * not be after decoding. */",
			*decoded,
		]

	def _decode_accessor(self, struct: ResolvedStruct, placement: Placement,
			encoded: str) -> list[str]:
		"""The decoded bytes, into a buffer the caller owns.

		`encoded` is how many bytes the wire form occupies -- a constant for a
		sized region, the scan's own length for a delimited one. Not the span:
		the span includes the delimiter, and the delimiter is not the codec's
		to transform.
		"""
		codec = self.codecs.get(placement.codec or "")
		if codec is None:
			return []

		# A tier-1 codec is bound to an implementation and to the ABI of
		# 13.2a, which is a settled shape whatever the algorithm -- so a
		# region with an `extern` impl decodes here too, where before it
		# handed back its bytes and nothing else (26.35).
		symbol = decoder_symbol(self.schema, placement.codec or "")
		if symbol is not None:
			return self._extern_decode(struct, placement, codec, symbol,
			                           encoded)

		if not decodes_here(codec):
			return []

		# `decode_ratio`, not `codec.ratio`: a length-preserving kernel
		# declares no ratio and its decoded size is the encoded one.
		ratio = decode_ratio(codec)
		if ratio is None or ratio[0] == 0:
			return []

		name    = bare_name(local_name(struct, placement))
		bound   = decode_bound(codec, placement)
		bitwise = decode_counts_bits(codec)
		scale   = " * 8u" if bitwise else ""
		unscale = " / 8u" if bitwise else ""

		return [
			"",
			"\t/* The decoded bytes, into a buffer the caller owns. Nothing",
			"\t * here allocates, so the capacity is a parameter.",
			"\t *",
			*(
			  # A BOUNDED ratio yields 1:1 from `decode_ratio` -- it is the
			  # only safe upper bound -- but a stuffing code does not
			  # preserve length, so it needs its own sentence rather than
			  # the preserving one.
			  [f"\t * `{placement.codec}` stuffs bytes in, so decoding takes"
			   " them out and",
			   "\t * never puts more back. The value is at most as long as"
			   " the wire",
			   "\t * form. A short buffer is refused rather than"
			   " half-filled. */"]
			  if getattr(codec, "expansion", None)
			  is ast.Expansion.RATIO_BOUNDED else
			  [f"\t * `{placement.codec}` preserves length, so the value is"
			   " exactly as",
			   "\t * long as the wire form. A short buffer is refused rather",
			   "\t * than half-filled. */"]
			  if ratio == (1, 1) else
			  [f"\t * `{placement.codec}` is {ratio[0]}:{ratio[1]}, so the"
			   " value is that much",
			   "\t * smaller than the wire form. A short buffer is refused"
			   " rather",
			   "\t * than half-filled. */"]),
			*([f"\tstatic constexpr std::uint32_t {name}_decoded_max ="
			   f" {bound}u;"] if bound is not None else []),
			f"\t[[nodiscard]] ::situ::rt::err {name}_decode(std::uint8_t *out,",
			"\t\t\tstd::uint32_t cap, std::uint32_t &len) const noexcept",
			"\t{",
			f"\t\tconst std::uint32_t encoded = {encoded};",
			f"\t\tconst std::uint32_t need = encoded * {ratio[1]}u"
			f" / {ratio[0]}u;",
			"",
			"\t\tif (cap < need) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\tlen = situ_{c_name(placement.codec or '')}_decode("
			f"{name}().data(),",
			f"\t\t\tencoded{scale}, out){unscale};",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]

	def _unplaceable_coverage(self, placement: Placement) -> list[str]:
		"""Why no scattered accessor exists when a covered offset is unknown.

		C's copy carries the reasoning: a span is an address and a length, and
		a member the layout could not place has no address to put in the list.
		"""
		covered = ", ".join(f"`{name}`" for name in placement.coded_covers)
		return [
			"",
			f"\t/* No transform accessor for {placement.path}: it covers"
			f" {covered},",
			"\t * and one of those does not sit at an offset this layout can",
			"\t * fix. The scattered ABI (13.2b) takes a list of spans, and a",
			"\t * span is an address and a length. */",
		]

	def _scattered_transform(self, struct: ResolvedStruct, placement: Placement,
			symbol: str, runs: list[tuple[Placement, Placement]],
			encoded: str) -> list[str]:
		"""A region whose transform covers spans outside it (13.2b, 14.1a).

		In place and over a span list, for the reasons C's copy gives. Not
		`const`, because it mutates the bytes the view is over -- the setters
		next to it are not const either, and this is a write.
		"""
		name  = bare_name(local_name(struct, placement))
		names = ", ".join(f"`{one}`" for one in placement.coded_covers)

		# 14.1b, as C's copy explains: `before` means the tag covers this
		# transform's output, so applying it leaves the tag stale and the
		# method takes the message that has to record it.
		order = next((attr.value.name for attr in placement.attrs
		              if attr.name == "tag_order"
		              and isinstance(attr.value, ast.NameRef)), None)
		tags  = sorted({tag for held in struct.layout.placements
		                if held is placement
		                or held.name in placement.coded_covers
		                for tag in held.covered_by})
		stales = order == "before" and bool(tags)
		params = "::situ::rt::message &owner" if stales else ""

		out = [
			"",
			f"\t/* Apply and remove {placement.codec} across {placement.path}",
			f"\t * and {names}, in place, over the spans below (13.2b).",
			"\t *",
			"\t * Every run in one call: a mask derived per call is a"
			" different",
			"\t * transform, which is what a `covers` clause asks for and why"
			" it",
			"\t * does not decompose into one call per span. */",
		]

		for direction in ("encode", "decode"):
			out += [
				f"\t[[nodiscard]] ::situ::rt::err {name}_{direction}_spans("
				f"{params}) noexcept",
				"\t{",
				f"\t\tsitu_span_t spans[{len(runs)}];",
			]
			for index, (first, last) in enumerate(runs):
				assert first.offset_bits is not None
				assert last.offset_bits is not None
				lead = (last.offset_bits - first.offset_bits) // 8
				tail = (encoded if last is placement
				        else f"{last.size_bits // 8}u")
				size = f"{lead}u + {tail}" if lead else tail
				out += [
					f"\t\tspans[{index}].base = situ_base(raw_)"
					f" + {first.offset_bits // 8}u;",
					f"\t\tspans[{index}].len  = {size};",
				]
			if not stales:
				out += [
					"\t\treturn static_cast<::situ::rt::err>(",
					f"\t\t\t{symbol}_{direction}_spans(spans,"
					f" {len(runs)}u));",
					"\t}",
				]
				continue

			bits = self._dirty_bits(struct, placement)
			out += [
				"\t\tconst auto err = static_cast<::situ::rt::err>(",
				f"\t\t\t{symbol}_{direction}_spans(spans, {len(runs)}u));",
				"\t\tif (err != ::situ::rt::err::ok) {",
				"\t\t\treturn err;",
				"\t\t}",
				f"\t\towner.mark_dirty({bits});",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]

		return out

	def _extern_decode(self, struct: ResolvedStruct, placement: Placement,
			codec: ast.CodecDecl, symbol: str, encoded: str) -> list[str]:
		"""The decode of a tier-1 region, through the ABI its `impl` binds.

		Declared at file scope with C linkage by `_extern_declarations`: a
		linkage specification is not allowed in a block, so it cannot go
		inside the class that calls it -- the same reason the derived decoder
		is declared there.
		"""
		name  = bare_name(local_name(struct, placement))
		bound = decode_bound(codec, placement)
		start = f"{name}().data()"

		# A `covers` clause takes the scattered form of the ABI instead
		# (13.2b): in place, over a span list, whatever the layout does.
		if placement.coded_covers:
			runs = coded_spans(struct, placement)
			if runs is None:
				return self._unplaceable_coverage(placement)
			return self._scattered_transform(struct, placement, symbol,
			                                 runs, encoded)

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
					f"\t/* The decoded bytes of {placement.path}, at most"
					f" `[max]`, {most_stated},",
					"\t * into a buffer the caller owns of at least that"
					" size: longer",
					f"\t * output is `{symbol}_decode`'s refusal (26.1503). */",
					f"\tstatic constexpr std::uint32_t {name}_decoded_max ="
					f" {most_stated}u;",
					f"\t[[nodiscard]] ::situ::rt::err {name}_decode(std::uint8_t"
					" *out,",
					"\t\t\tstd::uint32_t cap, std::uint32_t &len) const noexcept",
					"\t{",
					f"\t\tif (cap < {name}_decoded_max) {{",
					"\t\t\treturn ::situ::rt::err::bounds;",
					"\t\t}",
					"\t\tconst ::situ::rt::err got = static_cast<::situ::rt::err>(",
					f"\t\t\t{symbol}_decode({start}, {encoded}, out,"
					f" {name}_decoded_max, &len));",
					"\t\tif (got != ::situ::rt::err::ok) {",
					"\t\t\treturn got;",
					"\t\t}",
					*self._decoded_check(struct, placement),
					"\t}",
				]
			if rule is None or any(one is None for one in lengths):
				return ["",
				        f"\t/* No decode for {placement.path}: its interior's"
				        " size is not one",
				        "\t * this can read before decoding (26.1498). */"]
			want = " + ".join(
				[f"static_cast<std::int64_t>({rule.constant})"]
				+ [f"static_cast<std::int64_t>({one})" for one in lengths])
			most = traverse.decoded_max(struct, placement)
			return [
				"",
				f"\t/* The decoded bytes of {placement.path}, into a buffer"
				" the caller",
				"\t * owns and of at least the size the message states for"
				" them (26.1498).",
				f"\t * `{placement.codec}` is a tier-1 codec: `{symbol}_decode`"
				" is handed",
				"\t * exactly that size, so longer output is its refusal and"
				" shorter is",
				"\t * a constraint. */",
				*([f"\tstatic constexpr std::uint32_t {name}_decoded_max ="
				   f" {most}u;"] if most is not None else []),
				f"\t[[nodiscard]] std::uint32_t {name}_decoded_len() const"
				" noexcept",
				"\t{",
				f"\t\treturn ::situ::rt::nonneg({want});",
				"\t}",
				f"\t[[nodiscard]] ::situ::rt::err {name}_decode(std::uint8_t"
				" *out,",
				"\t\t\tstd::uint32_t cap, std::uint32_t &len) const noexcept",
				"\t{",
				f"\t\tconst std::uint32_t want = {name}_decoded_len();",
				"\t\tif (cap < want) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"\t\tconst ::situ::rt::err got = static_cast<::situ::rt::err>(",
				f"\t\t\t{symbol}_decode({start}, {encoded}, out, want, &len));",
				"\t\tif (got != ::situ::rt::err::ok) {",
				"\t\t\treturn got;",
				"\t\t}",
				"\t\tif (len != want) {",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
				*self._decoded_check(struct, placement),
				"\t}",
			]

		return [
			"",
			f"\t/* The decoded bytes of {placement.path}, into a buffer the",
			"\t * caller owns. Nothing here allocates, so the capacity is a",
			"\t * parameter.",
			"\t *",
			f"\t * `{placement.codec}` is a tier-1 codec: `{symbol}_decode` is"
			" the",
			"\t * implementation this schema binds, and its error is its own"
			" to",
			"\t * report (13.1, 13.2a). */",
			*([f"\tstatic constexpr std::uint32_t {name}_decoded_max ="
			   f" {bound}u;"] if bound is not None else []),
			f"\t[[nodiscard]] ::situ::rt::err {name}_decode(std::uint8_t *out,",
			"\t\t\tstd::uint32_t cap, std::uint32_t &len) const noexcept",
			"\t{",
			f"\t\treturn static_cast<::situ::rt::err>({symbol}_decode(",
			f"\t\t\t{start}, {encoded}, out, cap, &len));",
			"\t}",
		]

	def _walked_here(self, placement: Placement) -> bool:
		"""Whether `_region_runs` emits this member's walk on the view.

		Asked in two places now: there, and by `_waived_region`, which has to
		leave out whatever that family already writes or the class carries two
		definitions of one name. Written once so the two lists cannot answer
		differently.
		"""
		return (placement.type_name in self.structs
		        and (is_counted_run(self.resolved.structs, placement)
		             or placement.repeat_while is not None))

	def _region_runs(self, struct: ResolvedStruct) -> list[str]:
		"""A run of records inside a region, walked from out here.

		Everything else in a sealed region is reached through the gate, and a
		run is too -- but how far it *reaches* is not a question about the
		plaintext: it is what places the members after the region and what the
		tag covering it has to span. `own_entries` drops a dotted path, so
		this class had no walk at all while its own `mac()` named one, and the
		header did not compile. C emits the same family on the view for the
		same reason.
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
			if not self._walked_here(placement):
				continue
			walks = self._variable(struct, placement)
			if traverse.behind_the_gate(placement):
				# Its length places what follows; its elements are the
				# gate's, and were handed out here unverified (26.1524).
				name  = bare_name(local_name(struct, placement))
				walks = measuring(walks, (f"{name}_at", f"{name}_next"))
			lines.extend(walks)
		return lines

	def _covered_nested_setters(self, struct: ResolvedStruct) -> list[str]:
		"""A covered write for a field of a *nested* struct, on the parent.

		`own_entries` drops a dotted path, and a nested struct's fields have
		one -- so a covered field inside one never reached the branch above,
		and the only way to write it was the nested type's own setter, which
		marks nothing. The map says `auth = Covered(t)` about that field and
		14.2 says a covered write leaves `t` stale, so a backend with no
		marking path does not have the operation the map describes.

		C has flattened these onto the parent since the machinery landed;
		this backend, Rust and Python did not, and nothing compared writes
		until now (26.35). The nested type keeps its own plain setter, which
		is right: `inner` may be used where no tag covers it, and the type
		cannot know.
		"""
		covered = [entry for entry in struct.entries
		           if "." in local_name(struct, entry.placement)
		           and entry.placement.covered_by
		           and entry.placement.scalar is not None
		           and entry.placement.kind == "field"
		           # Not a `parameter`: it occupies no bytes and the caller
		           # supplies it, so there is nothing to write. It arrives
		           # with `offset_bits` 0 like anything at the start of its
		           # struct, so this emitted `set_k_b` storing at the
		           # nested member's base -- the first byte of the member
		           # after it (26.818 in C, 26.821 here).
		           and not entry.placement.parameter
		           # Nor a nested member's interior at a dynamic offset:
		           # this struct emits offset functions for ITS members,
		           # not for the interior of one of them, so the offset it
		           # summed here was the parent's chain and not the child's.
		           # `set_k_mark` came out `16 + k_extent()`, where 16 is
		           # the TAG's width, against an answer of `k`'s offset
		           # plus `mark`'s offset inside `kid`.
		           and not not_written_from_here(
		               struct, self.resolved.structs, entry.placement)
		           and entry.placement.array_count is None
		           and entry.placement.sized_by is None
		           and entry.vector.get(Axis.MUTATE).base in ("InPlaceFixed",
		                                                      "InPlaceSlack")]
		lines: list[str] = []

		for entry in covered:
			placement = entry.placement
			scalar    = placement.scalar
			assert scalar is not None

			# A sealed member is not written from out here: the interior is
			# behind the gate of 14.3, and this wrote it at its plaintext
			# offset from the outer view. C has demanded the gate since the
			# machinery landed. The gated setter goes with the interior.
			if placement.sealed_by is not None:
				continue

			name  = bare_name(local_name(struct, placement))
			ctype = self._field_ctype(placement)
			what  = ", ".join(placement.covered_by)
			bits  = self._dirty_bits(struct, placement)

			# The offset may be the message's, and a field of a nested struct
			# behind a variable-length member has a *frame-relative* one --
			# measured from the nested struct rather than from this view.
			owner = dynamic_frame_owner(struct, placement)
			start = self._offset_expression(struct, owner or placement)
			if placement.offset_bits is None or owner is not None:
				if start is None:
					lines.extend([
						"",
						f"\t/* No set_{name}(): this backend cannot resolve",
						f"\t * where {placement.path} starts. */",
					])
					continue
				at: str | None = (f"({start}) + {placement.offset_bytes}"
				                  if owner is not None else f"({start})")
			else:
				at = None

			# ...and the offset is the message's, so the frame is not known
			# to hold it. Every other dynamic setter says this; the covered
			# one wrote whatever the sum came to.
			# And so is a constant one past the struct's minimum -- an arm's
			# member -- which stored past a frame too short for its arm
			# (26.1472).
			width = max(1, scalar.bits // BITS_PER_BYTE)
			reach = at if at is not None else (
				str(placement.offset_bytes)
				if traverse.past_the_minimum(struct, placement) else None)
			guard = ([] if reach is None else [
				f"\t\tif (!situ_in_bounds(::situ::rt::view::raw(), {reach}, {width})) {{",
				"\t\t\treturn;",
				"\t\t}",
			])
			lines.extend([
				"",
				f"\t/* {placement.path} is under {what}, so writing it here",
				"\t * marks the bit. Its own type's setter cannot: `"
				f"{placement.type_name}` may sit",
				"\t * where nothing covers it. */",
				f"\tvoid set_{name}(::situ::rt::message &owner, {ctype} value)"
				" noexcept",
				"\t{",
				*guard,
				f"\t\t{self._store(scalar, placement, 'value', at)}",
				f"\t\towner.mark_dirty({bits});",
				"\t}",
			])

		return lines

	def _arm_accessors(self, struct: ResolvedStruct) -> list[str]:
		"""Each variant arm's members, guarded by the discriminant (9.6).

		Walked explicitly because an arm's member is nested by path and
		`own_entries` rightly leaves it out -- but an arm is not a type, so
		there is no other section it could be emitted in.
		"""
		lines: list[str] = []
		for variant in own_members(struct):
			if variant.kind != "variant":
				continue
			if offset_unresolvable(self.resolved.structs, struct, variant):
				lines.extend(["", f"\t/* No accessors for the arms of"
				              f" `{variant.name}`: it stands behind",
				              "\t * a member nobody can measure. */"])
				continue
			for arm, member in arm_members(struct, variant):
				if member is None:
					continue
				held = self._arm_member(struct, variant, arm, member)
				lines.extend(held)
				lines.extend(self._measured_from(struct, member, held))
		return lines

	def _arm_typed(self, scalar: ScalarType, placement: Placement,
			struct: ResolvedStruct) -> str:
		"""An arm's value, in the type the schema declared for it.

		One line of difference from the raw load, and it is the member
		path's own line rather than a second spelling of it: an enum-typed
		field's read is the number `static_cast` to the enum. Kept as a
		helper so the arm and the member cannot drift about which types get
		the cast.
		"""
		load = self._load(
			scalar, placement,
			self._offset_expression(struct, placement)
			if placement.offset_bits is None else None)
		if placement.type_name in self.enums:
			return f"static_cast<{self._field_ctype(placement)}>({load})"
		return load

	def _arm_since(self, struct: ResolvedStruct, placement: Placement,
			selected: bool) -> str:
		"""The `[since]` half of an arm's gate, or nothing (26.424).

		An arm the message's own version predates is ABSENT in exactly the
		sense the discriminant test already answers, so the two belong in
		one condition. This backend builds that test inline in two places
		rather than sharing a helper the way C, Rust and Python do, so the
		version half is shared instead and both sites ask for it.

		`selected` picks the polarity: an accessor refuses the arm that is
		absent and a check runs for the arm that is present, and the
		version condition inverts with them.
		"""
		if not placement.since or not placement.version_field:
			return ""
		reads = self._over_fields(struct, placement.version_field)
		return (f" && {reads} >= {placement.since}u" if selected
		        else f" || {reads} < {placement.since}u")

	def _region_reads(self, struct: ResolvedStruct,
			variant: Placement) -> dict[str, str] | None:
		"""How an arm's guard reads a discriminant inside a waived sealed
		region: its members are this view's, under the region's prefix,
		and `_over_fields` names them by path (26.760)."""
		if not in_a_region(struct, variant):
			return None
		region = variant.path.rsplit(".", 1)[0] + "."
		return {held.name: f"this->{bare_name(local_name(struct, held))}()"
		        for held in struct.layout.placements
		        if held.path.startswith(region)
		        and "." not in held.path[len(region):]
		        and held.scalar is not None and held.array_count is None
		        and held.sized_by is None and held.radix is None
		        and held.varint is None}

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
			if line == "\t\t}" and lines[at - 1] \
					== "\t\t\treturn ::situ::rt::err::version;":
				kept += [f"\t\tif (({length}) < {needs}) {{",
				         "\t\t\treturn ::situ::rt::err::bounds;", "\t\t}"]
		return kept

	def _versioned_member(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""The accessors of a `[since]` run of structs or varint: C's
		`_versioned_member` says why they are its member's own (26.1792)."""
		arm    = entry.placement
		own    = traverse.as_a_member(struct, arm)
		stem   = bare_name(local_name(struct, own))
		reads  = self._over_fields(struct, arm.version_field or "")
		gate   = [f"\t\tif ({reads} < {arm.since}u) {{",
		          "\t\t\treturn ::situ::rt::err::version;", "\t\t}"]
		short  = (f"!situ_in_bounds(raw_, {own.offset_bytes}u,"
		          f" {own.size_bits // BITS_PER_BYTE}u)"
		          if own.radix is not None and own.is_fixed_size
		          and own.offset_bits is not None else None)
		if short is not None:
			gate += [f"\t\tif ({short}) {{",
			         "\t\t\treturn ::situ::rt::err::bounds;", "\t\t}"]
		absent = f"{reads} < {arm.since}u" + (f" || {short}" if short else "")
		none   = [f"\t\tif ({absent}) {{", "\t\t\treturn {};", "\t\t}"]
		guards = {
			"": gate, "_at": gate, "_next": gate, "_digits": none,
			"_raw": none,
			# As C's: no value where the message has no such member (26.2014).
			"_value": none, "_significand": none, "_exponent": none,
		}
		lines: list[str] = []
		guard: list[str] = []
		counted = False
		# Its eraser asks the version itself, and is written once.
		shown = replace(own, attrs=tuple(
			attr for attr in own.attrs if attr.name != "secret"))
		for line in self._member(struct, replace(entry, placement=shown)):
			lines.append(line)
			if line == "\t{":
				lines.extend(guard)
				guard = []
			if line.startswith("\t[[nodiscard]]"):
				guard = next((held for end, held in guards.items()
				              if f" {stem}{end}(" in line), [])
				counted = counted or f" {stem}_count(" in line
		if counted:
			lines.extend([
				"",
				f"\t/// How many a message from version {arm.since} on has;"
				" an older one has",
				"\t/// no such member to count.",
				f"\t[[nodiscard]] ::situ::rt::err {stem}{traverse.ASKED_COUNT}"
				"(std::uint32_t &out) const noexcept",
				"\t{", *gate,
				f"\t\tout = {stem}_count();",
				"\t\treturn ::situ::rt::err::ok;", "\t}",
			])
			self._versioned_counts.append(stem)
		return lines

	def _arm_member(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""`_arm_member_lines`, less an `if (false)` block: an
		always-present arm's refusal can never run, and is left out rather
		than written."""
		held  = next(entry for entry in struct.entries
		             if entry.placement.path == placement.path)
		erase = self._secret_erase(struct, held) \
			if placement.name.startswith(HELD) else []
		if traverse.keeps_its_accessors(self.resolved.structs, placement):
			return self._versioned_member(struct, held) + erase
		lines = self._arm_in_window(struct, variant, placement, self._arm_member_lines(struct, variant, arm, placement))
		kept: list[str] = []
		closing: str | None = None
		for line in lines:
			if closing is not None:
				if line == closing:
					closing = None
				continue
			if line.strip() == "if (false) {":
				closing = line[:len(line) - len(line.lstrip())] + "}"
				continue
			kept.append(line)
		return kept + erase

	def _arm_absent(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> str:
		"""The test that this arm is not the one present: the accessor
		answers `version` on it, and `validate` asks it before the accessor
		(26.1215), so the two cannot disagree about a `default`."""
		held = self._disc(struct, variant,
		                         extra=self._region_reads(struct, variant))
		if arm.value is None:
			# A default with no `case` beside it is ALWAYS present -- how one
			# struct is framed by a length the message carries -- so it is
			# never absent, and `_arm_member` drops the refusal (openmlx4,
			# 2026-11-19: this returned nothing, so no accessor).
			matched = matched_values(variant)
			test = ("(" + " || ".join(_is(held, one.value)
			                          for one in matched) + ")"
			        if matched else "false")
		else:
			test = _is_not(held, arm.value)

		older = self._arm_since(struct, placement, selected=False)
		if older:
			test = older[len(" || "):] if test == "false" \
				else f"({test}{older})"
		return test

	def _arm_member_lines(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""One arm member, behind the test that its arm is the one present.

		Reading another arm's bytes stays inside the view -- the extent
		bounds it -- and means nothing, which is a wrong answer rather than a
		fault. `err::version` is what `default: error` returns, being the
		same mistake from the other end.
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
			return ["", f"\t/* {placement.path} is reserved: no accessor,"
			        " and a pad is a run", "\t * the message sizes, so"
			        " there is no value to hand back. */"]

		test = self._arm_absent(struct, variant, arm, placement)

		# AN ARM PLACED BY `at`: the located member, behind the arm's test.
		# See the C backend (26.1044).
		if placement.located is not None:
			located = self._located(struct, placement)
			opened  = located.index("\t{")
			return [
				"",
				f"\t/* {placement.path}, present when the discriminant selects"
				f" `{arm_label(arm)}`. */",
				*located[:opened + 1],
				f"\t\tif ({test}) {{",
				"\t\t\treturn ::situ::rt::err::version;",
				"\t\t}",
				"\t\tif (msg == nullptr) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				*located[opened + 1:],
			]

		name   = bare_name(local_name(struct, placement))
		scalar = placement.scalar
		start  = self._offset_expression(struct, placement)
		if start is None:
			return []

		head = [
			"",
			f"\t/* {placement.path}, present when the discriminant selects"
			f" `{arm_label(arm)}`. */",
		]
		refuse = [f"\t\tif ({test}) {{",
		          "\t\t\treturn ::situ::rt::err::version;",
		          "\t\t}"]

		# `data_sized` in the guard, not just the two spellings that name a
		# count: `i32 run[n + 1]` sets neither `array_count` nor `sized_by`,
		# so an arm that is a run of values looked exactly like a scalar arm
		# and got a getter for the first element. The same sentence 26.47
		# wrote about the ordinary member dispatch, in the parallel one an
		# arm has.
		# A DELIMITED ARM (26.423), before the scalar branch below, which it
		# otherwise satisfies: `u8 line[] until "\n"` has a `scalar` and no
		# `array_count`, so it took that branch and got a ONE-BYTE getter
		# where the identical member answers a span. Not one of the four arm
		# emitters mentioned delimiters at all.
		#
		# Three functions, as the member has: `_len` and `_span` ungated,
		# because the extent arithmetic reaches them only inside its own
		# test on the discriminant and a `uint32_t` has no room to say
		# `err::version`; and the value through a gated accessor that hands
		# back a span.
		if placement.delimiters and scalar is not None:
			if traverse.framed_inside(struct, placement):
				# C's says why (26.1840).
				return ["", f"\t/* No accessor for `{placement.path}`: it ends"
				        " where its", "\t * variant does, whose size is read"
				        " from inside the region. What", "\t * `inside()` gives"
				        " reads both. */"]
			at    = self._offset_expression(struct, placement)
			if at is None:
				return [*head, f"\t/* ...and `{placement.name}` starts where"
				        " this backend cannot resolve. */"]
			cap   = self._scan_limit(struct, placement, f"({at})")
			# What a member asks the scan, an arm asks: C's 26.1836.
			many  = len(placement.delimiters) > 1
			scan  = f"{name}_raw_len" if placement.trimmed else f"{name}_len"
			start = f"situ_base(raw_) + ({at})"
			found = self._scan_expression(placement, start, cap,
			                              "took" if many else None)
			table = self._delimiter_decl(placement, "\t\t")
			took  = ["\t\tstd::uint32_t took = 0;"] if many else []
			value = start
			trims: list[str] = []
			if placement.trimmed:
				kept  = f"{name}_trim_set, {len(placement.trim_set)}u"
				value = (f"{start} + situ_trim_start({start}, {scan}(),"
				         f" {kept})")
				trims = [
					"\t/* `[trim]`: the whitespace at either end is framing,",
					"\t * so the span keeps it and the value does not. */",
					f"\tstatic constexpr std::uint8_t {name}_trim_set[] = {{"
					+ ", ".join(f"0x{byte:02X}u"
					            for byte in placement.trim_set) + "};",
					"",
					f"\t[[nodiscard]] std::uint32_t {name}_len() const noexcept",
					"\t{",
					f"\t\treturn situ_trim_len({start}, {scan}(), {kept});",
					"\t}",
					"",
				]
			return [
				*head,
				f"\t[[nodiscard]] std::uint32_t {scan}() const noexcept",
				"\t{",
				table,
				*took,
				f"\t\treturn {found};",
				"\t}",
				"",
				# `before` is a SEPARATOR belonging to neither side and
				# `until` a terminator belonging to the member it ends
				# (26.291). The arm span added the delimiter either way, so
				# `before` answered as `until` inside an arm alone (26.444).
				*(["\t/** Content plus the delimiter: where the next member",
				   "\t * starts. Where the delimiter is missing there is",
				   "\t * nothing to add -- the arm ran to the end of what"
				   " the",
				   "\t * view holds. */",
				   f"\t[[nodiscard]] std::uint32_t {name}_span()"
				   " const noexcept",
				   "\t{",
				   *([table, *took,
				      f"\t\tconst std::uint32_t content = {found};",
				      "\t\treturn content + took;"] if many else
				     [f"\t\tconst std::uint32_t content = {scan}();", "",
				      f"\t\treturn content + (content < {cap}",
				      f"\t\t\t? {len(placement.delimiter)}u : 0u);"]),
				   "\t}"]
				  if placement.delimiter_consumed else
				  ["\t/** The content alone: `before` makes the delimiter a",
				   "\t * separator belonging to neither side. */",
				   f"\t[[nodiscard]] std::uint32_t {name}_span()"
				   " const noexcept",
				   "\t{",
				   f"\t\treturn {scan}();",
				   "\t}"]),
				"",
				# The delimiter is THERE, which separates a complete frame
				# from one cut short. A delimited MEMBER has had this all
				# along and an arm had none, so the arm's own check had
				# nothing to ask (26.423). Ungated for the same reason
				# `_len` is.
				"\t/** Whether the delimiter is within the view: a frame",
				"\t * that does not hold it was cut short, and the scan",
				"\t * above stopped at the end of the view rather than at",
				"\t * the end of the member. */",
				f"\t[[nodiscard]] bool {name}_terminated()"
				" const noexcept",
				"\t{",
				f"\t\treturn {scan}() < {cap};",
				"\t}",
				"",
				*trims,
				f"\t[[nodiscard]] ::situ::rt::err {name}"
				"(::situ::rt::bytes &out) const noexcept",
				"\t{",
				*refuse,
				f"\t\tout = ::situ::rt::bytes({value},"
				f" {name}_len());",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]

		if scalar is not None and placement.array_count is None \
				and placement.sized_by is None \
				and not data_sized(placement):
			ctype = self._field_ctype(placement)
			# The arm question and the frame question are two. A struct's
			# minimum is its shortest arm's, so an arm past that minimum
			# sits outside a frame acquisition accepted -- `dnsname`'s
			# `label` is one byte at its smallest and `body_pointer_low`
			# reads byte 1. This backend read past the view for it
			# (26.325).
			span  = byte_span(placement)
			touch = (span[1] if span is not None
			         else (placement.size_bits + 7) // BITS_PER_BYTE)
			at    = self._offset_expression(struct, placement)
			bound = ([f"\t\tif (!situ_in_bounds(raw_, {at}, {touch}u)) {{",
			          "\t\t\treturn ::situ::rt::err::bounds;",
			          "\t\t}"]
			         if at is not None else [])
			return [
				*head,
				f"\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out)"
				" const noexcept",
				"\t{",
				*refuse,
				*bound,
				# The offset EXPRESSION where the arm's is dynamic, and
				# `None` only where it is a constant. `None` makes `_load`
				# fall back to `placement.offset_bytes`, whose own
				# assertion is `offset is dynamic` -- so a variant after
				# ANY data-sized member raised `AssertionError` out of
				# `situc build --target cpp`. Not a diagnostic and not a
				# wrong byte: a traceback.
				#
				# `u8 body[len]` followed by a variant is an ordinary
				# thing to write. No schema in this tree writes it, which
				# is why a crash in a common shape survived: the corpus
				# carries variants and carries data-sized runs, and never
				# one after the other (26.411's lesson, one construct
				# along).
				# CAST TO THE ARM'S DECLARED TYPE, which for an enum-typed
				# arm is the enum and not the scalar behind it. `_load`
				# answers the number; the member path wraps it in exactly
				# this `static_cast` and the arm path did not, so C++
				# refused to compile a schema with an enum-typed scalar
				# arm at all -- *cannot convert `uint8_t` to `situ::level`
				# in assignment*. C compiles the same shape only because
				# its enum is a typedef, and Rust and Python compile it
				# and hand back the raw number, losing the type the
				# schema declared (26.420).
				f"\t\tout = {self._arm_typed(scalar, placement, struct)};",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]

		if scalar is not None and scalar.bits == BITS_PER_BYTE:
			# A constant count is a length too, and `_length_expression`
			# answers only for the ones the data decides -- so `u8
			# gateway[4]`, an ICMP redirect's whole payload, was declined
			# with a note saying its length could not be computed. Four.
			length = (self._length_expression(struct, placement)
			          if placement.array_count is None
			          else f"{placement.array_count}u")
			if length is None:
				return [*head, "\t/* ...and its length is not one this can"
				        " compute. */"]
			return [
				*head,
				f"\t[[nodiscard]] ::situ::rt::err {name}"
				"(::situ::rt::bytes &out) const noexcept",
				"\t{",
				*refuse,
				# Clamped the way an ordinary run is: the length is the
				# message's, and a span is a pointer that carries one. A DNS
				# label declaring 55 bytes in a five-byte frame handed the
				# caller a 55-byte span.
				f"\t\tout = ::situ::rt::bytes(situ_base(raw_) + ({start}),",
				f"\t\t\tsitu_min_u32({length},"
				f" situ_remaining_u32(raw_.limit, {start})));",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]

		if scalar is not None and indexed_elements(placement):
			# A run of values wider than a byte. The span above is not
			# available to it -- the element is ValueConverted, so the bytes
			# are not the values -- so it is the count and the indexed getter
			# an ordinary run gets, each behind the discriminant test.
			length = (self._length_expression(struct, placement)
			          if placement.array_count is None
			          else f"{traverse.fixed_run_bytes(placement)}u")
			if length is not None:
				ctype = self._field_ctype(placement)
				one = self._run_element(scalar, placement, f"({start})")
				if placement.type_name in self.enums:
					one = f"static_cast<{ctype}>({one})"
				count = self._elements_here(
					struct, placement,
					f"situ_min_u32({length},\n"
					f"\t\t\tsitu_remaining_u32(raw_.limit, {start}))")
				return [
					*head,
					f"\t[[nodiscard]] ::situ::rt::err {name}_count"
					"(std::uint32_t &out) const noexcept",
					"\t{",
					*refuse,
					f"\t\tout = {count};",
					"\t\treturn ::situ::rt::err::ok;",
					"\t}",
					f"\t[[nodiscard]] ::situ::rt::err {name}"
					f"(std::uint32_t index, {ctype} &out) const noexcept",
					"\t{",
					"\t\tstd::uint32_t held = 0;",
					f"\t\tconst ::situ::rt::err e = {name}_count(held);",
					"",
					"\t\tif (e != ::situ::rt::err::ok) {",
					"\t\t\treturn e;",
					"\t\t}",
					"\t\tif (index >= held) {",
					"\t\t\treturn ::situ::rt::err::bounds;",
					"\t\t}",
					f"\t\tout = {one};",
					"\t\treturn ::situ::rt::err::ok;",
					"\t}",
				]

		nested = self.resolved.structs.get(placement.type_name or "")

		# A RUN of records in an arm is not one record. The branch below
		# took `piece recs[n]` for a single `piece` and handed back the
		# first element under the run's name; C declines it with this
		# sentence, and `validate` walks the run itself (26.779).
		if is_struct_run(self.resolved.structs, placement):
			lines = self._arm_run(struct, placement, name, start, refuse)
			if lines:
				return [*head, *lines]
			return [*head, f"\t/* ...and `{placement.name}` is not a shape this"
			        " backend reaches into yet. */"]

		# AN ARM OF A VARIANT THAT STATES ITS SIZE (26.1040) is read within
		# those bytes: `remaining` inside it ends where the variant does.
		if nested is not None and variant.size_expr is not None:
			inner = self._struct_class(nested.name)
			size  = self._stated_size(struct, variant.size_expr)
			return [
				*head,
				f"\t[[nodiscard]] std::uint32_t {name}_extent() const noexcept",
				"\t{",
				f"\t\treturn {size};",
				"\t}",
				f"\t[[nodiscard]] ::situ::rt::err {name}"
				f"(::{self.namespace}::{inner} &out) const noexcept",
				"\t{",
				*refuse,
				# A window narrower than the struct can be is no struct
				# (26.1466): Rust asked its minimum, as C does now.
				*([f"\t\tif ({name}_extent() < {floor}u) {{",
				   "\t\t\treturn ::situ::rt::err::bounds;",
				   "\t\t}"] if (floor := traverse.size_floor(
				       self.resolved.structs, nested.name)) else []),
				"\t\tsitu_view_t whole;",
				f"\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(), {start},",
				f"\t\t\t{name}_extent(), &whole);",
				"",
				"\t\tif (e == SITU_OK) {",
				f"\t\t\tout = ::{self.namespace}::{inner}(whole{self._child_args(struct, placement, index='i')});",
				"\t\t}",
				"\t\treturn static_cast<::situ::rt::err>(e);",
				"\t}",
			]

		# A *variable-size* struct arm, measured from its own bytes. C has
		# emitted one since variants landed and the other three demanded a
		# single size -- while `validate` called the accessor regardless, so
		# the header did not compile for a schema with such an arm. MQTT is
		# four of them: CONNECT, PUBLISH, SUBSCRIBE and UNSUBSCRIBE all end
		# in something the data sizes (26.55).
		if nested is not None and not nested.layout.is_fixed_size \
				and has_computable_extent(self.resolved.structs, nested):
			inner = self._struct_class(nested.name)
			# An arm that IS the recursion -- `case 1: node kid`, which is
			# how a tagged tree is written. The depth travels with it as it
			# does through a run's span and an ordinary nested member.
			deep = descends(self.resolved.structs, struct, nested.name)
			return [
				*head,
				# How many bytes this arm occupies, for the switch that places
				# whatever follows the variant. The length chain names it and
				# only the ordinary nested member emitted one, so the first
				# schema with a variable-size arm -- MQTT's CONNECT, three
				# times over -- named a member function nothing defines.
				*self._extent_from_at(struct, placement, name,
				                      f"::{self.namespace}::{inner}", deep),
				*([] if not deep else [
					f"\t[[nodiscard]] std::uint32_t {name}_extent_at"
					"(std::uint32_t depth) const noexcept",
					"\t{",
					"\t\tsitu_view_t whole;",
					"",
					f"\t\tif (situ_view_sub(::situ::rt::view::raw(), {start},",
					f"\t\t\t\tsitu_remaining_u32(raw_.limit, {start}),"
					" &whole) != SITU_OK) {",
					"\t\t\treturn 0;",
					"\t\t}",
					f"\t\treturn ::{self.namespace}::{inner}(whole{self._child_args(struct, placement)})"
					".extent_at(depth + 1);",
					"\t}",
				]),
				*([] if deep else [
					f"\t/// How many bytes `{placement.path}` occupies, measured",
					"\t/// at an offset the caller already has. Summing these",
					"\t/// forward keeps an offset chain linear (26.555).",
					f"\t[[nodiscard]] std::uint32_t {name}_extent_from"
					"(std::uint32_t at) const noexcept",
					"\t{",
					"\t\tsitu_view_t whole;",
					"",
					# Past the bytes, an empty view rather than 0: the arm's
					# length may be its arguments' alone, read from bytes that
					# have arrived, as Python reads it (26.1182).
					"\t\tat = at < raw_.limit ? at : raw_.limit;",
					"\t\tif (situ_view_sub(::situ::rt::view::raw(), at,",
					"\t\t\t\tsitu_remaining_u32(raw_.limit, at),"
					" &whole) != SITU_OK) {",
					"\t\t\treturn 0;",
					"\t\t}",
					f"\t\treturn ::{self.namespace}::{inner}(whole{self._child_args(struct, placement)}).extent();",
					"\t}",
				]),
				*self._marked_from(struct, placement, name,
				                   f"::{self.namespace}::{inner}", deep),
				f"\t[[nodiscard]] std::uint32_t {name}_extent() const noexcept",
				"\t{",
				*([f"\t\treturn {name}_extent_at(0);"] if deep
				  # The accumulating chain rather than `{start}`, which is
				  # `_offset_expression` and re-derives every term (26.555).
				  else ((chain[:-1] + [f"\t\treturn {name}_extent_from(at);"])
				        if (chain := self._chain_body(struct, placement))
				           is not None
				        else [f"\t\treturn {name}_extent_from({start});"])),
				"\t}",
				f"\t[[nodiscard]] ::situ::rt::err {name}"
				f"(::{self.namespace}::{inner} &out) const noexcept",
				"\t{",
				*refuse,
				"\t\tsitu_view_t whole;",
				f"\t\tsitu_err_t e = situ_view_sub(::situ::rt::view::raw(), {start},",
				f"\t\t\tsitu_remaining_u32(raw_.limit, {start}), &whole);",
				"",
				"\t\tif (e != SITU_OK) {",
				"\t\t\treturn static_cast<::situ::rt::err>(e);",
				"\t\t}",
				"",
				"\t\t/* Twice: once over what is left, to give the extent",
				"\t\t * something to measure, and once at the size it says. */",
				f"\t\tconst std::uint32_t size = ::{self.namespace}::{inner}"
				f"(whole{self._child_args(struct, placement)}).extent();",
				# An arm at the frame's end measures 0, and fewer bytes than
				# one can take is none (26.1466).
				*([f"\t\tif (size < {floor}u) {{",
				   "\t\t\treturn ::situ::rt::err::bounds;",
				   "\t\t}"] if (floor := traverse.size_floor(
				       self.resolved.structs, nested.name)) else []),
				f"\t\te = situ_view_sub(::situ::rt::view::raw(), {start},",
				"\t\t\tsize, &whole);",
				"\t\tif (e == SITU_OK) {",
				f"\t\t\tout = ::{self.namespace}::{inner}(whole{self._child_args(struct, placement)});",
				"\t\t}",
				"\t\treturn static_cast<::situ::rt::err>(e);",
				"\t}",
			]

		if nested is not None and nested.layout.is_fixed_size:
			return [
				*head,
				f"\t[[nodiscard]] ::situ::rt::err {name}"
				f"(::{self.namespace}::{type_word(nested.name)} &out)"
				" const noexcept",
				"\t{",
				*refuse,
				# Through `situ_view_sub`, which is the bounds check a nested
				# member has had since 26.31 and an arm had not: an arm sits at
				# an offset the discriminant chose, and a view built by hand
				# claimed the struct's size whatever the frame held.
				"\t\tsitu_view_t raw;",
				f"\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(), {start},"
				f" {type_word(nested.name)}::size_bytes, &raw);",
				"",
				"\t\tif (e == SITU_OK) {",
				f"\t\t\tout = ::{self.namespace}::{type_word(nested.name)}(raw{self._child_args(struct, placement)});",
				"\t\t}",
				"\t\treturn static_cast<::situ::rt::err>(e);",
				"\t}",
			]

		# ...but where it starts is arithmetic, and that is separable from
		# framing it. C has emitted this offset all along while the other
		# three emitted nothing, which the four-backend gate recorded as a
		# divergence it could not resolve (26.190). The map settles it:
		# `packet.body.publish` is `offset=Dynamic`, so it has an offset the
		# message decides, and the members inside it are `FrameStatic` from
		# there.
		#
		# Unguarded, as C's is: arithmetic over the lengths ahead of the arm,
		# which says nothing about which arm is present.
		# Only a struct arm whose extent cannot be computed. C emits nothing
		# for `netlink`'s `opaque rest[...]` default arm, and emitting an
		# offset here would trade the divergence this fixes for a new one.
		# The condition's text is "not a struct", which names every arm
		# member whose type is not one -- twelve of the corpus's seventy. What
		# it means is the one that reaches here, and the eleven scalar arms are
		# spared not by this line but by the three branches above returning
		# first. The two readings agree on a sample of one, `nl_message.body`'s
		# `rest`; `test_the_arm_shapes_are_the_ones_the_condition_was_written_`
		# `for` holds the population so a twelfth cannot arrive unnoticed.
		if self.resolved.structs.get(placement.type_name or "") is None:
			return [*head, f"\t/* ...and `{placement.name}` is not a shape this"
			        " backend reaches into yet. */"]

		return [
			*head,
			f"\t/* ...and `{placement.name}` is not a shape this backend",
			"\t * reaches into yet, so there is no view to hand back. Where",
			"\t * it starts is arithmetic, and its members are at fixed",
			"\t * offsets from there.",
			"\t *",
			"\t * A number whether or not this arm is the one present: ask",
			"\t * the discriminant first. */",
			f"\t[[nodiscard]] std::uint32_t {name}_offset() const noexcept",
			"\t{",
			f"\t\treturn {start};",
			"\t}",
		]

	def _explained(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""One member, and where it has no setter, why.

		Section 1: the absence of an operation is "deliberate, explained, and
		assertable". The explanation lived in the scalar branch, which a
		delimited or variable member never reaches -- so
		`http.request_line.method` had a span, a length, no setter and nothing
		saying so (26.35).
		"""
		lines  = [*self._member(struct, entry),
		          *self._holds_view(struct, entry.placement)]
		mutate = entry.vector.get(Axis.MUTATE)

		if not lines or mutate.base in ("InPlaceFixed", "InPlaceSlack"):
			return lines
		if any("mutate is" in line or "No setter" in line for line in lines):
			return lines
		byte_span = any("::situ::rt::bytes" in line or "const_bytes" in line
		                for line in lines)
		# A ValueConverted run has no span but is read through its indexed
		# getter, so it is read-accessible-but-unwritable the same way a byte
		# run is -- and said so about nobody until a `u16` utf16 run was the
		# only unwritable member in a schema (0044).
		wide_run = any("would not be the values" in line for line in lines)
		if not (byte_span or wide_run):
			return lines

		if wide_run and not byte_span:
			return lines + [
				"",
				f"\t/* No setter: mutate is {mutate.render()}. The indexed",
				"\t * getter above reads it; making room for more elements is a",
				"\t * rewrite of the frame rather than a store. */",
			]
		return lines + [
			"",
			f"\t/* No setter: mutate is {mutate.render()}. The span above is",
			"\t * where the bytes are; making room for more of them is a"
			" rewrite",
			"\t * of the frame rather than a store. */",
		]

	def _value_bounds(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`[min]`/`[max]` as constants a caller can share (26.125). The
		decision -- which fields, which domains, what folds -- is
		`declared_value_bounds`; this is only C++'s spelling of it."""
		low, high = declared_value_bounds(placement, self.resolved.layout.env)
		if low is None and high is None:
			return []
		scalar = placement.scalar
		assert scalar is not None
		name  = bare_name(local_name(struct, placement))
		ctype = self._ctype(scalar)
		lines = [""]
		if low is not None:
			lines.append(f"\tstatic constexpr {ctype} {name}_value_min = {low};")
		if high is not None:
			lines.append(f"\tstatic constexpr {ctype} {name}_value_max = {high};")
		return lines

	def _member(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		if entry.placement.parameter:
			return self._parameter(struct, entry.placement)

		bounds = self._value_bounds(struct, entry.placement) \
			if entry.placement.kind == "field" else []
		lead = self._lead_methods(struct, entry.placement)
		body = self._member_body(struct, entry)
		if behind_a_sized_pad(struct, entry.placement) and body:
			name  = bare_name(local_name(struct, entry.placement))
			start = self._offset_expression(struct, entry.placement)
			if start is not None and not any(
					f" {name}_offset() const" in line for line in body):
				body = [*body, "",
				        "\t/** Where it starts, for the pad ahead of it. */",
				        f"\t[[nodiscard]] std::uint32_t {name}_offset()"
				        " const noexcept",
				        "\t{", f"\t\treturn {start};", "\t}"]
		return (bounds + lead + body
		        + self._measured_from(struct, entry.placement, body)
		        + self._reached(struct, entry.placement)
		        + self._stepped(struct, entry.placement)
		        + self._secret_erase(struct, entry))

	def _reached(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Whether the frame holds this member, for another struct that
		places one of its own by it (26.654, 26.1393)."""
		if self._from_outside is None:
			self._from_outside = traverse.placed_from_outside(
				self.resolved.structs)
		local = local_name(struct, placement)
		if placement.scalar is None \
				or local not in self._from_outside.get(struct.name, ()):
			return []
		width = max(1, (placement.scalar.bits + BITS_PER_BYTE - 1)
		            // BITS_PER_BYTE)
		fits  = self._fits(struct, placement, width) or (
			"situ_in_bounds(::situ::rt::view::raw(),"
			f" {placement.offset_bytes}u, {width}u)")
		return ["",
		        f"\t/* Whether the frame reaches {placement.path}, for a member",
		        "\t * of another struct placed by it. */",
		        f"\t[[nodiscard]] bool {bare_name(local)}_in_frame()"
		        " const noexcept",
		        "\t{",
		        f"\t\treturn {fits};",
		        "\t}"]

	def _stepped(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What is left of the frame from a nested struct on, where the
		schema names a field through it: `h.i.n` may be there in a frame
		that does not hold all of `i`, which is what its own accessor asks
		(26.2036)."""
		local = local_name(struct, placement)
		if self._passed is None:
			self._passed = traverse.stepped_from_outside(
				self.schema, self.resolved.structs)
		if (struct.name, local) not in self._passed \
				or placement.kind != "field" \
				or placement.type_name not in self.resolved.structs \
				or placement.located is not None \
				or not plain_step(placement):
			return []
		start = self._offset_expression(struct, placement)
		if start is None:
			return []
		inner = class_name(self.resolved.structs[placement.type_name])
		least = traverse.least_bytes(self.resolved.structs, placement)
		return ["",
		        f"\t/* The frame from {placement.path} on, for a struct that reads",
		        "\t * a field through it. */",
		        f"\t[[nodiscard]] bool {bare_name(local)}_rest"
		        f"(::{self.namespace}::{inner} &situ_out) const noexcept",
		        "\t{",
		        "\t\tsitu_view_t situ_raw;",
		        f"\t\tconst std::uint32_t situ_at = {start};",
		        "\t\tconst std::uint32_t situ_room ="
		        " situ_remaining_u32(raw_.limit, situ_at);",
		        "",
		        "\t\tif (" + (f"situ_room < {least}u || " if least else "")
		        + "situ_view_sub(::situ::rt::view::raw(), situ_at, situ_room,"
		        " &situ_raw) != SITU_OK) {",
		        "\t\t\treturn false;",
		        "\t\t}",
		        f"\t\tsitu_out = ::{self.namespace}::{inner}(situ_raw"
		        f"{self._child_args(struct, placement)});",
		        "\t\treturn true;",
		        "\t}"]

	def _parameter(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A `parameter`: the argument the caller gave `at`, held on the view
		(0050).

		A data member and no accessor, because a getter that read the
		buffer would read the member AFTER this one, a parameter occupying
		no bytes and so sharing its offset. That read compiles and measures
		the wrong byte, which is what this backend's whole-schema refusal
		used to stand in front of.

		It was also a second name for one field until 26.706 spelled the
		member `arg_<name>`, which retired that half of the reason. The
		wrong byte is the half that was load-bearing.

		Public, because there is nothing else to read it out of, and not
		`const`: `at` assigns a freshly built view over its `out` parameter,
		and a const member deletes the assignment operator that does it.
		"""
		scalar = placement.scalar
		if scalar is None:
			return []

		name = self._argument_member(struct, placement)
		return [
			"",
			f"\t/* {placement.path}: an argument the caller supplies, not",
			"\t * bytes (0050). It occupies nothing and has no offset, so",
			"\t * every size and offset expression over it reads this member",
			"\t * rather than the buffer.",
			"\t *",
			"\t * Zero until `at` sets it, which is the same 'not a view of",
			"\t * anything yet' the default-constructed view itself is in --",
			"\t * not a guess at the caller's value. */",
			f"\t{self._ctype(scalar)} {name} = 0;",
		]

	def _secret_erase(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A way to erase a `[secret]` member (section 14.6).

		`project.md` says `[secret]` "emits zeroization on scope exit or via
		an explicit `situ_zeroize()`", and said it without naming a target
		while one backend of four did it. C++, Rust and Python emitted a
		plain reader and no eraser, and their doc comments did not even say
		the field was secret -- Python's said "zero copy and writable"
		(26.314).

		Through the C runtime's `situ_zeroize`, which this backend already
		links: the erase goes via a volatile pointer, so it is observable
		behaviour the compiler may not drop as a dead store, and both C
		targets erase through exactly the same code.

		Emitted here rather than beside each accessor because there are five
		places this backend writes a byte-run reader and one place a member
		is assembled -- the same reason `situ_base` went where the bytes are
		rather than where an accessor begins.
		"""
		absent    = (f"{self._over_fields(struct, entry.placement.version_field)}"
		             f" < {entry.placement.since}u"
		             if entry.placement.since and entry.placement.version_field
		             else None)
		asks      = ([f"\t\tif ({absent}) {{", "\t\t\treturn;", "\t\t}"]
		             if absent else [])
		placement = traverse.as_a_member(struct, entry.placement)
		if not any(attr.name == "secret" for attr in placement.attrs):
			return []
		if placement.offset_bits is None or placement.size_bits is None:
			return []		# no constant span to erase

		name  = bare_name(local_name(struct, placement))
		at    = placement.offset_bits // BITS_PER_BYTE
		width = placement.size_bits // BITS_PER_BYTE
		head  = [
			"",
			f"\t/* `{placement.name}` is `[secret]`. No debug or format",
			"\t * accessor is generated for it: that is the most common way",
			"\t * key material reaches a log. This is how a caller erases it",
			"\t * when done, through the same volatile write C uses. */",
		]

		# `size_bits` is ZERO, not None, for a member the data sizes, so the
		# guard above passes `u8 key[n] [secret]` through and the constant
		# span below became `situ_zeroize(base + 1, 0u)`: an eraser that
		# erases nothing, under a comment promising erasure (26.316).
		# One some messages lack is erased from a message that has it, and
		# as far as the frame goes, whose minimum it is no part of (26.1790).
		if not placement.size_bits or absent:
			length = (f"{width}u" if placement.size_bits
			          else self._length_expression(struct, placement))
			if length is None:
				return [*head, "\t/* ...except the span is not one this",
				        "\t * backend can compute, so there is no eraser:",
				        "\t * one that guessed would clear other bytes. */"]
			return [
				*head,
				f"\tvoid {name}_zeroize() noexcept",
				"\t{",
				*asks,
				# Clamped like the byte-run accessor above, and for a
				# sharper reason: C's unclamped eraser wrote 255 bytes into
				# a five-byte buffer.
				f"\t\tsitu_zeroize(situ_base(raw_) + {at},",
				f"\t\t\tsitu_min_u32({length},",
				f"\t\t\t\tsitu_remaining_u32(raw_.limit, {at}u)));",
				"\t}",
			]

		return [
			*head,
			f"\tvoid {name}_zeroize() noexcept",
			"\t{",
			f"\t\tsitu_zeroize(situ_base(raw_) + {at}, {width}u);",
			"\t}",
		]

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

		local = bare_name(local_name(struct, placement))
		chain = self._chain_body(struct, placement)
		if chain is None:
			return []

		deep = descends(self.resolved.structs, struct, placement.type_name or "")
		content = (str(fixed_span_bits(placement) // BITS_PER_BYTE) + "u"
		           if placement.is_fixed_size else
		           self._content_length_expression(
		               struct, placement, running="at + lead",
		               depth="depth" if deep else None))
		if content is None:
			return []

		suffix = "_at" if deep else ""
		carry  = ", std::uint32_t depth" if deep else ""
		set_  = ", ".join(f"0x{byte:02X}u" for byte in placement.skip)
		shown = " ".join(one.replace("\\", "\\\\")
		                  for one in placement.skip_shown) or "the declared set"
		reach = [
			f"\t[[nodiscard]] std::uint32_t {local}_stride_from{suffix}"
			f"(std::uint32_t at{carry}) const noexcept",
			"\t{",
			f"\t\tconst std::uint32_t lead = {local}_lead(at);",
			"",
			f"\t\treturn lead + ({content});",
			"\t}",
		]

		return [
			"",
			f"\t/** The whitespace in front of {placement.path}: {shown}.",
			"\t *",
			"\t * Those bytes are the member's own, so the struct still",
			"\t * partitions its bytes exactly. What the lead costs is the",
			"\t * offset, which is a scan from here on rather than a"
			" number. */",
			f"\t[[nodiscard]] std::uint32_t {local}_lead(std::uint32_t at)"
			" const noexcept",
			"\t{",
			f"\t\tstatic constexpr std::uint8_t set[] = {{{set_}}};",
			"",
			"\t\treturn situ_skip(situ_base(raw_) + at,"
			" situ_remaining_u32(raw_.limit, at), set,"
			f" {len(placement.skip)}u);",
			"\t}",
			"",
			"\t/** Where the whitespace begins, which is where the member",
			"\t *  before this one ended. */",
			f"\t[[nodiscard]] std::uint32_t {local}_start() const noexcept",
			"\t{",
			*chain,
			"\t}",
			"",
			f"\t/** How far {placement.path} reaches from `at`: the",
			"\t *  whitespace, and then the member. */",
			*reach,
			*self._marked_copy(struct, reach),
			"",
			f"\t[[nodiscard]] std::uint32_t {local}_stride{suffix}"
			f"({carry[2:]}) const noexcept",
			"\t{",
			f"\t\treturn {local}_stride_from{suffix}({local}_start()"
			f"{', depth' if deep else ''});",
			"\t}",
		]

	def _extent_from_at(self, struct: ResolvedStruct, placement: Placement,
			name: str, inner: str, deep: bool) -> list[str]:
		"""How far a member of a type that can contain this one reaches from
		a start the caller has, which an extent measuring by cursor is the one
		caller of: deriving the start here would measure everything in front
		of it again (26.909)."""
		if not deep or self._cursor(struct) is None:
			return []
		held = [f"\t[[nodiscard]] std::uint32_t {name}_extent_from_at"
		        "(std::uint32_t at, std::uint32_t depth) const noexcept",
		        "\t{",
		        "\t\tsitu_view_t whole;",
		        "",
		        "\t\tif (situ_view_sub(::situ::rt::view::raw(), at,",
		        "\t\t\t\tsitu_remaining_u32(raw_.limit, at), &whole)"
		        " != SITU_OK) {",
		        "\t\t\treturn 0u;",
		        "\t\t}",
		        f"\t\treturn {inner}(whole"
		        f"{self._child_args(struct, placement)}).extent_at(depth + 1);",
		        "\t}"]
		return [*held, *self._marked_copy(struct, held)]

	def _marked_from(self, struct: ResolvedStruct, placement: Placement,
			name: str, inner: str, deep: bool) -> list[str]:
		"""`_extent_from` over again where what it hands the type is read
		behind the recursion."""
		if deep:
			return []
		return self._marked_copy(struct, [
			f"\t[[nodiscard]] std::uint32_t {name}_extent_from"
			"(std::uint32_t at) const noexcept",
			"\t{",
			"\t\tsitu_view_t whole;",
			"",
			"\t\tat = at < raw_.limit ? at : raw_.limit;",
			"\t\tif (situ_view_sub(::situ::rt::view::raw(), at,",
			"\t\t\t\tsitu_remaining_u32(raw_.limit, at), &whole)"
			" != SITU_OK) {",
			"\t\t\treturn 0u;",
			"\t\t}",
			f"\t\treturn {inner}(whole"
			f"{self._child_args(struct, placement)}).extent();",
			"\t}"])

	def _member_body(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement

		# The order is `traverse.classify`'s rather than this file's: three
		# backends shipped the same two mistakes when each kept its own.
		kind = classify(struct, placement, self.structs)

		if kind is Member.OPAQUE:
			return self._opaque(struct, placement)
		if kind is Member.TAG:
			return self._tag(struct, placement)
		if kind is Member.MARKER:
			return self._marker(struct, placement)
		if kind is Member.RESERVED:
			return ["",
			        f"\t/* {placement.path} is reserved: no accessor, and"
			        f" `validate` holds it to",
			        "\t * the pattern the schema declares. */"]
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
		if kind is Member.NESTED:
			return self._nested(struct, placement)
		if kind is Member.TEXT_NUMBER:
			return self._fixed_text_number(struct, placement)
		if kind is Member.ARRAY:
			return self._array(struct, placement)
		if kind is Member.VARINT:
			return self._varint_field(struct, placement)
		if kind is Member.SCALAR:
			return self._scalar(struct, entry)
		if kind is Member.NOTHING:
			return []

		# A sealed region has no accessor of its own: its interior is behind
		# the gate, which is emitted below. The fallthrough note read as a
		# missing feature while sitting directly above the thing that supports
		# it -- the same contradiction the coded-region note had.
		if placement.kind == "sealed":
			# ...unless the schema waived it, and then there is no gate for
			# the note to point at. Saying so anyway is worse than saying
			# nothing: the header would assert a property the capability map
			# denies about the same member.
			if placement.unverified_ok:
				return self._waived_region(struct, placement)
			return ["",
			        f"\t/* {placement.path} is sealed by {placement.codec}:"
			        " it has no",
			        "\t * accessor of its own, and its interior is reached"
			        " through the",
			        "\t * gate below, which opens only once the tag has"
			        " verified (14.3). */"]

		if placement.kind == "variant":
			# Not a gap: a variant has no accessor of its own because there
			# is no one thing to hand back, and its arms are emitted above.
			# The fallthrough note said "not in the static subset yet", which
			# is what a reader would take for a missing feature.
			late = traverse.carried_arm(struct, placement)
			if late is not None:
				return ["", f"\t/* {placement.path} is in a message from version"
				        f" {late.since} on, and no",
				        "\t * part of an older one. */"]
			return ["",
			        f"\t/* {placement.path} is a variant: exactly one arm is",
			        "\t * present, and each is above behind the discriminant"
			        " that",
			        "\t * selects it. There is no accessor for the variant"
			        " itself. */"]
		return ["", f"\t/* {placement.path}: not in the static subset yet. */"]

	def _version(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""The version a `[since]` member asks."""
		if traverse.handed_version(struct, placement):
			return self._over_fields(struct, placement.version_field or "")
		return f"{c_name(placement.version_field or '')}()"

	def _versioned(self, struct: ResolvedStruct, placement: Placement,
			name: str, ctype: str,
			load: str, fits: str | None) -> list[str]:
		"""A member present only from a given version (section 19.4).

		Out-parameter and `err`, because there is no value to return when the
		field is not there. `[[nodiscard]]` is what makes this stronger than
		the C version: ignoring the error is a diagnostic rather than a habit.
		"""
		version = self._version(struct, placement)
		self._emitted.add(placement.path)
		return [
			f"\t/// Present from version {placement.since}. Reading it from an",
			"\t/// earlier message would return the bytes of whatever follows,",
			"\t/// so this reports rather than guesses.",
			f"\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out) const noexcept",
			"\t{",
			f"\t\tif ({version} < {placement.since}u) {{",
			"\t\t\treturn ::situ::rt::err::version;",
			"\t\t}",
			*self._versioned_bounds(placement),
			*(["\t\tif (!(" + fits + ")) {",
			   "\t\t\t/* Zero where the member does not fit: its offset is a",
			   "\t\t\t * sum of lengths the message chose, and that is what",
			   "\t\t\t * every other scalar the message places answers",
			   "\t\t\t * (26.27). A version gate in front of a field does not",
			   "\t\t\t * make it a second convention (26.73). */",
			   f"\t\t\tout = static_cast<{ctype}>(0);",
			   "\t\t\treturn ::situ::rt::err::ok;",
			   "\t\t}"]
			  if placement.offset_bits is None and fits is not None else []),
			f"\t\tout = {load};",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]

	def _versioned_bounds(self, placement: Placement) -> list[str]:
		"""And the frame has to hold it, which the acquiring check did not say.

		The one place 20.2's argument does not reach: a versioned struct's
		minimum is its *first* version's, so a message declaring version 2 in
		three bytes is a well-formed question about a member that is not
		there. All four backends asked the version and stopped -- C read past
		the view, this handed back the bytes after it, Rust panicked.
		"""
		scalar = placement.scalar
		if scalar is None or placement.offset_bits is None:
			return []
		width = max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
		return [
			f"\t\tif (!situ_in_bounds(::situ::rt::view::raw(), {placement.offset_bytes},"
			f" {width})) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
		]

	def _reads_varint(self, placement: Placement) -> bool:
		"""Whether this backend can read the varint this member is.

		A member sized by one it cannot has no length either, so the refusal
		reaches the offset chain rather than naming an accessor nobody wrote.
		Both encodings are read now; the check stays because the next one to
		arrive should reach the same place rather than find it removed.
		"""
		return any(decl.name == placement.varint
		           for decl in self.schema.varints())

	def _varint_run(self, struct: ResolvedStruct, placement: Placement,
			declared: "ast.VarintDecl", name: str, start: str,
			width: int, read: str, ctype: str, decoded: str,
			encoded: str) -> list[str]:
		"""`uvar v[n]` -- a run of varints, walked (26.683).

		The C emitter's `_varint_run` carries the reasoning; this is the
		same four accessors as member functions. `_span` places every
		member after the run, `_span_min` is what `required` asks (a
		truncated element makes the span SHORTER, and a short span reads
		as a complete message), and `_at` walks because an element's
		offset is the sum of the lengths before it.
		"""
		# `uvar v[remaining]`: the frame says how many BYTES and nothing
		# says how many varints, so the count is a walk to the end of the
		# view, and an element the frame cuts short is not counted --
		# `check` refuses that frame (26.742).
		if walks_to_the_frame_end(placement):
			counted = [
				f"\t\tstd::uint32_t at = {start};",
				"\t\tstd::uint32_t seen = 0u;",
				"",
				"\t\twhile (at < raw_.limit) {",
				"\t\t\tstd::uint64_t raw = 0;",
				f"\t\t\tconst std::uint32_t used = {read};",
				"",
				"\t\t\tif (used == 0u) {",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"\t\t\tat   += used;",
				"\t\t\tseen += 1u;",
				"\t\t}",
				"\t\treturn seen;",
			]
			says = [
				f"\t/* How many `{placement.varint}`s {placement.path} holds:"
				" the whole",
				"\t * ones from its start to the end of the frame, which is"
				" what",
				"\t * sizes it. One the frame cuts short is not counted"
				" (26.742). */",
			]
		else:
			total = self._count_expression(struct, placement)
			if total is None:
				return ["", f"\t/* {placement.path}: this backend cannot"
				        " resolve how many elements it holds. */"]
			counted = [f"\t\treturn static_cast<std::uint32_t>({total});"]
			says    = [
				f"\t/* How many `{placement.varint}`s {placement.path} holds:"
				" the count",
				"\t * the message declares, bounded (14.2b). */",
			]

		refuse = ([
			"",
			f"\t\t\t/* `{placement.varint}` is `minimal`: a padded element"
			" is a",
			"\t\t\t * second encoding of one value, which this schema does"
			" not",
			"\t\t\t * admit. */",
			f"\t\t\tif (used != {encoded}) {{",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
		] if declared.minimal else [])

		walk = [
			f"\t\tstd::uint32_t at = {start};",
			f"\t\tconst std::uint32_t n = {name}_count();",
			"\t\tstd::uint32_t seen = 0u;",
			"",
			"\t\twhile (seen < n) {",
			"\t\t\tstd::uint64_t raw = 0;",
			"",
			"\t\t\tif (at >= raw_.limit) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tconst std::uint32_t used = {read};",
			"\t\t\tif (used == 0u) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
		]
		advance = [
			"\t\t\tat   += used;",
			"\t\t\tseen += 1u;",
			"\t\t}",
		]
		at_body = [
			"\t{",
			*walk,
			*refuse,
			"\t\t\tif (seen == index) {",
			f"\t\t\t\tout = {decoded};",
			"\t\t\t\treturn ::situ::rt::err::ok;",
			"\t\t\t}",
			*advance,
			"\t\treturn ::situ::rt::err::bounds;",
			"\t}",
		]
		return [
			"",
			*says,
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			*counted,
			"\t}",
			"",
			f"\t/* How far {placement.path} reaches, in bytes: the sum of"
			" each",
			f"\t * element's own length, 1 to {width} apiece. This is what"
			" places",
			"\t * every member after the run. */",
			f"\t[[nodiscard]] std::uint32_t {name}_span() const noexcept",
			"\t{",
			*walk,
			*advance,
			f"\t\treturn at - ({start});",
			"\t}",
			"",
			f"\t/* How far {placement.path} reaches AT LEAST: the bytes of"
			" the",
			"\t * elements that are whole, plus one for each that is not"
			" there",
			"\t * yet. `required` asks this one, because a truncated element",
			"\t * makes the span above SHORTER and a short span reads as a",
			"\t * complete message. */",
			f"\t[[nodiscard]] std::uint32_t {name}_span_min() const noexcept",
			"\t{",
			*walk,
			*advance,
			"\t\tif (seen < n) {",
			"\t\t\t/* The walk stopped early, so the run needs MORE than",
			"\t\t\t * what is here: every byte present plus one, and then",
			"\t\t\t * one for each element it never started. */",
			"\t\t\treturn situ_need_u32(",
			f"\t\t\t\tsitu_need_u32(situ_remaining_u32(raw_.limit,"
			f" {start}), 1u),",
			"\t\t\t\tn - seen - 1u);",
			"\t\t}",
			f"\t\treturn at - ({start});",
			"\t}",
			"",
			f"\t/* The `index`th `{placement.varint}` of {placement.path},",
			"\t * reached by walking: this run is Sequential and the walk is",
			"\t * the cost the capability names; `_next` walks the whole run",
			"\t * in one pass.",
			"\t *",
			"\t * `bounds` where `index` is past the count or the frame ends",
			"\t * mid-element; `constraint` where an element is padded and",
			"\t * `minimal` is declared. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_at(std::uint32_t index,"
			f" {ctype} &out) const noexcept",
			*at_body,
			*self._varint_cursor_of(name, ctype, at_body,
			                        walks_to_the_frame_end(placement)),
		]

	@staticmethod
	def _varint_cursor_of(name: str, ctype: str, body: list[str],
			to_frame_end: bool) -> list[str]:
		"""A varint run's `_next`, derived from its `_at` (26.1173).

		The C backend's derivation: resumed where the element after the
		one handed out last starts, with `seen = index`; a run sized by
		the frame leaves out the count, whose walk stops exactly where
		this one does. Nothing is emitted for a body without each keyed
		line exactly once.
		"""
		starts = [line for line in body
		          if line.startswith("\t\tstd::uint32_t at = ")]
		counts = [line for line in body
		          if line.startswith("\t\tconst std::uint32_t n = ")]
		seens  = [line for line in body if line == "\t\tstd::uint32_t seen = 0u;"]
		yields = [line for line in body if line.startswith("\t\t\t\tout = ")]
		if not all(len(found) == 1 for found in (starts, counts, seens, yields)):
			return []

		base  = starts[0].removeprefix("\t\tstd::uint32_t at = ").removesuffix(";")
		lines = []
		for line in body:
			if line == starts[0]:
				lines.extend([
					"\t\tconst std::uint32_t index = cursor.n;",
					f"\t\tstd::uint32_t at = index == 0u ? {base} : cursor.at;",
				])
			elif line == counts[0] and to_frame_end:
				lines.extend([
					"\t\t/* No count: counting walks to the frame's end, and",
					"\t\t * the walk below stops exactly where counting would. */",
					"\t\tconst std::uint32_t n = UINT32_MAX;",
				])
			elif line == seens[0]:
				lines.append("\t\tstd::uint32_t seen = index;")
			elif line == yields[0]:
				lines.extend([
					line,
					"\t\t\t\tcursor.at = at + used;",
					"\t\t\t\tcursor.n  = index + 1u;",
				])
			else:
				lines.append(line)
		return [
			"",
			"\t/* The element after the one `cursor` last handed out, or the",
			"\t * first for a value-initialised cursor; `bounds` once the run is",
			"\t * over, and whatever `_at` refuses an element for. A pass over",
			"\t * the whole run is linear, where one over the indexed accessor",
			"\t * walks from the start every call. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_next(::situ::rt::cursor &cursor,",
			f"\t\t\t{ctype} &out) const noexcept",
			*lines,
		]

	def _varint_field(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Decode a varint field, and say how wide it turned out to be.

		It classified as `NOTHING` and this backend emitted nothing at all --
		not an accessor and not a note, so the member simply was not there. The
		member *after* it fared better: its offset could not be resolved and
		said so, which is the safe half of the same gap. (C, which does not ask
		the shared classifier, placed it at zero instead and read the varint's
		own bytes.)
		"""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == placement.varint), None)
		if declared is None:
			return []

		name   = bare_name(local_name(struct, placement))
		start  = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where it starts. */"]

		width  = declared.max_bytes
		signed = declared.transform is ast.VarintTransform.ZIGZAG
		ctype  = "std::int64_t" if signed else "std::uint64_t"
		decoded = ("static_cast<std::int64_t>(situ_zigzag_decode(raw))"
		           if signed else "raw")

		# The two encodings differ in which end the groups come from, and the
		# big-endian one in what its last permitted byte carries.
		read = (f"situ_{varint_stem(declared)}_get(situ_base(raw_) + at,"
		        f" situ_remaining_u32(raw_.limit, at),"
		        f" {varint_limits(declared, 'u')}, &raw)")
		encoded = (f"situ_{varint_stem(declared)}_len("
		           f"{varint_measure(declared, 'raw', 'u')})")

		# A RUN of varints, whose `access` `project.md` documents as
		# Sequential. The dispatch above returns on `varint is not None`
		# before any array branch, so `v[n]` got the SINGLE varint's
		# accessors and every member after the run was placed on top of
		# the first element (26.683).
		if is_varint_run(placement):
			return self._varint_run(struct, placement, declared, name,
			                        start, width, read, ctype, decoded,
			                        encoded)

		minimal = ([
			"",
			"\t\t/* `minimal` is declared, so a padded encoding is a second",
			"\t\t * encoding of one value and this schema does not admit it.",
			"\t\t * A canonicality claim nothing enforced would be a"
			" comment. */",
			f"\t\tif (used != {encoded}) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		] if declared.minimal else [])

		return [
			"",
			f"\t/* {placement.path}: a `{placement.varint}`, 1 to {width} bytes,",
			"\t * and how many is in the bytes themselves.",
			"\t *",
			"\t * `bounds` where the frame ends mid-value; `constraint` where",
			"\t * a padded encoding is refused. Everything after it in this",
			"\t * frame is measured through `_len`, which is what",
			"\t * `offset = Dynamic` costs here -- a read, not a scan. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out)"
			" const noexcept",
			"\t{",
			f"\t\tconst std::uint32_t at = {start};",
			"\t\tstd::uint64_t raw = 0;",
			*(["\t\tstd::uint32_t used = 0;"] if declared.minimal else []),
			"",
			# At a base of zero, whether the frame holds a byte: C's says
			# why the other spelling reads as unsigned-below-zero (26.1092).
			("\t\tif (raw_.limit == 0u) {" if start == "0u"
			 else "\t\tif (at >= raw_.limit) {"),
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			f"\t\t{'used = ' if declared.minimal else 'const std::uint32_t used = '}"
			f"{read};",
			"\t\tif (used == 0u) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			*minimal,
			"",
			f"\t\tout = {decoded};",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			"",
			f"\t/* How many bytes {placement.path} occupies. Zero where it",
			"\t * cannot be read at all, which keeps every offset derived from",
			"\t * it inside the frame -- a width guessed at the maximum would",
			"\t * push them past the end. */",
			f"\t[[nodiscard]] std::uint32_t {name}_len() const noexcept",
			"\t{",
			f"\t\tconst std::uint32_t at = {start};",
			"\t\tstd::uint64_t raw = 0;",
			"",
			("\t\tif (raw_.limit == 0u) {" if start == "0u"
			 else "\t\tif (at >= raw_.limit) {"),
			"\t\t\treturn 0u;",
			"\t\t}",
			f"\t\treturn {read};",
			"\t}",
			"",
			"\t/* The same value where an error cannot be returned: the length",
			"\t * arithmetic downstream is not fallible, and making it so would",
			"\t * put an error path in every accessor after this one. */",
			f"\t[[nodiscard]] {ctype} {name}_value() const noexcept",
			"\t{",
			f"\t\t{ctype} held = 0;",
			"",
			f"\t\t(void){name}(held);",
			"\t\treturn held;",
			"\t}",
		]

	def _scalar(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar
		assert scalar is not None

		# A member after a variable-length one is placed at run time. Its own
		# arithmetic is the struct's -- the same walk `_offset_expression`
		# does -- so the only difference from a static field is where `situ_base(raw_)`
		# is measured from.
		offset = (None if placement.offset_bits is not None
		          else self._offset_expression(struct, placement))

		# A bit-packed field cannot land at a dynamic offset: the layout
		# solver refuses the construct outright, because a bit phase across a
		# dynamic boundary is not something it computes (`layout.py`,
		# check_alignment). This is an assertion of that rule rather than a gap
		# in this backend -- if the rule is ever relaxed, it fires here instead
		# of emitting a wrong bit offset, which is undetectable at run time.
		assert not (placement.offset_bits is None and scalar.is_bit_packed), \
			f"{placement.path}: bit-packed at a dynamic offset"

		if placement.offset_bits is None and offset is None:
			return ["", f"\t/* {placement.path}: its offset cannot be"
			        f" resolved. */"]

		name  = bare_name(local_name(struct, placement))
		ctype = self._field_ctype(placement)
		lines = ["", *self._axes_comment(entry)]

		load = self._load(scalar, placement, offset)
		if placement.type_name in self.enums:
			load = f"static_cast<{ctype}>({load})"

		# A scalar whose offset the message decides answers zero where it does
		# not fit, rather than reading whatever is at that address (26.27).
		fits = self._fits(struct, placement,
		                  max(1, (scalar.bits + BITS_PER_BYTE - 1)
		                      // BITS_PER_BYTE))

		if placement.since is not None and placement.version_field is not None:
			lines.extend(self._versioned(struct, placement, name, ctype,
			                             load, fits))
		elif fits is not None:
			lines.extend([
				"\t/* Zero where the member does not fit the view: its offset"
				" is a sum",
				"\t * of lengths the message chose, and `validate` reports"
				" such a",
				"\t * message as malformed. */",
				f"\t[[nodiscard]] {ctype} {name}() const noexcept",
				"\t{",
				f"\t\treturn {fits} ? {load} : {ctype}{{}};",
				"\t}",
			])
			# The accessor again for a caller that knows where the field is,
			# its offset being every member in front of it measured over
			# (26.909).
			if offset is not None and any(placement.path == held.path
			                              for held in self._reads(struct)):
				lines.extend([
					f"\t[[nodiscard]] {ctype} {name}_from(std::uint32_t at)"
					" const noexcept",
					"\t{",
					f"\t\treturn {fits} ? {load} : {ctype}{{}};".replace(
						offset, "at"),
					"\t}",
				])
		else:
			lines.extend([
				f"\t[[nodiscard]] {ctype} {name}() const noexcept",
				"\t{",
				f"\t\treturn {load};",
				"\t}",
			])

		if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
			lines.extend([
				f"\t/* No setter: mutate is"
				f" {entry.vector.get(Axis.MUTATE).render()}. */",
			])
			return lines

		# From here `fits` guards the setters alone. A value whose first byte
		# the reader skips is not written, as where it does not fit: the
		# reader would pass over it and take the next byte for this member,
		# and these setters have no error channel (26.1432).
		lead = skipped_lead(placement)
		if lead is not None:
			kept = " && ".join(
				f"((static_cast<std::uint64_t>(value) >> {lead[1]}) & 0xFFu)"
				f" != 0x{byte:02X}u" for byte in lead[0])
			fits = kept if fits is None else f"{fits} && {kept}"

		stored = "value"
		if placement.type_name in self.enums:
			backing = self._ctype(scalar)
			stored  = f"static_cast<{backing}>(value)"

		if placement.since is not None and placement.version_field is not None:
			version = self._version(struct, placement)
			# ...and where a tag covers it, the write marks the tag stale as
			# the covered setter below does. This returned first and took
			# no message, so `transmittable()` went on saying a message
			# with a stale tag was ready to send (26.765).
			moves = local_name(struct, placement) in self._invalidating.get(
				struct.name, set())
			owner = ("::situ::rt::message &owner, "
			         if placement.covered_by or moves else "")
			mark  = ([f"\t\towner.mark_dirty("
			          f"{self._dirty_bits(struct, placement)});"]
			         if placement.covered_by else [])
			# A length only its own version has moves what it measures.
			mark += ["\t\towner.touch();"] if moves else []
			return lines + [
				f"\t/// Writing it to an earlier message would put these bytes",
				"\t/// past that message's end, so this refuses.",
				f"\t[[nodiscard]] ::situ::rt::err set_{name}({owner}{ctype}"
				" value) noexcept",
				"\t{",
				f"\t\tif ({version} < {placement.since}u) {{",
				"\t\t\treturn ::situ::rt::err::version;",
				"\t\t}",
				# The declared version is the message's claim, not a fact
				# about the buffer: `ver = 2` in three bytes passed this and
				# wrote four bytes past the frame.
				*self._versioned_bounds(placement),
				# ...and where the MESSAGE places it, the 26.27 guard every
				# other setter at a dynamic offset has: a version-2 message
				# that stops after `d[n]` holds no `x`, and this stored past
				# it (26.770). The getter has had it since 26.73.
				*([f"\t\tif (!({fits})) {{",
				   "\t\t\treturn ::situ::rt::err::ok;"
				   "\t/* does nothing where it does not fit (26.27) */",
				   "\t\t}"] if fits else []),
				f"\t\t{self._store(scalar, placement, stored, offset)}",
				*mark,
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]

		# A covered write takes the message, because it has to mark a bit that
		# lives there. This backend used to emit the plain setter for these
		# too, so a C++ caller could write a tag-covered byte and have
		# `transmittable()` go on saying the message was ready to send -- the
		# capability map's `auth = Covered(t)` is a claim that writing marks
		# `t` stale, and here it was not true. C and Python both refuse it.
		# Section 12.3, on the same principle as the covered setter below:
		# a write that can move a later member invalidates every view of the
		# message, so it takes the message and says so in its signature.
		# Nothing in this backend bumped the generation at all, so the check
		# on every access could not fire and a sub-view held across such a
		# write read the bytes that used to be there (26.306).
		moves = local_name(struct, placement) in self._invalidating.get(
			struct.name, set())

		if placement.covered_by:
			bits = self._dirty_bits(struct, placement)
			what = ", ".join(placement.covered_by)
			# ...and where the offset is the message's, the frame is not known
			# to hold it. The plain setter below has said so since 26.27 and
			# the covered one above it did not, so the one write that carries a
			# security obligation was the one without the bound.
			shift = ["\t\towner.touch();"] if moves else []
			body = ([f"\t\t{self._store(scalar, placement, stored, offset)}",
			         f"\t\towner.mark_dirty({bits});", *shift]
			        if fits is None else [
				f"\t\tif ({fits}) {{",
				f"\t\t\t{self._store(scalar, placement, stored, offset)}",
				f"\t\t\towner.mark_dirty({bits});",
				*[f"\t{one}" for one in shift],
				"\t\t}",
			])
			lines.extend([
				f"\t/* Writing this leaves {what} stale, so it takes the message",
				"\t * and marks the bit. The cost is in the signature rather than",
				"\t * in a comment somebody may not read. */",
				f"\tvoid set_{name}(::situ::rt::message &owner, {ctype} value) noexcept",
				"\t{",
				*body,
				"\t}",
			])
			return lines

		# A write at an offset the message chose is the same hole as a read,
		# and worse: reading past the frame is a wrong answer, writing past it
		# is somebody else's data. No error channel here, so it does nothing.
		if moves:
			lines.extend([
				"\t/* Writing this moves where the members after it start, so"
				" every",
				"\t * view of this message is stale afterwards (12.3). It"
				" takes the",
				"\t * message to say so, and the cost is in the signature"
				" rather than",
				"\t * in a comment somebody may not read. Re-acquire after"
				" the write. */",
				f"\tvoid set_{name}(::situ::rt::message &owner, {ctype} value)"
				" noexcept",
				"\t{",
				*([f"\t\t{self._store(scalar, placement, stored, offset)}",
				   "\t\towner.touch();"]
				  if fits is None else [
					f"\t\tif ({fits}) {{",
					f"\t\t\t{self._store(scalar, placement, stored, offset)}",
					"\t\t\towner.touch();",
					"\t\t}",
				]),
				"\t}",
			])
			return lines

		lines.extend([
			*([] if fits is None else [
				"\t/* Does nothing where the member does not fit the view:"
				" writing past",
				"\t * the frame is somebody else's data, and `validate`"
				" reports it. */",
			]),
			f"\tvoid set_{name}({ctype} value) noexcept",
			"\t{",
			*([f"\t\t{self._store(scalar, placement, stored, offset)}"]
			  if fits is None else [
				f"\t\tif ({fits}) {{",
				f"\t\t\t{self._store(scalar, placement, stored, offset)}",
				"\t\t}",
			]),
			"\t}",
		])
		return lines

	def _dirty_bits(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""The bits every obligation over this field stands for, ORed.

		Every one, not the first: a field under a tag *and* an invariant leaves
		both stale, and marking one of the two is a message that reports itself
		ready to send while a covered byte no longer matches what
		authenticates it.
		"""
		names = [f"dirty_{c_name(held.local)}" if holder is struct else
		         f"::{self.namespace}::{self._struct_class(holder.name)}"
		         f"::dirty_{c_name(held.local)}"
		         for holder, held in traverse.obligations_of(
			         self.schema, self.resolved.structs, struct, placement)]
		return " | ".join(names) if names else "0u"

	def _load(self, scalar: ScalarType, placement: Placement,
			offset: str | None = None, on: str = "",
			bits: str | None = None) -> str:
		"""`on` names another view to read through -- `element` inside a run's
		walk, where `situ_base(raw_)` alone would be this struct's rather than the
		element's.

		`raw_` is protected, so it reaches only `this`: on another object the
		spelling has to reach the other view's bytes without going through a
		name the schema might have taken. `element.base()` is what a member
		named `base` hides, and the qualified `element.::situ::rt::view::base()`
		was the answer to that (26.80).

		`situ_base(element.raw())` is the answer now: a FREE function in the C
		runtime, so no member of any name can hide it, and the same one the C
		backend calls -- which is what makes 12.3's check fire in the same
		place on the same condition in both (26.306).
		"""
		if on:
			base = (f"situ_base({on}.raw()) + "
			        f"{offset if offset is not None else placement.offset_bytes}")
		else:
			base = (f"situ_base(raw_) + "
			        f"{offset if offset is not None else placement.offset_bytes}")
		ctype  = self._ctype(scalar)

		if scalar.is_bcd:
			raw = self._raw_load(scalar, placement, base, bits)
			return (f"static_cast<{ctype}>(situ_bcd_decode("
			        f"static_cast<std::uint64_t>({raw}), {scalar.digits}))")
		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			# Read as the unsigned word of its width and reinterpreted: a
			# `static_cast<double>` converted the integer, so 1.5 read as
			# 4.6e18 (26.1349).
			word = lookup(f"u{scalar.bits}")
			assert word is not None
			return (f"situ_f{scalar.bits}_from_bits("
			        f"{self._raw_load(word, placement, base)})")
		return self._raw_load(scalar, placement, base, bits)

	def _raw_load(self, scalar: ScalarType, placement: Placement,
			base: str, bits: str | None = None) -> str:
		ctype = self._ctype(scalar)

		if scalar.is_bit_packed:
			order = "lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST else "msb"
			raw   = (f"situ_bits_get_{order}({base}, {bits}, {scalar.bits})"
			         if bits is not None else
			         f"situ_bits_get_{order}(situ_base(raw_), {placement.offset_bits},"
			         f" {scalar.bits})")
			if scalar.signed:
				return (f"static_cast<{ctype}>(situ_sign_extend({raw},"
				        f" {scalar.bits}))")
			return f"static_cast<{ctype}>({raw})"

		if scalar.bits == BITS_PER_BYTE:
			return f"static_cast<{ctype}>(*({base}))"

		# A field the data decides the order of. The branch is on a public,
		# layout-irrelevant value, so it is not a side channel (11.1) -- and
		# without it this read the marker's own format big-endian whatever the
		# marker said.
		if placement.marker is not None and scalar.bits in WORD_WIDTHS:
			predicate = self._marker_predicate(placement)
			return (f"static_cast<{ctype}>({predicate}"
			        f" ? situ_get_le{scalar.bits}({base})"
			        f" : situ_get_be{scalar.bits}({base}))")

		suffix = _order_suffix(placement.endian)
		if scalar.bits in WORD_WIDTHS:
			return f"static_cast<{ctype}>(situ_get_{suffix}{scalar.bits}({base}))"

		# From `base`, which holds the offset wherever it came from: behind
		# a member the data sizes the placement has none, and this read at
		# `None` (26.1378). By the marker where one decides the order.
		reads = {order: f"situ_bits_get_{order}({base}, 0, {scalar.bits})"
		         for order in ("lsb", "msb", "ne")}
		raw = (f"({self._marker_predicate(placement)}"
		       f" ? {reads['lsb']} : {reads['msb']})"
		       if placement.marker is not None else
		       reads[_bit_assembly(placement.endian)])
		if scalar.signed:
			raw = f"situ_sign_extend({raw}, {scalar.bits})"
		return f"static_cast<{ctype}>({raw})"

	def _store(self, scalar: ScalarType, placement: Placement,
			value: str, offset: str | None = None) -> str:
		base = f"situ_base(raw_) + {offset if offset is not None else placement.offset_bytes}"

		if scalar.is_bcd:
			value = (f"situ_bcd_encode(static_cast<std::uint64_t>({value}),"
			         f" {scalar.digits})")
		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			value = f"situ_f{scalar.bits}_to_bits({value})"

		if scalar.is_bit_packed:
			order = "lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST else "msb"
			return (f"situ_bits_set_{order}(situ_base(raw_), {placement.offset_bits},"
			        f" {scalar.bits}, static_cast<std::uint64_t>({value}));")

		if scalar.bits == BITS_PER_BYTE:
			return f"*({base}) = static_cast<std::uint8_t>({value});"

		# The write has to agree with the read, or a round trip through this
		# view swaps the value: the getter branched on the marker and the
		# setter did not.
		if placement.marker is not None and scalar.bits in WORD_WIDTHS:
			predicate = self._marker_predicate(placement)
			cast      = f"static_cast<std::uint{scalar.bits}_t>({value})"
			return (f"if ({predicate}) {{\n"
			        f"\t\t\tsitu_put_le{scalar.bits}({base}, {cast});\n"
			        f"\t\t}} else {{\n"
			        f"\t\t\tsitu_put_be{scalar.bits}({base}, {cast});\n"
			        f"\t\t}}")

		suffix = _order_suffix(placement.endian)
		if scalar.bits in WORD_WIDTHS:
			return (f"situ_put_{suffix}{scalar.bits}({base},"
			        f" static_cast<std::uint{scalar.bits}_t>({value}));")

		writes = {order: f"situ_bits_set_{order}({base}, 0, {scalar.bits},"
		                 f" static_cast<std::uint64_t>({value}));"
		          for order in ("lsb", "msb", "ne")}
		if placement.marker is not None:
			return (f"if ({self._marker_predicate(placement)}) {{\n"
			        f"\t\t\t{writes['lsb']}\n"
			        f"\t\t}} else {{\n"
			        f"\t\t\t{writes['msb']}\n"
			        f"\t\t}}")
		return writes[_bit_assembly(placement.endian)]

	# -- aggregates ----------------------------------------------------

	def _located(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A member the data positions, reached from the message (9.8).

		Takes the message as well as `this`, for the reason the C backend
		does: `::situ::rt::view` wraps a `situ_view_t` and nothing else, so it
		cannot say where offset zero is. Python needs no such parameter, its
		view already holding the message -- which is a difference in the
		runtimes rather than in the construct.
		"""
		name   = bare_name(local_name(struct, placement))
		offset = self._over_fields(struct, placement.located or "")
		# Wide, then narrowed: C's reason (26.1037) -- `high << 32 | low`
		# was undefined in 32 bits and cut to the low half.
		wide   = self._over_fields(struct, placement.located or "",
		                           bounded = True)
		if placement.located_from_self:
			# Counted from this struct's start: where the view begins in the
			# message (26.1600).
			start  = "static_cast<std::uint32_t>(situ_base(raw_) - msg->base)"
			offset = f"({start} + ({offset}))"
			wide   = f"(static_cast<std::int64_t>({start}) + ({wide}))"
		length = self._length_expression(struct, placement)
		if length is None and placement.is_fixed_size \
				and placement.size_bits % BITS_PER_BYTE == 0:
			length = str(placement.size_bits // BITS_PER_BYTE)
		# A run to the end reaches the end of the MESSAGE from `at`, as C's
		# does, not the frame past an offset a member placed elsewhere does
		# not have (26.1333).
		if isinstance(placement.length_ast, ast.Remaining):
			length = "msg->size - at"
		# A STRUCT the data sizes is measured where the message places it,
		# by its own extent over the message from `at` on, as C measures it
		# and as a nested member is: the length above named
		# `<member>_extent()`, a frame-relative helper never emitted for a
		# located member (26.967). It asked `required`, which a struct ending
		# in its frame has not (26.1374) and which refused a run cut short
		# that C and the walkers handed back for `validate` (26.1376).
		inner   = self.resolved.structs.get(placement.type_name or "")
		measure: list[str] = []
		if inner is not None and not placement.is_fixed_size:
			if not has_computable_extent(self.resolved.structs, inner):
				length = None
			else:
				length  = "measured"
				measure = [
					"\t\tconst std::uint32_t measured = "
					f"::{self.namespace}::{self._struct_class(inner.name)}"
					"(situ_view_t{",
					"\t\t\tmsg->base + at, msg->size - at, msg->generation,"
					f" msg }}{self._child_args(struct, placement)}).extent();",
				]
		if length is None:
			return ["",
			        f"\t/* No accessor for {placement.path}: it is placed by",
			        f"\t * `{placement.located_shown}`, and how long it is is not",
			        "\t * something this backend can work out. */"]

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
			f"\t/* {placement.path}, at `{placement.located_shown}` bytes from the start",
			"\t * of the *message* rather than of this view. The offset is the",
			"\t * message's, so nothing about this frame says it is inside the",
			"\t * buffer -- checked here, on every call, which is what",
			"\t * a message-relative offset costs. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}(const situ_msg_t *msg,",
			"\t\t\t::situ::rt::bytes &out) const noexcept",
			"\t{",
			*(["\t\tif (!(" + " && ".join(reaches) + ")) {",
			   "\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t}"] if reaches else []),
			f"\t\tconst std::int64_t at_wide = static_cast<std::int64_t>({wide});",
			"\t\tif (at_wide < 0 || at_wide > static_cast<std::int64_t>(msg->size)) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"\t\tconst std::uint32_t at = static_cast<std::uint32_t>(at_wide);",
			*measure,
			f"\t\tconst std::uint32_t n  = static_cast<std::uint32_t>({length});",
			"",
			*([f"\t\tif (n < {floor}u) {{",
			   "\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t}"] if (floor := traverse.located_floor(
			       self.resolved.structs, placement)) else []),
			"\t\tif (n > msg->size || at > msg->size - n) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"\t\tout = ::situ::rt::bytes(msg->base + at, n);",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			*self._located_value(placement, name),
			*self._located_view(struct, placement, name),
		]

	def _located_view(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`<name>_view`: a struct placed by `at`, as the struct (26.976).

		The accessor above hands back its bytes; this takes the struct over
		them, owned by the message and handed its arguments, which a caller
		otherwise did by hand. C has had `_view` for this.
		"""
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None:
			return []
		cls = f"::{self.namespace}::{self._struct_class(inner.name)}"
		return [
			"",
			f"\t/* {placement.path} as a `{inner.name}`, where"
			f" `{placement.located_shown}` places it. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_view(const situ_msg_t *msg,",
			f"\t\t\t{cls} &out) const noexcept",
			"\t{",
			"\t\t::situ::rt::bytes held;",
			f"\t\tconst ::situ::rt::err e = this->{name}(msg, held);",
			"",
			"\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\treturn e;",
			"\t\t}",
			"\t\tconst situ_view_t raw = {held.data(),"
			" static_cast<std::uint32_t>(held.size()), msg->generation, msg};",
			f"\t\tout = {cls}(raw{self._child_args(struct, placement)});",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]

	def _located_value(self, placement: Placement, name: str) -> list[str]:
		"""`<name>_value`: the number a placed scalar holds, read through
		the bytes accessor above so its bounds check stays the only one
		(26.959). C's `_located_value` says which scalars get one."""
		if not located_value(placement):
			return []
		scalar = placement.scalar
		assert scalar is not None
		held  = self._ctype(scalar)
		width = scalar.bits
		order = "le" if placement.endian is ast.Endian.LITTLE else "be"
		load  = ("bytes.data()[0]" if width == BITS_PER_BYTE
		         else f"situ_get_{order}{width}(bytes.data())")
		return [
			"",
			f"\t/* {placement.path}'s value, read where `{name}` says it is. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_value(const situ_msg_t *msg,",
			f"\t\t\t{held} &out) const noexcept",
			"\t{",
			"\t\t::situ::rt::bytes bytes;",
			f"\t\tconst ::situ::rt::err err = {name}(msg, bytes);",
			"",
			"\t\tif (err != ::situ::rt::err::ok) {",
			"\t\t\treturn err;",
			"\t\t}",
			f"\t\tout = static_cast<{held}>({load});",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]

	def _nested(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		name   = bare_name(local_name(struct, placement))
		nested = (f"::{self.namespace}::"
		          f"{self._struct_class(placement.type_name or '')}")
		inner  = self.resolved.structs.get(placement.type_name or "")
		start  = self._offset_expression(struct, placement)

		if inner is not None and not inner.layout.is_fixed_size and start is not None:
			# `size_bytes` exists only where a struct has one size, so this
			# named a constant that was never declared and the header did not
			# compile. The extent comes from the bytes instead: hand the
			# member everything that is left, ask how much of it is one of
			# these, and hand back that.
			#
			# And `extent()` is emitted on the same condition, so asking for
			# one that was never emitted is the identical failure a round
			# later -- which is how it arrived the second time.
			if not has_computable_extent(self.resolved.structs, inner):
				return [
					"",
					f"\t/* No accessor for {placement.path}: one "
					f"`{placement.type_name}` has no",
					"\t * extent this backend can compute, so nothing can say"
					" where it ends. */",
				]
			# A member typed as something that can contain this struct
			# carries the depth on, as a run's span does. Only a mutual
			# cycle reaches this: a self-cycle recurses through a run.
			deep = descends(self.resolved.structs, struct, placement.type_name or "")
			return [
				"",
				f"\t/* {placement.path}. No one size, so its extent is read from",
				"\t * the bytes -- and so is where the member after it starts. */",
				# Through `situ_view_sub` rather than a brace, which is
				# the whole of 26.675: a brace-initialised view is a limit
				# NOBODY checks, so `situ_remaining_u32(raw_.limit, at)` with `at` past the
				# limit wrapped to about four billion and every
				# `situ_in_bounds` below it passed. The C backend has always
				# done it this way and is clean on the same input.
				#
				# The arithmetic is saturating too, so the two defences are
				# independent: the subtraction cannot wrap, and if it did,
				# the sub-view would refuse the extent anyway.
				*self._extent_from_at(struct, placement, name, nested, deep),
				*([] if not deep else [
					f"\t[[nodiscard]] std::uint32_t {name}_extent_at"
					"(std::uint32_t depth) const noexcept",
					"\t{",
					"\t\tsitu_view_t whole;",
					f"\t\tconst std::uint32_t at = {start};",
					"",
					"\t\tif (situ_view_sub(::situ::rt::view::raw(), at,",
					"\t\t\t\tsitu_remaining_u32(raw_.limit, at), &whole)"
					" != SITU_OK) {",
					"\t\t\treturn 0u;",
					"\t\t}",
					f"\t\treturn {nested}(whole{self._child_args(struct, placement)})"
					".extent_at(depth + 1);",
					"\t}",
				]),
				*([] if deep else [
					f"\t[[nodiscard]] std::uint32_t {name}_extent_from"
					"(std::uint32_t at) const noexcept",
					"\t{",
					"\t\tsitu_view_t whole;",
					"",
					"\t\tif (situ_view_sub(::situ::rt::view::raw(), at,",
					"\t\t\t\tsitu_remaining_u32(raw_.limit, at), &whole)"
					" != SITU_OK) {",
					"\t\t\treturn 0u;",
					"\t\t}",
					f"\t\treturn {nested}(whole"
					f"{self._child_args(struct, placement)}).extent();",
					"\t}",
				]),
				*self._marked_from(struct, placement, name, nested, deep),
				f"\t[[nodiscard]] std::uint32_t {name}_extent() const noexcept",
				"\t{",
				*([f"\t\treturn {name}_extent_at(0);"] if deep
				  # The accumulating chain rather than `{start}`, which is
				  # `_offset_expression` and re-derives every term (26.555).
				  else ((chain[:-1] + [f"\t\treturn {name}_extent_from(at);"])
				        if (chain := self._chain_body(struct, placement))
				           is not None
				        else [f"\t\treturn {name}_extent_from({start});"])),
				"\t}",
				*self._nested_accessor(name, nested, f"({start})",
				                       f"{name}_extent()",
				                       self._child_args(struct, placement),
				                       floor=self._nested_floor(placement)),
			]

		# A fixed-size nested struct at whatever offset the members before it
		# leave. This asked the placement for a constant and crashed the
		# compiler on the assertion inside `offset_bytes` -- for a header, a
		# variable-length field and another header, which is as ordinary as a
		# protocol gets. C reads its own offset function here and always has.
		if start is None:
			return ["",
			        f"\t/* No accessor for {placement.path}: this backend cannot",
			        "\t * resolve where it starts. */"]
		where = (str(placement.offset_bytes) if placement.offset_bits is not None
		         else f"({start})")

		return [
			"",
			f"\t/* {placement.path} at {placement.offset_bytes}. Its own class"
			if placement.offset_bits is not None else
			f"\t/* {placement.path}, at an offset the message decides. Its own class",
			"\t * carries its accessors; this is where the parent puts it. */",
			*self._nested_accessor(name, nested, where,
			                       f"{nested}::size_bytes",
			                       self._child_args(struct, placement)),
		]

	def _nested_floor(self, placement: Placement) -> int:
		"""The fewest bytes one of a nested member's struct takes."""
		return traverse.size_floor(self.resolved.structs, placement.type_name)

	def _nested_accessor(self, name: str, nested: str, start: str,
			extent: str, args: str = "", floor: int = 0) -> list[str]:
		"""A sub-view, refused where the parent does not contain it.

		It handed one back unchecked: a view claiming the nested struct's size
		whatever the parent held, which is 20.2's acquisition invariant one
		level in -- every constant-offset accessor on the result trusts that
		its own bytes are all there. C has bounds-checked this since phase 4,
		through `situ_view_sub`, and the other three could not refuse at all;
		the differential check could not even ask the question, because three
		of the four had no way to answer it.

		So the signature changes rather than the body: an out-parameter and an
		error, which is what every other fallible accessor here already looks
		like.
		"""
		return [
			f"\t[[nodiscard]] ::situ::rt::err {name}({nested} &out)"
			" const noexcept",
			"\t{",
			# Fewer bytes than one can take is none: after a run the frame
			# cut, the extent of nothing is 0 (26.1466).
			*([f"\t\tif ({extent} < {floor}u) {{",
			   "\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t}"] if floor else []),
			"\t\tsitu_view_t raw;",
			f"\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(), {start},"
			f" {extent}, &raw);",
			"",
			"\t\tif (e == SITU_OK) {",
			f"\t\t\tout = {nested}(raw{args});",
			"\t\t}",
			"\t\treturn static_cast<::situ::rt::err>(e);",
			"\t}",
		]

	def _marker(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The byte-order marker's constants and accessors (section 8.3).

		The marker is compared as a byte sequence, not decoded as a number: it
		has to be readable before its own byte order is known. Reading it big
		endian and comparing against the literal as written is the only
		interpretation that does not presuppose the answer.

		This backend emitted "not in the static subset yet" for the marker and
		then read every field it governs big-endian regardless -- so a
		little-endian TIFF, which is most of them, came back byte-swapped with
		no diagnostic. The map said `ConditionallyConverted(byte_order)` on
		each of those fields the whole time.
		"""
		marker = self.markers.get(placement.type_name or placement.name)
		scalar = placement.scalar
		if marker is None or scalar is None:
			return []

		env    = self.resolved.layout.env
		little = evaluate(marker.little, env)
		big    = evaluate(marker.big, env)
		width  = scalar.bits
		name   = bare_name(local_name(struct, placement))
		digits = width // 4

		return [
			"",
			f"\t/* {placement.path}: which byte order the rest of this frame",
			"\t * uses, read from the data (8.3). The marker is compared as a",
			"\t * byte sequence rather than decoded as a number -- it has to be",
			"\t * readable before its own order is known. */",
			f"\tstatic constexpr std::uint{width}_t {name}_little ="
			f" 0x{little:0{digits}X}u;",
			f"\tstatic constexpr std::uint{width}_t {name}_big ="
			f" 0x{big:0{digits}X}u;",
			"",
			"\t/* The host's own order. A writer stores this rather than",
			"\t * picking an order, which is what makes the writer",
			"\t * deterministic even though the format admits both. */",
			f"\tstatic constexpr std::uint{width}_t {name}_host =",
			f"\t\tSITU_HOST_BIG ? {name}_big : {name}_little;",
			"",
			f"\t[[nodiscard]] bool {name}_is_little() const noexcept",
			"\t{",
			f"\t\tconst std::uint{width}_t held = situ_get_be{width}(situ_base(raw_)"
			f" + {placement.offset_bytes});",
			"\t\treturn " + " || ".join(
				f"held == 0x{one:0{digits}X}u" for one in
				traverse.marker_literals(marker, "little",
				                         self.resolved.layout.env)) + ";",
			"\t}",
			# The marker as read, big-endian whatever it says: what a member
			# hands a struct that takes its order as an argument.
			f"\t[[nodiscard]] std::uint{width}_t {name}() const noexcept",
			"\t{",
			f"\t\treturn situ_get_be{width}(situ_base(raw_) + {placement.offset_bytes});",
			"\t}",
			f"\t[[nodiscard]] static constexpr std::uint{width}_t"
			f" {name}_of_host() noexcept",
			"\t{",
			f"\t\treturn {name}_host;",
			"\t}",
			f"\tvoid set_{name}_host() noexcept",
			"\t{",
			f"\t\tsitu_put_be{width}(situ_base(raw_) + {placement.offset_bytes},"
			f" {name}_host);",
			"\t}",
		]

	def _marker_predicate(self, placement: Placement) -> str:
		"""Whether the marker this field is governed by says little-endian.

		Or the argument it was handed (`parameter magic order;`): the
		caller's marker as the caller read it, against the literal the
		marker declares.
		"""
		owner = placement.path.partition(".")[0]
		held  = self.resolved.structs.get(owner)
		# A field of a nested struct's is governed by a name in THAT
		# struct's scope, which this view answers from its own (26.1785).
		found = traverse.nested_marker(self.resolved.structs, placement)
		given = (None if held is None else
		         traverse.marker_argument(held, placement) if found is None
		         else found if found.parameter else None)
		if held is not None and given is not None:
			marker = self.markers[given.type_name]
			width  = given.scalar.bits if given.scalar is not None else 32
			member = self._argument_member(held, given)
			# One literal bare, as the C emitter's (26.1235): wrapped, it
			# was `if ((arg_order == 0x4949u))`, a clang warning.
			tests  = [f"{member} == 0x{one:0{width // 4}X}u" for one in
			          traverse.marker_literals(marker, "little",
			                                   self.resolved.layout.env)]
			if len(tests) == 1:
				return tests[0]
			return "(" + " || ".join(tests) + ")"
		if found is not None and found.path.count(".") > 1 \
				and found.scalar is not None and found.offset_bits is not None:
			width = found.scalar.bits
			tests = [f"situ_get_be{width}(situ_base(raw_) + {found.offset_bytes})"
			         f" == 0x{one:0{width // 4}X}u" for one in
			         traverse.marker_literals(
			             self.markers[found.type_name or found.name],
			             "little", self.resolved.layout.env)]
			return tests[0] if len(tests) == 1 else f"({' || '.join(tests)})"
		name = placement.marker or "" if found is None else found.name
		return f"{c_name(name)}_is_little()"

	def _fixed_text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Digits in a field of declared width, padded (section 8.6.2).

		SMTP's reply code and HTTP's status are both this: exactly three
		digits, no delimiter, and the leading zero is required rather than
		tolerated. That is why it is `Canonical` where a delimited text number
		is not -- `007` is the only spelling of seven here.

		It read as an array before: the bracket is a width in bytes and the
		branch took it for a count, so this backend reported an element type
		problem about a number.
		"""
		scalar = placement.scalar
		if scalar is None:
			return []

		name  = bare_name(local_name(struct, placement))
		width = placement.array_count or 0
		limit = placement.radix_max or 0
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the digits start. */"]

		ctype = self._ctype(scalar)
		sized = placement.array_count is None
		declared = self._length_expression(struct, placement) if sized else ""
		held_fits = (f"(({declared}) <= situ_remaining_u32(raw_.limit, {start}))"
		             if sized else self._fits(struct, placement, width))
		count = f"{name}_len()" if sized else f"{width}u"

		return [
			# A count the message states is held to the frame, as no written
			# width has to be (26.924).
			*(["",
			   f"\t[[nodiscard]] std::uint32_t {name}_len() const noexcept",
			   "\t{",
			   f"\t\tconst std::uint32_t room = situ_remaining_u32(raw_.limit, {start});",
			   f"\t\tconst std::uint32_t held = {declared};",
			   "",
			   "\t\treturn held < room ? held : room;",
			   "\t}"] if sized else []),
			"",
			*([f"\t/* {placement.path}: the bytes of one {scalar.name}, its"
			   f" {'high' if placement.radix == ast.BYTES else 'low'} one"
			   " first. */"] if placement.is_bytes else [
				f"\t/* {placement.path}: {width} digits, padded, holding"
				f" 0..{limit}.",
				"\t *",
				f"\t * The range is the field's rather than {scalar.name}'s:"
				f" {width} bytes",
				f"\t * cannot hold what {scalar.name} can, and a check against the",
				"\t * type would accept a value the field cannot represent. */"]),
			f"\t[[nodiscard]] ::situ::rt::const_bytes {name}_digits()"
			" const noexcept",
			"\t{",
			f"\t\treturn ::situ::rt::const_bytes(situ_base(raw_) + ({start}),"
			f" {name}_len());" if sized else
			# Where the frame holds them, as any run's span is (26.2013).
			"\t\treturn " + (f"!({held_fits}) ? ::situ::rt::const_bytes() : "
			               if held_fits is not None else "")
			+ f"::situ::rt::const_bytes(situ_base(raw_) + ({start}),"
			f" {width});",
			"\t}",
			"",
			f"\t[[nodiscard]] ::situ::rt::err {name}({ctype} &out)"
			" const noexcept",
			"\t{",
			"\t\tstd::uint64_t value = 0;",
			"",
			# A DECLARED WIDTH IS NOT A WIDTH THE FRAME HAS (26.714). C had
			# the same read and ASan caught it as a one-byte
			# heap-buffer-overflow, through a text number whose offset the
			# message decides. Asked of `_fits`, so a constant offset gets
			# nothing: inside the frame by the acquiring check (20.2).
			#
			# `bounds` and not `constraint`: the digits are not wrong, they
			# are absent. Refused rather than clamped, because parsing the
			# digits that ARE there hands back a different number.
			*([f"\t\tif (!{held_fits}) {{",
			   "\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t}",
			   ""] if held_fits is not None else []),
			f"\t\t/* Zero is success, which is C's convention here and not",
			"\t\t * this backend's. */",
			f"\t\tif ({_uint_parser(placement)}(situ_base(raw_) + ({start}), {count},"
			f" {placement.radix}u, {limit}u, &value) != 0) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
			f"\t\tout = static_cast<{ctype}>(value);",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			*(["",
			   f"\t[[nodiscard]] {ctype} {name}_value() const noexcept",
			   "\t{",
			   "\t\tstd::uint64_t value = 0;",
			   "",
			   # `u`, as the strict getter above writes it: a `u64`'s
			   # limit, 2^64 - 1, is too large for any signed type and an
			   # error under -pedantic-errors -- `decimal u64 v[remaining]`,
			   # a registry's plainest count, met it first (0070).
			   f"\t\t(void){_uint_parser(placement)}(situ_base(raw_) + ({start}), {count},"
			   f" {placement.radix}u, {limit}u, &value);",
			   f"\t\treturn static_cast<{ctype}>(value);",
			   "\t}"] if sized else []),
		]

	def _tag(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A tag's bytes, the span it covers, and its dirty bit (14.2).

		This backend emitted the dirty constant and the setters that mark it,
		and then said "not in the static subset yet" about the tag itself --
		so a caller could be told a write left the tag stale and had no way to
		reach the tag, ask whether it was stale, or say it no longer was.

		The span is what the algorithm runs over. Write the result through the
		pointer and then call `finalize`, which clears the bit; until then the
		message is not transmittable.
		"""
		name  = bare_name(local_name(struct, placement))
		count = placement.array_count or 0
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the tag sits. */"]

		# Empty where it does not fit: a tag sits after everything it covers,
		# so its offset is a sum of lengths the message chose -- and a span
		# with a length is what lets this answer safely at all, where C has
		# only a pointer and returns NULL (26.27).
		# A sub-byte checksum is one VALUE, not a byte string: USB's five-bit
		# CRC sits at bit 11 and is read with the bit load every other
		# sub-byte field here uses. Handing out `bytes` for it described
		# bytes that are not the value, and the count they carry is zero.
		# Only the accessor changes -- the dirty bit, the covered span and
		# the codec helpers below are the tag's and stay (26.371).
		if bit_addressed_tag(placement) and placement.scalar is not None:
			base = f"situ_base(raw_) + {placement.offset_bytes}"
			lines = [
				"",
				f"\t/* {placement.path}: {placement.size_bits} bits, read as"
				" a value.",
				"\t * The algorithm is the caller's to run -- situ says which"
				" bytes it",
				"\t * covers and when the result has gone stale, not how to"
				" compute it. */",
				f"\t[[nodiscard]] {self._ctype(placement.scalar)} {name}()"
				" const noexcept",
				"\t{",
				f"\t\treturn {self._raw_load(placement.scalar, placement, base)};",
				"\t}",
			]
		else:
			lines = self._tag_bytes_accessor(struct, placement, name, count)

		lines.extend(self._tag_prefix(struct, placement))
		return lines + self._tag_rest(struct, placement, name)

	def _tag_bytes_accessor(self, struct: ResolvedStruct, placement: Placement,
			name: str, count: int) -> list[str]:
		"""A tag's bytes: the byte-string form, which is every tag but one."""
		start = self._offset_expression(struct, placement)
		assert start is not None
		fits = self._fits(struct, placement, count)
		return [
			"",
			f"\t/* {placement.path}: {count} bytes. The algorithm is the",
			"\t * caller's to run -- situ says which bytes it covers and when",
			"\t * the result has gone stale, not how to compute it.",
			*([] if fits is None else [
				"\t *",
				"\t * Empty where the member does not fit the view: its offset"
				" is a sum",
				"\t * of lengths the message chose, and `validate` reports"
				" such a",
				"\t * message as malformed.",
			]),
			"\t */",
			f"\t[[nodiscard]] ::situ::rt::bytes {name}() const noexcept",
			"\t{",
			(f"\t\treturn ::situ::rt::bytes(situ_base(raw_) + ({start}), {count});"
			 if fits is None else
			 f"\t\treturn {fits}\n"
			 f"\t\t\t? ::situ::rt::bytes(situ_base(raw_) + ({start}), {count})\n"
			 "\t\t\t: ::situ::rt::bytes();"),
			"\t}",
		]

	def _tag_rest(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""The dirty bit, the covered span and the codec helpers.

		Split out when a sub-byte checksum took the other accessor: these
		belong to the TAG rather than to its shape, and returning early for
		the scalar form took them with it -- the C++ driver asked for
		`crc_is_dirty` and the header no longer had one (26.371).
		"""
		lines: list[str] = []

		# A span that is not whole bytes -- USB's eleven-bit token -- which
		# `covered_run` refuses rather than truncating (26.367, 26.374).
		bitspan = covered_bit_span(struct, placement)
		if bitspan is not None:
			span_at, span_bits = bitspan
			lines.extend([
				"",
				f"\t/* The BITS `{placement.name}` covers. Bits rather than",
				"\t * bytes: it is not a whole number of them, so a byte",
				"\t * range would be short at one end. */",
				f"\t[[nodiscard]] ::situ::rt::err {placement.name}"
				"_covered_bits(std::uint32_t &offset,",
				"\t\t\tstd::uint32_t &len) const noexcept",
				"\t{",
				f"\t\tif (({span_at} + {span_bits} + 7) / 8 > raw().limit) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				f"\t\toffset = {span_at};",
				f"\t\tlen    = {span_bits};",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			])

		# `covers(before)`: the message ahead of the tag, reached through the
		# view's owner, in the struct that declares it (26.1050); see C.
		before = placement.tag_before and len(placement.path.split(".")) == 2
		if before:
			lines.extend([
				"",
				f"\t/* {placement.name} covers every byte of the MESSAGE ahead"
				" of it, so",
				"\t * `offset` is 0 and `len` is where it sits in the message"
				" (26.1050). */",
				f"\t[[nodiscard]] ::situ::rt::err {name}_covered("
				"std::uint32_t &offset,",
				"\t\t\tstd::uint32_t &len) const noexcept",
				"\t{",
				"\t\tif (raw().owner == nullptr) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				# The tag's own bytes inside the frame (26.1062); see C.
				f"\t\tif (!situ_in_bounds(raw(), "
				f"{self._offset_expression(struct, placement) or '0'}, "
				f"{((placement.size_bits or 0) + 7) // 8}u)) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"\t\toffset = 0;",
				"\t\tlen    = static_cast<std::uint32_t>(raw().base -"
				" raw().owner->base)",
				f"\t\t       + ({self._offset_expression(struct, placement) or '0'});",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			])
		# Its twins (26.1117): after this struct, and the whole message --
		# absolute, through the owner, as `before`'s range is; see C.
		top = len(placement.path.split(".")) == 2
		if top and (placement.tag_after or placement.tag_message):
			where = self._offset_expression(struct, placement) or "0"
			wide  = ((placement.size_bits or 0) + 7) // 8
			body  = ([
				"\t\tconst std::uint32_t lo = static_cast<std::uint32_t>("
				"raw().base - raw().owner->base)",
				"\t\t                       + size_bytes;",
				"\t\tif (lo > raw().owner->size) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"\t\toffset = lo;",
				"\t\tlen    = raw().owner->size - lo;",
			] if placement.tag_after else [
				f"\t\tif (!situ_in_bounds(raw(), {where}, {wide}u)) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"\t\toffset = 0;",
				"\t\tlen    = raw().owner->size;",
			])
			said = ("after this struct" if placement.tag_after
			        else "its own read as self_as")
			lines.extend([
				"",
				f"\t/* {placement.name} covers every byte of the MESSAGE"
				f" {said} (26.1117). */",
				f"\t[[nodiscard]] ::situ::rt::err {name}_covered("
				"std::uint32_t &offset,",
				"\t\t\tstd::uint32_t &len) const noexcept",
				"\t{",
				"\t\tif (raw().owner == nullptr) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				*body,
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			])

		run = covered_run(struct, placement)
		if run is not None:
			first, last = run
			lines.extend([
				"",
				f"\t/* The bytes {placement.name} covers:"
				f" `{'`, `'.join(placement.tag_covers)}`.",
				"\t *",
				"\t * Write the result through the pointer above and then call",
				f"\t * `{name}_finalize`, which clears the dirty bit. A gap in",
				"\t * the coverage is reported rather than papered over with a",
				"\t * range covering bytes the tag does not. */",
				f"\t[[nodiscard]] ::situ::rt::err {name}_covered("
				"std::uint32_t &offset,",
				"\t\t\tstd::uint32_t &len) const noexcept",
				"\t{",
				*self._covered_fits(struct, placement),
				f"\t\tconst std::uint32_t start ="
				f" {self._region_start(struct, first)};",
				f"\t\tconst std::uint32_t end   ="
				f" {self._region_end(struct, last)};",
				"",
				"\t\tif (end < start || !situ_in_bounds(::situ::rt::view::raw(), start,"
				" end - start)) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"",
				"\t\toffset = start;",
				"\t\tlen    = end - start;",
				"\t\treturn ::situ::rt::err::ok;",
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
				f"\t/* What {placement.name}'s own bytes read as while it is",
				"\t * computed, and where they are. Sum the covered span,",
				"\t * substituting this value for those bytes. RFC 1071 is the",
				"\t * case this exists for. */",
				f"\tstatic constexpr std::uint8_t"
				f" self_as_{c_name(placement.name)} = {filler:#04x};",
				"",
				f"\t[[nodiscard]] ::situ::rt::err {name}_self_span("
				"std::uint32_t &offset,",
				"\t\t\tstd::uint32_t &len) const noexcept",
				"\t{",
				f"\t\tconst std::uint32_t at ="
				f" {self._offset_expression(struct, placement) or '0'};",
				f"\t\tconst std::uint32_t n  ="
				f" {placement.size_bits // BITS_PER_BYTE};",
				"",
				"\t\tif (!situ_in_bounds(::situ::rt::view::raw(), at, n)) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"",
				"\t\toffset = at;",
				"\t\tlen    = n;",
				"\t\treturn ::situ::rt::err::ok;",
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
				f"\t/* Whether {placement.name} no longer matches the bytes it",
				"\t * covers, and how to say it does again. */",
				f"\t[[nodiscard]] static bool {name}_is_dirty("
				"const ::situ::rt::message &owner) noexcept",
				"\t{",
				# The runtime's query is `is_stale` for both kinds of
				# obligation; the accessor is named after this one's, which is
				# `dirty` for a tag (traverse.Obligation).
				f"\t\treturn owner.is_stale(dirty_{name});",
				"\t}",
				f"\tstatic void {name}_finalize(::situ::rt::message &owner)"
				" noexcept",
				"\t{",
				f"\t\towner.clear_dirty(dirty_{name});",
				"\t}",
			])
		# `compute` and `check` read the span through `_covered`, which is
		# not emitted where the coverage has no single range -- so the call
		# was to a member nothing declares (26.367).
		if covered_run(struct, placement) is None and bitspan is None \
				and not before and not (top and (placement.tag_after
				                                 or placement.tag_message)):
			if placement.tag_codec is not None:
				lines.extend([
					f"\t/* No {placement.tag_codec} helpers for"
					f" `{placement.name}`: they run over the covered",
					"\t * span, and this one has no single range. */",
				])
		elif placement.tag_codec in self._underivable_codecs():
			lines.extend([
				f"\t/* No {placement.tag_codec} helpers for"
				f" `{placement.name}`: the schema asks for a derived",
				"\t * implementation and that kernel is not one situ writes,",
				"\t * so the symbol would have no provider. */",
			])
		elif (placement.size_bits or 0) % BITS_PER_BYTE \
				and placement.offset_bits is None:
			lines.extend([
				f"\t/* No {placement.tag_codec} helpers for"
				f" `{placement.name}`: the stored value is",
				f"\t * {placement.size_bits} bits at an offset the message"
				" decides, and the",
				"\t * bit load needs a static one. */",
			])
		else:
			lines.extend(self._checksum_codec(struct, placement, name))

		return lines

	def _tag_prefix(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Bytes the algorithm covers before this message's (14.2a).

		TCP's and UDP's pseudo-header: the addresses belong to the IP layer,
		so no accessor here can reach them and none is emitted. What situ
		contributes is the layout and the length, which is exactly what a
		caller cannot safely guess and exactly what a schema compiler is for.

		The count is a constant rather than `udp_pseudo_header::size_bytes`
		because that class is emitted after this one -- a schema declares the
		message first and the pseudo-header after it, which is the order the
		file is written in.
		"""
		if placement.tag_prefix is None:
			return []

		prefix = placement.tag_prefix
		held   = self.resolved.structs.get(prefix)
		size   = (held.layout.size_bytes
		          if held is not None and held.layout.is_fixed_size else None)
		# The class the schema's name reaches, not the schema's name: a
		# struct called `class` is renamed on the way into C++ and a note
		# pointing at the schema spelling would send a reader to an
		# identifier this header does not declare.
		shown  = class_name(held) if held is not None else prefix

		out = [
			"",
			f"\t/* {placement.name} also covers `{prefix}`, which this"
			" message does not",
			"\t * contain: the algorithm runs over those bytes first, then"
			" over the",
			"\t * span below.",
			"\t *",
			f"\t * Build one with the `::{self.namespace}::{shown}` accessors in this"
			" header, in a",
			"\t * buffer of your own, and pass it to"
			f" `{c_name(placement.name)}_compute` and",
			f"\t * `{c_name(placement.name)}_check` below. Its contents are"
			" not situ's to",
			"\t * supply -- they come from a layer this schema does not"
			" describe, which",
			"\t * is the whole reason the clause exists. */",
		]
		if size is not None:
			out.append(f"\tstatic constexpr std::uint32_t"
			           f" prefix_bytes_{c_name(placement.name)} = {size}u;")
		return out

	def _prefix_params(self, placement: Placement) -> str:
		"""`compute`'s prefix parameters, which are followed by `out`.

		Three strings rather than one trimmed to fit, because the two
		signatures put the list in different places: `compute` takes `out`
		after it and `check` takes nothing at all. Reusing one string and
		cutting the punctuation off either end is how C's first attempt
		emitted `(situ_view_t view const uint8_t *prefix, ...,)`, which is
		two errors in one line.
		"""
		if placement.tag_prefix is None:
			return ""
		return "const std::uint8_t *prefix, std::uint32_t prefix_len, "

	def _prefix_only(self, placement: Placement) -> str:
		"""`check`'s whole parameter list, which is the prefix or nothing.

		A member function, so there is no view parameter in front of it and
		no leading comma to write -- which is where this differs from C's
		`_prefix_tail` rather than merely being spelled differently.
		"""
		if placement.tag_prefix is None:
			return ""
		return "const std::uint8_t *prefix, std::uint32_t prefix_len"

	def _prefix_args(self, placement: Placement) -> str:
		"""What `check` passes on to `compute`, ahead of `want`."""
		return "" if placement.tag_prefix is None else "prefix, prefix_len, "

	def _codec_word(self, name: str) -> str:
		"""The C type a derived codec returns, as C++ spells it.

		A CRC returns its accumulator and the Internet checksum returns
		sixteen bits, so this is the kernel's answer rather than a
		convenient constant.
		"""
		from situc.codegen.kernel_math import accumulator, crc_width

		decl = self.codecs.get(name)
		if decl is not None and decl.kernel is not None:
			if decl.kernel.family is ast.KernelFamily.ONES_COMPLEMENT:
				return "std::uint16_t"
			width = crc_width(decl)
			if width is not None:
				return f"std::uint{accumulator(width)}_t"
		return "std::uint32_t"

	def _codec_call(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The codec over the covered span, with `[self_as]`'s hole in it.

		A checksum covering its own field runs the algorithm with those
		bytes taken as a constant (14.2), and generated code never allocates
		a copy -- so the hole is passed to the codec rather than punched
		into a buffer. Without it IPv4, ICMP and UDP could not bind one.

		A `prefix(...)` is the same refusal to copy, one span further out:
		the caller's bytes are summed first as `_spans`' first buffer rather
		than being concatenated with the message into a third (14.2a). That
		is what moves the hole -- it is an index into the concatenation, so
		it carries the prefix's length in front of it.
		"""
		assert placement.tag_codec is not None
		codec  = f"::situ_{c_name(placement.tag_codec)}"
		filler = _self_as(placement.attrs)
		before = placement.tag_prefix
		# A bit span: the offset is in bits and the codec counts them, so
		# the base is the view's own rather than a byte inside it (26.374).
		if covered_bit_span(struct, placement) is not None:
			return [f"\t\tout = {codec}_bits(raw().base, at, n);"]

		# `covers(before)`: from the message's start (26.1050), and `after`
		# likewise (26.1117).
		if placement.tag_before or placement.tag_after:
			return [f"\t\tout = {codec}(raw().owner->base + at, n);"]
		# `covers(message)`: its own span counts from this view, moved to
		# the message's count before the sum (26.1117).
		if placement.tag_message and filler is not None:
			own = bare_name(local_name(struct, placement))
			return [
				"\t\tstd::uint32_t hole_at = 0, hole_n = 0;",
				f"\t\tif ({own}_self_span(hole_at, hole_n)"
				" != ::situ::rt::err::ok) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				"\t\thole_at += static_cast<std::uint32_t>("
				"raw().base - raw().owner->base);",
				f"\t\tout = {codec}_spans(nullptr, 0, raw().owner->base + at,"
				f" n, hole_at - at, hole_n, {filler:#04x});",
			]
		if filler is None and before is None:
			return [f"\t\tout = {codec}(raw().base + at, n);"]

		held = bare_name(local_name(struct, placement))
		lines: list[str] = []

		if before is None:
			head, ahead = "nullptr, 0,", "0u"
		else:
			# The length is checked against the size the schema fixed,
			# because a caller who hands over a shorter pseudo-header gets
			# a sum over bytes it does not own -- a wrong answer, where a
			# refusal is a wrong call said out loud.
			count = f"prefix_bytes_{c_name(placement.name)}"
			lines.extend([
				f"\t\tif (prefix == nullptr || prefix_len != {count}) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			] if self._prefix_bytes(placement) is not None else [
				"\t\tif (prefix == nullptr) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			])
			head, ahead = "prefix, prefix_len,", "prefix_len"

		if filler is None:
			# A prefix with no `[self_as]`: TCP's and UDP's checksums are
			# inside their own coverage and IPv4's is, but nothing in the
			# language ties the two clauses together, so the hole is zero
			# length rather than absent.
			lines.append(f"\t\tout = {codec}_spans({head}"
			             " raw().base + at, n, 0, 0, 0);")
			return lines

		lines.extend([
			"\t\tstd::uint32_t hole_at = 0, hole_n = 0;",
			"",
			# The hole is inside the covered span by construction, so the
			# subtraction below cannot underflow -- but "cannot" is the
			# reasoning, not the code. Unsigned wrap would put the hole
			# past the end and the sum would silently include the stored
			# bytes, which is the one failure this whole mechanism exists
			# to prevent. Rust's backend guards it because a debug build
			# would panic; the others guard it because a wrong sum is
			# worse than a refusal.
			f"\t\tif ({held}_self_span(hole_at, hole_n)"
			" != ::situ::rt::err::ok",
			"\t\t\t\t|| hole_at < at) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\tout = {codec}_spans({head} raw().base + at, n,"
			f" {ahead} + (hole_at - at), hole_n, {filler:#04x});",
		])
		return lines

	def _prefix_bytes(self, placement: Placement) -> int | None:
		"""How many bytes the prefix struct is, where it is a fixed number.

		A prefix whose length the data decides has no constant to compare
		against, so `_codec_call` refuses a null pointer and nothing else
		there. RFC 768's and RFC 793's pseudo-headers are both fixed, which
		is why the constant is the case worth having.
		"""
		if placement.tag_prefix is None:
			return None
		held = self.resolved.structs.get(placement.tag_prefix)
		if held is None or not held.layout.is_fixed_size:
			return None
		return held.layout.size_bytes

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

	def _checksum_codec(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`is crc32` -- compute the sum, and compare it (0053).

		C++ calls the C implementation `gen-derived` emits, which is the
		only place a derived codec exists: this backend already links the C
		runtime, so the binding costs it nothing that C does not pay. Rust
		and Python refuse the construct instead, because they would be
		calling a function no file in their language defines.

		Neither is called by `validate`: a coverage may run to the end of
		the message, and a constraint walk that costs a file read is not the
		flat model 0051 settled on.
		"""
		if placement.tag_codec is None:
			return []

		width = (placement.size_bits or 0) // BITS_PER_BYTE
		# Sized by the field, not assumed 32-bit. A CRC32 is four bytes and
		# the Internet checksum is two; reading the wrong width made
		# `compute` right and `check` wrong, which the first IPv4 probe
		# caught only because compute had already matched a published value.
		order = ("le" if placement.tag_codec_endian is ast.Endian.LITTLE
		         else "be")

		def read_word(order: str, width: int) -> str:
			return f"situ_get_{order}{width * 8}"

		# A single byte has no byte order, and the runtime spells no
		# `situ_get_be8` -- C's index read and length read already say so,
		# and a one-byte checksum is the third site (26.370).
		# ...and a value narrower than a byte is read with the bit load the
		# getter uses. MMC's command is that shape -- a seven-bit CRC over
		# whole bytes -- and the byte read landed on `situ_get_be0` (26.372).
		assembly = ("lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST
		            else "msb")
		if (placement.size_bits or 0) % BITS_PER_BYTE:
			# A cast rather than braces: `situ_bits_get_*` returns
			# `uint64_t`, and brace initialisation of a narrower type is a
			# narrowing conversion, which this tree builds as an error.
			stored = (f"static_cast<std::uint32_t>(situ_bits_get_{assembly}("
			          f"situ_base(raw_), {placement.offset_bits},"
			          f" {placement.size_bits}))")
		elif width == 1:
			stored = "std::uint32_t{raw().base[crc_at]}"
		elif width not in (2, 4, 8):
			stored = ("static_cast<std::uint32_t>(situ_bits_get_"
			          f"{'lsb' if order == 'le' else 'msb'}("
			          f"raw().base + crc_at, 0, {width * 8}))")
		else:
			stored = f"{read_word(order, width)}(raw().base + crc_at)"
		spanning = covered_bit_span(struct, placement) is not None
		spanned = (max(1, -(-(((placement.offset_bits or 0) % BITS_PER_BYTE)
		                      + (placement.size_bits or 0)) // BITS_PER_BYTE))
		           if (placement.size_bits or 0) % BITS_PER_BYTE else width)
		where = self._offset_expression(struct, placement) or "0"
		return [
			"",
			f"\t/* {placement.tag_codec} over the bytes {name}_covered()",
			"\t * names. Not called by validate: the coverage may run to the",
			"\t * end of the message, and a constraint walk that costs a file",
			"\t * read is not the flat model 0051 settled on. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_compute("
			f"{self._prefix_params(placement)}"
			"std::uint32_t &out) const noexcept",
			"\t{",
			"\t\tstd::uint32_t at = 0, n = 0;",
			(f"\t\tconst ::situ::rt::err e = {name}_covered_bits(at, n);"
			 if spanning else
			 f"\t\tconst ::situ::rt::err e = {name}_covered(at, n);"),
			"",
			"\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\treturn e;",
			"\t\t}",
			*self._codec_call(struct, placement),
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			"",
			f"\t/* Whether the stored {placement.tag_codec} matches. Not",
			"\t * `err::tag`: that means a cryptographic gate refused, and",
			"\t * this means the message is corrupt or truncated. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_check("
			f"{self._prefix_only(placement)}) const noexcept",
			"\t{",
			"\t\tstd::uint32_t want = 0;",
			f"\t\tconst ::situ::rt::err e = {name}_compute("
			f"{self._prefix_args(placement)}want);",
			"",
			"\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\treturn e;",
			"\t\t}",
			# The stored sum's own offset, dynamic whenever the coverage is:
			# PNG's crc follows a chunk whose length the message decides.
			f"\t\tconst std::uint32_t crc_at = ({where});",
			f"\t\tif (!situ_in_bounds(::situ::rt::view::raw(), crc_at, {spanned}u)) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			# A stored zero is "no sum" where the codec says so (26.754).
			(f"\t\treturn ({stored} == 0u || {stored} == want)"
			 if zero_means_none(self.schema, placement.tag_codec)
			 else f"\t\treturn {stored} == want"),
			"\t\t       ? ::situ::rt::err::ok : ::situ::rt::err::checksum;",
			"\t}",
		]

	def _region_start(self, struct: ResolvedStruct,
			region: Placement) -> str:
		"""Where a region begins, as a C++ expression.

		Its first member's offset, since a region consumes no bytes of its
		own. An EMPTY one has no first member, and asking for the region's
		own offset answered with the struct's SIZE_MIN plus the variable
		part -- the END of the frame rather than the region's position. The
		range came out empty, so nothing was mis-authenticated here, and it
		disagreed with C, which places it correctly (26.448).
		"""
		members = [entry.placement for entry in own_entries(struct)]
		inside  = [held for held in members if region.name in held.regions]
		if inside:
			return self._offset_expression(struct, inside[0]) or "0"

		order = list(struct.layout.placements)
		here  = next((i for i, held in enumerate(order)
		              if held.path == region.path), None)
		if here is not None:
			top   = {held.path for held in members}
			after = next((held for held in order[here + 1:]
			              if held.path in top), None)
			if after is not None:
				return self._offset_expression(struct, after) or "raw_.limit"
		return "raw_.limit"

	def _region_end(self, struct: ResolvedStruct, region: Placement) -> str:
		"""Where a region stops, taken from where the next member starts.

		Summing the region's own contents would duplicate the solver badly:
		a region's extent is its interior put through a codec's expansion, and
		the interior is not addressable from outside the gate.

		A region holding `[since]` members is its message's version's length
		(26.771), as C's `_region_end` says.
		"""
		by_version = versioned_region(struct, region)
		if by_version is not None:
			field, oldest, steps = by_version
			chain = f"{oldest}u"
			for since, size in steps:
				chain = (f"(static_cast<std::uint64_t>("
				         f"{self._version_of(struct, field)}) >= {since}u ? {size}u"
				         f" : {chain})")
			return f"({self._region_start(struct, region)} + {chain})"
		if region.is_fixed_size and region.offset_bits is not None:
			return f"{region.offset_bytes + region.size_bits // BITS_PER_BYTE}u"

		members = [entry.placement for entry in own_entries(struct)]
		index   = next((i for i, held in enumerate(members)
		                if held.path == region.path), None)

		# An `authenticated` region is not one of them: it consumes no bytes
		# of its own and names bytes its members already account for, so
		# `own_members` drops it. Falling through to the view's limit here
		# told a caller to sum every byte after the region -- for IPv4 that
		# is the whole payload, and the committed example was wrong in this
		# backend for as long as it has existed. C learned it from IPv4 and
		# recorded it; nothing carried the lesson across (26.244).
		if index is None:
			inside = [i for i, held in enumerate(members)
			          if region.name in held.regions]
			if not inside:
				# EMPTY: it ends where it starts, so a tag over it covers
				# nothing. `raw_.limit` said the opposite (26.448).
				return self._region_start(struct, region)
			index = inside[-1]

		after = traverse.following(members, index)
		if after is not None:
			return self._offset_expression(struct, after) or "raw_.limit"

		# Nothing follows, so the region ends where its last member does.
		last   = members[index]
		base   = self._offset_expression(struct, last)
		# A field of a fixed width behind something variable, which was
		# taken to run to the frame's end (26.1817).
		if base is not None and last.offset_bits is None \
				and traverse.occupies_fixed_bytes(last):
			fixed = traverse.fixed_span_bits(last) // BITS_PER_BYTE
			return f"({base} + {fixed}u)"
		length = self._length_expression(struct, last)
		if base is not None and length is not None:
			return f"({base} + ({length}))"
		if last.is_fixed_size and last.offset_bits is not None:
			return f"{last.offset_bytes + last.size_bits // BITS_PER_BYTE}u"
		return "raw_.limit"

	def _offsets(self, struct: ResolvedStruct) -> list[str]:
		"""Every dynamic offset in this struct, resolved in one pass.

		The other half of what `access = Sequential` costs. A run makes
		reaching element N a walk of the N-1 before it; a scan makes reaching
		member N a rescan of the N-1 before it, and the per-member offset does
		that on every call -- so reading three members of an HTTP request line
		scans the target twice.

		The memory is the caller's, which is why this is behind
		`--materialize` and not the default: one word per dynamically-placed
		member, and the schema decides how many that is.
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
			        f"\t/* No offset cache for {struct.name}: a member has no",
			        "\t * length this can compute, so the offsets after it",
			        "\t * cannot be resolved in one pass any more than one at",
			        "\t * a time. */"]

		steps: list[str] = []
		for step in plan:
			if step.kind == "record":
				assert step.placement is not None
				held = bare_name(local_name(struct, step.placement))
				if step.placement.skip:
					# Past the lead: `at` is where the whitespace starts and
					# the member starts after it. The stride below re-reads
					# the lead rather than consuming it here, so `at` stays
					# the value every other term is measured from.
					steps.append(f"\t\tout.{held} = at + {held}_lead(at);")
				else:
					steps.append(f"\t\tout.{held} = at;")
			elif step.kind == "align":
				# Rust and Python have had this branch since the offset
				# cache was written and C++ never did, so a `pad_to` fell
				# through to the `else`, which asked `_length_expression`
				# how long a PAD is. It answers None, and the generator
				# formatted it: `at += None;` in the emitted C++, twice, from
				# `test/schema/padded.situ` -- a committed schema. The header
				# does not compile, `'None' was not declared in this scope`,
				# and only `--materialize` reaches it, which is why nothing
				# noticed (26.486).
				steps.append(f"\t\tat = situ_align_up_u32(at, {step.size},"
				             " raw_.limit);")
			elif step.placement is None:
				steps.append(f"\t\tat += {step.size};")
			else:
				length = self._length_expression(struct, step.placement,
				                                 running="at")
				steps.append(f"\t\tat += {length};")

		fields = [f"\t\tstd::uint32_t {bare_name(local_name(struct, held))};"
		          for held in dynamic]
		# A member called `offsets` -- git's pack index has one -- would be a
		# field with its class's name, which C++ refuses ("`offsets` is not a
		# type"). The type yields, as a keyword does in `bare_name`: `offsets_`
		# there and `offsets` everywhere else, so no other schema's API moves
		# (26.990).
		named = ("offsets_" if any(bare_name(local_name(struct, held))
		                           == "offsets" for held in dynamic)
		         else "offsets")

		return [
			"",
			f"\t/* Where each dynamically-placed member of {struct.name}"
			" starts.",
			"\t *",
			"\t * The per-member offset resolves one by summing what precedes",
			"\t * it, so it rescans every delimited member ahead of the one",
			"\t * asked for, on every call. This is that sum once, for all of",
			"\t * them. The memory is the caller's: one word per member. */",
			f"\tstruct {named} {{",
			*fields,
			"\t};",
			"",
			f"\tvoid resolve_offsets({named} &out) const noexcept",
			"\t{",
			"\t\tstd::uint32_t at = 0;",
			"",
			*steps,
			"\t\t(void)at;",
			"\t}",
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
			ctype = f"std::uint{scalar.bits}_t"
			lines += [
				"",
				f"\t/** {let.name}: split back into {names} (26.1061). */",
				f"\t[[nodiscard]] ::situ::rt::err set_{bare_name(let.name)}"
				f"({ctype} value) noexcept",
				"\t{",
				f"\t\tif ((static_cast<std::uint64_t>(value)"
				f" & ~std::uint64_t{{{mask:#x}u}}) != 0u) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			]
			for name, shift, bits in split:
				width = next(w for w in (8, 16, 32, 64) if w >= bits)
				lines.append(
					f"\t\tset_{bare_name(name)}(static_cast<std::uint{width}_t>("
					f"(static_cast<std::uint64_t>(value) >> {shift}u)"
					f" & std::uint64_t{{{(1 << bits) - 1:#x}u}}));")
			lines += ["\t\treturn ::situ::rt::err::ok;", "\t}"]
		return lines

	def _lets(self, struct: ResolvedStruct) -> list[str]:
		"""A getter per named value (26.1056); see C's for the arithmetic."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		if decl is None or not decl.lets:
			return []
		fields = {getattr(member, "name", None): member
		          for member in decl.members}
		wide = "std::uint64_t"

		def read(name: str) -> str:
			# A nested struct's number or a varint, as a size reads it.
			if name in struct.layout.let_elements:
				got = self._over_fields(struct, name)
				return (f"static_cast<{wide}>(static_cast<std::int64_t>({got}))"
				        if traverse.reads_signed(struct, name)
				        else f"static_cast<{wide}>({got})")
			held = fields[name]
			assert isinstance(held, ast.Field) \
				and held.type_ref.scalar is not None
			if held.parameter:
				given = self._argument_member(
					struct, traverse.argument_named(struct, name))
				return (f"static_cast<{wide}>(static_cast<std::int64_t>"
				        f"({given}))" if held.type_ref.scalar.signed
				        else f"static_cast<{wide}>({given})")
			if held.radix is not None:
				# Through the checked getter, 0 where it refuses -- the
				# bounds case included, which `_value` does not see
				# (26.1079).
				scalar = held.type_ref.scalar
				ctype = f"std::{'int' if scalar.signed else 'uint'}{scalar.bits}_t"
				widen = (f"static_cast<{wide}>(static_cast<std::int64_t>(v))"
				         if scalar.signed else f"static_cast<{wide}>(v)")
				return (f"([this]() noexcept {{ {ctype} v{{}};"
				        f" return this->{bare_name(name)}(v)"
				        f" == ::situ::rt::err::ok ? {widen} : {wide}{{0u}}; }}())")
			got = f"this->{bare_name(name)}()"
			if held.type_ref.scalar.signed:
				return (f"static_cast<{wide}>(static_cast<std::int64_t>"
				        f"({got}))")
			return f"static_cast<{wide}>({got})"

		def binary(op: str, left: str, right: str) -> str:
			if op in ("/", "%"):
				return (f"({right} == 0u ? {wide}{{0u}}"
				        f" : static_cast<{wide}>({left} {op} {right}))")
			if op in ("<<", ">>"):
				held = re.fullmatch(r"\(std::uint64_t\{(\d+)u\}\)", right)
				if held is not None and int(held.group(1)) < 64:
					return (f"static_cast<{wide}>({left} {op}"
					        f" {held.group(1)}u)")
				return (f"({right} >= 64u ? {wide}{{0u}}"
				        f" : static_cast<{wide}>({left} {op} {right}))")
			return f"static_cast<{wide}>({left} {op} {right})"

		held_tokens = let_tokens(self.schema, decl)

		def token(name: str, index: int) -> str:
			set_name = held_tokens[name][0]
			return (f"static_cast<{wide}>({c_name(set_name)}::which("
			        f"this->{bare_name(name)}().data(),"
			        f" static_cast<std::uint32_t>(this->{bare_name(name)}().size()))"
			        f" == {index}u)")

		spell = LetSpelling(
			read = read,
			literal = lambda value: f"({wide}{{{value}u}})",
			binary = binary,
			negate = lambda inner: f"static_cast<{wide}>(0u - {inner})",
			invert = lambda inner: f"static_cast<{wide}>(~{inner})",
			compare = lambda op, left, right:
				f"static_cast<{wide}>({left} {op} {right})",
			compare_signed = lambda op, left, right:
				f"static_cast<{wide}>(static_cast<std::int64_t>({left})"
				f" {op} static_cast<std::int64_t>({right}))",
			token = token,
			lookup = lambda index, values: f"static_cast<{wide}>("
				+ c_spelling(ast.LOOKUP, [
					f"static_cast<std::int64_t>({index})",
					*map(str, values)]) + ")",
			element = lambda source, index:
				f"static_cast<{wide}>({self._element(struct, source, index)[0]})")
		orderable = let_ranges(struct, decl)
		consts = dict(self.resolved.layout.env.consts)
		lines: list[str] = []
		for let in read_lets(self.resolved.structs, struct, decl):
			scalar = let.type_ref.scalar
			assert scalar is not None
			ctype = f"std::{'int' if scalar.signed else 'uint'}{scalar.bits}_t"
			lines += [
				"",
				f"\t/** {let.name}: {expr_to_source(let.shown)}, computed",
				"\t *  modulo 2^64 and held to its width (26.1056). */",
				f"\t[[nodiscard]] {ctype} {bare_name(let.name)}() const noexcept",
				"\t{",
				f"\t\treturn static_cast<{ctype}>("
				f"{let_source(let.expr, spell, consts, held_tokens, orderable)});",
				"\t}",
			]
		return lines

	def _opaque(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""Treat-as-bytes, which is the whole of what an `opaque` region
		supports: no interior access, and whole-region replacement only at the
		same size (9.4).

		It reached the fallthrough note, which claims the language does not
		support the construct. The language supports exactly this much of it,
		and said so in C.
		"""
		name   = bare_name(local_name(struct, placement))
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
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the region is. */"]

		# Held to the frame, as any run is, for a caller who did not
		# `validate` (26.1835).
		reach = f"situ_remaining_u32(raw_.limit, {start})"
		if not placement.is_fixed_size:
			length = f"situ_min_u32({length}, {reach})"
		elif placement.offset_bits is None:
			length = f"{reach} >= {length}u ? {length}u : 0u"
		return [
			"",
			f"\t/* {placement.path}: bytes and nothing more. An opaque region",
			"\t * has no interior to address -- that is what it trades for",
			"\t * carrying anything at all (9.4). */",
			f"\t[[nodiscard]] ::situ::rt::bytes {name}() const noexcept",
			"\t{",
			f"\t\treturn ::situ::rt::bytes(situ_base(raw_) + ({start}), {length});",
			"\t}",
		]

	def _array(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		name   = bare_name(local_name(struct, placement))
		scalar = placement.scalar
		count  = placement.array_count or 0

		# An array of structs: one accessor taking an index, which is what the
		# other three backends emit and this one called "not in the static
		# subset yet". The subset had nothing to do with it -- the branch
		# below wants a byte scalar, and a struct element has no scalar at all.
		element = self.resolved.structs.get(placement.type_name or "")
		if scalar is None and element is not None:
			return self._element_array(struct, placement, element)

		# A wide scalar element: an indexed getter, which is what C emits and
		# what the note called "not in the static subset yet". No pointer, for
		# the reason C gives -- the element is ValueConverted, so a pointer
		# into it would alias bytes that are not the value.
		if scalar is not None and scalar.bits != BITS_PER_BYTE \
				and (traverse.bit_run(placement)
				     or not scalar.is_bit_packed):
			return self._scalar_array(struct, placement, scalar)

		if scalar is None or scalar.bits != BITS_PER_BYTE:
			return ["", f"\t/* {placement.path}: element type"
			        f" {placement.type_name} is not in the static subset yet. */"]

		# `_offset_expression` rather than `offset_bytes`, which asserts on a
		# member the message places. Every other accessor here already asks
		# it; this branch read the raw property, so `u8 head[2]` after any
		# variable-length member -- an ordinary shape no corpus schema
		# happens to have -- crashed with `offset is dynamic` instead of
		# building. C had the guard already, so one schema built in one
		# language and raised a traceback in three.
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: its offset is a sum this"
			        " backend cannot render. */"]

		# A static offset is inside `SIZE_MIN`, which the view already
		# checked, so it keeps the unguarded span it always had. A dynamic
		# one is a sum the message chose and can land anywhere: the four-way
		# differential caught this within a run of adding it, C++ answering
		# `len=2 first=0` for a `label[2]` placed at 33 in a 19-byte frame
		# while C, Rust and Python all said empty. Handing a caller bytes
		# from the base of the frame because the real ones are not there is
		# 26.27's fault exactly, and worse than refusing.
		body = (f"::situ::rt::bytes(situ_base(raw_) + {start}, {count})"
		        if placement.offset_bits is not None else
		        f"situ_in_bounds(::situ::rt::view::raw(), {start}, {count}u)"
		        f" ? ::situ::rt::bytes(situ_base(raw_) + {start}, {count})"
		        f" : ::situ::rt::bytes()")

		lines = [
			"",
			f"\t/* {placement.path}: {count} bytes, MemoryIdentical, so the",
			"\t * pointer and the length travel together. */",
			f"\t[[nodiscard]] ::situ::rt::bytes {name}() const noexcept",
			"\t{",
			f"\t\treturn {body};",
			"\t}",
		]

		width = traverse.run_word(self.resolved.layout.env.byte_enums,
		                          placement)
		if width is not None:
			# What a variant switching on this run compares (26.1468),
			# through the span above so a short frame reads zero.
			kind = "std::uint32_t" if width <= 4 else "std::uint64_t"
			lines.extend([
				"",
				f"\t/* {placement.path} as the word a variant compares its"
				" cases with:",
				"\t * the bytes first to last, the first most significant. */",
				f"\t[[nodiscard]] {kind} {name}_word() const noexcept",
				"\t{",
				f"\t\tconst ::situ::rt::bytes run = {name}();",
				f"\t\t{kind} word = 0u;",
				f"\t\tfor (std::size_t i = 0; i < run.size(); i++) {{",
				f"\t\t\tword = static_cast<{kind}>(word << 8) | run[i];",
				"\t\t}",
				"\t\treturn word;",
				"\t}",
			])

		if any(attr.name == "nul_terminated" for attr in placement.attrs):
			lines.extend([
				"",
				f"\t/* Content length: to the first zero byte, or {count}. */",
				f"\t[[nodiscard]] std::uint32_t {name}_len() const noexcept",
				"\t{",
				# The frame bounds it too, as C's (26.2013).
				*([f"\t\treturn situ_nul_len(situ_base(raw_) + {start},",
				   f"\t\t\tsitu_min_u32({count}u,"
				   f" situ_remaining_u32(raw_.limit, {start})));"]
				  if self._fits(struct, placement, count) is not None else
				  [f"\t\treturn situ_nul_len(situ_base(raw_) + {start},"
				   f" {count}u);"]),
				"\t}",
			])
		return lines

	def _variable_elements(self, struct: ResolvedStruct, placement: Placement,
			length: str) -> list[str]:
		"""`u16 x[n]`: a count the message gives, and a getter taking an index.

		The count is clamped to the frame, so a caller looping to it stays
		inside the message however large a number the length field carries --
		which the byte spelling above gets from the same clamp on its span.
		Out of range still reads zero rather than the buffer: this is a count
		the message chose, so a caller who loops to *it* is not making the
		mistake a fixed array's index is (invariant 41).
		"""
		name   = bare_name(local_name(struct, placement))
		scalar = placement.scalar
		assert scalar is not None
		ctype  = self._ctype(scalar)
		load   = self._run_element(scalar, placement, f"{name}_offset()")
		held   = self._elements_here(
			struct, placement,
			f"situ_min_u32({length},\n"
			f"\t\t\tsitu_remaining_u32(raw_.limit, {name}_offset()))")

		return [
			f"\t[[nodiscard]] std::uint32_t {name}_count() const noexcept",
			"\t{",
			f"\t\treturn {held};",
			"\t}",
			f"\t/* Zero past the count: the element is ValueConverted, so a",
			"\t * span of the bytes would not be the values, and the count is",
			"\t * the message's rather than the schema's. */",
			f"\t[[nodiscard]] {ctype} {name}(std::uint32_t index) const noexcept",
			"\t{",
			f"\t\treturn index < {name}_count() ? {load} : static_cast<{ctype}>(0);",
			"\t}",
		]

	def _scalar_array(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType) -> list[str]:
		"""`u16 samples[4]`: one getter taking an index.

		No pointer: the element is `ValueConverted`, so a pointer into it
		would alias bytes that are not the value. Index them individually,
		which is C's rule and the reason it gives.
		"""
		name  = bare_name(local_name(struct, placement))
		count = placement.array_count or 0
		width = scalar.bits // BITS_PER_BYTE
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the array starts. */"]

		ctype = self._ctype(scalar)
		load  = self._run_element(scalar, placement, f"({start})")

		# An out-of-range INDEX is the caller's to avoid, as with any array.
		# The frame not reaching the element is a different question, and at
		# a dynamic offset it is one index 0 can fail: the offset is a sum
		# the message chose. Unguarded, this read past the buffer --
		# AddressSanitizer calls it a heap-buffer-overflow, zero bytes after
		# a 14-byte region -- where C answers zero from the same schema.
		# A static offset sits inside `size_min`, which the view checked, so
		# it keeps the load it always had.
		reach = f"({start}) + index * {width}"
		body  = (load if placement.offset_bits is not None else
		         f"situ_in_bounds(::situ::rt::view::raw(), {reach}, {width}u)"
		         f" ? {load} : {ctype}{{}}")

		return [
			"",
			f"\t/* {placement.path}: {count} elements of {scalar.name}.",
			"\t *",
			"\t * No pointer accessor: the element is ValueConverted, so a",
			"\t * pointer into it would alias bytes that are not the value.",
			"\t * Out of range is the caller's to avoid, as with any array. */",
			f"\tstatic constexpr std::uint32_t {name}_count = {count};",
			f"\t[[nodiscard]] {ctype} {name}(std::uint32_t index)"
			" const noexcept",
			"\t{",
			f"\t\treturn {body};",
			"\t}",
		]

	def _element_array(self, struct: ResolvedStruct, placement: Placement,
			element: ResolvedStruct) -> list[str]:
		"""`reading readings[8]`: one accessor, bounded by the count.

		Bounded by the count and not only by the extent, because bytes after
		the array are inside the view and are not elements -- which is the
		distinction an index check makes and a pointer does not.
		"""
		if not element.layout.is_fixed_size:
			return ["", f"\t/* {placement.path}: one {placement.type_name} has"
			        " no single size,",
			        "\t * so element N is not at a constant stride. */"]

		name  = bare_name(local_name(struct, placement))
		inner = self._struct_class(element.name)
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t/* {placement.path}: this backend cannot resolve"
			        " where the array starts. */"]

		count = placement.array_count or 0

		return [
			"",
			f"\t/* Element `index` of {count}. Bounded by the count as well as",
			"\t * the extent: bytes after the array are inside the view and are",
			"\t * not elements. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}(std::uint32_t index,",
			f"\t\t\t::{self.namespace}::{inner} &out) const noexcept",
			"\t{",
			f"\t\tif (index >= {count}u) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"",
			f"\t\tsitu_view_t raw;",
			f"\t\tconst std::uint32_t at = ({start})"
			f" + index * ::{self.namespace}::{inner}::size_bytes;",
			"",
			f"\t\tif (situ_view_sub(::situ::rt::view::raw(), at, ::{self.namespace}::{inner}::size_bytes,"
			" &raw) != SITU_OK) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			f"\t\tout = ::{self.namespace}::{inner}(raw{self._child_args(struct, placement, index='index')});",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
		]

	# -- validation ----------------------------------------------------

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
		return self._framed(struct, placement,
		                    f"situ_remaining_u32(raw_.limit, {start})")

	def _nesting_probe(self, struct: ResolvedStruct) -> list[str]:
		"""The depth counter `validate` reads. See the C backend for why the
		extent cannot answer this."""
		if not is_recursive(self.resolved.structs, struct.name):
			return []
		cap = min(depth_limit(self.schema, struct.name),
		          declared_depth(self.schema, struct.name)) + 1
		# `cap + 1` in the sentence below is deliberate: it is the value it SATURATES at, which is one above the depth the walk stops descending at -- measured, not read off the guard: a chain of four returns 5 and so does a chain of nine. Naming the guard here instead said 4 for a function that returns 5, in three backends, while C said 5.
		lines = [
			"",
			f"\t/* How deep this `{struct.name}` nests, capped at {cap + 1}. */",
			"\t[[nodiscard]] std::uint32_t nesting_at(std::uint32_t depth)"
			" const noexcept",
			"\t{",
			"\t\tstd::uint32_t deepest = depth;",
			"",
			f"\t\tif (depth > {cap}u) {{",
			"\t\t\treturn depth;",
			"\t\t}",
		]
		# The fixed prefix, as C's probe guards it (26.1127).
		least = traverse.size_floor(self.resolved.structs, struct.name)
		if least:
			lines.extend([
				f"\t\tif (!situ_in_bounds(raw_, 0u, {least}u)) {{",
				"\t\t\treturn depth;",
				"\t\t}"])
		# The cycle, `own_members` rather than the flattened `entries`, and
		# navigation by FRAME rather than through accessors whose sub-views
		# are sized by the bounded extent. See the C backend's probe: all
		# three faults were the same in all four backends, because all four
		# were written from the same first draft.
		cycle = set(recursion_cycle(self.resolved.structs, struct.name))
		for placement, guard in self._recursive_members(struct, cycle):
			target = placement.type_name or ""
			name  = bare_name(local_name(struct, placement))
			inner = f"::{self.namespace}::{self._struct_class(target)}"
			# A varint cut short ahead of it leaves it unplaced (26.1135).
			cut = [bare_name(local_name(struct, held)) + "_len() == 0u"
			       for held in traverse.cut_short_ahead(struct, placement)
			       if self._reads_varint(held)]
			if cut:
				lines.extend([f"\t\tif ({' || '.join(cut)}) {{",
				              "\t\t\treturn deepest;",
				              "\t\t}"])
			if holds_of(placement) in cycle:
				child = (f"::{self.namespace}::"
				         f"{self._struct_class(holds_of(placement) or '')}")
				lines.extend([
					"\t\t{",
					f"\t\t\t{child} element;",
					"",
					f"\t\t\tif (this->{name}_view(element)"
					" == ::situ::rt::err::ok) {",
					"\t\t\t\tconst std::uint32_t found ="
					" element.nesting_at(depth + 1);",
					"",
					"\t\t\t\tif (found > deepest) {",
					"\t\t\t\t\tdeepest = found;",
					"\t\t\t\t}",
					"\t\t\t}",
					"\t\t}",
				])
				continue
			if placement.located is not None:
				# Placed by `at`: reached from the message through the view's
				# owner, as `validate` reaches it. See the C backend's probe.
				reach = ("raw_.owner != nullptr && this->"
				         f"{name}_view(raw_.owner, element)"
				         " == ::situ::rt::err::ok")
				lines.extend([
					"\t\t{",
					f"\t\t\t{inner} element;",
					"",
					f"\t\t\tif ({reach}"
					+ ("" if guard is None else f" && ({guard})") + ") {",
					"\t\t\t\tconst std::uint32_t found ="
					" element.nesting_at(depth + 1);",
					"",
					"\t\t\t\tif (found > deepest) {",
					"\t\t\t\t\tdeepest = found;",
					"\t\t\t\t}",
					"\t\t\t}",
					"\t\t}",
				])
				continue
			start = self._offset_expression(struct, placement)
			if start is None:
				continue

			if classify(struct, placement, self.structs) is Member.NESTED:
				room  = self._probe_room(struct, placement, "at")
				limit = "raw_.limit" if room is None else "end"
				reach = (f"at < {limit}" if guard is None
				         else f"at < {limit} && ({guard})")
				lines.extend([
					"\t\t{",
					f"\t\t\tconst std::uint32_t at = {start};",
					*([] if room is None else
					  [f"\t\t\tconst std::uint32_t end = at + {room};"]),
					"",
					f"\t\t\tif ({reach}) {{",
					f"\t\t\t\tconst {inner} element(situ_view_t{{",
					"\t\t\t\t\tsitu_base(raw_) + at,"
					f" situ_remaining_u32({limit}, at),",
					"\t\t\t\t\traw().generation, raw().owner }"
					f"{self._child_args(struct, placement)});",
					"\t\t\t\tconst std::uint32_t found ="
					" element.nesting_at(depth + 1);",
					"",
					"\t\t\t\tif (found > deepest) {",
					"\t\t\t\t\tdeepest = found;",
					"\t\t\t\t}",
					"\t\t\t}",
					"\t\t}",
				])
				continue

			# A fixed-size element emits no `extent()` -- its size is the
			# class's constant -- and a recursive one is still fixed where
			# its recursion is through a member placed by `at`: mach-o's
			# blob index, eight bytes and a located blob (26.1361).
			element_struct = self.resolved.structs.get(placement.type_name or "")
			measured = (f"{inner}::size_bytes"
			            if element_struct is not None
			            and element_struct.layout.is_fixed_size
			            else "element.extent()")
			lines.extend([
				"\t\t{",
				f"\t\t\tstd::uint32_t at = {start};",
				f"\t\t\tconst std::uint32_t n = {name}_count();",
				"",
				"\t\t\tfor (std::uint32_t i = 0; i < n"
				f" && {self._steps(placement, n='i')[0]}; i++) {{",
				f"\t\t\t\tconst {inner} element(situ_view_t{{",
				"\t\t\t\t\tsitu_base(raw_) + at, situ_remaining_u32(raw_.limit, at),",
				"\t\t\t\t\traw().generation, raw().owner }"
				f"{self._child_args(struct, placement, index='i')});",
				"\t\t\t\tconst std::uint32_t found ="
				" element.nesting_at(depth + 1);",
				f"\t\t\t\tconst std::uint32_t size = {measured};",
				"",
				"\t\t\t\tif (found > deepest) {",
				"\t\t\t\t\tdeepest = found;",
				"\t\t\t\t}",
				f"\t\t\t\tif ({self._steps(placement, n='i')[1]} || size >"
				" situ_remaining_u32(raw_.limit, at)) {",
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
				"\t\t\t\tat = at + size;",
				"\t\t\t}",
				"\t\t}",
			])
		# Stop at the first "too deep": every such answer is `cap + 1`, and
		# probing the siblings after it re-measured one level's bytes per
		# level -- see the C backend's `_nesting_probe`; a run of CBOR maps took
		# Python 159 s for 40 maps.
		stopped: list[str] = []
		for line in lines:
			stopped.append(line)
			if line.strip() == "deepest = found;":
				indent = line[:len(line) - len(line.lstrip())]
				stopped.extend([f"{indent}if (deepest > {cap}u) {{",
				                f"{indent}\treturn deepest;\t/* too deep: nothing further changes that */",
				                f"{indent}}}"])
		lines = stopped
		lines.extend(["\t\treturn deepest;", "\t}",
		              "",
		              "\t[[nodiscard]] std::uint32_t nesting() const noexcept",
		              "\t{", "\t\treturn nesting_at(0);", "\t}"])
		return lines + self._loop_probe(struct, cap)

	def _loops(self, struct: ResolvedStruct) -> bool:
		"""Whether the over-limit branch asks `loops()`. See the C backend."""
		return chain_link(self.resolved.structs, self.schema, struct.name) \
			is not None and depth_limit(self.schema, struct.name) \
			< declared_depth(self.schema, struct.name)

	def _loop_probe(self, struct: ResolvedStruct, cap: int) -> list[str]:
		"""Whether a linked list links back to an element it has passed
		(26.1254). See the C backend's `_loop_probe`."""
		if not self._loops(struct):
			return []
		link  = chain_link(self.resolved.structs, self.schema, struct.name)
		assert link is not None
		guard = next((held for placement, held
		              in self._recursive_members(struct, {struct.name})
		              if placement.path == link.path), None)
		name  = bare_name(local_name(struct, link))
		own   = f"::{self.namespace}::{self._struct_class(struct.name)}"
		return [
			"",
			f"\t/* The `{struct.name}` the chain goes on to, where it goes on. */",
			f"\t[[nodiscard]] bool link({own} &next) const noexcept",
			"\t{",
			"\t\treturn raw_.owner != nullptr",
			f"\t\t\t&& this->{name}_view(raw_.owner, next)"
			" == ::situ::rt::err::ok",
			*([] if guard is None else [f"\t\t\t&& ({guard})"]),
			"\t\t\t;",
			"\t}",
			"",
			f"\t/* Whether the chain links back to a `{struct.name}` it has passed:",
			"\t * endless, so malformed, where one merely past `[limit]` is",
			"\t * well formed and refused as DEPTH. Two cursors, one twice",
			"\t * as fast, meet if it loops. */",
			"\t[[nodiscard]] bool loops() const noexcept",
			"\t{",
			f"\t\t{own} slow = *this;",
			f"\t\t{own} fast = *this;",
			f"\t\t{own} next;",
			"",
			# As many steps as the message has bytes (26.1496): C's
			# reasoning.
			"\t\tconst std::uint32_t steps = raw_.owner != nullptr"
			" ? raw_.owner->size : 0u;",
			"\t\tfor (std::uint32_t step = 0; step <= steps; step++) {",
			"\t\t\tif (!fast.link(next)) {",
			"\t\t\t\treturn false;",
			"\t\t\t}",
			"\t\t\tfast = next;",
			"\t\t\tif (!fast.link(next)) {",
			"\t\t\t\treturn false;",
			"\t\t\t}",
			"\t\t\tfast = next;",
			"\t\t\tif (!slow.link(next)) {",
			"\t\t\t\treturn false;",
			"\t\t\t}",
			"\t\t\tslow = next;",
			"\t\t\tif (fast.raw_.base == slow.raw_.base"
			" && fast.raw_.limit == slow.raw_.limit) {",
			"\t\t\t\treturn true;",
			"\t\t\t}",
			"\t\t}",
			"\t\treturn false;",
			"\t}",
		]

	def _depth_checks(self, struct: ResolvedStruct) -> list[str]:
		"""The two depth verdicts, which are different verdicts (0054)."""
		if not is_recursive(self.resolved.structs, struct.name):
			return []
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		if limit < declared:
			return [
				f"\t\t/* This build follows only {limit} (`[limit]`) where"
				f" {format_allows(self.schema, struct.name)}.",
				"\t\t * A refusal by the reader, not a"
				" verdict on",
				"\t\t * the bytes -- and such a message is not also judged"
				" against",
				"\t\t * the format's depth, since finding that out costs"
				" the frames",
				"\t\t * the limit exists to save. */",
				f"\t\tif (nesting() > {limit}u) {{",
				*(["\t\t\treturn ::situ::rt::err::depth;"]
				  if not self._loops(struct) else
				  ["\t\t\t/* Unless it loops: then no limit would take it. */",
				   "\t\t\treturn loops() ? ::situ::rt::err::constraint"
				   " : ::situ::rt::err::depth;"]),
				"\t\t}",
			]
		return [
			f"\t\t/* `{struct.name}` nests at most {declared} deep, so"
			" past it the",
			"\t\t * message is malformed as a thirteenth month is. */",
			f"\t\tif (nesting() > {declared}u) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		]

	def _holds_view(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The struct a run of bytes holds, framed by those bytes (26.898)."""
		held = held_here(struct, placement)
		if held is None:
			return []
		name  = bare_name(local_name(struct, placement))
		child = f"::{self.namespace}::{self._struct_class(held)}"
		least = traverse.size_floor(self.resolved.structs, held)
		# A run that starts where the schema says has no reader for where,
		# and one of a stated length is long enough (26.2106).
		start = f"{name}_offset()" if placement.array_count is None \
			else self._offset_expression(struct, placement)
		if placement.array_count is not None \
				and placement.offset_bits is not None:
			least = 0
		return [
			"",
			f"\t/** The `{held}` {placement.path} holds, framed by its bytes. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}_view({child} &out)"
			" const noexcept",
			"\t{",
			# Its getters trust this, as they do what acquires one (26.2008).
			*([f"\t\tif ({name}().size() < {least}u) {{",
			   "\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t}"] if least else []),
			"\t\tsitu_view_t raw;",
			"\t\tconst situ_err_t e = situ_view_sub(::situ::rt::view::raw(),",
			f"\t\t\t{start},"
			f" static_cast<std::uint32_t>({name}().size()), &raw);",
			"",
			"\t\tif (e == SITU_OK) {",
			f"\t\t\tout = {child}(raw);",
			"\t\t}",
			"\t\treturn static_cast<::situ::rt::err>(e);",
			"\t}",
		]

	def _holds_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a held struct says about the bytes that frame it (26.898),
		and a waived sealed region's interior about itself (26.1524)."""
		held = held_here(struct, placement)
		name = f"{bare_name(local_name(struct, placement))}_view"
		if placement.kind == "sealed" and placement.unverified_ok:
			held = self.resolved.insides.get(placement.path)
			name = f"{bare_name(local_name(struct, placement))}_inside"
		if held is None:
			return []
		child = f"::{self.namespace}::{self._struct_class(held)}"
		return [
			"\t\t{",
			f"\t\t\t{child} _held;",
			f"\t\t\tif (const ::situ::rt::err e = this->{name}(_held);"
			" e != ::situ::rt::err::ok) {",
			"\t\t\t\treturn e;",
			"\t\t\t}",
			"\t\t\tif (const ::situ::rt::err e = _held.validate();"
			" e != ::situ::rt::err::ok) {",
			"\t\t\t\treturn e;",
			"\t\t\t}",
			"\t\t}",
		]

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

	def _from_a_version(self, struct: ResolvedStruct, arm: Placement,
			lines: list[str]) -> list[str]:
		"""Statements over a member only a message from `arm`'s version on
		has, asked of no other (26.1792)."""
		if not lines:
			return lines
		version = self._over_fields(struct, arm.version_field or "")
		return [f"\t\tif ({version} >= {arm.since}u) {{",
		        *[f"\t{line}" if line else line for line in lines], "\t\t}"]

	def _carried_fits(self, member: Placement) -> list[str]:
		"""That the frame holds a carried member: `traverse.carried_end`."""
		end = traverse.carried_end(member)
		if end is None:
			return []
		return [
			f"\t\t/* {member.path}: all of it is in the frame (26.1853). */",
			f"\t\tif (raw_.limit < {end}u) {{",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
		]

	def _check_groups(self, struct: ResolvedStruct) -> list[tuple[str, list[str]]]:
		"""One group per member that `validate` says anything about.

		C's copy carries the reasoning, and this is deliberately its shape
		rather than a shared helper: whether a member CAN refuse is a fact
		about what this backend emits, not about the schema, so there is no
		schema-level answer to put in `traverse`. What must not diverge is
		the NUMBERING, and that is held by a test comparing the ids the four
		backends publish -- the same instrument the message ids get.
		"""
		groups: list[tuple[str, list[str]]] = []
		depth = self._depth_checks(struct)
		if depth:
			# Named for the struct rather than a member: the nesting is a
			# property of the whole thing and has no field to name.
			groups.append(("", depth))
		for each in self._checked_entries(struct):
			entry, arm = traverse.checked_as(self.resolved.structs, struct,
			                                 each)
			if entry is None:
				continue
			lines = [*self._check(struct, entry),
			         *self._holds_check(struct, entry.placement),
			         *self._ordering_check(struct, entry.placement)]
			if arm is not None:
				lines = self._from_a_version(struct, arm, [
					*self._carried_fits(entry.placement), *lines])
			if not any(_REFUSES.match(one) for one in lines):
				groups.append(("", lines))
				continue
			# `c_name`, not `bare_name`: the id is `check_<member>`, which
			# no member name makes a keyword, and the escape published
			# `check_class_` for a field named `class` -- ELF's EI_CLASS --
			# where the other three name it `class` (found adding
			# example/elf, 2026-11-26).
			groups.append((c_name(local_name(struct, entry.placement)),
			               lines))
		return traverse.one_group_each(groups)

	def _ordering_check(self, struct: ResolvedStruct,
			placement: Placement, of_an_arm: bool = False,
			span: str | None = None) -> list[str]:
		"""`[ascending]`: each element's key above the one before (26.985).

		C's copy says why it compares bytes by hand and where it sits."""
		held = traverse.run_ordering(self.resolved.structs, placement)
		if not isinstance(held, traverse.RunOrdering) \
				or not of_an_arm and "." in placement.path[len(struct.name) + 1:] \
				or placement.located is not None and span is None:
			return []
		if span is None:
			base  = self._offset_expression(struct, placement)
			count = self._count_expression(struct, placement)
			if base is None or count is None:
				return []
			run   = "situ_base(raw_) + first"
			first = [f"\t\t\tconst std::uint32_t first = {base};"]
		else:
			count = (f"static_cast<std::uint32_t>({span}.size())"
			         f" / {held.stride}u")
			run   = f"{span}.data()"
			first = []
		if held.key is None:
			compare = [
				"\t\t\t\tint order = 0;",
				f"\t\t\t\tfor (std::uint32_t k = 0u; k < {held.key_bytes}u"
				" && order == 0; k++) {",
				"\t\t\t\t\torder = static_cast<int>(next[k])"
				" - static_cast<int>(prev[k]);",
				"\t\t\t\t}",
				"\t\t\t\tif (order <= 0) {",
			]
		else:
			assert held.key.scalar is not None
			bits  = held.key.scalar.bits
			order = "be" if held.key.endian is ast.Endian.BIG else "le"
			read  = ("{}[0]" if bits == BITS_PER_BYTE
			         else f"situ_get_{order}{bits}({{}})")
			if held.key.scalar.signed:
				read = f"static_cast<std::int{bits}_t>({read})"
			compare = [f"\t\t\t\tif ({read.format('next')} <= "
			           f"{read.format('prev')}) {{"]
		return [
			f"\t\t/* {placement.path}: each key above the one before"
			" (26.985). */",
			"\t\t{",
			f"\t\t\tconst std::uint32_t total = {count};",
			*first,
			"\t\t\tfor (std::uint32_t i = 1u; i < total; i++) {",
			f"\t\t\t\tconst std::uint8_t *prev = {run}"
			f" + (i - 1u) * {held.stride}u + {held.key_at}u;",
			f"\t\t\t\tconst std::uint8_t *next = prev + {held.stride}u;",
			*compare,
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
		]

	def _validate(self, struct: ResolvedStruct) -> list[str]:
		groups = self._check_groups(struct)
		ids    = [member for member, _ in groups if member]

		checks: list[str] = []
		for member, group in groups:
			for one in group:
				if member and ids and _REFUSES.match(one):
					indent = one[:len(one) - len(one.lstrip("\t"))]
					checks.append(f"{indent}*which_ = check_{member};")
				checks.append(one)

		lines = [*self._nesting_probe(struct), ""]
		if ids:
			lines.extend([
				"\t/* The ids `check` reports, one per member `validate` can",
				"\t * refuse over. The id is the contract and the name is a",
				"\t * constant, so nothing here costs a string (0051). */",
				f"\tstatic constexpr std::uint32_t no_check = {_NO_CHECK_CPP};",
			])
			lines.extend(
				f"\tstatic constexpr std::uint32_t check_{member} = {at}u;"
				for at, member in enumerate(ids))
			lines.extend([
				"",
				"\t/* Every constraint the schema declares, naming the member",
				"\t * that refused. `*which_` is `no_check` when nothing did",
				"\t * -- it is written either way, so a caller must not",
				"\t * expect its own value to survive the call. nullptr asks",
				"\t * for the verdict alone.",
				"\t *",
				"\t * The parameter carries the trailing underscore this",
				"\t * class uses for what is its own rather than the",
				"\t * schema's; `raw_` is the other one. A member named",
				"\t * `which` is legal and generates a `which()` accessor,",
				"\t * which a parameter of that name shadows -- so",
				"\t * `is_known(which())` read as calling a pointer, in two",
				"\t * of this tree's own schemas. */",
				"\t[[nodiscard]] ::situ::rt::err check(std::uint32_t *which_)"
				" const noexcept",
				"\t{",
				"\t\t/* One place rather than a guard at every refusal: a",
				"\t\t * caller that does not want the identity passes"
				" nullptr,", "\t\t * and the refusals below stay one line"
				" each. */",
				"\t\tstd::uint32_t sink;",
				"",
				"\t\tif (which_ == nullptr) {",
				"\t\t\twhich_ = &sink;",
				"\t\t}",
				f"\t\t*which_ = no_check;",
			])
		else:
			lines.extend([
				"\t/* Every constraint the schema declares, on parse. */",
				"\t[[nodiscard]] ::situ::rt::err validate() const noexcept",
				"\t{",
			])

		# Before any field is read. Every check below reaches a member at an
		# offset the layout gives, and a view shorter than the struct cannot
		# hold them -- and here, unlike Rust and Python, the read runs off
		# the buffer rather than panicking. Acquisition refuses a short
		# frame; a sub-view taken at a computed extent does not go through
		# it, which is how a four-byte JSON buffer reached `value.validate`
		# (26.322).
		if struct.layout.size_bytes and struct.layout.register is None:
			lines.extend([
				f"\t\tif (raw_.limit < {struct.layout.size_bytes}u) {{",
				# The whole struct is short, so no member is the one that
				# broke it -- and `check`'s contract is that every refusal
				# sets `*which` on the line above it, whatever it was set to
				# on entry.
				*(["\t\t\t*which_ = no_check;"] if ids else []),
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			])

		# The mirror of that floor, and only where the cap was DECLARED. A
		# struct that merely has a maximum is read out of a longer buffer
		# every day; one ending in `[remaining] max N` is not, because that
		# run takes the whole remainder (0059).
		capped = frame_cap(struct)
		if capped is not None and struct.layout.register is None \
				and enforceable_max(struct) is None:
			# Bounded above what `raw_.limit` holds, so the comparison is dead
			# and `-Wtype-limits` proves it -- the same break C had, in a
			# header this project compiles with `-Wextra -Werror` (26.558).
			lines.extend([
				f"\t\t/* No ceiling check: `{capped.path}`'s cap puts this",
				f"\t\t * struct's maximum at {struct.layout.size_max_bytes}"
				" bytes, which no",
				"\t\t * `std::uint32_t` length reaches, so no frame this API",
				"\t\t * can describe violates it. */",
			])
		elif capped is not None and struct.layout.register is None:
			limit = (struct.layout.size_max_bits or 0) // BITS_PER_BYTE
			lines.extend([
				f"\t\tif (raw_.limit > {limit}u) {{",
				# The frame is at fault rather than any member, as above.
				*(["\t\t\t*which_ = no_check;"] if ids else []),
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			])
		# Not `_depth_checks` again: the first group of `checks` IS the
		# depth check, and adding it here as well walked every recursive
		# struct's subtree twice per `check` (26.1175).
		if not checks and not self._refuse_checks(struct) \
				and not (struct.layout.size_bytes
				         and struct.layout.register is None):
			lines.append("\t\t/* Nothing in this struct is constrained. */")
		lines.extend(checks)
		lines.extend(self._refuse_checks(struct, bool(ids)))
		lines.extend(self._follow_check(struct))
		lines.extend(["\t\treturn ::situ::rt::err::ok;", "\t}"])
		if ids:
			lines.extend([
				"",
				"\t/* The verdict alone, which is what most callers want. */",
				"\t[[nodiscard]] ::situ::rt::err validate() const noexcept",
				"\t{",
				"\t\treturn check(nullptr);",
				"\t}",
			])
		return self._probed_once(struct, self._counts_depth(struct, lines))

	def _counts_depth(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""C's: the check handed how many messages deep this one is, and the
		one a caller asks over it from the top (26.1957)."""
		if not any(traverse.follows_itself(self.schema, self.resolved.structs,
		                                   entry.placement)
		           for entry in struct.entries):
			return lines
		err    = "\t[[nodiscard]] ::situ::rt::err "
		whole  = f"{err}validate() const noexcept"
		signed = f"{err}check(std::uint32_t *which_) const noexcept"
		if signed not in lines:
			at  = lines.index(whole)
			end = lines.index("\t}", at) + 1
			return [*lines[:at],
			        f"{err}validate_within(std::uint32_t situ_deep)"
			        " const noexcept",
			        *lines[at + 1:end], "", whole, "\t{",
			        "\t\treturn validate_within(0u);", "\t}", *lines[end:]]
		at  = lines.index(signed)
		end = lines.index("\t}", at) + 1
		return [*lines[:at],
		        f"{err}check_within(std::uint32_t *which_,"
		        " std::uint32_t situ_deep) const noexcept",
		        *lines[at + 1:end], "", signed, "\t{",
		        "\t\treturn check_within(which_, 0u);", "\t}", "",
		        f"{err}validate_within(std::uint32_t situ_deep) const noexcept",
		        "\t{", "\t\treturn check_within(nullptr, situ_deep);", "\t}",
		        *lines[end:]]

	def _one_pass(self, lines: list[str]) -> list[str]:
		"""Each cycle's one-pass check (26.1198), where it can be derived:
		its declarations go into `lines`' classes and each `check` tries it
		before the probe; the definitions come back, for after every class.
		"""
		from situc.codegen.cpp.one_pass import OnePass
		definitions: list[str] = []
		if not self.one_pass:
			return definitions
		# The flat set first, so a cycle's leaf arm can be checked by its
		# leaf's fast check (C's 26.1228); emitted after, with those kept.
		flat = self._flat_derive(lines)
		order, flat_derived, flat_pass = flat
		leaves: set[str] = set()
		for leaf, made in flat_derived.items():
			text = "\n".join(made.definitions)
			if made.worth or any(
					called != leaf and re.search(
						rf"{re.escape(flat_pass.space)}{c_name(called)}\b",
						text)
					for called in flat_derived):
				leaves.add(leaf)
		used: set[str] = set()
		done: set[str] = set()
		for name in sorted(self.structs):
			struct = self.resolved.structs[name]
			if name in done or not self._probes_once(struct):
				continue
			cycle = recursion_cycle(self.resolved.structs, name)
			done.update(cycle)
			if not all(self._probes_once(self.resolved.structs[peer])
			           for peer in cycle):
				continue
			deriving = OnePass(self, lines)
			deriving.leaves = leaves
			derived = deriving.derive(list(cycle))
			if derived is None:
				continue
			for peer, built in derived.items():
				built.declarations.extend(
					self._walks_for(peer, built.definitions))
			if not all(self._tries_fast(lines, self.resolved.structs[peer],
			                            built.declarations, apply=False)
			           for peer, built in derived.items()):
				continue
			used |= deriving.leaves_used
			for peer, built in derived.items():
				self._tries_fast(lines, self.resolved.structs[peer],
				                 built.declarations)
				definitions.extend(built.definitions)
		definitions.extend(self._flat_pass(lines, flat, used))
		return ["", "/* One pass over each cycle (26.1198). */", *definitions] \
			if definitions else []

	def _walks_for(self, name: str, text: list[str]) -> list[str]:
		"""The walks over an arm's run of `name` that only its one-pass check,
		`text`, calls (26.1877)."""
		held = self._uncalled.get(name, {})
		return [line for walk in walks_called(held, text) for line in held[walk]]

	def _flat_derive(self, lines: list[str]) -> _FlatSet:
		"""C's one-pass check for a struct nothing recurses through
		(26.1206), in C++ (26.1209): children first, each walk calling its
		children's fast checks, and `check` trying it first where it gains.
		Derived here, before any cycle, and emitted by `_flat_pass`."""
		from situc.codegen.cpp.one_pass import OnePass, Refused, _Fast
		structs = self.resolved.structs
		below = [name for name in sorted(structs)
		         if not is_recursive(structs, name)
		         and not self._arguments(structs[name])
		         and not structs[name].layout.is_fixed_size]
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
		one_pass = OnePass(self, lines)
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

	def _flat_pass(self, lines: list[str], flat: _FlatSet,
			used: set[str]) -> list[str]:
		"""The flat set `_flat_derive` derived, emitted, with each struct a
		cycle's leaf arm calls (`used`) kept."""
		order, derived, one_pass = flat
		# Kept: each whose `check` tries it, and every class a kept walk
		# names -- a leaf is what lets the run holding it be walked once.
		# And a cycle's leaf arm. The rest is text nothing calls.
		kept: set[str] = set()
		pending = [name for name in order
		           if name in derived and (derived[name].worth
		                                   or name in used)]
		while pending:
			name = pending.pop()
			if name in kept:
				continue
			kept.add(name)
			text = "\n".join(derived[name].definitions)
			pending.extend(called for called in derived
			               if called != name and re.search(
			                   rf"{re.escape(one_pass.space)}"
			                   rf"{self._struct_class(called)}\b", text))
		definitions: list[str] = []
		for name in order:
			if name not in kept:
				continue
			built = derived[name]
			built.declarations.extend(self._walks_for(name, built.definitions))
			if not self._tries_flat(lines, name, built.declarations,
			                        built.worth):
				continue
			definitions.extend(built.definitions)
		return definitions

	def _tries_flat(self, lines: list[str], name: str,
			declarations: list[str], worth: bool) -> bool:
		"""Declare a flat struct's fast check in its class, and where it
		gains have `check` try it first."""
		owner = self._struct_class(name)
		start = next((at for at, line in enumerate(lines)
		              if line.startswith(f"class {owner} : ")), None)
		if start is None:
			return False
		end = lines.index("};", start)
		check = next((at for at in range(start, end)
		              if lines[at].startswith("\t[[nodiscard]] ::situ::rt::err"
		                                      " check(std::uint32_t *which_)")),
		             None)
		if check is None or lines[check + 1] != "\t{":
			return False
		if worth:
			# After `*which_` says no member refused, which an acceptance
			# leaves as its answer, as `check` itself would.
			first = next((at for at in range(check, end)
			              if lines[at] == "\t\t*which_ = no_check;"), None)
			if first is None:
				return False
			marks = len(self._reads(self.resolved.structs[name]))
			lines[first + 1:first + 1] = [
				"\t\t{",
				"\t\t\tstd::uint32_t span = 0u;",
				*([f"\t\t\tstd::uint32_t marks[{marks}];"] if marks else []),
				"",
				"\t\t\tif (check_fast(nullptr, false, &span"
				f"{', marks' if marks else ''}, 0u) == ::situ::rt::err::ok) {{",
				"\t\t\t\treturn ::situ::rt::err::ok;",
				"\t\t\t}",
				"\t\t}",
			]
		lines[check:check] = [*declarations, ""]
		return True

	def _tries_fast(self, lines: list[str], struct: ResolvedStruct,
			declarations: list[str], apply: bool = True) -> bool:
		"""Declare the fast check in its class and have `check` try it before
		the probe. False, touching nothing, where the class is not shaped as
		this expects."""
		owner = class_name(struct)
		start = next((at for at, line in enumerate(lines)
		              if line.startswith(f"class {owner} : ")), None)
		if start is None:
			return False
		end = lines.index("};", start)
		depth = self._depth_checks(struct)
		check = next((at for at in range(start, end)
		              if lines[at].startswith("\t[[nodiscard]] ::situ::rt::err"
		                                      " check(std::uint32_t *which_)")),
		             None)
		if check is None:
			return False
		probe = next((at for at in range(check, end)
		              if lines[at:at + len(depth)] == depth), None)
		if probe is None:
			return False
		if not apply:
			return True
		marks = len(self._reads(struct))
		lines[probe:probe] = [
			"\t\t{",
			"\t\t\tstd::uint32_t span = 0u;",
			*([f"\t\t\tstd::uint32_t marks[{marks}];"] if marks else []),
			"",
			"\t\t\tif (check_fast(nullptr, false, &span"
			f"{', marks' if marks else ''}, 0u) == ::situ::rt::err::ok) {{",
			"\t\t\t\treturn ::situ::rt::err::ok;",
			"\t\t\t}",
			"\t\t}",
		]
		lines[check:check] = [*declarations, ""]
		return True

	def _probes_once(self, struct: ResolvedStruct) -> bool:
		"""C's `_probes_once` (26.1175): a recursive struct whose cycle
		states one bound, so the probe at the top bounds every level below."""
		if not is_recursive(self.resolved.structs, struct.name) \
				or not self._depth_checks(struct):
			return False
		bounds = {(declared_depth(self.schema, peer),
		           depth_limit(self.schema, peer))
		          for peer in recursion_cycle(self.resolved.structs,
		                                      struct.name)}
		return len(bounds) == 1

	def _probed_once(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""C's `_probed_once` (26.1175): a descending child is validated
		through its `_below` form, and this struct's own entry becomes the
		probe and a call to its `_below` where `_probes_once` says so.

		The child's type is read off the line that declares the variable
		the call is made on -- `::situ::members arm;` then `arm.validate()`
		-- or off the temporary the call is made on.
		"""
		if not is_recursive(self.resolved.structs, struct.name):
			return lines
		spelled = f"::{self.namespace}::"
		descending = {
			peer: ("check_below(nullptr)"
			       if any(member for member, _ in self._check_groups(
			           self.resolved.structs[peer]))
			       else "validate_below()")
			for peer in recursion_cycle(self.resolved.structs, struct.name)
			if self._probes_once(self.resolved.structs[peer])
			and descends(self.resolved.structs, struct, peer)}
		if descending:
			typed: dict[str, str] = {}

			def _temporary(found: re.Match[str]) -> str:
				peer = found.group(2)
				if peer not in descending:
					return found.group(0)
				return f"{found.group(1)}.{descending[peer]}"

			def _named(found: re.Match[str]) -> str:
				peer = typed.get(found.group(1))
				if peer is None or peer not in descending:
					return found.group(0)
				return f"{found.group(1)}.{descending[peer]}"

			rewritten = []
			for line in lines:
				declared = re.match(rf"\s*(?:const )?{re.escape(spelled)}(\w+)"
				                    r" (\w+)[;(]", line)
				if declared:
					typed[declared.group(2)] = declared.group(1)
				line = re.sub(rf"({re.escape(spelled)}(\w+)\(\w+\))\.validate\(\)",
				              _temporary, line)
				line = re.sub(r"\b(\w+)\.validate\(\)", _named, line)
				rewritten.append(line)
			lines = rewritten
		if not self._probes_once(struct):
			return lines

		depth = self._depth_checks(struct)
		probe = next((at for at in range(len(lines) - len(depth) + 1)
		              if lines[at:at + len(depth)] == depth), None)
		if probe is None:
			return lines
		start = next((at for at in range(probe, -1, -1)
		              if lines[at].startswith("\t[[nodiscard]] ::situ::rt::err ")),
		             None)
		if start is None or lines[start + 1] != "\t{":
			return lines
		end  = lines.index("\t}", probe) + 1
		head = lines[start + 2:probe]
		signed = lines[start]
		if " check(std::uint32_t *which_)" in signed:
			below  = signed.replace(" check(", " check_below(")
			called = "check_below(which_)"
		elif " validate()" in signed:
			below  = signed.replace(" validate()", " validate_below()")
			called = "validate_below()"
		else:
			return lines
		# `validate_below` beside `check_below`, as `validate` is beside
		# `check`: a struct whose checks came to name a member had its
		# `validate_below` turn into `check_below`, and `edges`'
		# `linked_list` lost a method 1.0 declared (26.1602).
		plain = ([
			"",
			"\t/** `check_below` without saying which member refused. */",
			"\t[[nodiscard]] ::situ::rt::err validate_below() const noexcept",
			"\t{",
			"\t\treturn check_below(nullptr);",
			"\t}",
		] if called == "check_below(which_)" else [])
		return [
			*lines[:start],
			"\t/* The checks without the nesting probe, for a level of the",
			"\t * cycle the probe at its top already bounds (26.1175). */",
			below,
			"\t{",
			*head,
			*lines[probe + len(depth):end],
			*plain,
			"",
			signed,
			"\t{",
			*head,
			*depth,
			f"\t\treturn {called};",
			"\t}",
			*lines[end:],
		]

	def _followed_by(self, struct: ResolvedStruct) -> "traverse.Followed | None":
		"""The `follow` whose run's element is `struct`, if any.

		Asked of every struct, so the owners are found once: each struct
		asking every owner, and each owner scanning every declaration, was
		a build of `edges`, which follows nothing, 56% dearer (gate g7)."""
		if self._follows is None:
			self._follows = {}
			if self.schema.follows():
				for owner in self.resolved.structs.values():
					held = traverse.follow_of(self.schema,
					                          self.resolved.structs, owner)
					if held is not None:
						self._follows.setdefault(held.element.name, held)
		return self._follows.get(struct.name)

	def _follow_methods(self, struct: ResolvedStruct) -> list[str]:
		"""An element's half of a `follow` (26.1475): whether it is the
		pointer, and the message offset it names, over its own view."""
		held = self._followed_by(struct)
		if held is None:
			return []
		return [
			"",
			"\t/* Whether this element is the pointer a `follow` follows, and",
			"\t * the message offset it names (26.1475). */",
			"\t[[nodiscard]] bool follow_points() const noexcept",
			"\t{",
			f"\t\treturn ({self._over_fields(struct, held.condition)}) != 0;",
			"\t}",
			"\t[[nodiscard]] std::uint64_t follow_to() const noexcept",
			"\t{",
			f"\t\treturn static_cast<std::uint64_t>("
			f"{self._over_fields(struct, held.offset)});",
			"\t}",
		]

	def _joined_by(self, struct: ResolvedStruct
			) -> list[tuple[ResolvedStruct, traverse.Joined]]:
		"""The `join`s whose run's element is `struct`, found once: each
		struct asking every owner was `follow`'s cost before
		`_followed_by` (gate g7), and a schema with no join pays nothing."""
		if self._joins_by is None:
			self._joins_by = {}
			if self.schema.joins():
				for owner in self.resolved.structs.values():
					for held in traverse.join_of(
							self.schema, self.resolved.structs, owner):
						self._joins_by.setdefault(
							held.element.name, []).append((owner, held))
		return self._joins_by.get(struct.name, [])

	def _decoded_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""C's: where the interior is one struct, it is validated over the
		bytes just decoded (26.1509)."""
		inner = traverse.decoded_struct(struct, placement,
		                                self.resolved.structs)
		if inner is None:
			return ["\t\treturn ::situ::rt::err::ok;"]
		kind = f"::{self.namespace}::{class_name(inner)}"
		return [
			f"\t\t/* What was decoded is checked as the message was: a"
			f" {inner.name} (26.1509). */",
			"\t\t::situ::rt::message decoded_msg(out, len);",
			f"\t\t{kind} decoded{{situ_view_t{{}}}};",
			f"\t\tconst ::situ::rt::err held = {kind}::at(decoded_msg, 0u, len,"
			" decoded);",
			"\t\tif (held != ::situ::rt::err::ok) {",
			"\t\t\treturn held;",
			"\t\t}",
			"\t\treturn decoded.validate();",
		]

	def _join_takes(self, struct: ResolvedStruct) -> list[str]:
		"""An element's half of a `join` (26.1508): whether it is one the
		join takes, over its own view."""
		lines: list[str] = []
		for owner, held in self._joined_by(struct):
			run = bare_name(local_name(owner, held.run))
			lines += [
				"",
				f"\t/* Whether `{owner.name}.{run}`'s `join` takes this"
				" element (26.1508). */",
				f"\t[[nodiscard]] bool join_{run}_takes() const noexcept",
				"\t{",
				"\t\treturn ("
				f"{self._over_fields(struct, expr_to_source(held.condition, explicit=True))})"
				" != 0;",
				"\t}",
			]
		return lines

	def _joins(self, struct: ResolvedStruct) -> list[str]:
		"""C's `_join` (26.1508): of each element the join takes, its byte
		run, in order, into `out`; past `[max]` a constraint, past `cap`
		bounds; the run's walk ends it."""
		lines: list[str] = []
		for held in traverse.join_of(self.schema, self.resolved.structs,
		                             struct):
			run     = bare_name(local_name(struct, held.run))
			element = f"::{self.namespace}::{class_name(held.element)}"
			take    = bare_name(local_name(held.element, held.take))
			get = ([f"\t\t\tif (join_e.{take}(join_take) != ::situ::rt::err::ok)"
			        " {",
			        "\t\t\t\treturn ::situ::rt::err::constraint;",
			        "\t\t\t}"]
			       if traverse.arm_of(held.element, held.take) is not None
			       else [f"\t\t\tjoin_take = join_e.{take}();"])
			lines += [
				"",
				f"\t/* Of each element of {held.run.path} the `join` takes, its"
				f" `{held.take.name}`, in order,",
				f"\t * into `out`: at most {held.most} bytes (26.1508). */",
				f"\t[[nodiscard]] ::situ::rt::err {run}_join(std::uint8_t *out,"
				" std::uint32_t cap,",
				"\t\t\tstd::uint32_t &len) const noexcept",
				"\t{",
				"\t\t::situ::rt::cursor join_cur{};",
				f"\t\t{element} join_e{{situ_view_t{{}}}};",
				"\t\tstd::uint32_t join_total = 0u;",
				"\t\tlen = 0u;",
				"\t\tif (out == nullptr) {",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				f"\t\twhile ({run}_next(join_cur, join_e) == ::situ::rt::err::ok) {{",
				"\t\t\t::situ::rt::bytes join_take{};",
				f"\t\t\tif (!join_e.join_{run}_takes()) {{",
				"\t\t\t\tcontinue;",
				"\t\t\t}",
				*get,
				"\t\t\tconst std::uint32_t join_n ="
				" static_cast<std::uint32_t>(join_take.size());",
				f"\t\t\tif (join_n > {held.most}u - join_total) {{",
				"\t\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t\t}",
				"\t\t\tif (join_n > cap - join_total) {",
				"\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t}",
				"\t\t\tfor (std::uint32_t join_i = 0u; join_i < join_n; join_i++) {",
				"\t\t\t\tout[join_total + join_i] = join_take[join_i];",
				"\t\t\t}",
				"\t\t\tjoin_total += join_n;",
				"\t\t}",
				"\t\tlen = join_total;",
				"\t\treturn ::situ::rt::err::ok;",
				"\t}",
			]
		return lines

	def _follow_copy(self, struct: ResolvedStruct) -> list[str]:
		"""C's `_copy` (26.1482): the run's elements across its pointers,
		the pointers left out, into `out`; `validate`'s walk and bounds."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run     = bare_name(local_name(struct, held.run))
		element = f"::{self.namespace}::{class_name(held.element)}"
		owner   = f"::{self.namespace}::{class_name(struct)}"
		return [
			"",
			f"\t/* {held.run.path} across its pointers into `out`, the pointers"
			f" left out: at most {held.total} bytes (26.1482). */",
			f"\t[[nodiscard]] ::situ::rt::err {run}_copy(std::uint8_t *out,"
			" std::uint32_t cap,",
			"\t\t\tstd::uint32_t &len) const noexcept",
			"\t{",
			"\t\tconst situ_msg_t *follow_msg = raw_.owner;",
			f"\t\t{owner} follow_at = *this;",
			"\t\tstd::uint32_t follow_hops = 0u;",
			"\t\tstd::uint32_t follow_total = 0u;",
			"\t\tif (out == nullptr) {",
			"\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t}",
			"\t\tfor (;;) {",
			"\t\t\t::situ::rt::cursor follow_cur{};",
			f"\t\t\t{element} follow_e{{situ_view_t{{}}}};",
			f"\t\t\t{element} follow_last{{situ_view_t{{}}}};",
			"\t\t\tbool follow_any = false;",
			f"\t\t\tif (follow_hops > 0u && !follow_at.{run}_ended()) {{",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
			f"\t\t\twhile (follow_at.{run}_next(follow_cur, follow_e)"
			" == ::situ::rt::err::ok) {",
			"\t\t\t\tfollow_last = follow_e;",
			"\t\t\t\tfollow_any = true;",
			"\t\t\t\tif (follow_hops > 0u) {",
			"\t\t\t\t\tconst ::situ::rt::err follow_err = follow_e.validate();",
			"\t\t\t\t\tif (follow_err != ::situ::rt::err::ok) {",
			"\t\t\t\t\t\treturn follow_err;",
			"\t\t\t\t\t}",
			"\t\t\t\t}",
			"\t\t\t\tif (!follow_e.follow_points()) {",
			"\t\t\t\t\tconst std::uint32_t follow_n = follow_e.extent();",
			f"\t\t\t\t\tif (follow_total + follow_n > {held.total}u) {{",
			"\t\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t\t}",
			"\t\t\t\t\tif (follow_total + follow_n > cap) {",
			"\t\t\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t\t\t}",
			"\t\t\t\t\tfor (std::uint32_t follow_i = 0u; follow_i < follow_n;"
			" follow_i++) {",
			"\t\t\t\t\t\tout[follow_total + follow_i] ="
			" situ_base(follow_e.raw())[follow_i];",
			"\t\t\t\t\t}",
			"\t\t\t\t\tfollow_total += follow_n;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t\tif (!follow_any || !follow_last.follow_points()) {",
			"\t\t\t\tif (follow_hops > 0u && !follow_any) {",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t\tlen = follow_total;",
			"\t\t\t\treturn ::situ::rt::err::ok;",
			"\t\t\t}",
			"\t\t\tif (follow_msg == nullptr) {",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			"\t\t\tconst std::uint64_t follow_to = follow_last.follow_to();",
			"\t\t\tconst std::uint32_t follow_here = static_cast<std::uint32_t>(",
			"\t\t\t\tsitu_base(follow_last.raw()) - follow_msg->base);",
			"\t\t\tif (follow_to >= follow_here"
			f" || ++follow_hops > {held.hops}u) {{",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
			f"\t\t\tfollow_at = {owner}{{situ_view_t{{",
			"\t\t\t\tfollow_msg->base + follow_to,",
			"\t\t\t\tfollow_msg->size - static_cast<std::uint32_t>(follow_to),",
			"\t\t\t\traw_.generation, follow_msg}};",
			"\t\t}",
			"\t}",
		]

	def _follow_check(self, struct: ResolvedStruct) -> list[str]:
		"""The chain a pointer starts, as C walks it (26.1475)."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run     = bare_name(local_name(struct, held.run))
		element = f"::{self.namespace}::{class_name(held.element)}"
		owner   = f"::{self.namespace}::{class_name(struct)}"
		return [
			f"\t\t/* {held.run.path} is followed (26.1475): a pointer strictly",
			f"\t\t * backward, at most {held.hops} of them and {held.total}"
			" bytes behind them. */",
			"\t\tif (raw_.owner != nullptr) {",
			"\t\t\tconst situ_msg_t *follow_msg = raw_.owner;",
			f"\t\t\t{owner} follow_at = *this;",
			"\t\t\tstd::uint32_t follow_hops = 0u;",
			"\t\t\tstd::uint32_t follow_total = 0u;",
			"",
			"\t\t\tfor (;;) {",
			"\t\t\t\t::situ::rt::cursor follow_cur{};",
			f"\t\t\t\t{element} follow_e{{situ_view_t{{}}}};",
			f"\t\t\t\t{element} follow_last{{situ_view_t{{}}}};",
			"\t\t\t\tbool follow_any = false;",
			"",
			f"\t\t\t\tif (follow_hops > 0u && !follow_at.{run}_ended()) {{",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			f"\t\t\t\twhile (follow_at.{run}_next(follow_cur, follow_e)"
			" == ::situ::rt::err::ok) {",
			"\t\t\t\t\tfollow_last = follow_e;",
			"\t\t\t\t\tfollow_any = true;",
			"\t\t\t\t\tif (follow_hops > 0u) {",
			"\t\t\t\t\t\tconst ::situ::rt::err follow_err = follow_e.validate();",
			"\t\t\t\t\t\tif (follow_err != ::situ::rt::err::ok) {",
			"\t\t\t\t\t\t\treturn follow_err;",
			"\t\t\t\t\t\t}",
			"\t\t\t\t\t}",
			"\t\t\t\t\tif (!follow_e.follow_points()) {",
			"\t\t\t\t\t\tfollow_total += follow_e.extent();",
			f"\t\t\t\t\t\tif (follow_total > {held.total}u) {{",
			"\t\t\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t\t\t}",
			"\t\t\t\t\t}",
			"\t\t\t\t}",
			"\t\t\t\tif (!follow_any || !follow_last.follow_points()) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			"\t\t\t\tconst std::uint64_t follow_to = follow_last.follow_to();",
			"\t\t\t\tconst std::uint32_t follow_here = static_cast<std::uint32_t>(",
			"\t\t\t\t\tsitu_base(follow_last.raw()) - follow_msg->base);",
			"\t\t\t\tif (follow_to >= follow_here"
			f" || ++follow_hops > {held.hops}u) {{",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			f"\t\t\t\tfollow_at = {owner}{{situ_view_t{{",
			"\t\t\t\t\tfollow_msg->base + follow_to,",
			"\t\t\t\t\tfollow_msg->size - static_cast<std::uint32_t>(follow_to),",
			"\t\t\t\t\traw_.generation, follow_msg}};",
			"\t\t\t}",
			"\t\t}",
		]

	def _when(self, struct: ResolvedStruct, expr: ast.Expr,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> str:
		"""A `when` over this struct as a C++ condition, exact (26.1490)."""
		extra = {"remaining": "raw_.limit", **self._let_reads(struct),
		         **self._same_reads(struct, same)}
		return exact.condition(
			self.schema, self.resolved, struct, expr,
			lambda name: self._over_fields(struct, name, extra = extra),
			exact.cpp_cast, same)

	def _refuse_checks(self, struct: ResolvedStruct,
			named: bool = False) -> list[str]:
		"""A `refuse` makes a message illegal, so `validate` says so (0051).

		Last, after every member check, which is where the other four
		descriptions put theirs: a member that is wrong is the more specific
		answer, and order decides which code comes back.
		"""
		held = [when for when in traverse.messages(self.schema, struct.name)
		        if when.severity is ast.Severity.REFUSE]
		if not held:
			return []

		lines = ["\t\t/* What the schema refuses this message over (0051). */"]
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend(self._shared_walks(struct, same, walked))
			lines.extend([
				f"\t\tif ({self._when(struct, expr, same)}) {{",
				f"\t\t\t/* {when.name} */",
				*(["\t\t\t*which_ = no_check;"] if named else []),
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			])
		return lines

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
				body = [line.replace("return ::situ::rt::err::constraint;",
				                     "return 0u;")
				        for line in self._matches_check(
				            struct, one.run, (one.grammar, grammar.flat(dfa)))]
				lines.extend([
					"",
					f"\t/** matches({one.run.path}, {one.grammar}): 1 where the"
					" run is a word of the grammar (26.1493). */",
					f"\t[[nodiscard]] std::uint64_t {method}() const noexcept",
					"\t{",
					*body,
					"\t\treturn 1u;",
					"\t}",
				])
		return lines

	def _matches_method(self, struct: ResolvedStruct,
			held: "traverse.RunMatches") -> str:
		return f"{bare_name(local_name(struct, held.run))}_is_{held.grammar}"

	def _rule_methods(self, struct: ResolvedStruct) -> list[str]:
		"""One member function per rule over a run's elements in this
		struct's `when`s (rules over lists, 2026-11-24): the run walked once,
		each element measured by its own extent and asked the rule's body,
		read through the element's own accessors."""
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
				run   = bare_name(local_name(struct, rule.run))
				inner = f"::{self.namespace}::{self._struct_class(rule.element.name)}"
				# A run at a static offset has no `_offset()` of its own --
				# the first member of a struct is the case -- so its offset
				# is the constant (26.1170).
				# A fixed-size element has no `extent()`: its size is the
				# constant (found 2026-11-24, a bit-field element).
				handed = self._child_args(struct, rule.run, index="n")
				other  = self._child_args(struct, rule.run, index="m")
				more, none = self._steps(rule.run)
				later = self._steps(rule.run, "bt", size="bsize", n="m")
				measured = (f"{rule.element.layout.size_bytes}u"
				            if rule.element.layout.is_fixed_size
				            else f"{inner}(sub{handed}).extent()")
				start = self._rule_start(struct, rule.run, f"{run}_offset()")
				measure = [
					"\t\t\tsitu_view_t sub;",
					"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at,"
					" situ_remaining_u32(raw_.limit, at), &sub) != SITU_OK) {",
					"\t\t\t\tbreak;",
					"\t\t\t}",
					f"\t\t\tconst std::uint32_t size = {measured};",
					f"\t\t\tif ({none} || size > situ_remaining_u32(raw_.limit, at)",
					"\t\t\t    || situ_view_sub(::situ::rt::view::raw(), at, size,"
					" &sub) != SITU_OK) {",
					"\t\t\t\tbreak;",
					"\t\t\t}",
				]
				if rule.kind == "unique":
					assert rule.key is not None
					key = rule.key
					field = bare_name(key.name)
					runs = (key.array_count is not None or key.delimiters
					        or key.sized_by or key.size_expr is not None)
					same = (f"situ_bytes_eq(a.{field}().data(),"
					        f" static_cast<uint32_t>(a.{field}().size()),"
					        f" b.{field}().data(),"
					        f" static_cast<uint32_t>(b.{field}().size())) != 0"
					        if runs else f"a.{field}() == b.{field}()")
					inner_measure = [
						re.sub(r"\bsize\b", "bsize", re.sub(
							r"\bsub\b", "bsub", re.sub(
								r"\bat\b", "bt", line.replace(handed, other)
								.replace(none, later[1])))).replace(
							"\t\t\t", "\t\t\t\t", 1)
						for line in measure]
					lines.extend([
						"",
						f"\t/** `unique` over `{rule.run.path}` by `{key.name}`,"
						f" for `{when.name}`: every pair compared. */",
						f"\t[[nodiscard]] std::uint32_t {bare_name(rule.helper)}()"
						" const noexcept",
						"\t{",
						f"\t\tconst std::uint32_t total = {self._run_total(rule.run)};",
						f"\t\tstd::uint32_t at = {start};",
						"\t\tstd::uint32_t n = 0u;",
						"",
						f"\t\twhile (n < total && {more}) {{",
						*measure,
						f"\t\t\tconst {inner} a(sub{handed});",
						"\t\t\tstd::uint32_t bt = at + size;",
						"\t\t\tstd::uint32_t m = n + 1u;",
						f"\t\t\twhile (m < total && {later[0]}) {{",
						*inner_measure,
						f"\t\t\t\tconst {inner} b(bsub{other});",
						f"\t\t\t\tif ({same}) {{",
						"\t\t\t\t\treturn 0u;",
						"\t\t\t\t}",
						"\t\t\t\tbt += bsize;",
						"\t\t\t\tm  += 1u;",
						"\t\t\t}",
						"\t\t\tat += size;",
						"\t\t\tn  += 1u;",
						"\t\t}",
						"\t\treturn 1u;",
						"\t}",
					])
					continue
				if traverse.walk_of(walks, rule) is not None:
					continue
				outer, asked = self._rule_parts(struct, rule)
				lines.extend([
					"",
					f"\t/** `{rule.kind}` over `{rule.run.path}`, for"
					f" `{when.name}`: the run walked once. */",
					f"\t[[nodiscard]] {self._tally([rule])} {bare_name(rule.helper)}()"
					" const noexcept",
					"\t{",
					*self._rule_walk(struct, rule.run, rule.element, outer,
					                 asked),
					f"\t\treturn {self._rule_answer(rule)};",
					"\t}",
				])
		for walk in walks:
			parts = [tuple(traverse.apart(one, at)
			               for one in self._rule_parts(struct, rule))
			         for at, (_, rule) in enumerate(walk.rules)]
			lines.extend([
				"",
				f"\t/** Every rule over `{walk.run.path}` that "
				+ ("refuses" if walk.rules[0][0].severity
				   is ast.Severity.REFUSE else "warns or notes")
				+ ", the run",
				"\t * walked once for them all (26.1570). */",
				f"\tvoid {bare_name(walk.helper)}"
				f"({self._tally(rule for _, rule in walk.rules)} *said)"
				" const noexcept",
				"\t{",
				*self._rule_walk(struct, walk.run, walk.element,
				                 [line for outer, _ in parts for line in outer],
				                 [line for _, asked in parts for line in asked]),
				*(traverse.apart([f"\t\tsaid[{at}] = {self._rule_answer(rule)};"],
				                 at)[0]
				  for at, (_, rule) in enumerate(walk.rules)),
				"\t}",
			])
		return lines

	@staticmethod
	def _rule_answer(rule: "traverse.RunRule") -> str:
		every = "hits + 1u >= n" if rule.prior else "hits == n"
		return {"any": "hits != 0u ? 1u : 0u", "all": f"{every} ? 1u : 0u",
		        "after": "hits != 0u ? 1u : 0u", "count": "hits",
		        "at": "hits", "sum": "hits"}[rule.kind]

	@staticmethod
	def _tally(rules: "Iterable[traverse.RunRule]") -> str:
		"""What holds the answers of `rules`: a total takes 64 bits."""
		return "std::uint64_t" if any(one.kind == "sum" for one in rules) \
			else "std::uint32_t"

	def _rule_parts(self, struct: ResolvedStruct,
			rule: "traverse.RunRule") -> tuple[list[str], list[str]]:
		"""C's: a rule's lines before the walk, and those for each element."""
		def pointed(text: str) -> str:
			return self._pointed(rule.element, text, "sub", "element")

		over  = functools.partial(self._over_fields, rule.element,
		                          extra = traverse.outer_names(rule))
		asked = [pointed(exact.condition(
			self.schema, self.resolved, rule.element, stage, over,
			exact.cpp_cast, rule = rule, outer_of = struct))
			for stage in rule.stages()]
		# What the body reads of this struct, each once before the walk, as
		# the field's own getter answers it (26.1487).
		outer = [f"\t\t{self._tally([rule])} hits = 0u;"]
		# An element read by position that is not there makes the body false
		# for every element (26.1488).
		if any(traverse.positional(read, struct, self.resolved.structs)
		       for read in rule.outer):
			outer.append("\t\tbool present = true;")
			asked = [f"present && ({body})" for body in asked]
		if rule.parts > 1:
			outer.append("\t\tstd::uint32_t stage = 0u;")
		for at, read in enumerate(rule.outer):
			assert isinstance(read, ast.Access)
			found = traverse.positional(read, struct, self.resolved.structs)
			outer.extend(
				self._positional_read(struct, found, at)
				if found is not None else
				[f"\t\tconst auto {traverse.OUTER}{at} = "
				 f"{self._over_fields(struct, traverse.outer_path(read))};"])
		# `after`, as C asks it (26.1569).
		body = asked[-1]
		early = [line for at, one in enumerate(asked[:-1]) for line in (
			f"\t\t\t{'} else if' if at else 'if'} (stage == {at}u) {{",
			f"\t\t\t\tif ({one}) {{",
			f"\t\t\t\t\tstage = {at + 1}u;",
			"\t\t\t\t}")]
		# `at` asks element `index` alone (26.1484).
		if rule.kind == "at":
			body = f"n == {rule.index}u && ({body})"
		if rule.kind == "sum":
			added = pointed(exact.amount(
				self.schema, self.resolved, rule.element, rule.body, over,
				exact.cpp_cast, rule, struct))
			if "\t\tbool present = true;" in outer:
				added = f"(present ? {added} : 0u)"
			return outer, [*self._through_arms(rule),
			               f"\t\t\thits += {added};"]
		# What the body reads of the element before, kept from it (26.1571).
		kept = [(f"{traverse.PRIOR}{at}", self._read_type(held), held)
		        for at, held in enumerate(rule.prior)]
		outer += [f"\t\t{kind} {name} = 0;" for name, kind, _ in kept]
		if rule.prior:
			body = f"n != 0u && ({body})"
		return outer, [
			*self._through_arms(rule),
			*early,
			f"\t\t\t{'} else if' if early else 'if'} ({body}) {{",
			"\t\t\t\thits += 1u;",
			"\t\t\t}",
			*(f"\t\t\t{name} = static_cast<{kind}>"
			  f"({pointed(self._over_fields(rule.element, held.name))});"
			  for name, kind, held in kept),
		]

	@staticmethod
	def _run_total(run: Placement) -> str:
		"""How many elements a rule walks: C's (26.1576)."""
		if run.array_count is not None:
			return f"{run.array_count}u"
		return f"{bare_name(run.name)}_count()"

	def _rule_walk(self, struct: ResolvedStruct, held: Placement,
			element: ResolvedStruct, outer: list[str],
			asked: list[str]) -> list[str]:
		"""A run walked once, `asked` of each element over its own view."""
		run   = bare_name(local_name(struct, held))
		inner = f"::{self.namespace}::{self._struct_class(element.name)}"
		# A run at a static offset has no `_offset()` of its own -- the first
		# member of a struct is the case -- so its offset is the constant, and
		# a fixed-size element no `extent()` (26.1170).
		# What the run hands each element (0068), which its view holds.
		handed = self._child_args(struct, held, index="n")
		more, none = self._steps(held)
		measured = (f"{element.layout.size_bytes}u"
		            if element.layout.is_fixed_size
		            else f"{inner}(sub{handed}).extent()")
		start = self._rule_start(struct, held, f"{run}_offset()")
		return [
			f"\t\tconst std::uint32_t total = {self._run_total(held)};",
			f"\t\tstd::uint32_t at = {start};",
			"\t\tstd::uint32_t n = 0u;",
			*outer,
			"",
			f"\t\twhile (n < total && {more}) {{",
			"\t\t\tsitu_view_t sub;",
			"\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at,"
			" situ_remaining_u32(raw_.limit, at), &sub) != SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tconst std::uint32_t size = {measured};",
			f"\t\t\tif ({none} || size > situ_remaining_u32(raw_.limit, at)",
			"\t\t\t    || situ_view_sub(::situ::rt::view::raw(), at, size,"
			" &sub) != SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tconst {inner} element(sub{handed});",
			*asked,
			"\t\t\tat += size;",
			"\t\t\tn  += 1u;",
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
			lines += [
				f"\t\t{self._tally(rule for _, rule in walk.rules)}"
				f" {walk.said}[{len(walk.rules)}];",
				f"\t\t{bare_name(walk.helper)}({walk.said});",
			]
		return lines

	def _arm_read(self, struct: ResolvedStruct, read: "traverse.ArmRead",
			when: ast.When) -> list[str]:
		"""C's (26.1551)."""
		found = read.found
		assert found.arm is not None
		kind = "int" if read.there else self._read_type(found.member)
		value = "1" if read.there else \
			f"static_cast<{kind}>({self._read_through(found, 'arm')})"
		return [
			"",
			f"\t/** `{found.arm.path}"
			+ ("`, whether it is there" if read.there
			   else f".{found.member.name}`") + f", for `{when.name}`. */",
			f"\t[[nodiscard]] {kind} {bare_name(read.helper)}() const noexcept",
			"\t{",
			f"\t\t::{self.namespace}::{self._struct_class(found.holder.name)} arm;",
			f"\t\treturn this->{self._opener(struct, found)}(arm)"
			" == ::situ::rt::err::ok",
			f"\t\t\t? {value} : {kind}{{0}};",
			"\t}",
		]

	def _opener(self, struct: ResolvedStruct,
			found: "traverse.Positional") -> str:
		"""The accessor that opens what `found` is read through: the arm's own,
		or the view of what a run of bytes holds (26.2009)."""
		assert found.arm is not None
		name = bare_name(local_name(struct, found.arm))
		return f"{name}_view" if found.framed else name

	def _read_through(self, found: "traverse.Positional", view: str) -> str:
		"""A member as a rule reads one of its own struct, over `view`: an
		enum's is its bytes, which `raw_` are of this struct (26.2012)."""
		return self._pointed(found.holder, self._over_fields(
			found.holder, found.member.name), f"{view}.raw()", view)

	@staticmethod
	def _pointed(struct: ResolvedStruct, text: str, raw: str,
			view: str) -> str:
		"""`text`, which `struct`'s own class would say of itself, said of
		`view`: its accessors, and a member at a static offset -- which this
		backend loads from the view directly, `situ_base(raw_)` -- through
		`raw`. Swapping only `this->` read every element's first byte from
		the ENCLOSING struct. Nor does a read stop there: one behind a run
		asks the struct's own `m_span()`, and one in a struct it holds opens
		that in the frame, `view::raw()` (26.2012). And what the struct was
		handed, which bare is the enclosing one's argument of that name, or
		nobody's (26.2099)."""
		own = "|".join(sorted({re.escape(bare_name(local_name(
			struct, one.placement))) for one in struct.entries},
			key = len, reverse = True)) or "(?!)"
		text = text.replace("::situ::rt::view::raw()", raw)
		text = re.sub(r"\braw_\b", raw, text).replace("this->", f"{view}.")
		return re.sub(rf"(?<![\w.>:])((?:{own})(?:_\w+)?\(|arg_\w+\b)",
		              rf"{view}.\1", text)

	def _read_type(self, member: Placement) -> str:
		"""C's: a varint's is its value's."""
		if member.scalar is not None:
			return self._number_type(member.scalar)
		return f"std::{'int' if member.varint_signed else 'uint'}64_t"

	@staticmethod
	def _number_type(scalar: ScalarType) -> str:
		"""The standard type a member's value is held in: its own width, so
		that a `u64` keeps its top bit and the body's arithmetic is of the
		types it was measured as."""
		bits = next(one for one in (8, 16, 32, 64) if one >= scalar.bits)
		return f"std::{'int' if scalar.signed else 'uint'}{bits}_t"

	def _through_arms(self, rule: "traverse.RunRule") -> list[str]:
		"""C's: a member of the element's own arm, through the arm's checked
		accessor, and whether it was there (26.1548)."""
		lines: list[str] = []
		for at, found in enumerate(rule.inner):
			assert found.arm is not None
			name = f"{traverse.INNER}{at}"
			kind = self._read_type(found.member)
			arm  = self._opener(found.element, found)
			lines += [
				f"\t\t\t::{self.namespace}::"
				f"{self._struct_class(found.holder.name)} {name}_situ_arm;",
				f"\t\t\t{kind} {name} = 0;",
				f"\t\t\tint {traverse.THERE}{at} = 0;",
				f"\t\t\tif (element.{arm}({name}_situ_arm) == ::situ::rt::err::ok) {{",
				f"\t\t\t\t{name} = static_cast<{kind}>("
				f"{self._read_through(found, f'{name}_situ_arm')});",
				f"\t\t\t\t{traverse.THERE}{at} = 1;",
				"\t\t\t}",
			]
		return lines

	def _positional_read(self, struct: ResolvedStruct,
			found: "traverse.Positional", at: int) -> list[str]:
		"""One element's member by position, before the walk (26.1488): the
		run walked to element N, the arm taken through its own checked
		accessor, and `present` cleared where either is not there."""
		run   = bare_name(local_name(struct, found.run))
		inner = f"::{self.namespace}::{self._struct_class(found.element.name)}"
		handed = self._child_args(struct, found.run, index="index")
		more, none = self._steps(found.run, "place", n="index")
		measured = (f"{found.element.layout.size_bytes}u"
		            if found.element.layout.is_fixed_size
		            else f"{inner}(sub{handed}).extent()")
		start = self._rule_start(struct, found.run, f"{run}_offset()")
		name  = f"{traverse.OUTER}{at}"
		kind  = self._read_type(found.member)
		if found.arm is not None:
			holder = (f"::{self.namespace}::"
			          f"{self._struct_class(found.holder.name)}")
			taken = [
				f"\t\t\t\t{holder} arm;",
				f"\t\t\t\tif (element.{self._opener(found.element, found)}"
				"(arm) == ::situ::rt::err::ok) {",
				f"\t\t\t\t\t{name} = static_cast<{kind}>({self._read_through(found, 'arm')});",
				"\t\t\t\t\tfound = true;",
				"\t\t\t\t}",
			]
		else:
			taken = [
				f"\t\t\t\t{name} = static_cast<{kind}>({self._read_through(found, 'element')});",
				"\t\t\t\tfound = true;",
			]
		return [
			f"\t\t{kind} {name} = 0;",
			"\t\t{",
			f"\t\t\tconst std::uint32_t count = {self._run_total(found.run)};",
			f"\t\t\tstd::uint32_t place = {start};",
			"\t\t\tstd::uint32_t index = 0u;",
			"\t\t\tbool found = false;",
			f"\t\t\twhile (index < count && {more}) {{",
			"\t\t\t\tsitu_view_t sub;",
			"\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(), place,"
			" situ_remaining_u32(raw_.limit, place), &sub) != SITU_OK) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tconst std::uint32_t size = {measured};",
			f"\t\t\t\tif ({none} || size > situ_remaining_u32(raw_.limit,"
			" place)",
			"\t\t\t\t    || situ_view_sub(::situ::rt::view::raw(), place,"
			" size, &sub) != SITU_OK) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tif (index == {found.index}u) {{",
			f"\t\t\t\t\tconst {inner} element(sub{handed});",
			*("\t" + line for line in taken),
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			"\t\t\t\tplace += size;",
			"\t\t\t\tindex += 1u;",
			"\t\t\t}",
			"\t\t\tpresent = present && found;",
			"\t\t}",
		]

	def _same_reads(self, struct: ResolvedStruct,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> dict[str, str]:
		"""Each byte-run comparison of a `when` as C++ (26.1128): the C
		runtime's byte compare over the two runs' spans, which on a view too
		short for them are empty, so nothing is read past it."""
		def run(placement: Placement, part: str) -> str:
			return f"this->{bare_name(placement.name)}().{part}()"
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		shared = {name: traverse.walk_of(walks, held)
		          for name, held in same.items()
		          if isinstance(held, traverse.RunRule)}
		return {name: (f"{found[0].said}[{found[1]}]"
		               if (found := shared.get(name)) is not None else
		               f"static_cast<std::uint64_t>({run(held.run, 'size')})"
		               if isinstance(held, traverse.RunLength) else
		               f"this->{self._matches_method(struct, held)}()"
		               if isinstance(held, traverse.RunMatches) else
		               f"this->{bare_name(held.helper)}()"
		               if isinstance(held, (traverse.RunRule,
		                                    traverse.ArmRead)) else
		               f"(situ_bytes_eq({run(held.left, 'data')}, "
		               f"static_cast<uint32_t>({run(held.left, 'size')}), "
		               f"{run(held.right, 'data')}, "
		               f"static_cast<uint32_t>({run(held.right, 'size')})) "
		               f"{'!=' if held.equal else '=='} 0)")
		        for name, held in same.items()}

	def _messages(self, struct: ResolvedStruct) -> list[str]:
		"""0051's sibling, as a member function and a class constant per id.

		Beside `validate` rather than inside it: `validate` short-circuits
		because for a verdict the first failure is the answer, and a caller
		asking what a message SAYS wants all of it.

		`cap` is what there was room for and the RETURN is how many hold,
		which may exceed it -- the same contract C's out-parameter states.
		Stopping at `cap` and reporting `cap` would make truncation
		invisible, and a caller with a short buffer would be told fewer
		messages held than did.
		"""
		held = traverse.messages(self.schema, struct.name)
		if not held:
			return []

		lines = ["",
		         "\t/* Every message the schema states about this frame whose",
		         "\t * predicate holds, in declaration order and without",
		         "\t * stopping at the first. The return is how many hold,",
		         "\t * which may exceed `cap`: a caller that cares about",
		         "\t * truncation compares the two (0051). */"]
		lines.extend(
			f"\tstatic constexpr std::uint32_t msg_{c_name(when.name)} = {at}u;"
			for at, when in enumerate(held))
		lines.extend([
			"\t[[nodiscard]] std::size_t messages(std::uint32_t *ids,",
			"\t\t\tstd::size_t cap) const noexcept",
			"\t{",
			"\t\tstd::size_t found = 0;",
		])
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend(self._shared_walks(struct, same, walked))
			lines.extend([
				f"\t\t/* {when.severity.value} {when.name} */",
				f"\t\tif ({self._when(struct, expr, same)}) {{",
				"\t\t\tif (found < cap) {",
				f"\t\t\t\tids[found] = msg_{c_name(when.name)};",
				"\t\t\t}",
				"\t\t\t++found;",
				"\t\t}",
			])
		lines.extend(["\t\treturn found;", "\t}"])

		if self.messages:
			lines.extend([
				"",
				"\t/* The default rendering of one id, or nullptr for an id",
				"\t * this struct does not state. A consumer with its own",
				"\t * catalogue keys on the id and never calls this. */",
				"\tstatic const char *message_text(std::uint32_t id) noexcept",
				"\t{",
				"\t\tswitch (id) {",
			])
			for when in held:
				escaped = when.text.replace("\\", "\\\\").replace('"', '\\"')
				lines.extend([
					f"\t\tcase msg_{c_name(when.name)}:",
					f'\t\t\treturn "{escaped}";',
				])
			lines.extend(["\t\tdefault:", "\t\t\treturn nullptr;",
			              "\t\t}", "\t}"])
		return lines

	def _arm_keep(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""The test that this arm IS the one present, or None.

		Written out by the `u16` branch of the arm checks before this
		existed; 26.423 needed the same sentence a second time, and a
		negation spelled twice is two places that have to go on agreeing
		about what a `default` arm is -- which is not a value of its own but
		the negation of every `case` beside it.
		"""
		found = arm_of(struct, placement)
		if found is None:
			return None
		variant, arm = found
		held = self._disc(struct, variant,
		                         extra=self._region_reads(struct, variant))
		if arm.value is None:
			# Present always where no `case` stands beside it.
			matched = matched_values(variant)
			test = "(" + " || ".join(_is(held, one.value)
			                        for one in matched) + ")"
			keep = f"!{test}" if matched else "true"
		else:
			keep = _is(held, arm.value)
		newer = self._arm_since(struct, placement, selected=True)
		if newer and keep == "true":
			return newer[len(" && "):]
		return f"({keep}{newer})" if newer else keep

	def _delimiter_check(self, struct: ResolvedStruct,
			placement: Placement, for_arm: bool = False) -> list[str]:
		"""The delimiter is there, and a text number's digits are digits.

		That the content excludes the delimiter needs no check: the scan stops
		at the first one, so it holds by construction. A missing delimiter is
		the truncated-frame case.

		**Not "the only thing parse can catch"**, which this said until
		26.566. A delimited member may also carry `[encoding]`, a token set
		(0055) or a `max` on the scan, and all three are checked -- the first
		two by this very function, three lines down. The claim was about the
		delimiter and had been written about parse.
		"""
		# `for_arm`: an ARM's delimited member is not a dotted path this
		# should drop (26.423). The line below means "an element's members
		# are checked under the element's own struct", which is true -- and
		# an arm is not an element. The arm-check function asks for the lines
		# and gates them, as it already does for a run.
		if not for_arm and self._dotted(struct, placement):
			return []		# checked under the element's own struct

		name  = bare_name(local_name(struct, placement))
		delim = placement.delimiter
		assert delim is not None

		# `before` asks for nothing here; see `traverse.must_be_terminated`.
		lines = [
			f"\t\t/* {placement.path} runs to {render_delimiter(delim)}; a frame",
			"\t\t * without it was cut short. */",
			f"\t\tif (!{name}_terminated()) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		] if must_be_terminated(placement) else []

		lines.extend(self._span_encoding_check(
			struct, placement, f"situ_base(raw_) + {name}_offset()",
			f"{name}_len()"))

		lines.extend(self._text_number_check(struct, placement, name))
		lines.extend(self._token_check(placement, name))
		return lines

	def _span_encoding_check(self, struct: ResolvedStruct,
			placement: Placement, ptr: str, count: str) -> list[str]:
		"""`[encoding]` over a span the scan found, given its bytes.

		`ptr` and `count` are the caller's because a MEMBER names them
		through `_offset()` and an ARM has no such accessor -- its base is an
		expression the arm's own getters carry. Taking them as arguments is
		what let an arm ask this question at all (26.423); before it, reuse
		named a function nothing defines and did not compile.

		It lives here rather than with the fixed-width check for the reason
		the C backend gives: that one needs a static offset and a declared
		count, and a delimited member has neither, so `[encoding = ascii]`
		on one was accepted and never checked.
		"""
		named = next((attr for attr in placement.attrs
		              if attr.name == "encoding"), None)
		spelling = getattr(named.value, "name", None) if named else None
		if spelling in ("ascii", "utf8", "utf16le", "utf16be"):
			return [
				f"\t\t/* {placement.path} [encoding = {spelling}] */",
				f"\t\tif (!situ_{spelling}_valid({ptr}, {count})) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			]
		return self._declared_encoding_check(struct, placement, named,
		                                     ptr, count)

	def _declared_encoding_check(self, struct: ResolvedStruct,
			placement: Placement, named: "ast.Attr | None",
			ptr: str, count: str) -> list[str]:
		"""`[encoding = from(f)]`: the check the message's own field picks.

		A token set is the mapping (0058) -- its arms are text keywords with
		names, so the arm names ARE the encodings and the set's own `which`
		selects the branch. `check_encoding_from` has already refused a set
		whose arms are not all checkable at the element's width, so the
		switch is total and the default is unreachable through a well-formed
		message.

		`ptr` and `count` are the caller's: a delimited member names its
		bytes with `_offset()` and `_len()`, a fixed-count one with the span
		accessor and a constant. Nothing else about the check differs, and
		taking them as arguments is what let the fixed-count form have one
		at all.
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

		set_name = type_word(decl.name)
		start  = self._value_start(held_by, source,
		                           f"situ_base(raw_) + {source}_offset()")
		picked = f"{set_name}::which({start}, {source}_len())"
		lines = [
			f"\t\t/* {placement.path} [encoding = from({source})] -- the arm",
			f"\t\t * `{source}` names says which check this is (0058). */",
			f"\t\tswitch ({picked}) {{",
		]
		for arm in self.resolved.layout.env.token_sets[decl.name]:
			lines.extend([
				f"\t\tcase {set_name}::{c_name(arm)}:",
				f"\t\t\tif (!situ_{arm}_valid({ptr}, {count})) {{",
				"\t\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t\t}",
				"\t\t\tbreak;",
			])
		lines.extend([
			"\t\tdefault:",
			"\t\t\t/* Unreachable through a well-formed message: the set's",
			"\t\t\t * own membership check refuses an unknown arm. */",
			"\t\t\tbreak;",
			"\t\t}",
		])
		return lines

	def _value_start(self, placement: Placement, name: str,
			start: str) -> str:
		"""Where a delimited member's value starts, past what `[trim]`
		removes: with `{name}_len()`, what a check reads (26.1836)."""
		return start if not placement.trimmed else (
			f"{start} + situ_trim_start({start}, {name}_raw_len(),"
			f" {name}_trim_set, {len(placement.trim_set)}u)")

	def _token_check(self, placement: Placement, name: str) -> list[str]:
		"""A delimited member typed by a token set holds one of its arms.

		Only where the set says `default = error`; `pass` means the protocol
		has an extension point, and an unknown spelling is a message this
		reader does not understand rather than a malformed one (0055).
		"""
		decl = self.tokens.get(placement.type_name or "")
		if decl is None or decl.effective_default is not ast.EnumDefault.ERROR:
			return []

		return [
			f"\t\t/* {placement.path} is one of `{decl.name}`'s"
			f" {len(decl.members)} spelling(s). */",
			f"\t\tif ({type_word(decl.name)}::which("
			+ self._value_start(placement, name,
			                    f"situ_base(raw_) + {name}_offset()") + ",",
			f"\t\t\t\t{name}_len()) == {type_word(decl.name)}::unknown) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		]

	def _text_number_check(self, struct: ResolvedStruct,
			placement: Placement,
			name: str) -> list[str]:
		"""A text number's spelling and its digits, in that order.

		One derivation for both forms. The delimited one has had this since
		text numbers arrived and the fixed-width one had nothing at all,
		because `classify_check` read its digit count as an array -- so
		cpio's fourteen were checked by no backend.
		"""
		if placement.radix is None:
			return []

		scalar = placement.scalar
		assert scalar is not None
		lines: list[str] = []

		if spelling_check(placement):
			# The trimmed bytes, not `{name}()` -- for a text number that is
			# the fallible getter and takes an out-parameter, so calling it
			# here did not compile. The digits to check are the value's, which
			# with `[trim]` start past the whitespace.
			at = (f"situ_base(raw_) + {name}_offset()" if not placement.trimmed else
			      f"situ_base(raw_) + {name}_offset() + situ_trim_start("
			      f"situ_base(raw_) + {name}_offset(), {name}_raw_len(),"
			      f" {name}_trim_set, {len(placement.trim_set)}u)")
			if placement.array_count is None and not placement.delimiters:
				at = f"{name}_digits().data()"
			# A fixed width at a constant offset has no `_offset()` either:
			# `decimal u32 n[4] [minimal]` first in a struct named an
			# accessor nothing defined, and the header did not compile
			# (26.953). Its start is the offset expression, as `sum`'s is.
			elif not placement.delimiters and not placement.trimmed:
				at = (f"situ_base(raw_) + "
				      f"({self._offset_expression(struct, placement)})")
			# The fixed-width form has no `_len`: its length is the digit
			# count the schema declared, which is a constant here.
			count = (f"{name}_len()"
			         if placement.delimiters or placement.array_count is None
			         else f"{placement.array_count}u")
			lines.extend([
				"\t\t/* `[minimal]`: one spelling per value. */",
				f"\t\tif (!situ_{_spell(placement)}({at}, {count},"
				f" {placement.radix}u{_rules(placement)})) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			])

		# A scaled number's getter reports both parts, so the check has
		# somewhere for the second to go. It is the PARSE being checked here
		# rather than either number, which is why neither is read (0056).
		lines.extend([
			"\t\t{",
			f"\t\t\t{self._ctype(scalar)} parsed;",
			*(["\t\t\tstd::int32_t power;"] if placement.scaled else []),
			# `this->`, because the local is named `e` and in scope from
			# its own initialiser: a member named `e` was the local
			# called as a function, and did not compile (26.806).
			f"\t\t\tif (const ::situ::rt::err e = this->{name}(parsed"
			+ (", power); " if placement.scaled else "); ")
			+ "e != ::situ::rt::err::ok) {",
			"\t\t\t\treturn e;",
			"\t\t\t}",
			"\t\t}",
		])
		# And whatever the schema declared about the number. The delimited
		# branch returns before the scalar path that emits those, so
		# `[min]` and `[max]` on a delimited text number reached no backend.
		lines.extend(self._attr_checks(struct, placement, f"{name}_value()"))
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
		run, index, member = target
		count = self._count_expression(struct, run)
		if count is None:
			return None
		lines = self._element_guard_lines(run, index, count)
		# AND THE ELEMENT'S BYTES INSIDE THE FRAME (26.751). A count says
		# how many elements the message claims, not that the frame holds
		# them, and the bound is compared before the run's own frame check
		# where the bound names a run declared AFTER it: `u8 v [max =
		# n[0].f]; u8 c; rec n[c];` over `00 01` read `base[2]`, past a
		# two-byte view, in this backend and C's under ASan.
		# Rust and Python read safely and answer BOUNDS; so does this now.
		base = self._offset_expression(struct, run)
		if base is not None and run.element_bits is not None \
				and member.scalar is not None and member.offset_bits is not None:
			at = (f"({base})"
			      f" + {index * (run.element_bits // 8) + member.offset_bits // 8}u")
			width = max(member.scalar.bits // 8, 1)
			lines += [
				f"\t\tif (!situ_in_bounds(::situ::rt::view::raw(), {at},"
				f" {width}u)) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
			]
		return lines

	def _element_guard_lines(self, run: Placement, index: int,
			count: str) -> list[str]:
		return [
			f"\t\t/* {run.path}[{index}] has to be present to bound against. */",
			f"\t\tif (({count}) <= {index}u) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		]

	def _attr_checks(self, struct: ResolvedStruct, placement: Placement,
			read: str) -> list[str]:
		"""`[must_eq]`, `[min]` and `[max]`, against whatever reads the value.

		Both routes into a constrained member need these and only the `read`
		expression differs -- an ordinary accessor, an infallible `_value`,
		or a local bound behind a version gate.
		"""
		scalar = placement.scalar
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
				rendered = bound_expression(struct, attr.value, self)
				if rendered is None:
					raise bound_refusal(struct, attr.value, why) from why
				too_wide = bound_widening(
					struct, placement, attr.value,
					self.resolved.layout.env.enums.get(placement.type_name, {}))
				if too_wide is not None:
					raise too_wide from why
				expected = f"({rendered})"
				read_as  = f"static_cast<std::int64_t>({read})"

			cast     = (f"static_cast<{self._ctype(scalar)}>({read})"
			            if scalar is not None
			            and placement.type_name in self.enums else read)
			if traverse.is_float(placement) and (
					folded is None or abs(int(folded)) > 1 << 24):
				cast     = f"static_cast<double>({read})"
				expected = f"static_cast<double>({expected})"
			guard = self._element_guard(struct, attr.value)
			if guard is not None:
				lines.extend(guard)

			lines.extend([
				f"\t\t/* {placement.path} [{attr.name} = {expected}] */",
				f"\t\tif ({cast} {operator} {expected}) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			])
		return lines

	def _check(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""Everything `validate` says about one member.

		The bounds question first, and it does not replace the rest: a member
		can be both outside the frame and constrained, and returning on the
		first left `[must_eq]` unchecked for every dynamically placed field.
		"""
		# A parameter's own bound is the solver's (26.545): it bounds the
		# argument the caller supplies, and no backend checks it -- Python
		# and Rust never did, and this read it through a getter nobody
		# emits, so the header did not compile (26.805).
		if entry.placement.parameter:
			return []
		# NOT for a `[since]` member, whose versioned read below asks the
		# same question only where the version carries it. Asked here, it
		# refused every whole message older than the member: `u8 n; u8
		# d[n]; u16 x [since = 2];` at version 1 has no `x` to hold, and C
		# has asked it inside the version guard all along (26.768).
		if unplaced(struct, entry.placement,
		            self._offset_expression(struct, entry.placement)):
			return []
		placed = self._placed_checks(struct, entry.placement)
		if placed:
			return [*self._fits_check(struct, entry.placement), *placed]
		return [*([] if entry.placement.since
		          else self._fits_check(struct, entry.placement)),
		        *self._arm_checks(struct, entry.placement),
		        *self._tlv_check(struct, entry.placement),
		        *self._reserved_since(struct, entry.placement,
		                              self._member_check(struct, entry)),
		        *self._sized_token_check(struct, entry.placement),
		        *self._chars_check(struct, entry.placement),
		        *self._matches_check(struct, entry.placement)]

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
		name   = bare_name(local_name(struct, placement))
		start  = "_placed.data()"
		size   = "static_cast<std::uint32_t>(_placed.size())"

		def number() -> list[str]:
			held = f"{name}_located"
			word = lookup(f"u{scalar.bits}")
			assert word is not None
			read = self._raw_load(word, placement, start)
			if scalar.bits in (32, 64):
				read = f"situ_f{scalar.bits}_from_bits({read})"
			return [f"\t\tconst {self._ctype(scalar)} {held} = {read};",
			        *self._attr_checks(struct, placement, held)]

		made = {
			"pinned":    lambda: self._pinned_run_check(
				struct, placement, pinned_runs(placement) or (), start),
			"digits":    lambda: self._bcd_run_check(struct, placement,
			                                         (start, size)),
			"text":      lambda: (
				self._utf16_check(struct, placement, (start, size))
				if scalar.bits != BITS_PER_BYTE else
				self._array_checks(struct, placement, scalar, start)),
			"token":     lambda: self._sized_token_check(struct, placement,
			                                             "_placed"),
			"chars":     lambda: self._chars_check(struct, placement,
			                                       "_placed"),
			"matches":   lambda: self._matches_check(struct, placement,
			                                         span="_placed"),
			"ascending": lambda: self._ordering_check(struct, placement,
			                                          span="_placed"),
			"number":    number,
		}
		checks = [line for kind in asked for line in made[kind]()]
		fetch  = f"this->{name}(raw_.owner, _placed)"
		return [
			f"\t\t/* {placement.path}: at `{placement.located_shown}` from the"
			" start of the message */",
			"\t\t{",
			"\t\t\t::situ::rt::bytes _placed;",
			*([f"\t\t\tif (raw_.owner == nullptr || {fetch}"
			   " != ::situ::rt::err::ok) {",
			   "\t\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t\t}",
			   *("\t" + line for line in checks)]
			  if traverse.placed_held(asked) else
			  [f"\t\t\tif (raw_.owner != nullptr && {fetch}"
			   " == ::situ::rt::err::ok) {",
			   *("\t\t" + line for line in checks),
			   "\t\t\t}"]),
			"\t\t}",
		]

	def _bcd_run_check(self, struct: ResolvedStruct, placement: Placement,
			span: tuple[str, str] | None = None) -> list[str]:
		"""Every nibble of a packed-decimal run, C's `_bcd_run_check`
		(26.1379)."""
		name  = bare_name(local_name(struct, placement))
		width = (placement.element_bits or BITS_PER_BYTE) // BITS_PER_BYTE
		if span is not None:
			start, size = span
			read        = "*(start + i)"
			kind        = "std::uint8_t *"
		else:
			start = str(self._offset_expression(struct, placement))
			size  = (str(placement.array_count * width)
			         if placement.array_count is not None else
			         f"static_cast<std::uint32_t>({name}().size())"
			         if width == 1 else f"{name}_count() * {width}u")
			read  = "*(situ_base(raw_) + start + i)"
			kind  = "std::uint32_t "
		return ["\t\t{",
		        f"\t\t\tconst {kind}start = {start};",
		        f"\t\t\tconst std::uint32_t size  = {size};",
		        "\t\t\tfor (std::uint32_t i = 0u; i < size; i++) {",
		        f"\t\t\t\tif (!situ_bcd_valid({read}, 2)) {{",
		        "\t\t\t\t\treturn ::situ::rt::err::constraint;",
		        "\t\t\t\t}", "\t\t\t}", "\t\t}"]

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
			fits = [f"\t\tif (raw_.limit < {end}u) {{",
			        "\t\t\treturn ::situ::rt::err::bounds;", "\t\t}"]
		version = self._version(struct, placement)
		return [f"\t\tif ({version} >= {placement.since}u) {{",
		        *[f"\t{line}" if line else line for line in [*fits, *lines]],
		        "\t\t}"]

	def _matches_check(self, struct: ResolvedStruct,
			placement: Placement,
			chosen: "tuple[str, object] | None" = None,
			span: str | None = None) -> list[str]:
		"""`[matches = g]`: the run is a word of the grammar (26.1473),
		through the DFA table `situc.grammar` builds -- C's check, through
		the run's own accessor; an arm's where it is selected."""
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
		name = bare_name(local_name(struct, placement))
		kind = "std::uint8_t" if dfa.states <= 256 else "std::uint16_t"

		def rows(values: "tuple[int, ...] | bytes") -> list[str]:
			return [f"\t\t\t\t{', '.join(f'{one}u' for one in values[at:at + 16])},"
			        for at in range(0, len(values), 16)]

		stop = ([] if dfa.dead < 0 else [
			f"\t\t\t\tif (matches_state == {dfa.dead}u) {{",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
		])
		return [
			f"\t\t/* {placement.path} [matches = {gname}] */",
			"\t\t{",
			"\t\t\tstatic constexpr std::uint8_t matches_classes[256] = {",
			*rows(dfa.classes),
			"\t\t\t};",
			f"\t\t\tstatic constexpr {kind} matches_table[{len(dfa.table)}] = {{",
			*rows(dfa.table),
			"\t\t\t};",
			f"\t\t\tstatic constexpr std::uint8_t matches_accepting[{len(dfa.accepting)}] = {{",
			*rows(dfa.accepting),
			"\t\t\t};",
			# Another arm selected is nothing to check (26.1105).
			*([f"\t\t\t::situ::rt::bytes matches_run{{}};",
			   f"\t\t\tconst ::situ::rt::err got = this->{name}(matches_run);",
			   "\t\t\tif (got != ::situ::rt::err::ok"
			   " && got != ::situ::rt::err::version) {",
			   "\t\t\t\treturn got;",
			   "\t\t\t}",
			   "\t\t\tif (got == ::situ::rt::err::ok) {"] if arm else
			  [f"\t\t\tconst auto matches_run = {span or f'this->{name}()'};",
			   "\t\t\t{"]),
			f"\t\t\t\t{kind} matches_state = 0u;",
			"\t\t\t\tfor (std::size_t matches_i = 0;"
			" matches_i < matches_run.size(); matches_i++) {",
			f"\t\t\t\t\tmatches_state = matches_table[matches_state"
			f" * {dfa.class_count}u",
			"\t\t\t\t\t\t+ matches_classes[matches_run.data()[matches_i]]];",
			*["\t" + line for line in stop],
			"\t\t\t\t}",
			# The byte promoted to `int` and shifted by an unsigned amount
			# stays signed, which `-Wsign-conversion` refuses beside `1u`.
			"\t\t\t\tif (((static_cast<unsigned>(matches_accepting["
			"matches_state >> 3]) >> (matches_state & 7u)) & 1u) == 0u) {",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
		]

	def _chars_check(self, struct: ResolvedStruct, placement: Placement,
			span: str | None = None) -> list[str]:
		"""`[chars = "..."]`: every byte of the run is in the class (26.1099),
		against the table `situc.chars` computes -- C's check, through the
		run's own accessor. A nested struct's member is that struct's to
		check; `check_chars` refuses one in an arm or a sealed region."""
		from situc import chars

		held = chars.of(placement.attrs)
		if held is None:
			return []
		arm = arm_of(struct, placement) is not None
		if not arm and self._dotted(struct, placement):
			return []
		name  = bare_name(local_name(struct, placement))
		table = chars.table(held)
		rows  = [", ".join(f"0x{one:02X}u" for one in table[at:at + 8])
		         for at in range(0, len(table), 8)]
		shown = chars.canonical(held).replace("*/", "*\\/")
		return [
			f'\t\t/* {placement.path} [chars = "{shown}"] */',
			"\t\t{",
			"\t\t\tstatic constexpr std::uint8_t chars_table[32] = {",
			*(f"\t\t\t\t{row}," for row in rows),
			"\t\t\t};",
			# An arm's accessor answers VERSION where another arm is
			# selected, which is nothing to check (26.1105).
			*([f"\t\t\t::situ::rt::bytes chars_run{{}};",
			   f"\t\t\tconst ::situ::rt::err got = this->{name}(chars_run);",
			   "\t\t\tif (got == ::situ::rt::err::version) {",
			   "\t\t\t\tchars_run = ::situ::rt::bytes{};",
			   "\t\t\t} else if (got != ::situ::rt::err::ok) {",
			   "\t\t\t\treturn got;",
			   "\t\t\t}"] if arm else
			  [f"\t\t\tconst auto chars_run = {span or f'this->{name}()'};"]),
			"\t\t\tfor (std::size_t chars_i = 0; chars_i < chars_run.size();"
			" chars_i++) {",
			"\t\t\t\tconst std::uint8_t b = chars_run.data()[chars_i];",
			"\t\t\t\tif (((chars_table[b >> 3] >> (b & 7u)) & 1u) == 0u) {",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t}",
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
		run = span or f"this->{bare_name(local_name(struct, placement))}()"
		return [
			f"\t\t/* {placement.path} is one of `{decl.name}`'s"
			f" {len(decl.members)} spelling(s). */",
			f"\t\tif ({type_word(decl.name)}::which({run}.data(),",
			f"\t\t\t\tstatic_cast<std::uint32_t>({run}.size()))"
			f" == {type_word(decl.name)}::unknown) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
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
		name = bare_name(local_name(struct, placement))
		return [
			f"\t\t/* {placement.path}: every item is whole and admitted, to"
			" the end",
			"\t\t * of the region (26.737). */",
			"\t\t{",
			f"\t\t\tconst ::situ::rt::err e = {name}_whole();"
			if not traverse.follows_itself(
				self.schema, self.resolved.structs, placement) else
			f"\t\t\tconst ::situ::rt::err e = {name}_whole_within(situ_deep);",
			"",
			"\t\t\tif (e != ::situ::rt::err::ok) {",
			"\t\t\t\treturn e;",
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Every arm of this variant, in declaration order.

		Asked at the variant rather than at the arm: `own_entries` drops a
		dotted path, and every arm member has one, so an arm never reaches
		the validate loop on its own.
		"""
		if placement.kind != "variant":
			return []
		found: list[str] = []
		for arm, member in arm_members(struct, placement):
			if member is not None:
				found.extend(self._arm_fits_check(struct, member))
				found.extend(self._arm_validation(struct, member,
				                                  placement, arm))
				found.extend(self._arm_each(struct, member))
				found.extend(self._arm_member_checks(struct, member))
				found.extend(self._arm_pinned_check(struct, member))
				found.extend(self._chars_check(struct, member))
				found.extend(self._matches_check(struct, member))
		return found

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
		size  = (f"{placement.size_bits // BITS_PER_BYTE}u"
		         if placement.is_fixed_size
		         else self._raw_length_expression(struct, placement))
		if ordered:
			ordered = [f"\t\tif ({self._arm_present(struct, *held)}) {{",
			           *[f"\t{line}" if line else line for line in ordered],
			           "\t\t}"]
		if kind is None or start is None or size is None:
			return ordered
		assert placement.scalar is not None
		width = placement.scalar.bits // BITS_PER_BYTE
		if kind == "digits":
			said = "every nibble must be a decimal digit"
			bad  = "!situ_bcd_valid(*(situ_base(raw_) + start + i), 2)"
			step = "i++"
		elif kind in ("zeros", "ones"):
			said = f"reserved [{reserved_stated(placement)}]"
			bad  = ("*(situ_base(raw_) + start + i) != "
			        + ("0u" if kind == "zeros" else "0xFFu"))
			step = "i++"
		else:
			enum = self.enums[placement.type_name or ""]
			said = f"every element is a `{enum.name}`"
			load = self._raw_load(placement.scalar, placement,
			                      "situ_base(raw_) + start + i")
			bad  = f"!is_known(static_cast<::situ::{type_word(enum.name)}>({load}))"
			step = "i++" if width == 1 else f"i += {width}u"
		return [
			f"\t\t/* {placement.path}: {said}, where the message holds",
			f"\t\t * it ({'26.1790' if kind in ('enum', 'digits') else '26.1843'})."
			" */",
			f"\t\tif ({self._arm_present(struct, *held)}) {{",
			f"\t\t\tconst std::uint32_t start = {start};",
			f"\t\t\tconst std::uint32_t size  = {size};",
			"\t\t\tif (size > situ_remaining_u32(raw_.limit, start)) {",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			f"\t\t\tfor (std::uint32_t i = 0u; i < size; {step}) {{",
			f"\t\t\t\tif ({bad}) {{",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
			*ordered,
		]

	def _arm_member_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A FIELD arm's own constraints, behind the discriminant.

		`_arm_validation` next door does this for a STRUCT arm by calling
		the arm's accessor and passing over `err::version`. A field arm has
		an accessor of the same shape -- an out-parameter and an error -- so
		the gate is the same and only the thing checked differs.

		They were not skipped by an oversight but SUPPRESSED, and the reason
		is recorded on C's pinned-run branch: `example/packet` emitted the
		`connect` arm's magic inline and refused every packet that was not a
		CONNECT, whatever the discriminant said. The answer to a check asked
		unconditionally is to ask it conditionally, not to delete it.

		The value goes to `_attr_checks` as a LOCAL rather than as an
		accessor call, which is a route that helper already names: "an
		ordinary accessor, an infallible `_value`, or a local bound behind a
		version gate". A delimited text number reaches it the same way.
		"""
		scalar = placement.scalar

		# A run of WIDE values carrying an encoding -- `[encoding =
		# utf16be]` over a `u16` run (26.422). `_utf16_check` reads the
		# view's bytes from a static offset rather than through an
		# accessor, so there is nothing to bind and the discriminant test
		# is the whole gate.
		#
		# Separate from the byte-run branch below because a `u16` arm has
		# NO span accessor -- the element is ValueConverted, so this
		# backend emits per-element getters and no `bytes &out` -- which
		# means the `err::version` gate the rest of this function leans on
		# is not available. The test is built the way `_arm_member` builds
		# it, from the same `arm_of` the accessors use.
		# A DELIMITED arm: its terminator, its `[encoding]`, its token set
		# (26.423). The member's own check, wrapped. It had nothing at all,
		# in every backend, because a delimited member's checks are written
		# by `_delimiter_check` and that function drops a dotted path --
		# right for an element inside a run, wrong for an arm, which no
		# other route reaches. The gate is built the way the branch below
		# builds it, from the same `arm_of` the accessors use.
		# Written out rather than by reusing `_delimiter_check`, and that is
		# not a preference: a MEMBER names `line_offset()`, which an arm does
		# not have, and reuse named a function nothing defines. Measured by
		# compiling, after reading the generated text and believing it.
		tokens = self.tokens.get(placement.type_name or "")
		if placement.delimiters and scalar is not None:
			keep = self._arm_keep(struct, placement)
			at   = self._offset_expression(struct, placement)
			# Read inside a region, whose own struct asks it (26.1840, 26.1900).
			if keep is None or at is None \
					or traverse.framed_inside(struct, placement):
				return []
			name  = bare_name(local_name(struct, placement))
			# What `[trim]` leaves, which is what `{name}_len` counts.
			held  = self._value_start(placement, name,
			                          f"situ_base(raw_) + ({at})")
			# Its token set, which this branch never asked: `case 'a': word
			# w until " "` took no token check here and accepted `axe` where
			# the other three refuse it (found beside C's, fuzznet inbox
			# 20261123T1616Z).
			token = ([f"\t\t/* {placement.path} is one of `{tokens.name}`'s"
			          f" {len(tokens.members)} spelling(s). */",
			          f"\t\tif ({c_name(tokens.name)}::which({held},",
			          f"\t\t\t\t{name}_len()) == {c_name(tokens.name)}::unknown) {{",
			          "\t\t\treturn ::situ::rt::err::constraint;",
			          "\t\t}"]
			         if tokens is not None and tokens.effective_default
			         is ast.EnumDefault.ERROR else [])
			inner = [
				*([f"\t\t/* {placement.path} runs to"
				   f" {render_delimiter(placement.delimiter)}; a frame",
				   "\t\t * without it was cut short. */",
				   f"\t\tif (!{name}_terminated()) {{",
				   "\t\t\treturn ::situ::rt::err::constraint;",
				   "\t\t}"] if must_be_terminated(placement) else []),
				*self._span_encoding_check(struct, placement,
				                           held,
				                           f"{name}_len()"),
				*token,
				# A delimited TEXT NUMBER's spelling, digits and declared
				# range (26.852). 26.423 left these out in all four
				# together, the member path reading a parsed property an
				# arm does not have; 26.850's clause answers it by parsing
				# the SPAN, and here the span is what the scan found.
				*self._arm_digits(struct, placement,
				                  held,
				                  f"{name}_len()"),
			]
			if not inner:
				return []
			return [
				f"\t\t/* {placement.path}: checked where the discriminant",
				"\t\t * selects this arm, and nothing to check where it"
				" does",
				"\t\t * not. */",
				f"\t\tif ({keep}) {{",
				*[f"\t{one}" if one.strip() else one for one in inner],
				"\t\t}",
			]

		# A PAD arm, which is a reserved RUN: every byte of the aligned
		# span has to be zero (26.848's other half). Read INLINE from the
		# span, like the text number below and for a sharper version of
		# the same reason -- there is no accessor at all, 26.853 having
		# declined the one that read a single byte of it.
		if placement.pad_to is not None:
			return self._arm_pad_check(struct, placement)

		# A fixed-width TEXT NUMBER arm (26.850). Its digits, its
		# spelling and its declared range were asked by none of the six
		# readers; the branch below asks a byte run's questions and a
		# text number has none of them. The construct is REACHED -- the
		# infallible `_value` helper the offset arithmetic after the arm
		# needs is emitted, and its docstring argues from this very check
		# -- so section 14.5 applies: a schema that states what the
		# generated code does not enforce is worse than one stating
		# nothing.
		if placement.radix is not None and not placement.delimiters:
			return self._arm_text_number(struct, placement)

		if scalar is not None and scalar.bits != BITS_PER_BYTE \
				and (placement.array_count is not None
				     or data_sized(placement)):
			inner = self._utf16_check(struct, placement)
			if not inner:
				return []
			found = arm_of(struct, placement)
			if found is None:
				return []
			variant, arm = found
			held = self._disc(struct, variant,
		                         extra=self._region_reads(struct, variant))
			if arm.value is None:
				# Present always where no `case` stands beside it; this
				# returned no checks at all for such an arm.
				matched = matched_values(variant)
				test = "(" + " || ".join(_is(held, one.value)
				                         for one in matched) + ")"
				keep = f"!{test}" if matched else "true"
			else:
				keep = _is(held, arm.value)
			newer = self._arm_since(struct, placement, selected=True)
			if newer:
				keep = newer[len(" && "):] if keep == "true" \
					else f"({keep}{newer})"
			return [
				f"\t\t/* {placement.path}: checked where the discriminant",
				"\t\t * selects this arm, and nothing to check where it"
				" does",
				"\t\t * not. */",
				f"\t\tif ({keep}) {{",
				*[f"\t{one}" if one.strip() else one for one in inner],
				"\t\t}",
			]

		# A BYTE-RUN arm's span constraints (26.422). Its accessor is the
		# `bytes &out` shape rather than the `T &out` one below, and the
		# gate is the same: `err::version` from the getter is "not this
		# arm". This backend emitted NOTHING for such an arm, so a
		# `[nul_terminated]` arm with no terminator validated clean --
		# while C asked both arms' questions of every message and refused
		# the ones that were fine.
		if scalar is not None and scalar.bits == BITS_PER_BYTE \
				and placement.array_count is not None \
				and self._offset_expression(struct, placement) is not None:
			held  = f"{bare_name(local_name(struct, placement))}_span"
			inner = self._array_checks(struct, placement, scalar,
			                           f"{held}.data()")
			if not inner:
				return []
			name = bare_name(local_name(struct, placement))
			return [
				f"\t\t/* {placement.path}: the arm the discriminant selects",
				"\t\t * carries its own constraints. A different arm is"
				" nothing",
				"\t\t * to check, which is what `err::version` says. */",
				"\t\t{",
				f"\t\t\t::situ::rt::bytes {held}{{}};",
				f"\t\t\tconst ::situ::rt::err got = {name}({held});",
				"",
				"\t\t\tif (got == ::situ::rt::err::ok) {",
				*_deeper(inner),
				"\t\t\t} else if (got != ::situ::rt::err::version) {",
				"\t\t\t\treturn got;",
				"\t\t\t}",
				"\t\t}",
			]

		# A byte run the MESSAGE sizes, whose `[encoding]` every branch above
		# passed by (26.1540): C asked it, and the other three took text in
		# an arm that it refuses. Through the arm's accessor, as its
		# `[chars]` are read.
		if scalar is not None and scalar.bits == BITS_PER_BYTE \
				and (placement.sized_by is not None or data_sized(placement)) \
				and self._offset_expression(struct, placement) is not None:
			name  = bare_name(local_name(struct, placement))
			inner = self._span_encoding_check(
				struct, placement, "said.data()",
				"static_cast<std::uint32_t>(said.size())")
			if not inner:
				return []
			return [
				"\t\t{",
				"\t\t\t::situ::rt::bytes said{};",
				f"\t\t\tconst ::situ::rt::err got = this->{name}(said);",
				"",
				"\t\t\tif (got == ::situ::rt::err::ok) {",
				*_deeper(inner),
				"\t\t\t} else if (got != ::situ::rt::err::version) {",
				"\t\t\t\treturn got;",
				"\t\t\t}",
				"\t\t}",
			]

		# Exactly the shape `_arm_member` gives a scalar getter to. A run
		# has no `T &out` accessor to gate on, and asking for one names a
		# function nothing defines.
		if scalar is None or placement.array_count is not None \
				or placement.sized_by is not None \
				or data_sized(placement):
			return []
		if self._offset_expression(struct, placement) is None:
			return []

		# `<member>_value` rather than a bare `value`, which is the
		# spelling `_behind_a_version` settled on next door: a bound may
		# name a SIBLING, and a sibling read is that member's accessor
		# called by name, so a local called `value` shadows a member called
		# `value` and the guard stops compiling. C spells it `value` and
		# cannot meet this, its sibling reads being prefixed calls.
		name  = bare_name(local_name(struct, placement))
		held  = f"{name}_value"
		# A RESERVED arm's policy, which neither route asked (26.848): the
		# validate loop does not reach an arm's member, and this branch
		# asked the enum and the bounds only. Against the value the
		# accessor has already handed back, which is where the arm
		# question has been settled.
		want  = reserved_want(placement)
		inner = [*([f"\t\t/* {placement.path} is reserved"
		            f" [{reserved_stated(placement)}] (section 8.8) */",
		            f"\t\tif ({held} != {want}) {{",
		            "\t\t\treturn ::situ::rt::err::constraint;",
		            "\t\t}"]
		           if want is not None else []),
		         *self._arm_enum_check(placement, held),
		         *self._attr_checks(struct, placement, held)]
		if not inner:
			return []

		ctype = self._field_ctype(placement)
		return [
			f"\t\t/* {placement.path}: the arm the discriminant selects",
			"\t\t * carries its own constraints. A different arm is nothing",
			"\t\t * to check, which is what `err::version` says. */",
			"\t\t{",
			f"\t\t\t{ctype} {held}{{}};",
			f"\t\t\tconst ::situ::rt::err got = {name}({held});",
			"",
			"\t\t\tif (got == ::situ::rt::err::ok) {",
			*_deeper(inner),
			"\t\t\t} else if (got != ::situ::rt::err::version) {",
			"\t\t\t\treturn got;",
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_enum_check(self, placement: Placement,
			value: str) -> list[str]:
		"""An enum with `default = error` admits its members and nothing else.

		The same lines `_member_check` writes for an ordinary member, against
		a local rather than an accessor call. Two spellings of one rule would
		be two places that have to agree about what section 8.7 means.
		"""
		enum = self.enums.get(placement.type_name or "")
		if enum is None or enum.effective_default is not ast.EnumDefault.ERROR:
			return []
		return [
			f"\t\t/* {placement.path}: `{enum.name}` rejects unknown values"
			f" (section 8.7) */",
			f"\t\tif (!is_known({value})) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		]

	def _arm_pinned_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A pinned SPAN arm: a byte-run enum's membership, or `[must_eq]`.

		The member's own check, wrapped in the arm's guard, rather than a
		second byte comparison written here: the two would be two places
		that have to agree about what `[must_eq = "BM" | "MZ"]` means.

		Gated through the accessor rather than by re-deriving the
		discriminant test, which is what `_arm_fits_check` next door does
		and for the same reason -- it refuses the arm that is not present,
		so `ok` is "the discriminant selected this one" and nothing else
		has to be spelled twice.
		"""
		pinned = pinned_runs(placement)
		scalar = placement.scalar
		if pinned is None or scalar is None:
			return []
		# The span accessor's own shape: a byte run whose count is a
		# constant. `_arm_member` emits `err name(::situ::rt::bytes &out)`
		# for exactly this, and for anything else there is no `ok` to gate
		# on.
		if scalar.bits != BITS_PER_BYTE or placement.array_count is None:
			return []
		start = self._offset_expression(struct, placement)
		if start is None:
			return []

		inner = self._pinned_run_check(struct, placement, pinned)
		if not any(_REFUSES.match(one) for one in inner):
			return []		# a note rather than a check; nothing to gate

		# The arm question and the frame question are two, which is the
		# sentence the scalar arm ACCESSOR already carries (26.325). A
		# struct's minimum is its SHORTEST arm's, so a fixed-size arm
		# longer than that sits outside a frame acquisition accepted --
		# `frame` with a two-byte `marker` arm has a minimum of two, and
		# comparing the run in a two-byte message reads byte 2. Measured
		# under AddressSanitizer as a heap-buffer-overflow in `check`, and
		# the feature this file adds is what creates the read: an ordinary
		# pinned member at a dynamic offset is covered by `_fits_check`
		# and `_arm_fits_check` reaches only a `sized_by` arm.
		#
		# `situ_in_bounds` rather than the span's own length, because that
		# is what this backend already writes for a member that may not
		# fit, and the arm accessor CLAMPS its span rather than refusing --
		# so `ok` says the discriminant chose this arm and says nothing
		# about the frame holding it.
		width = len(pinned[0])
		# `_arm` rather than `held`: a member may be CALLED `held`, and the
		# accessor and the local would then share a name. The nested-member
		# branch pays for that lesson with `_held`.
		name = bare_name(local_name(struct, placement))
		return [
			f"\t\t/* {placement.path}: checked where the discriminant",
			"\t\t * selects this arm, and nothing to check where it does",
			"\t\t * not -- and only where the frame holds the run, the",
			"\t\t * struct's minimum being its shortest arm's. */",
			"\t\t{",
			"\t\t\t::situ::rt::bytes _arm;",
			"",
			f"\t\t\tif ({name}(_arm) == ::situ::rt::err::ok) {{",
			f"\t\t\t\tif (!situ_in_bounds(::situ::rt::view::raw(), ({start}), {width}u)) {{",
			"\t\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t\t}",
			*_deeper(inner),
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_pad_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A pad arm: every byte of the aligned span is zero.

		The span and not a value, which is what the scalar form got wrong:
		`pad_to(4)` after one byte spans three and a scalar read takes one
		(26.853). Nothing where the width is the message's to decide.
		"""
		from situc.traverse import enclosing_arm, matched_values

		width = (placement.size_bits or 0) // BITS_PER_BYTE
		start = self._offset_expression(struct, placement)
		found = enclosing_arm(struct, placement)
		if not width or start is None or found is None:
			return []
		variant, arm = found

		held = self._disc(struct, variant,
		                         extra=self._region_reads(struct, variant))
		if arm.value is None:
			# Present always where no `case` stands beside it.
			matched = matched_values(variant)
			present = " && ".join(_is_not(held, one.value)
			                      for one in matched) or "true"
		else:
			present = _is(held, arm.value)

		return [
			f"\t\t/* {placement.path} is reserved, and a pad is a run:",
			"\t\t * every byte of it is zero where the discriminant",
			"\t\t * selects this arm, and nothing to check where it does",
			"\t\t * not. */",
			f"\t\tif ({present}) {{",
			f"\t\t\tif (!situ_in_bounds(raw_, ({start}), {width}u)) {{",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			f"\t\t\tfor (std::uint32_t at = 0u; at < {width}u; at++) {{",
			f"\t\t\t\tif (*(situ_base(raw_) + ({start}) + at) != 0u) {{",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_digits(self, struct: ResolvedStruct, placement: Placement,
			at: str, count: str) -> list[str]:
		"""A delimited text number arm's spelling, digits and bounds.

		The spelling first and the digits second, the order every reader
		emits: a field of non-digits that is also padded is a `[minimal]`
		failure before it is a parse failure. The caller has asked the
		terminator already, which comes before both -- for a frame cut
		short before the digits, "this frame stops early" is the more
		useful answer.
		"""
		if placement.radix is None:
			return []
		name  = bare_name(local_name(struct, placement))
		limit = placement.radix_max or 0
		# A signed or a scaled one by the member's own parse (26.1836).
		signed = placement.scalar is not None and placement.scalar.signed
		held   = "std::int64_t" if signed or placement.scaled \
			else "std::uint64_t"
		bounds = (f"{_int64_literal(placement.radix_min or 0)},"
		          f" {_int64_literal(limit)}") \
			if held == "std::int64_t" else ""
		signs  = f", {placement.radix_signs}u" if placement.radix_signs else ""
		parse  = (f"situ_parse_scaled({at}, {count}, {bounds},"
		          f" &{name}_parsed, &{name}_power)" if placement.scaled else
		          f"situ_parse_int{'_signs' if signs else ''}({at}, {count},"
		          f" {placement.radix}u, {bounds}{signs}, &{name}_parsed)"
		          if signed else
		          f"{_uint_parser(placement)}({at}, {count}, {placement.radix}u,"
		          f" {limit}u, &{name}_parsed)")
		spell = ([f"\t\t/* `[minimal]`: one spelling per value. */",
		          f"\t\tif (!situ_{_spell(placement)}({at}, {count},"
		          f" {placement.radix}u{_rules(placement)})) {{",
		          "\t\t\treturn ::situ::rt::err::constraint;",
		          "\t\t}"]
		         if spelling_check(placement) else [])
		return [
			*spell,
			f"\t\t{held} {name}_parsed = 0;",
			*([f"\t\tstd::int32_t {name}_power = 0;"]
			  if placement.scaled else []),
			"",
			f"\t\tif ({parse} != 0) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
			*self._attr_checks(struct, placement, f"{name}_parsed"),
		]

	def _arm_text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A fixed-width text number arm: digits, spelling, declared range.

		Read INLINE, from the span, because no backend reaches into the
		member: there is no `_ptr` and no fallible getter to ask, only the
		infallible `_value` the offset arithmetic needs -- and that one
		answers zero for bytes that are not digits, so a check resting on
		it would be a check that cannot fail.

		The discriminant test is derived here rather than taken from an
		accessor's refusal, which is what every other branch in this
		function leans on. `enclosing_arm` gives the variant and the arm,
		and the test is `_arm_member`'s own, inverted -- a negation written
		twice would be two places that have to go on agreeing about what a
		`default` arm is.
		"""
		from situc.traverse import enclosing_arm, matched_values

		scalar = placement.scalar
		width  = f"{placement.array_count or 0}u"
		if data_sized(placement):
			width = self._raw_length_expression(struct, placement) or "0u"
		limit  = placement.radix_max or 0
		start  = self._offset_expression(struct, placement)
		found  = enclosing_arm(struct, placement)
		if scalar is None or width == "0u" or start is None or found is None:
			return []
		variant, arm = found

		held = self._disc(struct, variant,
		                         extra=self._region_reads(struct, variant))
		if arm.value is None:
			# Present always where no `case` stands beside it.
			matched = matched_values(variant)
			present = " && ".join(_is_not(held, one.value)
			                      for one in matched) or "true"
		else:
			present = _is(held, arm.value)
		since = self._arm_since(struct, placement, selected=True)
		if since:
			present = since[len(" && "):] if present == "true" \
				else f"{present}{since}"

		name  = bare_name(local_name(struct, placement))
		asked = f"static_cast<std::int64_t>({name}_parsed)" \
			if scalar.signed else f"{name}_parsed"
		inner = self._attr_checks(struct, placement, asked)
		spell = ([f"\t\t\tif (!situ_{_spell(placement)}(situ_base(raw_) + ({start}),"
		          f" {width}, {placement.radix}u{_rules(placement)})) {{",
		          "\t\t\t\treturn ::situ::rt::err::constraint;",
		          "\t\t\t}"]
		         if spelling_check(placement) else [])

		return [
			f"\t\t/* {placement.path}: checked where the discriminant",
			"\t\t * selects this arm, and nothing to check where it does",
			"\t\t * not. The span has to be in the frame first: a struct's",
			"\t\t * minimum is its shortest arm's. */",
			f"\t\tif ({present}) {{",
			f"\t\t\tif (!situ_in_bounds(raw_, ({start}), {width})) {{",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			*spell,
			# `std::uint64_t`, which is what `situ_parse_uint` writes
			# through -- the member path spells it the same way for the
			# same reason.
			f"\t\t\tstd::uint64_t {name}_parsed = 0;",
			"",
			# `!= 0`, not `!`: the runtime answers 0 for success and -1
			# for a byte that is not a digit, so the negation reads the
			# wrong way round and would refuse every valid number.
			f"\t\t\tif ({_uint_parser(placement)}(situ_base(raw_) + "
			f"({start}), {width}, {placement.radix}u, {limit}u,"
			f" &{name}_parsed) != 0) {{",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
			*[f"\t{one}" for one in inner],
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

		Two reasons it refuses, and only one of them is nothing to check:
		`version` is a different arm, and anything else is this arm not
		fitting the frame, which is a malformed message (invariant 42).
		"""
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None:
			return []
		if not inner.layout.is_fixed_size \
				and not has_computable_extent(self.resolved.structs, inner):
			return []

		# One of them, not a run of them. The arm accessor is emitted for an
		# arm that *is* a struct, and this named it for an arm that is a run
		# of one -- so `validate` called `body_run(arm)` for `vrec run[n]`,
		# which the arm emitter had declined a page earlier. A validator
		# naming what its own backend refused to emit is that refusal arriving
		# as a compile error.
		if not self._is_arm_struct(placement):
			return []

		name = bare_name(local_name(struct, placement))
		# A located arm is reached from the message, through the view's
		# owner (26.1044).
		call = f"{name}_view(raw_.owner, arm)" \
			if placement.located is not None else f"{name}(arm)"
		# Its absent test first, the one the accessor answers `version` on:
		# a JSON value opened all five arms, and each absent one found
		# `kind` behind its whitespace (26.1215).
		if variant is not None and arm is not None \
				and placement.located is None \
				and traverse.discriminant_is_placed(struct, variant):
			absent = self._arm_absent(struct, variant, arm, placement)
			if absent != "false":
				call = f"!({absent}) ? {call} : ::situ::rt::err::version"
		return [
			f"\t\t/* {placement.path}: the arm the discriminant selects",
			"\t\t * carries its own constraints, and its own validator is",
			"\t\t * what knows them. A different arm is nothing to check;",
			"\t\t * this arm not fitting the frame is malformed. */",
			"\t\t{",
			f"\t\t\t::{self.namespace}::{class_name(inner)} arm;",
			f"\t\t\tconst ::situ::rt::err got = {call};",
			"",
			"\t\t\tif (got == ::situ::rt::err::ok) {",
			"\t\t\t\tconst ::situ::rt::err inner = arm.validate();",
			"",
			"\t\t\t\tif (inner != ::situ::rt::err::ok) {",
			"\t\t\t\t\treturn inner;",
			"\t\t\t\t}",
			"\t\t\t} else if (got != ::situ::rt::err::version) {",
			"\t\t\t\treturn got;",
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_run(self, struct: ResolvedStruct, placement: Placement,
			name: str, base: str, refuse: list[str]) -> list[str]:
		"""A run of records in an arm: how many, one by its number, and the
		next one. C's `_arm_run` says why (26.2064)."""
		variant = own_variant_of(struct, placement)
		if variant is None:
			return []
		framed = variant.size_expr is not None
		ends   = [] if variant.size_expr is None else [
			"\t\tconst std::uint32_t arm_end = situ_advance_u32("
			f"{base}, {self._stated_size(struct, variant.size_expr)},"
			" raw_.limit);"]

		def walked(each: list[str]) -> list[str]:
			walk = self._element_validation(
				struct, placement, base, each=each,
				limit="arm_end" if framed else "raw_.limit")
			return [re.sub(r"\braw_\.limit\b", "arm_end", line)
			        for line in walk] if framed else walk

		whole = walked([])
		if not whole:
			return []
		inner = (f"::{self.namespace}::"
		         f"{self._struct_class(placement.type_name or '')}")
		args  = self._child_args(struct, placement, index="n")
		if traverse.one_stride(self.resolved.structs, placement):
			size  = f"{inner}::size_bytes"
			room  = (f"situ_remaining_u32({'arm_end' if framed else 'raw_.limit'},"
			         f" {base}) / {size}")
			if placement.sized_by != "remaining":
				room = (f"situ_min_u32({self._count_expression(struct, placement)},"
				        f"\n\t\t\t{room})")
			ok    = "::situ::rt::err::ok"
			held  = [
				"\t\tsitu_view_t one;",
				"\t\tif (situ_view_sub(::situ::rt::view::raw(), START,"
				f" {size}, &one) != SITU_OK) {{",
				"\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t}",
				f"\t\tout = {inner}(one{args});",
				f"\t\treturn {ok};",
				"\t}",
			]
			return [
				f"\t[[nodiscard]] ::situ::rt::err {name}_count"
				"(std::uint32_t &out) const noexcept",
				"\t{", *refuse, *ends, f"\t\tout = {room};",
				f"\t\treturn {ok};", "\t}", "",
				"\t/** Record `index`, found by its number. */",
				f"\t[[nodiscard]] ::situ::rt::err {name}(std::uint32_t index,",
				f"\t\t\t{inner} &out) const noexcept",
				"\t{",
				"\t\tstd::uint32_t n = 0;",
				f"\t\tif (const ::situ::rt::err e = {name}_count(n); e != {ok}) {{",
				"\t\t\treturn e;", "\t\t}",
				"\t\tif (index >= n) {",
				"\t\t\treturn ::situ::rt::err::bounds;", "\t\t}",
				*(["\t\tn = index;"] if traverse.hands_its_index(placement) else []),
				*[line.replace("START", f"{base} + index * {size}")
				  for line in held], "",
				"\t/** The record after the one `cursor` last handed out, or the",
				"\t * first for a value-initialised cursor; `bounds` once the run",
				"\t * is over. */",
				f"\t[[nodiscard]] ::situ::rt::err {name}_next(::situ::rt::cursor &cursor,",
				f"\t\t\t{inner} &out) const noexcept",
				"\t{",
				"\t\tif (cursor.n == 0u) {",
				f"\t\t\tif (const ::situ::rt::err e = {name}_count(cursor.total);"
				f" e != {ok}) {{",
				"\t\t\t\treturn e;", "\t\t\t}", "\t\t}",
				"\t\tif (cursor.n >= cursor.total) {",
				"\t\t\treturn ::situ::rt::err::bounds;", "\t\t}",
				*(["\t\tconst std::uint32_t n = cursor.n;"]
				  if traverse.hands_its_index(placement) else []),
				f"\t\tcursor.at = cursor.n == 0u ? {base} : cursor.at + {size};",
				"\t\tcursor.n  = cursor.n + 1u;",
				*[line.replace("START", "cursor.at") for line in held],
			]
		body  = [
			"\t{", *refuse, *ends,
			*walked([
				"\t\t\t\tif (n == index) {",
				"\t\t\t\t\tsitu_view_t one;",
				"\t\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at,"
				" size, &one) != SITU_OK) {",
				"\t\t\t\t\t\treturn ::situ::rt::err::bounds;",
				"\t\t\t\t\t}",
				f"\t\t\t\t\tout = {inner}(one{args});",
				"\t\t\t\t\treturn ::situ::rt::err::ok;",
				"\t\t\t\t}",
			]),
			"\t\treturn ::situ::rt::err::bounds;",
			"\t}",
		]
		return [
			f"\t[[nodiscard]] ::situ::rt::err {name}_count"
			"(std::uint32_t &out) const noexcept",
			"\t{", *refuse, *ends, *whole,
			"\t\tout = n;",
			"\t\treturn ::situ::rt::err::ok;",
			"\t}",
			"",
			"\t/** Record `index`, walked to from the first. For all of them"
			" in turn,",
			f"\t * `{name}_next`. */",
			f"\t[[nodiscard]] ::situ::rt::err {name}(std::uint32_t index,",
			f"\t\t\t{inner} &out) const noexcept",
			*body,
			*self._cursor_of(name, inner, body),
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
				size = self._stated_size(struct, placement.size_expr)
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
					"\t\t\tconst std::uint32_t arm_end = situ_advance_u32("
					f"{base}, {size}, raw_.limit);",
					*[re.sub(r"\braw_\.limit\b", "arm_end", line)
					  for line in walk],
					"\t\t}",
				] if walk else walk
			else:
				walk = self._element_validation(struct, member, base)
			if not any(_REFUSES.match(one) for one in walk):
				continue
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\tif ({when}) {{",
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
				or not has_computable_extent(self.resolved.structs, element) \
				or self._offset_expression(struct, placement) is None:
			return []
		name = bare_name(local_name(struct, placement))
		return [f"\t\tif (!{name}_ended()) {{",
		        "\t\t\treturn ::situ::rt::err::constraint;",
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
		name = bare_name(local_name(struct, placement))
		inner = f"::{self.namespace}::{self._struct_class(element.name)}"
		table = placement.index_table
		fetch = (f"raw_.owner == nullptr || {name}_at(raw_.owner, "
		         if table is not None and table.base == "message"
		         else f"{name}_at(")
		return [
			f"\t\t/* {placement.path}: each `{element.name}` its table"
			" reaches,",
			"\t\t * through its own validator (26.792). */",
			f"\t\tfor (std::uint32_t i = 0; i < {name}_count(); i++) {{",
			f"\t\t\t{inner} one;",
			f"\t\t\tif ({fetch}i, one) != ::situ::rt::err::ok) {{",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			*(["\t\t\tif (const ::situ::rt::err e = one.validate();"
			   " e != ::situ::rt::err::ok) {",
			   "\t\t\t\treturn e;",
			   "\t\t\t}"] if asks else []),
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
			limit: str = "raw_.limit", overrun: bool = False,
			each: list[str] | None = None) -> list[str]:
		"""Every element of a run of structs, through its own validator, or
		`each` done at every one of them, for an arm's accessors (26.2064).

		C's `_element_validation` says why and what is left out: the run's
		own walk, each element at the extent that walk gives it, and a
		refusal naming the run (26.789). `limit` and `overrun` are C's: an
		arm of a variant that states its size ends where the variant does,
		and an element past it is BOUNDS (openmlx4, 2026-11-19).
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
		inner = f"::{self.namespace}::{self._struct_class(element.name)}"
		step  = ["\t\t\t\tat += size;", "\t\t\t\tn  += 1;"]
		scan: list[str] = []
		more, none = self._steps(placement, limit=limit)
		if placement.repeat_while is not None:
			cap  = ("" if placement.repeat_cap is None
			        else f" && n < {placement.repeat_cap}u")
			head = [f"\t\t\twhile (at < {limit}{cap}) {{"]
			step = [*step,
			        f"\t\t\t\tif (!({self._element_cond(element, placement)})) {{",
			        "\t\t\t\t\tbreak;",
			        "\t\t\t\t}"]
		elif placement.delimiters:
			head  = [self._record_decl(placement, "\t\t\t"),
			         f"\t\t\twhile ({self._record_guard(placement)}) {{"]
			scan  = [
				f"\t\t\t\tif ({self._record_match(placement, lead = traverse.element_lead(self.resolved.structs, placement))}) {{",
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
			]
		elif placement.sized_by == "remaining":
			head = [f"\t\t\twhile (at < {limit}) {{"]
		else:
			count = self._count_expression(struct, placement)
			if count is None:
				return []
			head = [f"\t\t\tconst std::uint32_t total = {count};",
			        f"\t\t\twhile (n < total && {more}) {{"]
		body = [
			f"\t\t/* {placement.path}: each `{element.name}` the run holds,",
			"\t\t * through its own validator. A refusal names the run",
			"\t\t * or the variant it is an arm of (26.789, 26.790). */",
			"\t\t{",
			f"\t\t\tstd::uint32_t at = {base};",
			"\t\t\tstd::uint32_t n  = 0;",
			"",
			*head,
			*scan,
			"\t\t\t\tsitu_view_t raw;",
			"\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at,"
			f" situ_remaining_u32({limit}, at), &raw) != SITU_OK) {{",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tconst {inner} element(raw{self._child_args(struct, placement, index='n')});",
			(f"\t\t\t\tconst std::uint32_t size = {inner}::size_bytes;"
			 if element.layout.is_fixed_size else
			 "\t\t\t\tconst std::uint32_t size = element.extent();"),
			*([f"\t\t\t\tif ({none}) {{",
			   "\t\t\t\t\tbreak;",
			   "\t\t\t\t}",
			   f"\t\t\t\tif (size > situ_remaining_u32({limit}, at)) {{",
			   "\t\t\t\t\treturn ::situ::rt::err::bounds;",
			   "\t\t\t\t}"]
			  if overrun else
			  [f"\t\t\t\tif ({none}"
			   f" || size > situ_remaining_u32({limit}, at)) {{",
			   "\t\t\t\t\tbreak;",
			   "\t\t\t\t}"]),
			*(each if each is not None else [
			"\t\t\t\tsitu_view_t one;",
			"\t\t\t\tif (situ_view_sub(::situ::rt::view::raw(), at, size,"
			" &one) != SITU_OK) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tif (const ::situ::rt::err e = {inner}(one"
			f"{self._child_args(struct, placement, index='n')}).validate();"
			" e != ::situ::rt::err::ok) {",
			"\t\t\t\t\treturn e;",
			"\t\t\t\t}",
			]),
			*step,
			"\t\t\t}",
			"\t\t\t(void)n;",
			"\t\t}",
		]
		if each is not None:
			# A function's whole body rather than a block in `validate`.
			body = [line[1:] if line else line for line in body[4:-2]]
		return traverse.capped_walk(body, placement, "std::uint32_t at = ",
			"const std::uint32_t run_end = at + situ_min_u32(CAPu,"
			" situ_remaining_u32(raw_.limit, at));",
			limit, "run_end")

	def _is_arm_struct(self, placement: Placement) -> bool:
		"""Whether an arm is one struct rather than a run of them.

		The same question C asks before naming an arm's sub-view, and the same
		answer: a bracket after the type makes it a run, whichever way the
		count is written.
		"""
		return (placement.array_count is None
		        and not placement.delimiters
		        and placement.repeat_while is None
		        and not data_sized(placement))

	def _arm_fits_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The arm the discriminant selects has to fit the frame it is in.

		`_fits_check` skips a dotted path and every arm member has one, so a
		variant was outside the length checks entirely -- and a DNS label
		declaring 55 bytes in a five-byte frame is the same lie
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

		name = bare_name(local_name(struct, placement))
		return [
			f"\t\t/* {placement.path}: the arm the discriminant selects has",
			"\t\t * to fit the frame. The accessor clamps; this is where a",
			"\t\t * message that does not fit is called malformed. */",
			"\t\t{",
			"\t\t\t::situ::rt::bytes held;",
			"",
			f"\t\t\tif ({name}(held) == ::situ::rt::err::ok",
			f"\t\t\t\t\t&& held.size() < ({declared})) {{",
			"\t\t\t\treturn ::situ::rt::err::bounds;",
			"\t\t\t}",
			"\t\t}",
		]

	def _member_check(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		from situc.expr import evaluate

		placement = entry.placement
		scalar    = placement.scalar

		# 0052: a byte run pinned to a literal is one comparison rather than
		# one per byte, and it sits above the dispatch because
		# `classify_check` calls such a member an array.
		pinned = pinned_runs(placement)
		if pinned is not None:
			return self._pinned_run_check(struct, placement, pinned)

		check = classify_check(struct, placement, self.structs)
		# A marker states one of its two orders; anything else is a header
		# that names none, which every read would take as big (26.964).
		if check is Check.MARKER:
			if self._dotted(struct, placement):
				return []
			held   = bare_name(local_name(struct, placement))
			marker = self.markers[placement.type_name or placement.name]
			every  = [*traverse.marker_literals(marker, "little",
			                                    self.resolved.layout.env),
			          *traverse.marker_literals(marker, "big",
			                                    self.resolved.layout.env)]
			return [
				"\t\tif (" + " && ".join(
					f"this->{held}() != 0x{one:0{placement.size_bits // 4}X}u"
					for one in every) + ") {",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			]

		# A RUN of structs: each element through its own validator, which
		# C's `_element_validation` says why (26.789).
		if is_struct_run(self.resolved.structs, placement) \
				and arm_of(struct, placement) is None \
				and not self._dotted(struct, placement):
			return [*self._run_ended_check(struct, placement),
			        *self._element_validation(struct, placement)]
		# An `indexed` region's elements, through the region's `_at`
		# (26.792).
		if placement.kind == "indexed" \
				and not self._dotted(struct, placement):
			return self._indexed_elements(struct, placement)

		if check is Check.NOTHING:
			return []
		if check is Check.DISCRIMINANT:
			return self._discriminant_check(struct, placement)
		if check is Check.DELIMITED:
			return self._delimiter_check(struct, placement)
		if check is Check.REPEATED:
			assert scalar is not None
			return self._array_checks(struct, placement, scalar)
		if check is Check.NESTED:
			# Only where the accessor exists.
			inner = self.resolved.structs.get(placement.type_name or "")
			if inner is not None and not inner.layout.is_fixed_size \
					and not has_computable_extent(self.resolved.structs, inner):
				return [f"\t\t/* {placement.path}: no accessor to validate"
				        " through. */"]
			name  = bare_name(local_name(struct, placement))
			held  = (f"::{self.namespace}::"
			         f"{self._struct_class(placement.type_name or '')}")
			# Two errors rather than one, because they are two things: the
			# frame does not contain the member, or the member is there and
			# malformed. The accessor refuses the first now (26.31), and
			# `validate` is where a caller who does validate hears about it.
			# `_held`, because a member may be CALLED `held`: the accessor
			# and the local would then share a name and `held(held)` asks a
			# `::situ::value` to be a function. JSON's array element holds
			# exactly that member, and a generated local named after a
			# schema construct is a collision the schema gets to cause.
			# Placed by `at`: its accessor takes the message, reached
			# through the raw view's `owner` (26.967).
			if placement.located is not None:
				# The accessor hands back its bytes, so the struct's view
				# is taken over them, owned by the same message.
				return [
					"\t\t{",
					"\t\t\t::situ::rt::bytes _bytes;",
					"\t\t\tif (raw_.owner == nullptr) {",
					"\t\t\t\treturn ::situ::rt::err::bounds;",
					"\t\t\t}",
					f"\t\t\tif (const ::situ::rt::err e = this->{name}"
					"(raw_.owner, _bytes); e != ::situ::rt::err::ok) {",
					"\t\t\t\treturn e;",
					"\t\t\t}",
					"\t\t\tconst situ_view_t _raw = {_bytes.data(),"
					" static_cast<std::uint32_t>(_bytes.size()),"
					" raw_.owner->generation, raw_.owner};",
					f"\t\t\tconst {held} _held(_raw"
					f"{self._child_args(struct, placement)});",
					"\t\t\tif (const ::situ::rt::err e = _held.validate();"
					" e != ::situ::rt::err::ok) {",
					"\t\t\t\treturn e;",
					"\t\t\t}",
					"\t\t}",
				]
			return [
				*self._entering_depth(struct, placement),
				"\t\t{",
				f"\t\t\t{held} _held;",
				# `this->`: the local `e` is in scope from its own
				# initialiser, so a member named `e` was not reachable by
				# its bare name (26.806).
				f"\t\t\tif (const ::situ::rt::err e = this->{name}(_held);"
				" e != ::situ::rt::err::ok) {",
				"\t\t\t\treturn e;",
				"\t\t\t}",
				"\t\t\tif (const ::situ::rt::err e = _held.validate();"
				" e != ::situ::rt::err::ok) {",
				"\t\t\t\treturn e;",
				"\t\t\t}",
				"\t\t}",
			]

		# A VARINT'S VALUE BOUNDS (26.426). It has no `scalar` -- its width
		# is in the bytes -- so every read below refuses it, and the check
		# reads the value through the accessor this backend already emits.
		# That accessor answers an error, because a varint can be truncated
		# or overlong, and a bound on a value nobody could read is nothing
		# to check rather than something that failed.
		if placement.varint is not None:
			local  = bare_name(local_name(struct, placement))
			held   = f"{local}_value"
			bounds = self._attr_checks(struct, placement, held)
			if not bounds:
				return []
			return [
				f"\t\t/* {placement.path}: the bounds on a varint's value,"
				" read",
				"\t\t * through its own accessor -- there is no fixed width"
				" to load",
				"\t\t * from. */",
				"\t\t{",
				f"\t\t\tstd::{'' if placement.varint_signed else 'u'}int64_t"
				f" {held}{{}};",
				f"\t\t\tconst ::situ::rt::err got = {local}({held});",
				"",
				# A varint the frame does not hold is a MALFORMED message
				# rather than a bound nobody can test. Both walkers answer
				# BOUNDS for such bytes and all four backends answered OK,
				# which `edges.bounded_varint` surfaced on its first
				# differential draw.
				"\t\t\tif (got != ::situ::rt::err::ok) {",
				"\t\t\t\t*which_ = " + f"check_{local};",
				"\t\t\t\treturn got;",
				"\t\t\t}",
				*_deeper(bounds, 1),
				"\t\t}",
			]

		assert scalar is not None
		lines: list[str] = []

		if check is Check.RESERVED:
			# At a dynamic offset there is no constant to load from, and
			# reaching for one crashed the compiler. For a whole-byte scalar
			# the byte loop says the same thing -- zero is zero in either
			# byte order -- so the two cases share one emitter.
			# And a pad, whose bytes may be three or none (26.1139).
			if placement.offset_bits is None \
					or pad_alignment(placement) is not None:
				return [*self._pad_bounds_checks(struct, placement),
				        *self._reserved_checks(struct, placement)]
			policy = _reserved_policy(placement.attrs)
			if policy in RESERVED_STATED:
				want = "0" if policy == "must_be_zero" \
					else f"0x{(1 << scalar.bits) - 1:X}"
				lines.extend([
					f"\t\t/* reserved {placement.type_name} [{policy}] */",
					f"\t\tif ({self._raw_load(scalar, placement, f'situ_base(raw_) + {placement.offset_bytes}')}"
					f" != {want}) {{",
					"\t\t\treturn ::situ::rt::err::constraint;",
					"\t\t}",
				])
			return lines

		name = bare_name(local_name(struct, placement))

		# Placed by `at`, and read where the MESSAGE places it: its accessors
		# take the message, which `check` reaches through the raw view's
		# `owner` (26.306). This called `this->w()` against `w(msg, bytes)`
		# and did not compile (26.967). A member the message does not reach
		# is a bounds failure, as both walkers say.
		if placement.located is not None:
			if not traverse.located_raw(placement):
				return []
			held   = f"{name}_located"
			checks = self._attr_checks(struct, placement, held)
			enum   = self.enums.get(placement.type_name or "")
			# An enum that refuses an unknown value is a check too, read as
			# the integer its bytes hold (26.971).
			if enum is not None \
					and enum.effective_default is ast.EnumDefault.ERROR:
				checks = [
					f"\t\tif (!is_known(static_cast<::{self.namespace}::{type_word(enum.name)}>"
					f"({held}))) {{",
					"\t\t\treturn ::situ::rt::err::constraint;",
					"\t\t}",
					*checks,
				]
			if not checks and not scalar.is_bcd:
				return []
			stored = self._raw_load(scalar, placement, "_placed.data()")
			fetch = ([f"\t\t\tif (raw_.owner == nullptr"
			         f" || this->{name}_value(raw_.owner, {held})"
			         " != ::situ::rt::err::ok) {",
			         "\t\t\t\treturn ::situ::rt::err::bounds;",
			         "\t\t\t}"]
			        if traverse.located_value(placement) else
			        ["\t\t\t::situ::rt::bytes _placed;",
			         "\t\t\tif (raw_.owner == nullptr"
			         f" || this->{name}(raw_.owner, _placed)"
			         " != ::situ::rt::err::ok) {",
			         "\t\t\t\treturn ::situ::rt::err::bounds;",
			         "\t\t\t}",
			         *([f"\t\t\tif (!situ_bcd_valid("
			            f"static_cast<std::uint64_t>({stored}),"
			            f" {scalar.digits})) {{",
			            "\t\t\t\treturn ::situ::rt::err::constraint;",
			            "\t\t\t}",
			            f"\t\t\t{held} = static_cast<{self._ctype(scalar)}>("
			            f"situ_bcd_decode(static_cast<std::uint64_t>({stored}),"
			            f" {scalar.digits}));"] if scalar.is_bcd else
			           [f"\t\t\t{held} = {stored};"])])
			return [
				f"\t\t/* {placement.path}: at `{placement.located_shown}` from the"
				" start of the message */",
				"\t\t{",
				f"\t\t\t{self._ctype(scalar)} {held} = 0;",
				*fetch,
				*([] if checks else [f"\t\t\t(void){held};"]),
				*("\t" + one for one in checks),
				"\t\t}",
			]

		# A versioned member's accessor takes an out-parameter and returns an
		# error, there being no value to return when the field is not there.
		# These checks were written against the ordinary one, so a constraint
		# behind a `[since]` emitted `if (magic() != 4660)` against
		# `err magic(std::uint16_t &out)` and would not compile.
		versioned = placement.since is not None \
		            and placement.version_field is not None

		# ...and only where the accessor it names exists, which this emitter
		# recorded when it wrote it rather than working out again (26.74).
		if versioned and placement.path not in self._emitted:
			return self._fits_check(struct, placement)

		# A text number's accessor is fallible and takes an out-parameter, as
		# a versioned member's is, so the constraints below read the
		# infallible `_value` -- and the parse comes first, here rather than
		# at whoever calls the getter. `magic()` against
		# `err magic(std::uint32_t &)` is what this backend emitted the
		# moment the shared classifier stopped calling a text number an
		# array, which is invariant 125 arriving on schedule.
		if check is Check.TEXT_NUMBER:
			lines.extend(self._text_number_check(struct, placement, name))
			read = f"{name}_value()"
		else:
			# `this->` for the same reason 26.501 qualified the size read:
			# `check()` declares a local `sink` as its null-`which_`
			# fallback, so a member called `sink` had its own getter
			# captured by it -- *"'sink' cannot be used as a function"*.
			# 26.501 covered `framed()`'s locals and not this one (26.695).
			# The versioned branch reads a local and stays bare.
			read = (f"{name}_value" if versioned
			        else f"this->{name}()")

		enum = self.enums.get(placement.type_name or "")
		# Behind a member of the message's choosing, the enum is read at the
		# offset the bounds check above wrote out rather than through its
		# getter, which measures every member before it again: behind a
		# recursion that walks the subtree a second time, and the one-pass
		# check (26.1198) refuses to derive over it. `example/json` closing
		# its separators (26.1202) lost the fast check that way; Rust reads
		# the bytes so already.
		start = (self._offset_expression(struct, placement)
		         if enum is not None and not versioned
		         and check is not Check.TEXT_NUMBER
		         and placement.located is None
		         and placement.offset_bits is None and scalar is not None
		         and not scalar.is_bit_packed else None)
		enum_read = read
		if start is not None:
			assert scalar is not None and enum is not None
			enum_read = (f"static_cast<::{self.namespace}::{type_word(enum.name)}>("
			        f"{self._raw_load(scalar, placement, f'situ_base(raw_) + ({start})')})")
		if enum is not None and enum.effective_default is ast.EnumDefault.ERROR:
			lines.extend([
				f"\t\t/* {placement.path}: `{enum.name}` rejects unknown values"
				f" (section 8.7) */",
				f"\t\tif (!is_known({enum_read})) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			])

		# A BCD field can hold a bit pattern that is not a number: a nibble
		# above nine. The getter cannot report that -- it decodes either way
		# -- so parsing is where it has to be caught. C has asked this since
		# BCD arrived and the other three never did.
		if scalar.is_bcd and placement.located is None:
			# Behind a member the data sizes, at the offset the bounds check
			# above held to the frame (26.1378).
			at  = (placement.offset_bytes if placement.offset_bits is not None
			       else self._offset_expression(struct, placement))
			raw = self._raw_load(scalar, placement,
			                     f"situ_base(raw_) + {at}")
			lines.extend([
				f"\t\t/* {placement.path}: every nibble must be a decimal"
				" digit */",
				f"\t\tif (!situ_bcd_valid(static_cast<std::uint64_t>({raw}),"
				f" {scalar.digits})) {{",
				"\t\t\treturn ::situ::rt::err::constraint;",
				"\t\t}",
			])

		lines.extend(self._attr_checks(struct, placement, read))

		# ...and the bounds question with them, which `_check` leaves to
		# this for a `[since]` member: the accessor asks it at a static
		# offset, and nothing did at a dynamic one where the version
		# carries the member (26.768).
		# Every versioned member: the accessor is the frame check (26.746).
		if versioned:
			return self._behind_a_version(
				placement, name, [*self._fits_check(struct, placement),
				                  *lines])

		return lines

	def _behind_a_version(self, placement: Placement, name: str,
			checks: list[str]) -> list[str]:
		"""Constrain a versioned member only in the messages that carry it.

		`err::version` says the message is older than this field: not
		malformed, and nothing to constrain -- there is no field there. Any
		other refusal is the frame failing to hold a member it claims, which
		is invariant 87's two questions in one refusal.
		"""
		# The accessor's own type, not the backing scalar: an enum member's
		# out-parameter is `::situ::kind &`, and a `std::uint8_t` local does
		# not convert to it.
		held = self._field_ctype(placement)
		return [
			f"\t\t/* {placement.path} arrives in version {placement.since}. A",
			"\t\t * message older than that does not carry it, and a field",
			"\t\t * that is not there is not a field that is wrong. */",
			"\t\t{",
			f"\t\t\t{held} {name}_value{{}};",
			f"\t\t\tconst ::situ::rt::err got = {name}({name}_value);",
			"",
			"\t\t\tif (got != ::situ::rt::err::ok",
			"\t\t\t    && got != ::situ::rt::err::version) {",
			"\t\t\t\treturn got;",
			"\t\t\t}",
			"\t\t\tif (got == ::situ::rt::err::ok) {",
			*[f"\t{line}" for line in checks],
			"\t\t\t}",
			"\t\t}",
		]

	def _pinned_run_check(self, struct: ResolvedStruct, placement: Placement,
			expected: tuple[bytes, ...], run: str | None = None) -> list[str]:
		"""`[must_eq = "WOZ2"]`: the run against the literal, as written.

		An index loop rather than `std::equal`, which would need `<algorithm>`
		and `<iterator>` in every generated header for one comparison. The
		reserved run beside it is a loop for the same reason.
		"""
		shown = " | ".join(f'"{pinned_shown(run)}"' for run in expected)
		width = len(expected[0])
		rows  = ",\n".join(
			"\t\t\t\t{ " + ", ".join(f"0x{byte:02X}" for byte in run) + " }"
			for run in expected)
		# The bytes rather than the accessor: a `preamble` is anonymous and
		# has none, which is what makes it inaccessible (0052). Calling
		# `reserved0()` named nothing and would not have compiled.
		start = "0" if run is not None else \
			self._offset_expression(struct, placement)
		if start is None:
			return [f"\t\t/* {placement.path}: this backend cannot resolve"
			        " where the pinned bytes are. */"]
		return [
			f"\t\t/* {placement.path} [must_eq = {shown}] */",
			"\t\t{",
			f"\t\t\tstatic constexpr std::uint8_t want[][{width}] = {{",
			rows + ",",
			"\t\t\t};",
			f"\t\t\tconst std::uint32_t at = ({start});",
			"\t\t\tbool matched = false;",
			f"\t\t\tfor (std::size_t a = 0; a < {len(expected)}u"
			" && !matched; ++a) {",
			"\t\t\t\tmatched = true;",
			f"\t\t\t\tfor (std::uint32_t i = 0; i < {width}u; ++i) {{",
			f"\t\t\t\t\tif ({run or 'situ_base(raw_)'}[at + i]"
			" != want[a][i]) {",
			"\t\t\t\t\t\tmatched = false;",
			"\t\t\t\t\t\tbreak;",
			"\t\t\t\t\t}",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t\tif (!matched) {",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
			"\t\t}",
		]

	def _pad_bounds_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`pad_random(min, max)`: the pad's length falls within its bounds.

		See the C backend for why this exists rather than leaving the bounds
		to the extent: without it the schema states what the generated code
		does not enforce, which is 17.0's rule and the one 0045 refused a
		`random` content policy for.
		"""
		bounds = placement.pad_bounds
		if bounds is None or placement.array_count is not None:
			return []
		count = self._length_expression(struct, placement)
		if count is None:
			return []

		low, high = bounds
		# `low == 0` admits every length, so the lower test is always false.
		test = f"n > {high}" if low == 0 else f"n < {low} || n > {high}"
		return [
			f"\t\t/* {placement.path} pad_random({low}, {high}) */",
			"\t\t{",
			f"\t\t\tconst std::uint32_t n = {count};",
			f"\t\t\tif ({test}) {{",
			"\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t}",
			"\t\t}",
		]

	def _reserved_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Reserved bytes hold their pattern, however many of them there are.

		A run the *message* sizes -- padding after a variable-length member --
		has no constant to loop to and no static offset to read from, and
		reaching for either crashed the compiler rather than diagnosing
		anything.
		"""
		policy  = _reserved_policy(placement.attrs)
		scalar  = placement.scalar
		if policy not in RESERVED_STATED or scalar is None:
			return []
		if scalar.is_bit_packed or scalar.bits % BITS_PER_BYTE != 0:
			return []

		start = self._offset_expression(struct, placement)
		if start is None:
			return [f"\t\t/* {placement.path}: this backend cannot resolve"
			        " where the reserved bytes are. */"]

		width = scalar.bits // BITS_PER_BYTE
		pad   = pad_alignment(placement)
		if pad is not None and placement.offset_bits is None:
			count: str | None = f"situ_align_up_u32(at, {pad}, raw_.limit) - at"
		elif placement.array_count is not None:
			count = str(placement.array_count * width)
		elif data_sized(placement):
			count = self._length_expression(struct, placement)
			if count is None:
				return [f"\t\t/* {placement.path}: this backend cannot resolve"
				        " how many reserved bytes there are. */"]
		elif pad is not None:
			# A pad at a known offset: all of it, which may be none (26.1139).
			count = str(placement.size_bits // BITS_PER_BYTE)
		else:
			count = str(width)

		want = "0" if policy == "must_be_zero" else "0xFF"
		return [
			f"\t\t/* reserved {placement.type_name}"
			f"[{placement.array_count or placement.size_expr or width}]"
			f" [{policy}] */",
			"\t\t{",
			f"\t\t\tconst std::uint32_t at = {start};",
			f"\t\t\tconst std::uint32_t n  = {count};",
			"\t\t\tfor (std::uint32_t i = 0; i < n; i++) {",
			f"\t\t\t\tif (*(situ_base(raw_) + at + i) != {want}) {{",
			"\t\t\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
		]

	def _array_checks(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType, span: str | None = None) -> list[str]:
		"""The span checks a byte run carries: an encoding, a terminator.

		`span` names where the bytes are, and defaults to the member's own
		accessor. A variant ARM passes the local its gated getter filled,
		because an arm's accessor takes an out-parameter and returns an
		error rather than handing the bytes back (26.422) -- and because a
		second copy of these three checks written for arms would be a
		second thing to be wrong about what `[encoding = utf8]` means.
		"""
		if placement.kind == "reserved":
			# Whatever its element: `reserved u16 [code_count & 1]`, PE's
			# unwind padding, went unchecked here and C, Rust and the
			# walker refuse it nonzero (26.1653). The check counts bytes.
			return [*self._pad_bounds_checks(struct, placement),
			        *self._reserved_checks(struct, placement)]

		# A run of an `error`-defaulting enum, every element against its
		# members: no backend read them (26.1013).
		enum = self.enums.get(placement.type_name or "")
		if span is None and enum is not None and enum.width is None \
				and enum.effective_default is ast.EnumDefault.ERROR:
			name = bare_name(local_name(struct, placement))
			kind = type_word(enum.name)
			if scalar.bits == BITS_PER_BYTE:
				return ["\t\t{",
				        f"\t\t\tconst auto run = {name}();",
				        "\t\t\tfor (std::uint32_t i = 0u; i < run.size(); i++) {",
				        f"\t\t\t\tif (!is_known(static_cast<{kind}>(run.data()[i]))) {{",
				        "\t\t\t\t\treturn ::situ::rt::err::constraint;",
				        "\t\t\t\t}", "\t\t\t}", "\t\t}"]
			# A fixed run's count is a constant of the class, no function.
			held_by = (f"{placement.array_count}u"
			           if placement.array_count is not None
			           else f"{name}_count()")
			return [f"\t\tfor (std::uint32_t i = 0u; i < {held_by}; i++) {{",
			        f"\t\t\tif (!is_known(static_cast<{kind}>({name}(i)))) {{",
			        "\t\t\t\treturn ::situ::rt::err::constraint;",
			        "\t\t\t}", "\t\t}"]

		# Every nibble of a packed-decimal run, C's `_bcd_run_check` (26.1379).
		if span is None and traverse.is_bcd_run(placement):
			if traverse.bit_run(placement):
				name = bare_name(local_name(struct, placement))
				# One digit an element: its value is the nibble (26.1837).
				many = (f"{name}_count" if placement.array_count is not None
				        else f"{name}_count()")
				return [f"\t\tfor (std::uint32_t i = 0u; i < {many}; i++) {{",
				        f"\t\t\tif ({name}(i) > 9) {{",
				        "\t\t\t\treturn ::situ::rt::err::constraint;",
				        "\t\t\t}", "\t\t}"]
			return self._bcd_run_check(struct, placement)

		# utf16's code unit is two bytes, so a `u16` run is validated over a
		# byte view taken here rather than through the u8-only span accessor
		# (0044). A plain `u16` run carries no encoding and emits nothing.
		if scalar.bits != BITS_PER_BYTE:
			return self._utf16_check(struct, placement)

		from situc.wellformed import _encoding_source

		name  = bare_name(local_name(struct, placement))
		where = span if span is not None else f"{name}().data()"
		# The run's length, which is NOT `array_count` where the message
		# declares it -- `array_count` is None for `u8 text[n]`, and `or 0`
		# turned that into a literal zero. `situ_ascii_valid(p, 0)` passes
		# whatever the bytes are and `situ_nul_terminated(p, 0)` fails
		# whatever they are, so one attribute went unenforced and the other
		# refused every message including the well-formed ones. Measured
		# against the literal-length sibling, which was correct throughout:
		# that is what said the checks work and only this path was wrong.
		#
		# The span is the same one `where` points at, so its size is the
		# length by construction rather than by a second derivation --
		# which is the whole reason to take it from there rather than
		# re-render the count expression.
		if placement.array_count is not None:
			count: str = str(placement.array_count)
		elif span is not None:
			count = f"static_cast<std::uint32_t>({span[:-len('.data()')]}.size())" \
				if span.endswith(".data()") else \
				f"static_cast<std::uint32_t>({name}().size())"
		else:
			count = f"static_cast<std::uint32_t>({name}().size())"
		lines: list[str] = []

		for attr in placement.attrs:
			if attr.name == "encoding":
				named = getattr(attr.value, "name", None)
				if named in ("ascii", "utf8"):
					lines.extend([
						f"\t\t/* {placement.path} [encoding = {named}] */",
						f"\t\tif (!situ_{named}_valid({where},"
						f" {count})) {{",
						"\t\t\treturn ::situ::rt::err::constraint;",
						"\t\t}",
					])
				# `[encoding = from(f)]` over the same span. Asked of
				# `_encoding_source` rather than of `named`, which is
				# "from" here: `ast.Call` carries a name of its own, so a
				# `named is None` test reads a declared encoding as no
				# encoding at all.
				elif _encoding_source(attr) is not None:
					lines.extend(self._declared_encoding_check(
						struct, placement, attr,
						where, count))
			# NOT on a message-sized run, which is what C, Rust and
			# Python all do -- this backend was the only one that tried,
			# and it tried with a count of zero, so `situ_nul_terminated(p,
			# 0)` refused every message including the well-formed ones.
			#
			# Aligning with the three rather than fixing the count, because
			# WHICH answer is right here is an open design question and not
			# this backend's to settle: 973 says the declared size is the
			# capacity and `validate` refuses, `wellformed.py`'s placement
			# rule accepts `u8 text[n]`, and `c/emit.py` says a message-
			# sized run has no capacity to be the capacity of. A fourth
			# position invented here would make the disagreement worse.
			# See project.md -- flagged, not resolved.
			if attr.name == "nul_terminated" \
					and placement.array_count is not None:
				lines.extend([
					f"\t\t/* {placement.path} [nul_terminated] */",
					f"\t\tif (!situ_nul_terminated({where}, {count})) {{",
					"\t\t\treturn ::situ::rt::err::constraint;",
					"\t\t}",
				])
		return lines

	def _utf16_check(self, struct: ResolvedStruct, placement: Placement,
			span: tuple[str, str] | None = None) -> list[str]:
		"""`[encoding = utf16le|be]` over a `u16` run's bytes.

		The validator scans bytes, so the byte length is the code unit count
		times two -- for a fixed run a literal, for a message-sized one the
		same length expression every member after a variable one reads (0044).
		Wherever the run starts; only a constant offset was asked until
		26.1540.
		"""
		encoding = next((attr for attr in placement.attrs
		                 if attr.name == "encoding"), None)
		start = self._offset_expression(struct, placement)
		if encoding is None or start is None and span is None:
			return []
		named = getattr(encoding.value, "name", None)
		if named not in ("utf16le", "utf16be"):
			return []
		if placement.offset_bits is not None:
			start = f"{placement.offset_bytes}u"

		if span is not None:
			count = span[1]
		elif placement.array_count is not None:
			count = f"{placement.array_count * 2}"
		elif data_sized(placement):
			length = self._length_expression(struct, placement)
			if length is None:
				return []
			count = length
		else:
			return []
		run = span[0] if span is not None else f"situ_base(raw_) + {start}"
		return [
			f"\t\t/* {placement.path} [encoding = {named}] */",
			f"\t\tif (!situ_{named}_valid({run},"
			f" {count})) {{",
			"\t\t\treturn ::situ::rt::err::constraint;",
			"\t\t}",
		]

	# -- helpers -------------------------------------------------------

	def _axes_comment(self, entry: Resolved) -> list[str]:
		vector = entry.vector
		axes   = " ".join(f"{axis.value}={vector.get(axis).render()}"
		                  for axis in (Axis.SIZE, Axis.ALIGN, Axis.REPR,
		                               Axis.ATOMIC, Axis.MUTATE))
		return [f"\t/* {entry.placement.path} at"
		        f" {vector.get(Axis.OFFSET).render()}",
		        f"\t * {axes} */"]

	def _field_ctype(self, placement: Placement) -> str:
		"""The type an accessor uses, enums fully qualified.

		A field may share a name with its own enum -- IPv4's `protocol` field
		has type `protocol` -- and an unqualified use inside the class would
		change what that name means partway through it, which C++ rejects
		outright. Qualifying costs nothing and the hazard is not the author's
		to avoid (decision 0013).
		"""
		if placement.type_name in self.enums:
			return f"::{self.namespace}::{type_word(placement.type_name)}"
		scalar = placement.scalar
		assert scalar is not None
		return self._ctype(scalar)

	def _ctype(self, scalar: ScalarType) -> str:
		return ctype(scalar)


def ctype(scalar: ScalarType) -> str:
	"""The C++ type a scalar is read as.

	Module-level and public because a second emitter needs it: `cpp/vectors.py`
	declares an out-parameter for a text number's fallible getter, and the
	only way to name its type is this rule. It was a method, and the
	alternatives were to import a private method or to write the two lines
	again -- the second being the fault this run spent four commits removing,
	one question answered in two places from different text.

	The nineteen `self._ctype(...)` call sites are unchanged; the method
	delegates.
	"""
	if scalar.kind is ScalarKind.FLOAT:
		return {16: "std::uint16_t", 32: "float", 64: "double"}[scalar.bits]
	width = _storage_width(scalar.bits)
	return f"std::int{width}_t" if scalar.signed else f"std::uint{width}_t"


def _storage_width(bits: int) -> int:
	for width in WORD_WIDTHS:
		if bits <= width:
			return width
	return 64


def _word_storage(struct: ResolvedStruct) -> str:
	"""What a register's word calls the bits it holds: `raw_`, unless a field has it.

	A field is spelled through `bare_name`, which gives `raw` -- the word's own
	getter -- a trailing underscore, and that landed on the storage: a field
	named `raw` emitted `raw_()` beside `uint32_t raw_` and g++ refused the
	header (26.1448 left it open). Every name a field makes in the word is a
	getter or a `with_` composer, so the storage counts up -- `raw_2`, `raw_3`
	-- until it is free of them. Not another underscore, as `class_name` adds:
	`raw__` holds two, and C++ reserves every such name to the implementation.
	"""
	taken: set[str] = set()
	for entry in own_entries(struct):
		field = bare_name(entry.placement.path.rsplit(".", 1)[-1])
		taken.update({field, f"with_{field}"})
	held_as, count = "raw_", 1
	while held_as in taken:
		count += 1
		# Concatenated, not interpolated: `test_the_affixes_match_the_emitter`
		# reads `raw_{...}` as a prefix on a member's name, and a count is not.
		held_as = "raw_" + str(count)
	return held_as


#: One definition, in `traverse`, because this file held one of four
#: byte-identical copies (26.579).
_self_as = traverse.self_as


def _order_suffix(endian: ast.Endian | None) -> str:
	if endian is ast.Endian.NATIVE:
		return "ne"
	return "le" if endian is ast.Endian.LITTLE else "be"


def _bit_assembly(endian: ast.Endian | None) -> str:
	"""The same choice for widths that are not a word: u24, u48."""
	if endian is ast.Endian.NATIVE:
		return "ne"
	return "lsb" if endian is ast.Endian.LITTLE else "msb"


#: Which reserved policy `validate` must check (26.658). One function in
#: `traverse` because this had four copies, each spelling the policy names
#: as literals where the frozensets hold them -- identical when they were
#: replaced, and waiting on a new stated policy to diverge silently.
_reserved_policy = traverse.reserved_constraint

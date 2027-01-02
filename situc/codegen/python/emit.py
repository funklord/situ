"""The Python backend (section 26.17).

Python reaches people who would otherwise not describe their format at all,
and it enforces the least of the lattice of any target situ has. Both are
reasons to build it; section 20.1 asks only that the second be said rather than
left for a reader to discover.

The surface is properties, not `get_x()` methods, because a Python caller who
has to write `packet.version()` will write the parser by hand instead -- and a
backend nobody uses enforces nothing at all. The cost that syntax hides is
recorded where situ records every cost: the capability map, and a docstring on
each field that quotes it.

`validate()` raises rather than returning a code, for the same reason. Idiom is
not a capability, and a return code a Python caller silently drops is worse
than an exception they have to catch.
"""

from __future__ import annotations

import builtins
import functools
import keyword

import ast as pyast
import re
import textwrap
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from situc.timespec import timed_members
from situc import ast, element as elements, exact, interior
from situc.kernels import zero_means_none
from situc.capability import Axis
from situc.codegen import (
	uses_local, arm_offset, measuring, record_open, record_simple,
	arm_label, register_action, reserved_policy as reserved_stated,
	reserved_want, sized_shown, WALKS_HERE, walks_called, with_walks)
from situc.codegen.varint import (varint_limits, varint_measure,
                                  varint_put_tail, varint_stem)
from situc import tlv_read, tlv_write
from situc.tlv_read import TypedRead
from situc.codegen.c.names import c_name
from situc.diagnostics import Diagnostic, error
from situc.expr import SIGNED_LIMIT as SIGN64, evaluate
from situc.layout import (
	BITS_PER_BYTE, Arm, IndexTable, Placement, TagPart, TlvGrammar, ValueRule,
)
from situc.names import (
	constants_written,
	UnknownName, asked_as_truths, counts_a_truth, element_value, expand_calls, filled, is_truth, over_fields, parsed,
	python_spelling, with_elements, with_index, with_sums, sheltered,
	render_delimiter, translate_operators,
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
	invalidating_members,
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
	region_extent,
	offset_walk,
	parts_after,
	read_behind_recursion,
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
from situc.versions import HELD, worded
from situc.unparse import expr_to_source as unparse_expr
from situc import __version__

if TYPE_CHECKING:
	from situc.codegen.python.one_pass import _Fast

	#: `_flat_derive`'s: the order and each struct derived.
	_FlatSet = tuple[list[str], dict[str, _Fast]]



def _is(held: str, value: int | None) -> str:
	"""That the discriminant is this case, as its arm is asked (26.2029)."""
	return traverse.selects(held, value)


def _is_not(held: str, value: int | None) -> str:
	return traverse.selects(held, value, deny="not ")


def _typed_check(typed: TypedTag, keyed: str, name: str,
		selector: str | None) -> list[str]:
	"""A known value held to its `type` (26.1167): a whole number of
	elements, each holding its struct's own checks -- or one struct over
	the whole of it (26.1956)."""
	width = typed.element_bytes
	if typed.fills:
		assert typed.struct is not None
		wired = (f" and item.{part_name(selector)} == {typed.wire}"
		         if selector and typed.wire is not None else "")
		asked = ("validate()" if typed.bound is None
		         else "validate_within(situ_deep + 1)")
		refused = "ConstraintError" if typed.malformed else "DepthError"
		return [f"\t\t\t\tif {keyed} == {typed.tag}{wired}:",
		        *([f"\t\t\t\t\tif situ_deep >= {typed.bound}:",
		           f'\t\t\t\t\t\traise {refused}("{typed.struct} nests deeper'
		           f' than {typed.bound}")'] if typed.bound is not None else []),
		        f"\t\t\t\t\t{py_name(typed.struct)}.at(self._msg, "
		        f"self._at + item.value_at, item.value_len).{asked}"]
	if typed.most is not None:
		return [f"\t\t\t\tif {keyed} == {typed.tag} and item.value_len > {typed.most}:",
		        f'\t\t\t\t\traise ConstraintError(f"{name}: tag {typed.tag}'
		        f"'s value is {{item.value_len}} bytes, a number of at most"
		        f' {typed.most}")']
	lines = [f"\t\t\t\tif {keyed} == {typed.tag}:",
	         f"\t\t\t\t\tif item.value_len % {width}:",
	         f'\t\t\t\t\t\traise ConstraintError(f"{name}: tag {typed.tag}'
	         f"'s value is {{item.value_len}} bytes, not a whole number of"
	         f' {width}")']
	if typed.struct is not None:
		lines += [f"\t\t\t\t\tfor situ_k in range(0, item.value_len, {width}):",
		          f"\t\t\t\t\t\t{py_name(typed.struct)}.at(self._msg, "
		          "self._at + item.value_at + situ_k).validate()"]
	return lines


def _run_total(run: Placement, name: str) -> str:
	"""How many elements a rule walks: a constant has no `_count`, and
	every rule over a run of a stated number did not compile (26.1576)."""
	if run.array_count is not None:
		return str(run.array_count)
	return f"self.{name}_count"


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


def _byte_order(endian: ast.Endian | None) -> str:
	"""The `int.from_bytes` order argument, as source.

	A third answer, and this had two: a field asked `is not LITTLE` and read
	`native` big-endian, while an indexed table's entry asked `is BIG` and
	read the same schema's `native` little-endian. `NATIVE_BIG` is a runtime
	constant so the choice is the target machine's.
	"""
	if endian is ast.Endian.NATIVE:
		return '("big" if NATIVE_BIG else "little")'
	return '"big"' if endian is ast.Endian.BIG else '"little"'


def _is_float(scalar: ScalarType) -> bool:
	"""An `f32` or `f64`, whose accessors carry its IEEE value (26.1350)."""
	return scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64)


def _order(endian: ast.Endian | None) -> str:
	"""What the `big=` argument of a read or a write is, as source.

	`native` resolves in the generated module rather than here: situc runs on
	the machine building the code and not on the machine running it, so a
	byte order decided at generation time is right only by coincidence
	(invariant 8). It used to be neither -- `endian is not LITTLE` put native
	in the big-endian branch, so every field of a host-order schema came back
	byte-swapped on a little-endian machine, with nothing said.
	"""
	if endian is ast.Endian.NATIVE:
		return "NATIVE_BIG"
	return str(endian is not ast.Endian.LITTLE)


#: One definition, in `traverse`, because this file held one of four
#: byte-identical copies (26.579).
_self_as = traverse.self_as


def _pythonic(source: str) -> str:
	"""A schema expression as Python.

	The schema's operators are C's, which is a choice the language made once
	and every other backend is happy with. Python spells three of them in
	words, and emitting `||` produced a module that did not parse -- the same
	shape as `/` meaning float division here and integer division everywhere
	else (8.6.2).

	`!=` is left alone, and getting that ordering right is the whole of the
	difficulty -- which is why it lives in `names` now, where the Lua
	dissector asks the same question and would otherwise get it wrong
	separately.
	"""
	return translate_operators(source, conj=" and ", disj=" or ",
	                           ne="!=", neg="not ", div="//")


def _no_less_than_0(size: str) -> str:
	"""A length, and none where it comes to less. By the runtime's function
	where it holds its numbers: `max` is overloaded, and mypy read all of a
	long size once more for each (26.2113)."""
	return f"nonneg({size})" if "_situ_upto(" in size else f"max(0, {size})"


@dataclass
class Generated:
	"""One module per schema."""

	module: str
	basename: str
	warnings: list[Diagnostic] = field(default_factory=list)

	def files(self) -> dict[str, str]:
		return {f"{self.basename}.py": self.module}


def _doc(text: str) -> str:
	"""Schema-derived text, safe inside a triple-quoted docstring.

	A delimiter is bytes the schema chose, and one of the bytes it may
	choose is a double quote -- `render_delimiter` shows it between
	backticks, which lands in the middle of a docstring and ends it three
	characters early. The module then did not parse, and the schema that
	produced it was the first in this repository to frame anything with a
	quote. JSON is that schema.

	Written while writing this: the first version of THIS docstring quoted
	the offending characters to explain them and stopped `emit.py` itself
	from parsing, which is the same fault one layer up and took under a
	minute to make.

	The other three backends put the same text in a comment and need
	nothing, which is why this lives here and not in the shared
	`render_delimiter`: escaping there would put a backslash in three
	languages that have no use for one.
	"""
	return text.replace("\\", "\\\\").replace('"', '\\"')


#: A line that opens a refusal. Python's `validate` raises rather than
#: returning a code, so the identity goes on the exception -- which means
#: editing the raise rather than writing a line above it, and a raise here
#: may span several lines.
_REFUSES = re.compile(r"\s*raise \w+Error\(")

#: A line that refuses by PROPAGATING: a nested member's own `validate`,
#: whose exception carries the nested struct's id rather than this struct's.
#: The same case the other three backends spell `return err;`, `return e;`
#: and `self.flags()?.validate()?;`, and the same case each of them missed.
#: Two spellings: a nested member's `validate`, and a bare read of a text
#: number, whose accessor parses the digits and raises where they are not
#: digits. The second is `_ = self.ino` -- a statement whose whole purpose
#: is the exception it may raise, which reads as doing nothing at all.
#: And a third, an element of a run, held under a local named for the run
#: (26.789).
_PROPAGATES = re.compile(
	# `validate_below` too: a level of a cycle checked without the probe its
	# top already ran (26.1175) refuses exactly as `validate` does.
	r"\s*(?:self\.[\w.]+(?:\(\))?\.validate(?:_below)?\(\)|_ = self\.\w+"
	r"|self\.\w+_whole_within\(situ_deep\)"
	r"|_\w+_element\.validate(?:_below)?\(\)"
	# The arm a variant selects, held under a local named for the arm:
	# a run of elements whose only refusal was inside one was never walked,
	# while C and both walkers refused it (26.1602).
	r"|_arm_\w+\.validate(?:_below)?\(\)"
	# A struct placed by `at`: its bytes from the message, then the struct
	# taken over them and validated (26.967) -- both name the member.
	r"|_bytes = self\.\w+|\w+\.at\(self\._msg, .*\)\.validate\(\))\s*$")


def _name_the_member(lines: list[str], const: str) -> list[str]:
	"""Every `raise` in `lines`, told which member it refused over (0051).

	The other three backends write `*which` on the line above the refusal;
	Python's refusal IS the raise, so the id becomes a keyword argument to
	it. That is text surgery on generated code, so it carries a proof rather
	than a convention: each statement is accumulated until it PARSES, the
	argument is inserted, and the result must parse again as a `raise` whose
	call now has that keyword. Measured over this repository, 52 of 342
	raises span more than one line, so a version that edited the opening
	line alone would have been wrong 15% of the time and only where the
	message was long enough to wrap.
	"""
	out: list[str] = []
	at  = 0
	while at < len(lines):
		one = lines[at]
		if _PROPAGATES.match(one):
			# The nested struct's `validate` raises with ITS id, which means
			# nothing in this struct's space. Relabelled rather than
			# re-raised as something new, so the class and the message a
			# caller sees are the nested struct's -- the parent names the
			# member, which is what the other three do when they set
			# `*which` before propagating.
			indent = one[:len(one) - len(one.lstrip("\t"))]
			out.extend([
				f"{indent}try:",
				f"\t{one}",
				f"{indent}except SituError as why:",
				f"{indent}\twhy.which = {const}",
				f"{indent}\traise",
			])
			at += 1
			continue

		if not _REFUSES.match(one):
			out.append(one)
			at += 1
			continue

		# Accumulate until the statement is complete, which the parser
		# decides rather than a paren count: a message may carry a bracket
		# of its own, and counting them inside a string literal is how a
		# scanner gets this wrong.
		held = [one]
		while True:
			body = textwrap.dedent("\n".join(held))
			try:
				pyast.parse(body)
				break
			except SyntaxError:
				at += 1
				if at >= len(lines):
					raise AssertionError(
						"a raise that never completes: " + held[0].strip())
				held.append(lines[at])

		closed = held[-1].rstrip()
		assert closed.endswith(")"), closed
		held[-1] = f"{closed[:-1]}, which={const})"

		# The proof. A `)` inside a string literal would have been the wrong
		# one to insert before, and nothing about the text says which it is.
		parsed = pyast.parse(textwrap.dedent("\n".join(held))).body[0]
		assert isinstance(parsed, pyast.Raise)
		assert isinstance(parsed.exc, pyast.Call)
		assert any(word.arg == "which" for word in parsed.exc.keywords), closed

		out.extend(held)
		at += 1
	return out


#: The first import of every module, which binds a name of its own.
FUTURE = "from __future__ import annotations"

#: What the runtime's `View` keeps for itself, that every generated class
#: reads its bytes through. No class of the module binds these, so
#: `mangle` cannot see a member take one: `u8 _at` was read for where the view
#: starts, by the accessor of every member after it (26.1846).
VIEW_NAMES = frozenset({
	"_at", "_bits", "_check", "_gen", "_len", "_msg", "_read", "_set_bits",
	"_span", "_table", "_write",
})


def future_apart(files: dict[str, str]) -> dict[str, str]:
	"""Every file of one build, where a class of it is named `annotations`.

	It is the name each file's first import binds, and bound twice to a type
	checker; what the import does, it does under any name (26.2004). The
	files beside the accessors take the class with `import *`, and so do not
	name what they are given.
	"""
	if not any(re.search(r"(?m)^class annotations\b", text)
	           for text in files.values()):
		return files
	return {name: text.replace(f"{FUTURE}\n",
	                           f"{FUTURE} as _situ_future\n", 1)
	        for name, text in files.items()}


def _bytes_overrides(text: str) -> str:
	"""A member named `bytes` hides the view's own, as it is meant to, and a
	checker is told so where its type is another (26.2004). It looks at the
	method, or at the decorator of one that has a setter."""
	told  = "  # type: ignore[override]"
	lines = text.split("\n")
	for at, line in enumerate(lines):
		if not line.startswith("\tdef bytes(self") or line.endswith(" -> memoryview:") \
				or lines[at - 1] == "\t@bytes.setter":
			continue
		end = next((one for one in range(at, len(lines))
		            if lines[one].startswith("class ")), len(lines))
		lines[at - 1 if "\t@bytes.setter" in lines[at:end] else at] += told
	return "\n".join(lines)


def part_name(name: str) -> str:
	"""A part of a tag as an attribute of its item, `class_` for ASN.1's
	`class`, as C and C++ spell it (26.1962)."""
	return f"{name}_" if keyword.iskeyword(name) or name == "self" else name


def part_argument(name: str) -> str:
	"""The same as an argument of the region's writer, which has a `value`
	of its own and calls the rest: a part `len` failed when it was run, and
	not before (26.1962)."""
	return f"{name}_" if name in (
		"value", "head", "len", "bytes", "bytearray", "all", "int",
		"nonneg", "leaf", "advance") else part_name(name)


def py_name(path: str) -> str:
	"""`c_name`, mangled where Python could not parse the result.

	The same job `bare_name` does for C and C++ and a different word list:
	`int` is a builtin here rather than a keyword and needs no help, while
	`class`, `def` and `lambda` cannot be a method, a class or an attribute.
	`keyword.iskeyword` is asked rather than a list restated, because the
	interpreter that will read this file is the authority on what it can
	parse.

	Applied to every identifier this backend emits rather than to member
	names alone: a *struct* named `class` is `class class:`, which fails in
	the same place for the same reason.

	Soft keywords are deliberately left alone. `match` and `type` parse fine
	as ordinary names -- that is what makes them soft -- and mangling them
	would rename a member for nothing.
	"""
	name = c_name(path)
	if keyword.iskeyword(name):
		return f"{name}_"
	if name in VIEW_NAMES:
		return f"{name}_"
	from situc.codegen import mangle
	return f"{name}_" if mangle.mangled(name, "python") else name


def py_composed(path: str) -> str:
	"""`py_name` for a name this backend composed rather than a member's: a
	test's `s_x` built from struct `s` and member `x`, which is not a member
	and keeps its spelling when one of that name moves (`mangle`)."""
	name = c_name(path)
	return f"{name}_" if keyword.iskeyword(name) else name


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ", materialize: bool = False,
		messages: bool = False, one_pass: bool = True) -> Generated:
	# A `parameter` is an argument the caller supplies (0050), and no
	# backend can pass one yet: the view carries bytes and nothing else.
	# Refused rather than emitted, because what an accessor would do is
	# worse than nothing -- `_over_fields` reads a member "where it sits",
	# and a parameter sits at the offset of the member AFTER it, so a size
	# expression reading one compiles cleanly and measures the wrong byte.
	#
	# Whole-schema rather than per-member: a note beside the parameter
	# leaves every expression that reads it still emitting that read.

	# An accessor asks a repeated measure once (26.1211), after the one-pass
	# checks, which read the methods as written.
	#
	# A member named like something the class binds for itself -- `at`,
	# `validate`, a run's `x_count` -- takes a trailing `_`, as in C++ and
	# Rust: found by reading the module back (`mangle`, 0062 amended). What
	# no rename mends is still refused, by the same reading.
	from situc.codegen import mangle
	from situc.codegen.python.deep import follow_no_further
	from situc.codegen.python.offset_once import rewrite

	schema, resolved = interior.expand(schema, resolved)

	def emit() -> str:
		return follow_no_further(rewrite(
			Emitter(schema, resolved, basename, materialize, messages,
			        one_pass).module()), resolved)

	module = mangle.generated(schema, resolved, "python", emit,
	                          lambda text: text)
	if mangle.python_twice(module):
		Emitter(schema, resolved, basename, materialize, messages,
		        one_pass)._refuse_collisions(module)
	return Generated(module=worded(module), basename=basename)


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
		#: Whether any run got a `_next`, so the runtime's `Cursor` is
		#: imported only where something names it (0060).
		self._next_emitted = False
		#: The same for `Iterable`, which a run's `_put_` takes.
		self._run_put = False
		self.schema   = schema
		self.resolved = resolved
		self.basename = basename
		#: Accessor paths this emitter actually wrote, recorded as it writes
		#: them. `validate` consults it rather than re-deriving whether an
		#: accessor exists: three backends each grew their own answer to that
		#: and each was wrong once (26.74, invariant 111). Whether *this*
		#: backend declined is not a layout fact, so it is asked of the
		#: emitter, which knows, rather than of the layout, which cannot.
		self._emitted: set[str] = set()
		#: Per struct, the members whose write moves a later one (12.3).
		#: Asked once of the decision layer rather than re-derived here,
		#: because it is one rule for four backends and two walkers.
		self._invalidating = invalidating_members(resolved.structs)
		self.enums    = {decl.name: decl for decl in schema.enums()}
		self.tokens   = {decl.name: decl for decl in schema.token_sets()}
		self.codecs   = {decl.name: decl for decl in schema.codecs()}
		self.markers  = {decl.name: decl for decl in schema.markers()}
		self.structs  = set(resolved.structs)
		#: Emit the second accessor family (decision 0022): the consumer's
		#: choice rather than the schema's, and off unless asked for.
		self.materialize = materialize
		#: Emit the default rendering of each message beside its id (0051).
		#: C's copy carries the reasoning; here it costs a dict rather than
		#: flash, and the flag exists so the four backends agree about what
		#: a default build contains.
		self.messages = messages

	def module(self) -> str:
		# THE BODY FIRST, and the header from what it emitted. The import
		# list asks `_names_a_member`, whose answer depends on which
		# accessors exist -- a versioned member's check is emitted only
		# where its getter was (26.74) -- so asked before the classes were
		# generated it said no, `NO_CHECK` went unimported, and a struct
		# with a constraint behind a `[since]` raised NameError at import:
		# `NO_CHECK = NO_CHECK`. Found by the composed sweep (26.748).
		body = self._one_pass(self._body())
		lines = [
			f'"""Generated by situc {__version__} from {self.basename}.situ -- do not edit.',
			"",
			"The operations below are the ones this schema's capability vectors",
			"support. Two axes do not survive the trip into Python and say so",
			"here rather than in each docstring: `atomic` means nothing, because",
			"Python has no single-instruction access, and `repr` costs what the",
			"map says it costs even though a property makes it look free.",
			'"""',
			"",
			"from __future__ import annotations",
			"",
			"import enum",
			*(["import sys"] if self._has_marker() else []),
			"",
			# Only where a walk hands one back: an unused import is a
			# warning in every linter a caller might run over this.
			*(["from collections.abc import Iterator", ""]
			  if self._tlv_items() else []),
			# A run of values written in one item (26.1959).
			*(["from collections.abc import Iterable", ""]
			  if self._run_put else []),
			# A stated region's decode takes the caller's decoder (26.1498).
			*(["from collections.abc import Callable", ""]
			  if self._takes_a_decoder() else []),
			"from situ_runtime import (",
			"\tBoundsError, ChecksumError, ConstraintError, Gate, Message,",
			# Only where a recursive type can raise it, so a module that
			# cannot is not importing a name it never uses -- which the
			# linter would call out and a reader would puzzle over.
			*(["\tDepthError,"] if any(
				is_recursive(self.resolved.structs, name)
				or traverse.known_bound(self.schema, self.resolved.structs,
				                        name) is not None
				for name in self.resolved.structs) else []),
			# Only where a struct publishes ids, so a module with none is
			# not importing a name it never uses.
			*(["\tNO_CHECK,"] if self._names_a_member() else []),
			# `SituError` is the base a relabelled propagation catches, and
			# reaches a module only where a nested member can refuse.
			*(["\tSituError,"] if self._names_a_member() else []),
			"\tTruncatedError,",
			"\tVersionError, View,",
			*(["\tCursor as _situ_cursor,"] if self._next_emitted else []),
			"\tacquire,",
			"\tadvance, sum_run,",
			*(["\telement_at as _situ_element,"]
			  if traverse.reads_an_element(self.resolved) else []),
			*(["\tlookup as _situ_lookup,"]
			  if traverse.reads_a_table(self.schema) else []),
			*(["\tupto as _situ_upto,"]
			  if any("_situ_upto(" in line for line in body) else []),
			"\tas_enum,",
			"\tascii_valid, bcd_decode, bcd_encode, bcd_valid, known_enum,",
			*(["\tfloat_from_bits, float_to_bits,"] if self._has_float() else []),
			"\tleaf, nonneg,",
			*(["\tNATIVE_BIG,"] if self._has_native_order() else []),
			# `pad_to` beside `align_up`, on the same condition:
			# `required` needs the UNCLAMPED padding and the accessors
			# need the clamped one, which is 26.730 and 26.731.
			*(["\talign_up, pad_to,"] if self._has_pad() else []),
			*(["\tutf16le_valid,"] if self._uses_utf16()[0] else []),
			*(["\tutf16be_valid,"] if self._uses_utf16()[1] else []),
			"\tcompose, nul_len, open_gate, utf8_valid,",
			*self._tlv_imports(),
			*self._delimited_imports(),
			")",
			"",
			# Annotated, because `__all__ = []` has no element type and a
			# caller running mypy over this gets `var-annotated` for it --
			# which `std/codecs.situ`, all signatures and no structs, is.
			"__all__: list[str] = [",
		]
		exported = [py_name(decl.name) for decl in self.schema.enums()]
		exported += [py_name(name) for name in sorted(self.structs)]
		exported += [py_name(decl.name) for decl in self.schema.registries()]
		lines.extend(f'\t"{name}",' for name in exported)
		lines.extend(["]", ""])
		lines.extend(body)

		return self._unshadow_classes(
			self._unshadow_runtime(self._unshadow("\n".join(lines) + "\n")))

	def _unshadow_runtime(self, text: str) -> str:
		"""Point what means the runtime past a struct of its name.

		`struct leaf` rebound the imported `leaf`, so a size read called the
		class and raised a TypeError from inside a reader, at run time, for
		one schema in one backend. A schema's names are the protocol's, and
		`leaf`, `Message` and `View` are ordinary ones, so the import takes an
		alias and the struct keeps its name: this is `_unshadow_calls` for the
		other thing a module binds (26.908).

		Three uses mean the struct and stay: a construction, for the reason
		`_unshadow_calls` gives; an attribute, since the runtime's names are
		called and subclassed here and only a struct is asked for `required`
		or `at`; and an annotation, except the one on a `msg` parameter, which
		is always the runtime's buffer. Every other use is a word only this
		emitter wrote. The import list is read rather than copied, so it
		cannot fall behind what this emitter imports.

		An enum of such a name stays where `as_enum` or `known_enum` is
		handed it, and is called nowhere (26.1846).
		"""
		start = text.index("from situ_runtime import (")
		end   = text.index(")", start)
		held  = {word for word in re.findall(r"\w+", text[start:end])}
		enums = {py_name(decl.name) for decl in self.schema.enums()}
		names = ({py_name(struct) for struct in self.resolved.structs}
		         | enums) & held
		if not names:
			return text

		tree   = pyast.parse(text)
		struct = {id(node.func) for node in pyast.walk(tree)
		          if isinstance(node, pyast.Call)
		          and self._constructs_a_view(node)}
		struct |= {id(node.value) for node in pyast.walk(tree)
		           if isinstance(node, pyast.Attribute)}
		struct |= {id(node.args[0]) for node in pyast.walk(tree)
		           if isinstance(node, pyast.Call) and node.args
		           and isinstance(node.args[0], pyast.Name)
		           and node.args[0].id in enums
		           and pyast.unparse(node.func) in ("as_enum", "known_enum")}
		for node in pyast.walk(tree):
			annotation = None
			if isinstance(node, pyast.arg) and node.arg != "msg":
				annotation = node.annotation
			elif isinstance(node, pyast.AnnAssign):
				annotation = node.annotation
			elif isinstance(node, pyast.FunctionDef):
				annotation = node.returns
			if annotation is not None:
				struct |= {id(part) for part in pyast.walk(annotation)}

		sites = [node for node in pyast.walk(tree)
		         if isinstance(node, pyast.Name) and node.id in names
		         and id(node) not in struct]
		lines = text.split("\n")
		for site in sorted(sites, reverse=True,
		                   key=lambda one: (one.lineno, one.col_offset)):
			line = lines[site.lineno - 1]
			lines[site.lineno - 1] = (line[:site.col_offset] + f"_situ_{site.id}"
			                          + line[site.col_offset + len(site.id):])
		text  = "\n".join(lines)
		start = text.index("from situ_runtime import (")
		end   = text.index(")", start)
		block = re.sub(r"\b(" + "|".join(sorted(names)) + r")\b",
		               r"\1 as _situ_\1", text[start:end])
		return text[:start] + block + text[end:]

	def _body(self) -> list[str]:
		"""Everything after the imports, in the order it is emitted."""
		lines = list(self._derived_codecs())

		for decl in self.schema.enums():
			lines.extend(self._enum(decl))

		for token_set in self.schema.token_sets():
			lines.extend(self._tokens(token_set))


		# The item records first, at module scope. A nested class would work in
		# Python and would put a type a caller names inside the class it is
		# reached through, which reads as private.
		for struct, placement in self._tlv_items():
			assert placement.tlv_grammar is not None
			lines.extend(self._tlv_item_class(struct, placement,
			                                  placement.tlv_grammar))

		for name in self._order():
			lines.extend(self._counts_apart(self.resolved.structs[name]))

		# Registries last: each reads the struct classes above (0070).
		from situc.codegen.python.registry import (policy_constants,
		                                           registry_class)
		lines.extend(policy_constants(self.schema))
		for registry in self.schema.registries():
			lines.extend(registry_class(self.schema, registry,
			                            self.resolved.structs, py_name))
		return lines

	def _tlv_items(self) -> list[tuple[ResolvedStruct, Placement]]:
		"""Every walkable tlv region, with the struct that holds it."""
		return [(struct, entry.placement)
		        for struct in self.resolved.structs.values()
		        for entry in struct.entries
		        if entry.placement.kind == "tlv"
		        and entry.placement.tlv_grammar is not None
		        and entry.placement.tlv_grammar.walkable]

	def _delimited_imports(self) -> list[str]:
		"""The section 8.6 helpers, imported only where something uses one.

		A generated module that imports what it does not use is noise a reader
		learns to skim, and `digits_minimal` in particular would have said the
		schema asked for a canonicity check when it had not (invariant 23).
		"""
		placements = [entry.placement
		              for struct in self.resolved.structs.values()
		              for entry in struct.entries]

		needed = []
		if any(len(p.delimiters) == 1 for p in placements):
			needed.append("scan")
		if any(len(p.delimiters) > 1 for p in placements):
			needed.append("scan_any")
		if any(len(p.delimiters) > 1 and (p.delimiter_quote is not None
		                                  or p.delimiter_escape is not None)
		       for p in placements):
			needed.append("scan_any_relaxed")
		if any(p.radix is not None and not (p.scalar and p.scalar.signed)
		       and not p.scaled and not p.is_bytes for p in placements):
			needed.append("parse_uint")
		if any(p.radix is not None and p.scalar and p.scalar.signed
		       and not p.scaled and not p.is_bytes for p in placements):
			needed.append("parse_int")
		for parser in ("parse_bytes", "parse_signed_bytes"):
			if any(p.is_bytes and _uint_parser(p) == parser
			       for p in placements):
				needed.append(parser)
		if any(p.scaled for p in placements):
			needed.append("parse_scaled")
		for stem in ("digits_minimal", "digits_spelled", "bytes_minimal",
		             "signed_bytes_minimal"):
			if any((spelling_check(p) or ("", None))[0] == stem
			       for p in placements):
				needed.append(stem)
		if any(p.radix_padded for p in placements):
			needed.append("parse_uint_padded")
		if any(p.radix is not None and p.radix_signs & 1
		       and not (p.scalar and p.scalar.signed) for p in placements):
			needed.append("parse_uint_plus")
		if any(p.radix is not None and p.radix_signs
		       and p.scalar and p.scalar.signed for p in placements):
			needed.append("parse_int_signs")
		if any(p.trimmed for p in placements):
			needed.append("trim")
		if any(p.case_insensitive for p in placements):
			needed.append("ascii_ci_eq")
		if any(p.skip for p in placements):
			needed.append("skip_run")

		return [f"\t{', '.join(sorted(needed))},"] if needed else []

	def _order(self) -> list[str]:
		"""Contained structs first: a class body names them at definition time."""
		return containment_order(self.resolved.structs, sorted(self.structs),
		                         self.resolved.insides)

	# -- enums ---------------------------------------------------------

	def _byte_enum(self, decl: ast.EnumDecl) -> list[str]:
		"""A byte-run enum: named spans rather than an `IntEnum` (0052).

		There is no integer to enumerate -- `"BM"` as a number depends on
		byte order and a signature has none -- so the arms are bytes and
		membership is a set.
		"""
		arms = self.resolved.layout.env.byte_enums[decl.name]
		lines = [
			"",
			f"class {py_name(decl.name)}:",
			f'\t"""enum {decl.name} : {decl.backing.name}[{decl.width}]'
			f' -- unknown values are {decl.effective_default.value}."""',
			"",
		]
		for name, run in arms.items():
			lines.append(f"\t{name.upper()} = {run!r}")
		lines.extend([
			"",
			f"\tKNOWN = frozenset({{"
			+ ", ".join(f"{run!r}" for run in arms.values()) + "})",
			"",
			"\t@staticmethod",
			"\tdef is_known(data: bytes) -> bool:",
			f"\t\treturn bytes(data) in {py_name(decl.name)}.KNOWN",
		])
		return lines


	def _tokens(self, decl: ast.TokensDecl) -> list[str]:
		"""A token set: named spellings of differing length, and a lookup.

		A dict keyed by the bytes rather than `_byte_enum`'s frozenset,
		because `which` has to report the ARM and not merely membership: a
		caller that has to compare the span itself to find out is the caller
		this replaces (0055).
		"""
		arms = self.resolved.layout.env.token_sets[decl.name]
		how  = "ignoring case" if decl.case_insensitive else "byte for byte"
		lines = [
			"",
			f"class {py_name(decl.name)}:",
			f'\t"""tokens {decl.name} -- compared {how}; unknown spellings'
			f' are {decl.effective_default.value}."""',
			"",
			"\tUNKNOWN = 0xFFFFFFFF",
		]
		for index, arm in enumerate(arms):
			lines.append(f"\t{arm.upper()} = {index}")
		lines.append("")

		# Folded at generation time where the set says so, so the lookup is
		# one dict hit rather than a scan -- and folded with `.lower()` on
		# ASCII bytes, which `bytes.lower()` does without consulting a
		# locale. A wire vocabulary must not move with the reader's
		# environment.
		rows = ", ".join(
			f"{(run.lower() if decl.case_insensitive else run)!r}: {index}"
			for index, run in enumerate(arms.values()))
		lines.extend([
			f"\tARMS = {{{rows}}}",
			"",
			"\t@staticmethod",
			"\tdef which(data: bytes | bytearray | memoryview) -> int:",
			f'\t\t"""Which member of `{decl.name}` these bytes spell, or'
			' UNKNOWN.',
			"",
			"\t\tA dict hit compares the whole key, so a prefix is not a",
			"\t\tmatch -- which is what a `startswith` would quietly make",
			"\t\tit.",
			'\t\t"""',
		])
		folded = "bytes(data).lower()" if decl.case_insensitive else "bytes(data)"
		lines.append(f"\t\treturn {py_name(decl.name)}.ARMS.get("
		             f"{folded}, {py_name(decl.name)}.UNKNOWN)")
		return lines

	def _enum(self, decl: ast.EnumDecl) -> list[str]:
		if decl.width is not None:
			return self._byte_enum(decl)
		values = self.resolved.layout.env.enums[decl.name]
		lines  = [
			"",
			f"class {py_name(decl.name)}(enum.IntEnum):",
			f'\t"""enum {decl.name} : {decl.backing.name} --'
			f' unknown values are {decl.effective_default.value}."""',
			"",
		]
		lines.extend(f"\t{py_name(member.name)} = {values[member.name]}"
		             for member in decl.members)
		lines.append("")

		# An alias, where some struct has a member of the same name. Inside a
		# class body the member's property shadows the enum, so every
		# annotation written *after* it resolves to the property object --
		# `def set_protocol(self, value: protocol | int)` in an IPv4 header,
		# where `protocol` is both the enum and the field. Decision 0025 makes
		# the same move in C++ for the same reason: rename the reference, not
		# the name the schema chose.
		if py_name(decl.name) in self._shadowed_enums():
			lines.extend([
				f"#: `{decl.name}` again, for annotations inside a class that",
				"#: has a member of that name and so shadows it.",
				f"_situ_{py_name(decl.name)} = {py_name(decl.name)}",
				"",
			])
		return lines

	#: Builtins the generated annotations name. A member may be called any of
	#: these -- `bytes` is an ordinary field name -- and a property of that
	#: name is a class-scope binding that hides the builtin for every
	#: annotation after it, so `data: bytes | bytearray | memoryview` stops
	#: being a type. The runtime `View` also owns `bytes`, so such a member
	#: overrode it and the generated `self._span` read the member instead.
	#: Found by `std/image.situ` (26.80).
	#: `list` and `dict` are here for the same reason as the rest and were
	#: added later (26.429): this emitter's own annotations say `list[...]`,
	#: so a schema naming something `list` breaks the module's type checking
	#: rather than merely its own accessors. `example/sexpr` names a struct
	#: `list`, which is what a Lisp list is called.
	SHADOWABLE = ("bytes", "bytearray", "memoryview", "int", "str", "bool",
	              "float")

	def _let_names(self) -> set[str]:
		"""What the `let`s are read by, which no placement says: MPEG's frame
		length is a `let bytes` (26.2055)."""
		return {py_name(let.name) for decl in self.schema.structs()
		        for let in decl.lets}

	def _shadowed_builtins(self) -> list[str]:
		"""Builtins this module gives another meaning to.

		MEMBERS AND STRUCT NAMES BOTH, which is the whole of 26.429. The
		guard read only member names, and a STRUCT named `list` shadows the
		builtin exactly as a member does -- harder, in fact: a member's
		annotation is local to one class and `class list(View)` rebinds the
		name for the rest of the module, including this emitter's own
		`list[...]` annotations. `example/sexpr` was the first schema to
		name a struct after a builtin and mypy refused the module it
		produced.

		An enum's name is in the same position and is covered here for the
		same reason -- `_shadowed_enums` beside this one answers a different
		question, which is which ENUM a member has hidden.
		"""
		members = {py_name(entry.placement.name)
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries} | self._let_names()
		return [name for name in self.SHADOWABLE if name in members]

	#: What a generated method reads off a struct or enum CLASS rather than
	#: off a view of one. An attribute of a local is never one of these.
	_CLASS_ATTRIBUTES = frozenset({"SIZE_BYTES", "SIZE_MIN", "required", "_over",
	                               "KNOWN", "ARMS", "UNKNOWN", "ENTRIES",
	                               "ASCII", "UTF8", "required_at"})

	#: Where a reader is handed a class, by the place of the argument.
	_CLASS_HANDED = {"as_enum": 0, "known_enum": 0, "isinstance": 1}

	def _unshadow_classes(self, text: str) -> str:
		"""A class named like a local of the method that builds it, called
		through an alias the local cannot hide (26.992).

		Every method here binds locals -- `start`, `size`, `data`, `value`,
		`view` and some forty more -- and Python makes a name local to the
		whole function if it is assigned anywhere in it. So a struct named
		`start`, which hull's agent protocol has, met `start = 1` in the
		property measuring its own arm and was called as the integer: "'int'
		object is not callable". Decision 0025's move, as `_unshadow` makes
		it for a builtin: rename the reference, not the name the schema
		chose, so the class keeps its name and `_situ_start` reaches it.

		Asked of the module itself with `ast`, which knows exactly which
		names each function binds; only a CALL of such a name, a read of
		a class-only attribute, a class handed to a reader and a local's
		annotation are rewritten, since a local is never called and never
		has those.

		What an `except` names is a local as well, and unbound again behind
		it: a struct named `short` raised `UnboundLocalError` in the framing
		of whatever holds one (26.2054).

		And what a method's own signature names, where the class has a member
		of that name: `table table at place;` gave `table_view` the type of
		the property `table` (26.2075). A checker reads a signature in the
		scope of the class.
		"""
		import ast as pyast

		classes = ({py_name(name) for name in self.structs}
		           | {py_name(decl.name) for decl in self.schema.enums()})
		tree    = pyast.parse(text)
		spans: dict[tuple[int, int], tuple[int, str]] = {}
		# The functions and classes by their bodies: each node of the module
		# is then met once, in the function that holds it.
		fns: list[pyast.FunctionDef] = []
		held_in: list[pyast.ClassDef] = []
		left: list[pyast.AST] = [tree]
		while left:
			for one in getattr(left.pop(), "body", []):
				if isinstance(one, pyast.FunctionDef):
					fns.append(one)
				elif isinstance(one, pyast.ClassDef):
					held_in.append(one)
					left.append(one)
				elif isinstance(one, pyast.stmt):
					left.append(one)
		for fn in fns:
			nodes = list(pyast.walk(fn))
			bound = {node.id for node in nodes
			         if isinstance(node, pyast.Name)
			         and isinstance(node.ctx, pyast.Store)}
			# A lambda's arguments too, which are nodes in here.
			bound |= {node.arg for node in nodes if isinstance(node, pyast.arg)}
			bound |= {node.name for node in nodes
			          if isinstance(node, pyast.ExceptHandler) and node.name}
			clash = bound & classes
			if not clash:
				continue
			for node in nodes:
				target: pyast.expr | None = None
				if isinstance(node, pyast.Call):
					target = node.func
					handed = None if not isinstance(target, pyast.Name) \
						else self._CLASS_HANDED.get(target.id)
					if handed is not None and handed < len(node.args):
						target = node.args[handed]
					elif isinstance(target, pyast.Attribute) \
							and target.attr == "at":
						target = target.value
				elif isinstance(node, pyast.Attribute) \
						and node.attr in self._CLASS_ATTRIBUTES:
					target = node.value
				if isinstance(target, pyast.Name) and target.id in clash \
						and target.end_col_offset is not None:
					spans[(target.lineno, target.col_offset)] = (
						target.end_col_offset, target.id)
				# `view: "offset"`, inside the quotes: a checker reads a
				# local's annotation in the function's own scope.
				said = node.annotation if isinstance(node, pyast.AnnAssign) \
					else None
				if isinstance(said, pyast.Constant) and said.value in clash \
						and said.end_col_offset is not None:
					spans[(said.lineno, said.col_offset + 1)] = (
						said.end_col_offset - 1, str(said.value))
		for held in held_in:
			methods = [one for one in held.body
			           if isinstance(one, pyast.FunctionDef)]
			clash   = {one.name for one in methods} & classes
			if not clash:
				continue
			for part in (inner for one in methods
			             for said in (one.returns,
			                          *(arg.annotation for arg in one.args.args))
			             if said is not None for inner in pyast.walk(said)):
				quoted = isinstance(part, pyast.Constant)
				name   = part.value if isinstance(part, pyast.Constant) \
					else part.id if isinstance(part, pyast.Name) else None
				if name in clash and isinstance(part, pyast.expr) \
						and part.end_col_offset is not None:
					spans[(part.lineno, part.col_offset + quoted)] = (
						part.end_col_offset - quoted, str(name))
		if not spans:
			return text

		lines = text.split("\n")
		for (row, col), (end, name) in sorted(spans.items(), reverse=True):
			line = lines[row - 1]
			lines[row - 1] = line[:col] + f"_situ_{name}" + line[end:]
		named = sorted({name for _end, name in spans.values()})
		lines.extend(["#: Classes some method here also binds as a local, or its",
		              "#: own class as a member, for that method to name (26.992).",
		              *(f"_situ_{name} = {name}" for name in named), ""])
		return "\n".join(lines)

	def _unshadow(self, text: str) -> str:
		"""Point the annotations at an alias no member can hide.

		The same mechanism this backend already uses for an enum a member has
		named, extended to the builtins. Applied once over the module this
		emitter has just produced, which is a second pass with complete
		knowledge of the first rather than the re-reading section 25 forbids:
		the names substituted are computed from the AST, and only where a
		member actually took one.
		"""
		shadowed = self._shadowed_builtins()

		import re as _re
		# `_situ_list` UNCONDITIONALLY, and it is not in `SHADOWABLE`
		# because the two mechanisms are opposites (26.429). The alias
		# below rewrites annotations that mean a BUILTIN where a member
		# took its name; this one is for annotations THIS EMITTER writes,
		# which mean the builtin whatever the schema calls its structs.
		#
		# A struct named `list` rebinds the name for the rest of the
		# module -- `class list(View)` -- so `starts: list[int]` stopped
		# type-checking and `{name}_all() -> list[T]` promised the struct.
		# Rewriting those by regex is impossible after the fact: a bare
		# `list` in a user annotation means the STRUCT and the same word in
		# a generated one means the builtin, and nothing in the text tells
		# them apart. So the generated ones are spelled `_situ_list` at the
		# point they are written, and only they are.
		#
		# `example/sexpr` is the first schema to name a struct after a
		# builtin this emitter uses. `example/json` names one `object`,
		# which this emitter never annotates with, and is why widening
		# `SHADOWABLE` to cover struct names broke json and was reverted.
		alias = "_situ_list = list\n"
		alias += "".join(f"_situ_{name} = {name}\n" for name in shadowed)
		text  = text.replace("\nfrom situ_runtime import",
		                     f"\n{alias}\nfrom situ_runtime import", 1)
		# `|` as well as `:` and `->`, because the only place `bytearray`
		# and `memoryview` appear in a generated module is the union
		# `data: bytes | bytearray | memoryview`, where they are the SECOND
		# and third alternatives. The rewrite could see a shadowed builtin
		# only in first position, so for a member of either name the alias
		# was emitted, never used, and the annotation resolved to the
		# member's own property: mypy says *"Function `s.bytearray` is not
		# valid as a type"*. `py_compile` passes either way, `from __future__
		# import annotations` making it a string (26.704).
		for name in shadowed:
			text = _re.sub(rf"(:|->|\|) {name}\b", rf"\1 _situ_{name}", text)
		# And inside what holds some of them, `marks: list[int]`, unless a
		# class has the name, whose elements those may be.
		inside = [name for name in shadowed
		          if name not in {py_name(one) for one in self.structs}]
		if inside:
			text = _re.sub(
				r"\b(?:_situ_list|tuple|dict|Iterator)\[[\w\[\], .]*\]",
				lambda held: _re.sub(rf"\b({'|'.join(inside)})\b", r"_situ_\1",
				                     held.group()), text)
		# And what decorates the methods below a member of that name: after
		# `def property`, `@property` was the member, and the module did not
		# import (26.1413). Its own setter's `@property.setter` is meant.
		# A struct or an enum of that name binds it for every class after it
		# (26.1535).
		members = {local_name(struct, entry.placement)
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries} | self._let_names() \
			| {py_name(name) for name in self.structs} \
			| {py_name(decl.name) for decl in self.schema.enums()}
		for name in ("property", "classmethod", "staticmethod"):
			if name in members and f"\t@{name}\n" in text:
				text = text.replace(f"\t@{name}\n", f"\t@_situ_{name}\n")
				text = text.replace("\nfrom situ_runtime import",
				                    f"_situ_{name} = {name}\n"
				                    "\nfrom situ_runtime import", 1)
		classes = {py_name(name) for name in self.structs} \
			| {py_name(decl.name) for decl in self.schema.enums()}
		# A class named for a type of what `required` takes, which the
		# members above cannot tell: there the name is the builtin's.
		for name in ("bytes", "bytearray", "memoryview"):
			if name in classes and name not in shadowed:
				taken = "data: bytes | bytearray | memoryview"
				text  = text.replace(
					taken, _re.sub(rf"\b{name}\b", f"_situ_{name}", taken))
				text  = text.replace("\nfrom situ_runtime import",
				                     f"_situ_{name} = {name}\n"
				                     "\nfrom situ_runtime import", 1)
		return self._unshadow_calls(_bytes_overrides(text))

	def _unshadow_calls(self, text: str) -> str:
		"""Point a call that means a builtin past a struct of its name.

		`class bytes(View)` rebinds the name for the whole module, so every
		`bytes(...)` this emitter wrote for the builtin built a view and
		raised a TypeError from inside a reader. `_unshadow` covers
		annotations and could not cover this: `bytes(self._msg, at, n)` is the
		struct and `bytes(self._msg.buffer[...])` the builtin, and only the
		call's shape tells them apart (hull section 6, 26.879).

		That shape is exact. A struct is constructed with three arguments, the
		first a message -- all 282 such calls in the corpus -- and no builtin
		call in it looks like that. Parsed rather than matched, for the reason
		`_refuse_collisions` beside this one parses.

		An enum rebinds it as well, and is never called here at all: it is
		handed to `as_enum`, so each call of its name means the builtin
		(26.1846).
		"""
		names = ({py_name(struct) for struct in self.resolved.structs}
		         | {py_name(decl.name) for decl in self.schema.enums()}) \
			& set(dir(builtins))
		if not names:
			return text

		sites = [node.func for node in pyast.walk(pyast.parse(text))
		         if isinstance(node, pyast.Call)
		         and isinstance(node.func, pyast.Name)
		         and node.func.id in names
		         and not self._constructs_a_view(node)]
		lines = text.split("\n")
		for site in sorted(sites, reverse=True,
		                   key=lambda one: (one.lineno, one.col_offset)):
			line = lines[site.lineno - 1]
			lines[site.lineno - 1] = (line[:site.col_offset] + f"_situ_{site.id}"
			                          + line[site.col_offset + len(site.id):])
		alias = "".join(f"_situ_{name} = {name}\n"
		                for name in sorted({site.id for site in sites}))
		return "\n".join(lines).replace("\nfrom situ_runtime import",
		                                f"\n{alias}\nfrom situ_runtime import", 1)

	@staticmethod
	def _constructs_a_view(call: pyast.Call) -> bool:
		return len(call.args) == 3 \
			and pyast.unparse(call.args[0]).endswith("._msg")

	def _refuse_collisions(self, module: str) -> str:
		"""Refuse a class that binds one name twice (0062), after the
		rename (26.1451) has moved every member it can.

		A class scope is one namespace, and this backend puts its own
		names in it beside every member's: `at` acquires a view,
		`validate` checks the constraints, `required` answers the framing
		question. A member of one of those names is a second binding of
		it, the later one wins, and which that is depends on emission
		order rather than on anything the schema says -- so `record.at`
		becomes a property and `record.at(msg, 0, 9)` raises *'property'
		object is not callable*. The module imports; it cannot be used.

		Asked of the FINISHED module, which is the only complete way to
		ask it: a list of the names this backend reserves would be a
		second copy of the emitter, going stale the next time a class
		learns a method. Section 25 forbids a pass that re-reads its own
		output, and `_unshadow` beside this one records why that is not
		this: both are a second pass over what this emitter has just
		written, with complete knowledge of the first.

		Zero over the corpus in all four flag combinations, which is what
		makes it a guard rather than a new refusal: `@x.setter` binds `x`
		a second time legitimately and is the only such shape, so it is
		recognised rather than counted.
		"""
		from situc.codegen.mangle import python_twice

		# The read-back's own question, not a second copy of it: this
		# guard read top-level classes and no slots after the read-back had
		# learned both, so a register field sharing `raw` with an enum
		# value -- which the rename leaves to this refusal -- imported as a
		# ValueError instead of being refused (26.1461).
		for held, names in python_twice(module).items():
			raise self._collision(held, sorted(names)[0])
		return module

	@staticmethod
	def _bound_by(item: pyast.stmt) -> list[str]:
		"""The class-scope names one statement binds.

		`@x.setter` is excluded: it binds `x` again on purpose, and is the
		one shape in this backend's output that does.
		"""
		if isinstance(item, (pyast.FunctionDef, pyast.AsyncFunctionDef)):
			decorated = {pyast.unparse(one) for one in item.decorator_list}
			if {f"{item.name}.setter", f"{item.name}.getter",
			    f"{item.name}.deleter"} & decorated:
				return []
			return [item.name]
		if isinstance(item, pyast.Assign):
			return [one.id for one in item.targets
			        if isinstance(one, pyast.Name)]
		if isinstance(item, pyast.AnnAssign) and isinstance(
				item.target, pyast.Name):
			return [item.target.id]
		return []

	def _affixed_from(self, struct: ResolvedStruct, name: str) -> str | None:
		"""The other member whose accessor is spelled `name`, where there is
		one.

		`u8 stack_count; u16 stack[stack_count]` binds `stack_count` twice:
		once as the driver's own property and once as the run's count. The
		first version of the diagnostic called the second "this backend's
		own", which is wrong in the way that misleads -- a reader is told to
		rename the member and left believing `stack_count` is a reserved
		word, when renaming EITHER member resolves it. Reported by raidcfgd
		from a real schema (26.573).

		Diagnostic text only, which is why the affix sets are allowed to be
		an over-approximation: a miss costs a less specific message and a
		false hit names a member the reader can see is unrelated. The gate
		that decides whether to refuse is `_refuse_collisions`, and it reads
		the emitted class rather than any list.

		C++'s sets rather than a third copy -- `test_the_affixes_match_the_
		emitter` derives them from that backend's emitter and fails when an
		accessor shape arrives they do not know.
		"""
		from situc.codegen.cpp.names import PREFIXES, SUFFIXES

		for entry in struct.entries:
			local = py_name(local_name(struct, entry.placement))
			if local == name:
				continue
			if any(name == f"{local}_{one}" for one in SUFFIXES) \
					or any(name == f"{one}_{local}" for one in PREFIXES):
				return f"{struct.name}.{entry.placement.name}"
		return None

	def _collision(self, held: str, name: str) -> Exception:
		"""The diagnostic, pointed at the member rather than the class.

		The member is what a reader can change, so the span is the
		member's. Where no member is responsible the duplicate is this
		backend emitting one of its own names twice, which is a defect
		here rather than in the schema, and an assertion says so instead
		of a diagnostic blaming the author.
		"""
		for struct in self.resolved.structs.values():
			if py_name(struct.name) != held:
				continue
			for entry in struct.entries:
				if py_name(local_name(struct, entry.placement)) != name:
					continue
				other = self._affixed_from(struct, name)
				return error(
					f"`{struct.name}.{entry.placement.name}` and "
					+ (f"`{other}`'s generated `{name}`"
					   if other else f"this backend's own `{name}`")
					+ f" are one name in `class {held}`",
					entry.placement.span,
					"rename the member",
					notes = [
						"a Python class scope is one namespace, and the "
						"later binding wins silently (decision 0062)",
						*([f"`{name}` is not reserved: it is what this "
						   f"backend calls one of `{other}`'s accessors, "
						   f"so renaming either member resolves it"]
						  if other else []),
						"a member named like an accessor its class "
						"has takes a trailing `_` (26.1451), but "
						"not one that is also a type's or an enum "
						"value's name, which would move with it",
					])
			break
		raise AssertionError(
			f"`class {held}` binds `{name}` twice and no member of a struct "
			f"is responsible, so this backend has emitted one of its own "
			f"names twice")

	def _shadowed_enums(self) -> set[str]:
		"""Enum names some struct also uses as a member name."""
		members = {py_name(entry.placement.name)
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries} | self._let_names()
		return {py_name(name) for name in self.enums} & members

	# -- structs -------------------------------------------------------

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
		name   = py_name(struct.name)

		if layout.register is not None:
			return self._register(struct)

		lines = ["", f"class {name}(View):", *self._class_doc(struct)]
		lines.extend(self._argument_declarations(struct))
		lines.extend(self._acquire(struct))
		lines.extend(self._time_constants(struct))
		lines.extend(self._dirty_constants(struct))
		lines.extend(self._offsets(struct))

		for entry in own_entries(struct):
			lines.extend(self._explained(struct, entry))

		lines.extend(self._region_runs(struct))
		lines.extend(self._arm_measures(struct))
		lines.extend(self._nested_text_values(struct))

		lines.extend(self._covered_nested_setters(struct))
		lines.extend(self._arm_accessors(struct))
		# Written before what calls one, which has to know its copies.
		walks = self._arm_spans(struct)
		lines.extend(self._lets(struct))
		lines.extend(self._walked(struct))
		lines.append(WALKS_HERE)
		lines.extend(self._extent_property(struct))
		lines.extend(self._required(struct))
		lines.extend(self._invariants(struct))
		lines.extend(self._validate(struct))
		follow = self._follow_check(struct)
		if follow:
			lines.extend(["",
			              "\tdef _follow(self) -> None:",
			              '\t\t"""The chain a pointer starts, walked through the '
			              'message (26.1475)."""',
			              *follow])
		lines.extend(self._follow_copy(struct))
		lines.extend(self._joins(struct))
		lines.extend(self._rule_methods(struct))
		lines.extend(self._matches_methods(struct))
		lines.extend(self._messages(struct))
		lines.extend(self._gates(struct))
		lines.append("")
		lines, self._uncalled[struct.name] = with_walks(lines, walks)
		# A gated text number's value, which the open's check and the
		# region's own lengths read, under a private name: it was a property
		# of the plain view, before any tag had verified (26.1524).
		sealed = [py_name(local_name(struct, entry.placement))
		          for entry in struct.entries
		          if entry.placement.radix is not None
		          and traverse.behind_the_gate(entry.placement)]
		if sealed:
			named = re.compile(r"\b((?:" + "|".join(map(re.escape, sealed))
			                   + r")_value)\b")
			lines = [named.sub(r"_\1", line) for line in lines]
		return lines

	def _time_constants(self, struct: ResolvedStruct) -> list[str]:
		"""What each timed member counts in, and from when (26.1165): the
		unit as a fraction of a second (or of a month), C's `_UNIT_NUM`
		and `_UNIT_DEN` as one pair."""
		lines: list[str] = []
		for placement, spec in timed_members(self.schema, struct):
			upper = py_name(placement.name).upper()
			scale = "month" if spec.calendar else "second"
			lines.append(f"\t{upper}_UNIT = ({spec.numerator}, "
			             f"{spec.denominator})\t# of a {scale}")
			if spec.epoch is not None:
				lines.append(f"\t{upper}_EPOCH = {spec.epoch!r}")
		return [*lines, ""] if lines else []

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
				lines += [
					"", "\t@property",
					f"\tdef {py_name(local_name(struct, member))}_extent(self)"
					" -> int:",
					f'\t\t"""How many bytes {member.path} takes where it is',
					'\t\tthe arm chosen: what places what follows the region."""',
					f"\t\tat = {at}",
					f"\t\treturn {py_name(member.type_name or '')}(self._msg,",
					"\t\t\tself._at + at, max(self._len - at, 0))._extent",
				]
		return lines

	def _region_runs(self, struct: ResolvedStruct) -> list[str]:
		"""A run of records inside a region, walked from out here.

		The interior is reached through the gate; how far the run *reaches* is
		a different question, and it is what places every member after the
		region and what the tag covering it spans. `own_entries` drops a
		dotted path, so this backend had no walk while its own accessors named
		one -- an `AttributeError` at the first read. The other three emit the
		same family for the same reason.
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
				name  = py_name(local_name(struct, placement))
				walks = measuring(walks, (name, f"{name}_next"))
			lines.extend(walks)
		return lines

	def _covered_nested_setters(self, struct: ResolvedStruct) -> list[str]:
		"""A covered write for a field of a *nested* struct, on the parent.

		`own_entries` drops a dotted path and a nested struct's fields have
		one, so a covered field inside one never reached the branch that marks
		the bit -- and the only way to write it was the nested type's own
		setter, which marks nothing. The map says `auth = Covered(t)` about
		that field and 14.2 says a covered write leaves `t` stale (26.35).

		The nested type keeps its plain setter: it may sit where nothing
		covers it, and the type cannot know.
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
			# Not a `parameter`: it occupies no bytes and the caller
			# supplies it, so there is nothing to write. It arrives with
			# `offset_bits` 0 like anything at the start of its struct, so
			# this emitted `set_k_b` writing the nested member's base --
			# the first byte of the member after it (26.818 in C, 26.821
			# here).
			if placement.parameter:
				continue
			# Nor a nested member's interior at a dynamic offset: this
			# struct knows offsets for ITS members, not for the interior
			# of one of them. `set_k_mark` summed the parent's chain and
			# came out `advance(16, k_extent)`, where 16 is the TAG's
			# width, so the bounds check refused every write in silence.
			if not_written_from_here(struct, self.resolved.structs,
					placement):
				continue
			if placement.sized_by is not None:
				continue
			if entry.vector.get(Axis.MUTATE).base not in ("InPlaceFixed",
			                                             "InPlaceSlack"):
				continue

			# Not a sealed member. This wrote one at its plaintext offset from
			# the *outer* view, so a caller could put bytes inside a sealed
			# region without ever verifying its tag -- section 14.3's stage
			# gate, on the side that escapes the object (invariant 28). C has
			# demanded the gate here since the machinery landed. The gated
			# setter is emitted with the rest of the interior.
			#
			# `[allow_unverified_read]` is the same skip for the opposite
			# reason: the interior is emitted on the ordinary view, so its
			# covered setter comes out of `_scalar` like any other and a
			# second one here would be the same method twice.
			if placement.sealed_by is not None:
				continue

			name = py_name(local_name(struct, placement))
			tags = ", ".join(placement.covered_by)
			hint = "int"
			# The offset may be the message's: a nested struct behind a
			# variable-length member has one, and asking the placement for a
			# constant crashed the compiler on the assertion inside
			# `offset_bytes`. Three backends did; C reads its own offset
			# function here and always has.
			start = (None if placement.offset_bits is not None
			         else self._offset_expression(struct, placement))
			# ...and a field of a nested struct behind a variable-length
			# member has a *frame-relative* one, measured from the nested
			# struct rather than from this view. Adding it to the parent's
			# base wrote `s.head.seq` over the top of `s.n`.
			owner = dynamic_frame_owner(struct, placement)
			if owner is not None:
				where = self._offset_expression(struct, owner)
				start = (None if where is None
				         else f"({where}) + {placement.offset_bytes}")
			if (placement.offset_bits is None or owner is not None) \
					and start is None:
				lines.extend([
					"",
					f"\t# No set_{name}(): this backend cannot resolve where",
					f"\t# {placement.path} starts.",
				])
				continue
			width = max(1, scalar.bits // BITS_PER_BYTE)
			guard = ([] if start is None else [
				f"\t\tif not (self._len - ({start}) >= {width}):",
				"\t\t\t# Its offset is a sum of lengths the message chose, and",
				"\t\t\t# the frame does not reach it.",
				"\t\t\treturn",
			])
			# A constant offset past the struct's minimum, an arm's member:
			# the memoryview raised over a frame too short for its arm
			# (26.1472).
			if start is None and traverse.past_the_minimum(struct, placement):
				guard = [
					f"\t\tif not (self._len - {placement.offset_bytes}"
					f" >= {width}):",
					"\t\t\treturn",
				]
			lines.extend([
				"",
				f"\tdef set_{name}(self, msg: Message, value: {hint}) -> None:",
				f'\t\t"""Write {placement.path} and mark {tags} stale.',
				"",
				"\t\tOn the parent, because the nested type's own setter marks",
				'\t\tnothing -- it may sit where nothing covers it."""',
				*guard,
				f"\t\t{self._store(placement, scalar, start)}",
				f"\t\tmsg.mark_dirty({self._tag_bit(struct, placement)})",
			])

		return lines

	# -- invariants (section 16.1) --------------------------------------

	def _invariants(self, struct: ResolvedStruct) -> list[str]:
		"""A derived field, and the one thing allowed to write it.

		The property has no setter -- `mutate` is Immutable and the docstring
		says which invariant decided that -- so without this the schema could
		state a relationship and never satisfy it.

		`recompute_x` rather than a `x.setter` on purpose. Assignment syntax
		for something that also clears a dirty bit reads as though it were
		free, and the C backend makes the same refusal for the same reason: a
		schema that means one thing in C must not mean another here.
		"""
		lines: list[str] = []

		for decl in derived_by(self.schema, struct):
			field = decl.derived.partition(".")[2]
			entry = next((e for e in struct.entries
			              if e.placement.path == f"{struct.name}.{field}"), None)
			if entry is None or entry.placement.scalar is None:
				continue

			name  = py_name(field)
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
					f"\t# No recompute_{name}: `{field}` {why}.",
					"\t# The refusal to write it directly still stands.",
				])
				continue
			if value is None:
				lines.extend([
					"",
					f"\t# No recompute_{name}: this backend cannot evaluate",
					f"\t# `{unparse_expr(decl.expr)}` at run time. The refusal to",
					"\t# write the field directly still stands, so the invariant",
					"\t# cannot be broken -- only left unsatisfiable here.",
				])
				continue

			held = obligation(self.schema, struct, f"invariant {field}")
			assert held is not None, "the layout solver recorded this"
			# Named, like the other three. It was the literal here.
			bit  = f"self.DIRTY_{py_name(held.local).upper()}"
			most = most_it_holds(struct, decl, entry.placement)

			lines.extend([
				"",
				f"\tdef recompute_{name}(self) -> None:",
				f'\t\t"""{decl.derived} == {unparse_expr(decl.expr)}.',
				"",
				"\t\tWriting anything the right side reads marks this stale, and",
				"\t\t`Message.transmittable` refuses until this has run.",
				'\t\t"""',
				"\t\tself._check()",
				*walked,
				f"\t\tvalue = {value}",
				# C's: one that does not fit is left stale.
				*([f"\t\tif value > {most}:", "\t\t\treturn"]
				  if most is not None else []),
				*([f"\t\tif not ({fits}):", "\t\t\treturn"]
				  if fits is not None else []),
				"\t\t" + self._store(
					entry.placement, entry.placement.scalar,
					None if fits is None else
					self._offset_expression(struct, entry.placement)),
				f"\t\tself._msg.clear_dirty({bit})",
				"",
				f"\tdef {name}_is_stale(self) -> bool:",
				f"\t\treturn bool(self._msg.dirty & {bit})",
			])

		return lines

	# -- invariant.Terms, in Python -------------------------------------

	def literal(self, value: int) -> str:
		return str(value)

	def binary(self, op: str, left: str, right: str) -> str:
		# `/` is float division in Python and integer division everywhere else
		# situ emits. A size is a whole number of bytes in every backend, so
		# this is the one place the same expression needs different spelling
		# rather than a different meaning.
		return f"({left} {'//' if op == '/' else op} {right})"

	def offset(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return (str(placement.offset_bytes) if placement.offset_bits is not None
		        else None)

	def size(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		if placement.is_fixed_size:
			return str(placement.size_bits // BITS_PER_BYTE)
		return self._length_expression(struct, placement)

	def count(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._count_expression(struct, placement)

	def value(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""What a sibling holds, for a bound that names one."""
		if not traverse.holds_one_number(placement):
			return None
		if traverse.bounds_from_inside(struct, placement):
			return "int(" + self._over_fields(
				struct, local_name(struct, placement), "self") + ")"
		if not is_own_member(struct, placement):
			return None
		# A parameter is the caller's argument (0050), not a member the
		# view holds bytes for: reading it through the getter named an
		# accessor no backend emits (26.798).
		if placement.parameter:
			return f"int(self.{self._argument_ident(placement)})"
		if placement.since:
			return "int(" + self._over_fields(
				struct, local_name(struct, placement), "self") + ")"
		name = py_name(local_name(struct, placement))
		if placement.varint is not None:
			name = f"{name}_value"
		return f"int(self.{name})"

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
		return f"int({self._load(member, member.scalar, at)})"

	def bound_literal(self, value: int) -> str:
		"""Plain, because a bound is compared against a widened value."""
		return str(value)


	def _register(self, struct: ResolvedStruct) -> list[str]:
		"""A register's word composition, without pretending to be a driver.

		Python cannot promise `volatile` -- there is no way to tell the
		interpreter that a read has a side effect. What it can do exactly is the
		arithmetic: compose a whole word from its fields and hand it back for
		the caller to write however they reach the bus. That is the shape
		section 15's headline asks for anyway, since a partial-width field in a
		`no_rmw` register cannot be written alone.
		"""
		info = struct.layout.register
		assert info is not None

		name  = py_name(struct.name)
		lines = [
			"",
			f"class {name}:",
			f'\t"""register {struct.name}'
			+ (f" at {info.address:#x}" if info.address is not None else "")
			+ f': {info.width} bits.',
			"",
			"\tPython cannot promise `volatile`, so this composes words and does",
			"\tnot drive a bus. Read and write through whatever addresses the",
			"\tdevice -- an mmap of /dev/mem, a probe, a simulator -- and use",
			'\t`word` to build what you send."""',
			"",
			f"\tWIDTH = {info.width}",
		]
		if info.address is not None:
			lines.append(f"\tADDRESS = {info.address:#x}")
		if info.reset is not None:
			# What the register holds after reset (26.1268).
			lines.append(f"\tRESET = {info.reset:#x}")
		quiet = register_action.quiet(struct)
		if quiet:
			# The word to compose a whole word from (26.1282).
			lines.append(f"\tQUIET = {quiet:#x}")
		held, ones = register_action.reserved_masks(struct)
		if held:
			# On the register, not the word, where a field could be named
			# `validate` (26.1280).
			lines.extend([
				"",
				"\t@staticmethod",
				f"\tdef validate(word: \"{py_name(struct.name)}.word\") -> None:",
				'\t\t"""Raise ConstraintError unless `word` holds the reserved',
				f"\t\tbits at their policy: {held & ~ones:#x} zero, {ones:#x} one.\"\"\"",
				f"\t\tif word.raw & {held:#x} != {ones:#x}:",
				f"\t\t\traise ConstraintError(\"{struct.name}: a reserved bit "
				"is not at its policy\")",
			])

		lines.extend([
			"",
			"\tclass word:",
			'\t\t"""A copy of the bits. Composing costs no transaction."""',
			"",
			"\t\t__slots__ = (\"raw\",)",
			"",
			"\t\tdef __init__(self, raw: int = 0) -> None:",
			"\t\t\tself.raw = raw",
		])

		for entry in own_entries(struct):
			lines.extend(self._register_field(entry))
			lines.extend(self._register_action(struct, entry))

		# A word as read, made safe to write back (26.1271).
		keep, ones = register_action.unchanged(struct)
		owner = py_name(struct.name) + ".word"
		lines.extend([
			"",
			f"\t\tdef unchanged(self) -> \"{owner}\":",
			'\t\t\t"""This word with every write-to-act field at the value',
			"\t\t\tthat leaves it alone, so writing it back changes nothing:",
			"\t\t\t`reg.word(read()).unchanged().with_en(1)` assigns `en`",
			'\t\t\twithout clearing a pending flag."""',
			f"\t\t\treturn type(self)((self.raw & {keep:#x}) | {ones:#x})",
		])

		lines.append("")
		return lines

	def _register_action(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""`clear_err()` and its kin, on the word (26.1270): what C, C++
		and Rust write, composed from a word the caller read or built, each
		other field at the value that leaves it alone."""
		placement = entry.placement
		if placement.scalar is None or placement.kind == "reserved":
			return []
		name = py_name(placement.path.rsplit(".", 1)[-1])
		mode = placement.access_mode or ast.AccessMode.RW
		if placement.on_write is not ast.SideEffect.NONE:
			verb, ones = "trigger", True
		elif mode in (ast.AccessMode.W1C, ast.AccessMode.W1S,
		              ast.AccessMode.W0C, ast.AccessMode.W0S):
			ones = mode in (ast.AccessMode.W1C, ast.AccessMode.W1S)
			verb = ("clear" if mode in (ast.AccessMode.W1C, ast.AccessMode.W0C)
			        else "set")
		else:
			return []
		held  = register_action.action(struct, placement.name, ones,
		                               supplied=True)
		owner = py_name(placement.path.split(".")[0]) + ".word"
		return [
			f"\t\tdef {verb}_{name}(self) -> \"{owner}\":",
			f'\t\t\t"""The word that {verb}s {name}: the fields this word',
			"\t\t\tholds kept, every write-to-act field at the value that",
			'\t\t\tleaves it alone. Write it as it is."""',
			f"\t\t\treturn type(self)((self.raw & {held.keep:#x}) | "
			f"{held.ones:#x})",
		]

	def _register_field(self, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar

		if placement.kind == "reserved":
			return ["",
			        f"\t\t# {placement.path} is reserved: no accessor, and its",
			        "\t\t# bits are carried through a compose untouched."]
		if scalar is None:
			return []

		name  = py_name(placement.path.rsplit(".", 1)[-1])
		mode  = placement.access_mode or ast.AccessMode.RW
		shift = placement.offset_bits or 0
		mask  = (1 << scalar.bits) - 1
		lines = ["", f"\t\t# {placement.path}: {mode.value},"
		         f" bits {shift}..{shift + scalar.bits - 1}"]

		if mode.readable:
			lines.extend([
				"\t\t@property",
				f"\t\tdef {name}(self) -> int:",
				f"\t\t\treturn (self.raw >> {shift}) & {mask:#x}",
			])
		else:
			lines.append(f"\t\t# No {name}: the mode is {mode.value}, so a read"
			             f" returns nothing the field holds.")

		if mode.writable and mode.is_assignment:
			lines.extend([
				f"\t\tdef with_{name}(self, value: int) -> \"{{}}\":".format(
					py_name(entry.placement.path.split(".")[0]) + ".word"),
				f'\t\t\t"""A new word with {name} set; the rest untouched."""',
				f"\t\t\treturn type(self)(compose(self.raw, int(value),"
				f" {shift}, {mask:#x}))",
			])
		elif mode.writable:
			lines.append(f"\t\t# No with_{name}: `{mode.value}` is not an"
			             f" assignment.")
		else:
			lines.append(f"\t\t# No with_{name}: the mode is {mode.value}.")
		return lines

	def _class_doc(self, struct: ResolvedStruct) -> list[str]:
		layout = struct.layout
		extent = (f"{layout.size_bytes} bytes, fixed" if layout.is_fixed_size
		          else f"{layout.size_bytes} bytes and up")
		return [f'\t"""struct {struct.name}: {extent}."""', ""]

	def _arguments(self, struct: ResolvedStruct) -> list[Placement]:
		"""The `parameter`s this struct takes, in declaration order (0050)."""
		return [held for held in own_members(struct) if held.parameter]

	def _argument_ident(self, held: Placement) -> str:
		"""The attribute's spelling, which is also the keyword argument's.

		Prefixed, because `at` already takes `cls`, `msg`, `offset` and
		`length` and `required` takes `cls` and `data`: a keyword-only
		argument named for one of them is a `SyntaxError`, so the module
		does not import. `traverse.argument_spelling` has the measurement.

		One spelling for the attribute and the argument both, so that
		`view.arg_n = arg_n` stays the plain statement it reads as.
		"""
		return traverse.argument_spelling(held.name, py_name)

	def _argument_signature(self, struct: ResolvedStruct) -> str:
		"""What `at` adds for them: keyword-only and with no default.

		Keyword-only because the arguments are named facts rather than a
		second positional list a caller has to get in order, and because
		adding one later must not silently reassign an existing call's
		`offset`. Undefaulted because a default is a guess: situ does not
		know the caller's block size, and a view built on the wrong one
		reads the wrong bytes confidently.
		"""
		held = self._arguments(struct)
		if not held:
			return ""
		return ", *, " + ", ".join(
			f"{self._argument_ident(one)}: int" for one in held)

	def _argument_declarations(self, struct: ResolvedStruct) -> list[str]:
		"""Declare each argument on the class, so a type checker sees it.

		`at` assigns `view.<name> = <name>` and that is all there was:
		an attribute set on an instance and declared nowhere, which
		`mypy --strict` reads as "`negotiated` has no attribute `block`"
		-- and the suite type-checks every generated module, so this was
		a hard failure the moment a schema in the corpus declared a
		parameter. Until one did, no gate could see it.

		The other backends say it in their own way and always did: Rust a
		`pub arg_n: u8` field, C++ a data member. Python's way is an
		annotation, and it is the same statement -- the argument is part
		of what a view IS, not something stuck to it afterwards.
		"""
		held = self._arguments(struct)
		if not held:
			return []

		lines = [
			"",
			"\t#: The arguments this view was acquired with (0050): the",
			"\t#: caller supplies them and the message does not carry",
			"\t#: them, so they are part of what a view IS.",
		]
		lines.extend(f"\t{self._argument_ident(one)}: int" for one in held)
		return lines

	def _argument_store(self, struct: ResolvedStruct) -> list[str]:
		"""Put them on the view, which is what makes an accessor able to
		read one: every expression over a parameter renders `self.<name>`,
		exactly as it renders `self.<field>` for bytes."""
		return [f"\t\tview.{self._argument_ident(one)} ="
		        f" {self._argument_ident(one)}"
		        for one in self._arguments(struct)]

	def _acquire(self, struct: ResolvedStruct) -> list[str]:
		layout = struct.layout
		args   = self._argument_signature(struct)
		store  = self._argument_store(struct)

		if layout.is_fixed_size:
			if not store:
				return [
					f"\tSIZE_BYTES = {layout.size_bytes}",
					"",
					"\t@classmethod",
					f"\tdef at(cls, msg: Message, offset: int = 0) -> \"{py_name(struct.name)}\":",
					'\t\t"""The one bounds check. Everything after it trusts the extent."""',
					# `[fills_frame]`: the rest of the message (26.1063).
					*(["\t\tif offset < 0 or len(msg.buffer) - offset"
					   " < cls.SIZE_BYTES:",
					   "\t\t\traise BoundsError(",
					   "\t\t\t\tf\"{cls.__name__} needs {cls.SIZE_BYTES}"
					   " bytes at offset {offset}\")",
					   "\t\treturn acquire(cls, msg, offset,"
					   " len(msg.buffer) - offset)"
					   "  # type: ignore[return-value]"]
					  if traverse.takes_its_frame(self.schema, struct)
					  else ["\t\treturn acquire(cls, msg, offset,"
					        " cls.SIZE_BYTES)"
					        "  # type: ignore[return-value]"]),
				]
			return [
				f"\tSIZE_BYTES = {layout.size_bytes}",
				"",
				"\t@classmethod",
				f"\tdef at(cls, msg: Message, offset: int = 0{args})"
				f" -> \"{py_name(struct.name)}\":",
				'\t\t"""The one bounds check. Everything after it trusts the',
				"\t\textent -- and the arguments this format's shape follows,",
				'\t\twhich the message does not carry (0050)."""',
				f"\t\tview: \"{py_name(struct.name)}\" = acquire("
				"cls, msg, offset, cls.SIZE_BYTES)"
				"  # type: ignore[assignment]",
				*store,
				"\t\treturn view",
				*self._over(struct),
			]

		return [
			f"\tSIZE_MIN = {layout.size_bytes}",
			"",
			"\t@classmethod",
			f"\tdef at(cls, msg: Message, offset: int, length: int{args})"
			f" -> \"{py_name(struct.name)}\":",
			'\t\t"""Nothing in the bytes says where the frame ends, so the',
			"\t\tcaller supplies it. That is the one bounds check, and the",
			"\t\tminimum is part of it: every constant-offset accessor below",
			"\t\ttrusts that the fixed members are here (20.2), which a frame",
			'\t\tshorter than the minimum does not carry."""',
			"\t\tif length < cls.SIZE_MIN:",
			"\t\t\traise BoundsError(",
			f'\t\t\t\tf"{struct.name} needs at least {{cls.SIZE_MIN}} bytes;'
			' {length} given")',
			*(["\t\treturn acquire(cls, msg, offset, length)"
			   "  # type: ignore[return-value]"] if not store else [
				f"\t\tview: \"{py_name(struct.name)}\" = acquire("
				"cls, msg, offset, length)"
				"  # type: ignore[assignment]",
				*store,
				"\t\treturn view"]),
			*self._over(struct),
		]

	def _over(self, struct: ResolvedStruct) -> list[str]:
		"""How a PARENT builds this view over its member (0068).

		Not `at`: a parent's accessor has already held the member to its
		frame, as it does for every nested struct, and measuring one asks
		over whatever is left -- which `at`'s minimum would refuse. What `at`
		does that a bare constructor does not is put the arguments on, so
		this is that and nothing else.
		"""
		store = self._argument_store(struct)
		if not store:
			return []
		return [
			"",
			"\t@classmethod",
			"\tdef _over(cls, msg: Message, offset: int, length: int"
			f"{self._argument_signature(struct)}) -> \"{py_name(struct.name)}\":",
			"\t\tview = cls(msg, offset, length)",
			*store,
			"\t\treturn view",
		]

	def _maker(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""How a RUN builds each element with the arguments it hands it.

		One method per argued run (0068), because a run's walk constructs its
		elements in a dozen places and each would otherwise spell the
		arguments again. Every element gets the same values, rendered over
		the parent's `self`. A single nested member builds its child through
		`_child` directly and needs none.
		"""
		if not placement.arguments \
				or nests_one_struct(self.resolved.structs, placement):
			return []
		each = traverse.hands_its_index(placement)
		make, args = self._child(struct, placement,
		                         index="index" if each else None)
		name = py_name(local_name(struct, placement))
		which = "index: int, " if each else ""
		made  = [
			"",
			f"\tdef _make_{name}(self, {which}msg: Message, offset: int,"
			f" length: int) -> \"{py_name(placement.type_name or '')}\":",
			f'\t\t"""One element of {placement.path}, with its arguments."""',
			f"\t\treturn {make}(msg, offset, length{args})",
		]
		# The pass that finds the marks steps over this run, so what an
		# argument reads behind something of varying size is taken from the
		# ones it has: asked for them again, it asked itself (26.1940).
		return [*made, *self._marked_copy(struct, made)]

	def _step_over(self, placement: Placement, goal: str) -> list[str]:
		"""C's: past every element the size of this one at once (26.1990)."""
		if not traverse.one_size(self.resolved.structs, placement):
			return ["\t\t\tat += size", "\t\t\tn  += 1"]
		return [
			"\t\t\t# Every element is as long as this one.",
			f"\t\t\tby  = min({goal} - n, (self._len - at) // size)",
			"\t\t\tat += by * size",
			"\t\t\tn  += by",
		]

	def _steps(self, placement: Placement, at: str, end: str, size: str,
			n: str) -> tuple[str, str]:
		"""Whether an element may start at `at`, and whether one of `size`
		ends the walk: `traverse.passes_empty`."""
		if not traverse.passes_empty(self.resolved.structs, placement):
			return f"{at} < {end}", f"{size} == 0"
		return (f"{at} <= {end}",
		        f"({size} == 0 and {n} >= 8 * {end} + {traverse.EMPTIES})")

	def _made(self, struct: ResolvedStruct, placement: Placement,
			inner: str, index: str) -> str:
		"""What builds element `index` of this run, as far as the call's
		first argument of its own: its class, or `_maker`'s."""
		if not placement.arguments:
			return f"{inner}("
		if traverse.hands_its_index(placement):
			return (f"self._make_{py_name(local_name(struct, placement))}"
			        f"({index}, ")
		return f"self._make_{py_name(local_name(struct, placement))}("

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
		refused  = "DepthError" if limit < declared else "ConstraintError"
		made, handed = self._child(struct, placement)
		return [
			f"\t\tat = {start}",
			"\t\tif at < self._len and "
			f"{made}(self._msg, self._at + at, self._len - at{handed})"
			f".nesting > {min(declared, limit)}:",
			*([f"\t\t\tif {made}(self._msg, self._at + at,"
			   f" self._len - at{handed}).loops():",
			   f'\t\t\t\traise ConstraintError("{placement.path} links back'
			   ' to one it has passed")']
			  if limit < declared
			  and self._loops(self.resolved.structs[nested]) else []),
			f'\t\t\traise {refused}("{placement.path} nests too deep")',
		]

	def _child(self, struct: ResolvedStruct, placement: Placement,
			held: str = "self", index: str | None = None) -> tuple[str, str]:
		"""What builds this member's view, and the arguments it takes.

		`entry(block = hdr.block) e` (0068): the class's `_over` and each
		argument rendered in the PARENT over `held`. A member whose type
		takes none is built by its class, as it always was.
		"""
		nested = py_name(placement.type_name or "")
		if not placement.arguments:
			return nested, ""
		inner = self.resolved.structs[placement.type_name or ""]
		given = dict(placement.arguments)
		handed = ""
		for one in self._arguments(inner):
			source = given[one.name]
			# Held to the parameter's range where the type alone does not
			# say it fits (26.904).
			bounds = handed_range(struct, one, source)
			# `remaining` from the member's start (26.993).
			extra  = None
			start  = self._offset_expression(struct, placement)
			if start is not None and held == "self" \
					and re.search(r"\bremaining\b", source):
				room  = self._framed(struct, placement,
				                     f"self._len - ({start})")
				extra = {"remaining": f"max(0, {room})"}
			# Asked before it is marked: what `&&` joins is not looked for
			# in a marked one, and Python's `and` hands on an operand.
			source = asked_as_truths(source)
			whole  = exact.handed(self.resolved, struct, source)
			value  = (self._over_fields(struct, source, held, extra=extra)
			          if bounds is None else
			          f"max({bounds[0]}, min({bounds[1]},"
			          f" {self._over_fields(struct, whole, held, bounded=True, extra=extra)}))")
			value  = traverse.at_index(value, index, placement)
			handed += f", {self._argument_ident(one)}={value}"
		return f"{nested}._over", handed

	# -- members -------------------------------------------------------

	def _has_marker(self) -> bool:
		"""Whether anything here resolves its byte order from the data.

		`sys.byteorder` is what the host constant is built from, and importing
		it where nothing uses one is the noise `_delimited_imports` exists to
		avoid.
		"""
		return any(entry.placement.kind == "marker"
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries)

	def _has_float(self) -> bool:
		"""Whether any placement is an `f32` or `f64` (26.1350), imported only
		where used for `_uses_utf16`'s reason."""
		return any(entry.placement.scalar is not None
		           and _is_float(entry.placement.scalar)
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries) \
			or any(held.scalar is not None and _is_float(held.scalar)
			       for _, placement in self._tlv_items()
			       for held in self._typed_reads(placement))

	def _has_pad(self) -> bool:
		"""Whether any placement is `pad_to(n)` padding (0043), so the import
		is added only where the generated code uses it."""
		return any(entry.placement.pad_to is not None
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries)

	def _uses_utf16(self) -> tuple[bool, bool]:
		"""Whether any `[encoding]` names utf16le or utf16be (0044), each
		imported only where used for `_delimited_imports`' reason -- an unused
		import is a warning every caller's linter would raise (invariant 23)."""
		names = {getattr(attr.value, "name", None)
		         for struct in self.resolved.structs.values()
		         for entry in struct.entries
		         for attr in entry.placement.attrs
		         if attr.name == "encoding"}
		return ("utf16le" in names, "utf16be" in names)

	def _has_native_order(self) -> bool:
		"""Whether anything here is `endian native` (8.3).

		Imported only where used, for `_delimited_imports`' reason: an unused
		import is a warning in every linter a caller might run over this, and
		invariant 23 says generated code that warns teaches a reader to ignore
		warnings.
		"""
		return any(entry.placement.endian is ast.Endian.NATIVE
		           for struct in self.resolved.structs.values()
		           for entry in struct.entries)

	def _tlv_imports(self) -> list[str]:
		"""What reads a varint, and only that: a member, a `tlv` region's tag
		and its lengths each by their own encoding."""
		declared = {decl.name: decl for decl in self.schema.varints()}
		members  = [declared[entry.placement.varint]
		            for struct in self.resolved.structs.values()
		            for entry in struct.entries
		            if entry.placement.varint in declared]

		read: list[ast.VarintDecl | None] = [*members]
		for _, placement in self._tlv_items():
			assert placement.tlv_grammar is not None
			tag = self._tlv_tag_varint(placement)
			rules = placement.tlv_grammar.rules
			if placement.tlv_tag_bits is None \
					or any(rule.kind == "self_delimiting" for rule in rules):
				read.append(tag)
			read.extend(declared[rule.length_type] for rule in rules
			            if rule.kind == "prefixed"
			            and rule.length_type in declared)

		# And what a `known` item's value is read as (`situc.tlv_read`).
		typed   = [held.varint for _, placement in self._tlv_items()
		           for held in self._typed_reads(placement)
		           if held.varint is not None]
		read.extend(typed)

		order   = ("varint", "varint_be", "varint_bertag", "varint_bijective",
		           "varint_cbor", "varint_compactsize", "varint_der",
		           "varint_ebml", "varint_ebml_id", "varint_hpack",
		           "varint_lacing", "varint_lebprefix", "varint_lenenc",
		           "varint_quic",
		           "varint_sleb", "varint_utf8", "varint_websocket")
		# What an item writer puts: its tag by its own encoding where it is
		# a varint, and each varint length prefix (`_tlv_write`).
		puts:   list[ast.VarintDecl | None] = []
		valued: list[ast.VarintDecl] = []
		for _, placement in self._tlv_items():
			grammar = placement.tlv_grammar
			assert grammar is not None
			tag = self._tlv_tag_varint(placement)
			if tlv_write.writer_refusal(placement, grammar, tag) is not None:
				continue
			if placement.tlv_tag_bits is None:
				puts.append(tag)
			lengths_named = [rule.length_type for rule in grammar.rules
			                 if rule.kind == "prefixed"]
			if grammar.selector is None and grammar.length_type:
				lengths_named.append(grammar.length_type)
			puts.extend(declared[one] for one in lengths_named
			            if one in declared)
			if any(rule.kind == "self_delimiting" for rule in grammar.rules):
				read.append(tag)
			# And the value itself, where it is one (`_tlv_put_typed`).
			valued.extend(one.held.varint for one in tlv_write.typed(
				placement, self.schema, self.resolved.structs, tag)
				if one.held.varint is not None)
		puts.extend(valued)

		# And a region's `minimal` tag and lengths, held to one spelling.
		for shape in self.resolved.structs.values():
			for placement in shape.layout.placements:
				grammar = placement.tlv_grammar
				if grammar is None or not grammar.walkable:
					continue
				named = [placement.tlv_tag_varint, grammar.length_type,
				         *(rule.length_type for rule in grammar.rules)]
				members = [*members, *(declared[one] for one in named
				                       if one in declared)]
		reads   = {varint_stem(decl) for decl in read}
		lengths = {varint_stem(decl) for decl in [*members, *typed]
		           if decl.minimal}
		written = {varint_stem(decl) for decl in puts}
		needed  = [f"{stem}_get" for stem in order if stem in reads]
		needed += [f"{stem}_len" for stem in order if stem in lengths]
		needed += [f"{stem}_put" for stem in order if stem in written]
		if any(decl.transform is not None for decl in [*members, *typed]):
			needed.append("zigzag_decode")
		if any(decl.transform is not None for decl in valued):
			needed.append("zigzag_encode")
		return [f"\t{', '.join(needed)}," ] if needed else []

	def _indexed_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""An offset table, then the elements it reaches (section 9.3).

		The region answered `REGION` in the shared classifier and this backend
		said "not emitted by this backend yet" -- the fallthrough note, for the
		last construct no backend reached into.
		"""
		table = placement.index_table
		if table is None:
			return []

		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the region starts."]

		name    = py_name(local_name(struct, placement))
		width   = table.entry_bits // BITS_PER_BYTE
		element = self.resolved.structs.get(table.element or "")
		order   = self._order_argument(placement)

		count = self._count_expression(struct, placement)
		if count is None:
			if table.count_fixed is None:
				return ["", f"\t# {placement.path}: this backend cannot resolve"
				        " how many entries",
				        "\t# the table holds, so nothing below could be"
				        " bounded."]
			count = str(table.count_fixed)

		lines = [
			"",
			"\t@property",
			f"\tdef {name}_count(self) -> int:",
			f'\t\t"""How many entries the table holds.',
			"",
			f"\t\t`{placement.path}` is an offset table of {width}-byte"
			f" entries, then",
			"\t\tthe elements it reaches. Element N is one read of entry N"
			" plus a",
			"\t\tbase, whatever the elements weigh -- which is why `access`"
			" stays",
			"\t\tRandom through a region whose elements need not be the same"
			" size.",
			"",
			"\t\tInsertion is not an operation here: every offset after the",
			'\t\tinsertion point would have to move."""',
			f"\t\treturn {count}",
			"",
			f"\tdef {name}_offset(self, index: int) -> int:",
			f'\t\t"""The offset held in entry `index`, as written -- measured',
			f'\t\tfrom {self._index_base_noun(table)}."""',
			"\t\tself._check()",
			f"\t\tif not 0 <= index < self.{name}_count:",
			f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
			"",
			f"\t\tat = {start} + index * {width}",
			f"\t\tif at + {width} > self._len:",
			f'\t\t\traise BoundsError(f"entry {{index}} runs past the region")',
			"",
			f"\t\treturn int.from_bytes(self._span[at:at + {width}],"
			f" {order})",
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
		"""`at`: the element an entry reaches."""
		if element is None or (not element.layout.is_fixed_size
		                       and self._no_element_extent(element)):
			held = table.element or placement.type_name
			return ["", f"\t# No `{name}_at`: one `{held}` has no extent this"
			        " backend can",
			        "\t# compute, so an entry gives a position and not a view."
			        " The offsets",
			        "\t# are still readable above."]

		inner  = py_name(element.name)
		origin = (self._index_member_base(struct, table)
		          if table.base == "member" else
		          "0" if table.base == "message" else start)
		# A message-relative offset is measured from the buffer, not from this
		# frame, so the element is taken over the message rather than over the
		# region. `self._at` is where this view begins.
		anchor = ("0" if table.base == "message" else "self._at")

		return [
			"",
			f"\tdef {name}_at(self, index: int) -> {inner}:",
			f'\t\t"""Element `index`, whose offset is measured from',
			f'\t\t{self._index_base_noun(table)}."""',
			f"\t\tstart = {origin} + self.{name}_offset(index)",
			*self._index_element_extent(
				element, inner, anchor,
				*(self._child(struct, placement) if placement.arguments else ())),
		]

	def _index_member_base(self, struct: ResolvedStruct,
			table: IndexTable) -> str:
		found = self.resolved.find(f"{struct.name}.{table.base_member}")
		if found is None:
			return "0"
		return self._offset_expression(struct, found.placement) or "0"

	def _index_element_extent(self, element: ResolvedStruct, inner: str,
			anchor: str, make: str = "", args: str = "") -> list[str]:
		"""Narrow to one element, measuring it first where it varies."""
		make = make or inner
		# An offset from the message reaches as far as the message does
		# (26.1917).
		reach, within = (("self._len", "region") if anchor != "0" else
		                 ("len(self._msg.buffer)", "message"))
		if element.layout.is_fixed_size:
			return [
				f"\t\treturn {make}(self._msg, {anchor} + start,"
				f" {inner}.SIZE_BYTES{args})",
			]

		return [
			"",
			"\t\t# The extent is in the element's own bytes, so it takes a"
			" view to",
			"\t\t# read and a view is what it decides. Measure over the rest"
			" of the",
			"\t\t# region, then narrow.",
			f"\t\tif start > {reach}:",
			f'\t\t\traise BoundsError(f"element {{index}} starts past the'
			f' {within}")',
			f"\t\tprobe = {make}(self._msg, {anchor} + start,"
			f" {reach} - start{args})",
			f"\t\treturn {make}(self._msg, {anchor} + start, probe._extent"
			f"{args})",
		]

	def _tlv_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of tag-length-value items, walked as the schema describes them.

		The region answered `REGION` in the shared classifier and this backend
		said "not emitted by this backend yet" -- the fallthrough note, for the
		one construct section 9.7 makes the conformance gate.

		Iteration is a generator, which is where this backend departs from the
		other three on purpose: `for item in msg.fields()` is the shape a
		Python caller reaches for, and `first`/`next` is a cursor protocol
		three languages need because they have no other way to say it. Both are
		here -- the cursor because parity across backends is what makes them
		comparable, the generator because a module nobody enjoys using is a
		module nobody checks against the wire.
		"""
		grammar = placement.tlv_grammar
		if grammar is None or not grammar.walkable:
			return ["", f"\t# No accessors for {placement.path}: the region"
			        " says how its items are",
			        "\t# tagged and not how long their values are, so a walk"
			        " has nowhere to",
			        "\t# put the second item."]

		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the region starts."]

		name = py_name(local_name(struct, placement))

		item  = self._tlv_item_name(placement)
		lines = self._tlv_read(struct, placement, grammar, name)
		lines.extend(self._tlv_cursor(grammar, name, start, item,
		                              tlv_admitted_tags(placement),
		                              tlv_single_tags(placement),
		                              placement.tlv_ordered,
		                              tlv_typed_tags(self.schema, placement,
		                                             self.resolved.structs)))
		lines.extend(self._tlv_by_name(grammar, name, item))
		lines.extend(self._tlv_typed(placement, grammar, name, item))
		lines.extend(self._tlv_write(struct, placement, grammar, name))
		return lines

	def _tlv_write(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, name: str) -> list[str]:
		"""One item, written from its parts: C's `_write`, returning bytes.

		The tag's encoder is derived from `tag_decode` (`situc.tlv_write`)
		and held to the reader's own expressions, as in C, whose copy
		carries the reasoning. A part is held to 32 bits as the item's
		parts are in the other three, and to zero or more, which C's
		unsigned arguments are by type.
		"""
		tag_varint = self._tlv_tag_varint(placement)
		refused = tlv_write.writer_refusal(placement, grammar, tag_varint)
		if refused is not None:
			return ["", f"\t# No {name}_write: {refused}."]

		width = tlv_write.tag_bits(placement, tag_varint)
		found, _ = tlv_write.components(grammar, width)
		simple = not grammar.tag_decode
		handed = {one.name for one in found}
		order  = self._order_argument(placement)
		params = ", ".join(f"{part_argument(one.name)}: int" for one in found)
		lines = [
			"",
			"\t@staticmethod",
			f"\tdef {name}_write({params}, value: bytes) -> bytes:",
			f'\t\t"""One item of {placement.path}: the tag composed from its',
			"\t\tparts, the value's extent where its rule writes one, and the",
			"\t\tvalue. Raises ConstraintError where a part does not fit its",
			"\t\tbits or the value is not one its rule accepts. Parts carried",
			"\t\tfrom item to item are the caller's to compute.\"\"\"",
		]
		names = [part_argument(one.name) for one in found]
		lines += [f"\t\tif not all(0 <= one <= 0xFFFFFFFF for one in"
		          f" ({', '.join(names)},)):",
		          "\t\t\traise ConstraintError(\"a tag part is outside 32 bits\")"]
		# An extended part (26.1262) puts a value its bits hold, and no
		# label, in the tag; any other as the first extension whose range
		# holds it -- its label in the tag, the value less the bias after.
		plans = tlv_write.extensions(grammar, found, width)
		inner = {one.name: part_argument(one.name) for one in found}
		for plan in plans:
			value = part_argument(plan.part)
			inner[plan.part] = f"tag_{value}"
			lines += [f"\t\ttag_{value} = {value}",
			          f'\t\text_{value} = b""']
			reserved = [f"{value} >= {plan.direct}"] + [
				f"{value} == {label}" for label in plan.labels]
			lines.append(f"\t\tif {' or '.join(reserved)}:")
			for index, (label, wide, bias) in enumerate(plan.cases):
				lines += [
					f"\t\t\t{'if' if index == 0 else 'elif'} {bias} <= {value}"
					f" <= {bias + (1 << 8 * wide) - 1}:",
					f"\t\t\t\ttag_{value} = {label}",
					f"\t\t\t\text_{value} = ({value} - {bias}).to_bytes({wide},"
					f" {order})",
				]
			lines += ["\t\t\telse:",
			          f'\t\t\t\traise ConstraintError(f"{value} {{{value}}} fits'
			          ' no extension")']
		if not simple:
			composed = " | ".join(f"({inner[one.name]} << {one.shift})"
			                      if one.shift else inner[one.name]
			                      for one in found)
			lines.append(f"\t\ttag = {composed}")
		if width < 64:
			lines += [f"\t\tif tag > {(1 << width) - 1}:",
			          "\t\t\traise ConstraintError(f\"tag {tag} is wider than"
			          f" {width} bits\")"]
		back = [f"({_pythonic(part.source)}) & 0xFFFFFFFF != {inner[part.name]}"
		        for part in grammar.tag_decode if part.name in handed]
		if back:
			lines += [f"\t\tif {' or '.join(back)}:",
			          "\t\t\traise ConstraintError(\"a part does not fit"
			          " its bits in the tag\")"]
		wanted = set()
		if grammar.selector is not None:
			wanted.add(grammar.selector)
		for rule in grammar.rules:
			if rule.kind == "computed" and rule.source is not None:
				wanted |= {part.name for part in grammar.tag_decode
				           if re.search(rf"\b{re.escape(part.name)}\b",
				                        rule.source)}
		lines += [f"\t\t{part_argument(part.name)} = ({_pythonic(part.source)}) & 0xFFFFFFFF"
		          for part in grammar.tag_decode
		          if part.name in wanted and part.name not in handed]
		lines.append("\t\thead = bytearray(32)")
		if placement.tlv_tag_bits is not None:
			wide = (width + 7) // BITS_PER_BYTE
			lines += [f"\t\thead[0:{wide}] = tag.to_bytes({wide}, {order})",
			          f"\t\tat = {wide}"]
		else:
			tail = varint_put_tail(tag_varint) if tag_varint else ""
			lines += [f"\t\tat = {varint_stem(tag_varint)}_put(head, 0, tag{tail})",
			          "\t\tif at == 0:",
			          "\t\t\traise ConstraintError(f\"tag {tag} has no encoding\")"]
		for plan in plans:
			lines += [f"\t\thead[at:at + len(ext_{part_argument(plan.part)})] = ext_{part_argument(plan.part)}",
			          f"\t\tat = at + len(ext_{part_argument(plan.part)})"]
		if grammar.selector is None:
			lines += self._tlv_put_length(grammar.length_type or "u8", "\t\t",
			                              placement)
		else:
			first = True
			for rule in grammar.rules:
				if rule.label is None:
					continue
				lines.append(f"\t\t{'if' if first else 'elif'}"
				             f" {part_argument(grammar.selector)} == {rule.label}:")
				lines += self._tlv_put_rule(struct, grammar, rule, tag_varint,
				                            placement)
				first = False
			default = next((rule for rule in grammar.rules
			                if rule.label is None), None)
			lines.append("\t\telse:" if not first else "\t\tif True:")
			if default is None:
				lines += ["\t\t\traise ConstraintError(",
				          f'\t\t\t\tf"wire type {{{part_argument(grammar.selector or "")}}} is not one'
				          ' this schema sizes")']
			else:
				lines += self._tlv_put_rule(struct, grammar, default,
				                            tag_varint, placement)
		lines.append("\t\treturn bytes(head[:at]) + bytes(value)")
		for item, values in tlv_write.named(grammar, found):
			args = ", ".join(str(value) for value in values)
			lines += [
				"",
				"\t@staticmethod",
				f"\tdef {name}_write_{py_name(item)}(value: bytes) -> bytes:",
				f'\t\t"""One `{item}` item: `{name}_write` with the parts the',
				'\t\tschema\'s `known` entry states."""',
				f"\t\treturn {py_name(struct.name)}.{name}_write({args}, value)",
			]
		lines += self._tlv_put_typed(struct, placement, name)
		return lines

	def _tlv_put_typed(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""C's `_tlv_put_typed`: a `known` item written from its value."""
		lines: list[str] = []
		for one in tlv_write.typed(placement, self.schema,
		                           self.resolved.structs,
		                           self._tlv_tag_varint(placement)):
			held  = one.held
			known = held.known
			hint  = self._typed_hint(held)
			write = f"{py_name(struct.name)}.{name}_write_{py_name(known.name)}"
			self._run_put = self._run_put or held.run
			lines += [
				"",
				"\t@staticmethod",
				*([f"\tdef {name}_put_{py_name(known.name)}("
				   f"values: Iterable[{hint}]) -> bytes:",
				   f'\t\t"""One `{known.name}` item holding `values`, one after',
				   "\t\tanother. Raises ConstraintError where the type has no",
				   '\t\tspelling for one of them."""',
				   "\t\theld = bytearray()",
				   "\t\tfor value in values:",
				   *("\t" + line for line in self._typed_put(held, placement)),
				   "\t\t\theld += one",
				   f"\t\treturn {write}(bytes(held))"] if held.run else
				  [f"\tdef {name}_put_{py_name(known.name)}(value: {hint})"
				   " -> bytes:",
				   f'\t\t"""One `{known.name}` item holding `value`, one',
				   f"\t\t`{known.type_name}`. Raises ConstraintError where the",
				   '\t\ttype has no spelling for it."""',
				   *self._typed_put(held, placement),
				   f"\t\treturn {write}(one)"]),
			]
		return lines

	def _typed_put(self, held: TypedRead, placement: Placement) -> list[str]:
		"""`value` spelled as `one`, the bytes of it."""
		scalar, declared = held.scalar, held.varint
		if scalar is not None and _is_float(scalar):
			return [f"\t\tone = float_to_bits(value, {scalar.bits}).to_bytes("
			        f"{held.width}, {self._order_argument(placement)})"]
		zigzag = declared is not None \
			and declared.transform is ast.VarintTransform.ZIGZAG
		if scalar is not None:
			low  = -(1 << (scalar.bits - 1)) if scalar.signed else 0
			high = low + (1 << scalar.bits) - 1
		else:
			low  = -(1 << 63) if zigzag else 0
			high = low + (1 << 64) - 1
		if not zigzag and declared is not None and declared.max_bits < 64:
			high = min(high, (1 << declared.max_bits) - 1)
		lines = [
			"\t\traw = int(value)",
			f"\t\tif not {low} <= raw <= {high}:",
			f'\t\t\traise ConstraintError(f"{{raw}} is no `{held.known.type_name}`")',
		]
		if declared is not None:
			spelled = ("zigzag_encode(raw)" if zigzag
			           else f"raw & {hex((1 << 64) - 1)}" if low else "raw")
			return [
				*lines,
				"\t\troom = bytearray(16)",
				f"\t\tused = {varint_stem(declared)}_put(room, 0, {spelled}"
				f"{varint_put_tail(declared)})",
				"\t\tif used == 0:",
				'\t\t\traise ConstraintError(f"{raw} has no encoding")',
				"\t\tone = bytes(room[:used])",
			]
		size = "(raw.bit_length() + 7) // 8" if held.element == "number" \
			else str(held.width)
		return [
			*lines,
			f"\t\tone = raw.to_bytes({size}, {self._order_argument(placement)}"
			+ (", signed=True)" if low else ")"),
		]

	def _tlv_put_length(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: the value's length in T, ahead of it."""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)
		if declared is not None:
			bound = [
				f"{indent}if len(value) > {(1 << declared.max_bits) - 1}:",
				f'{indent}\traise ConstraintError("the value is longer than'
				' its length can say")'] if declared.max_bits < 32 else []
			return [
				*bound,
				f"{indent}used = {varint_stem(declared)}_put(head, at,"
				f" len(value){varint_put_tail(declared)})",
				f"{indent}if used == 0:",
				f'{indent}\traise ConstraintError("the value\'s length has no'
				' encoding")',
				f"{indent}at = at + used",
			]
		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		order  = self._order_argument(placement)
		return [
			f"{indent}if len(value) > {(1 << (8 * width)) - 1}:",
			f'{indent}\traise ConstraintError("the value is longer than its'
			' length can say")',
			f"{indent}head[at:at + {width}] = len(value).to_bytes({width},"
			f" {order})",
			f"{indent}at = at + {width}",
		]

	def _tlv_put_rule(self, struct: ResolvedStruct, grammar: TlvGrammar,
			rule: ValueRule, tag_varint: ast.VarintDecl | None,
			placement: Placement) -> list[str]:
		"""One arm of the writer's dispatch: the value held to its rule."""
		refuse = ('\t\t\t\traise ConstraintError("the value is not one'
		          ' this rule accepts")')
		if rule.kind == "fixed":
			return [f"\t\t\tif len(value) != {rule.size}:", refuse]
		if rule.kind == "computed":
			assert rule.source is not None
			rendered = self._over_fields(
				struct, rule.source, "self", bounded=True,
				extra = {part.name: part_argument(part.name) for part in grammar.tag_decode})
			return [f"\t\t\tif nonneg({rendered}) != len(value):", refuse]
		if rule.kind == "self_delimiting":
			return [
				f"\t\t\tcarried = {varint_stem(tag_varint)}_get(bytes(value),"
				f" 0, {varint_limits(tag_varint)})",
				"\t\t\tif carried is None or carried[1] != len(value)"
				" or not value:",
				refuse,
			]
		if rule.kind == "error":
			return ["\t\t\traise ConstraintError(",
			        f'\t\t\t\tf"wire type {{{part_argument(grammar.selector or "")}}} is not one'
			        ' this schema sizes")']
		return self._tlv_put_length(rule.length_type or "u8", "\t\t\t",
		                            placement)

	def _tlv_item_class(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar) -> list[str]:
		"""The item, at module scope beside the struct classes.

		`__slots__` and a written-out `__init__` rather than a dataclass. A
		dataclass resolves its annotations through `sys.modules[cls.__module__]`
		under `from __future__ import annotations`, so a module loaded any way
		that does not register it there -- `exec_module` on a spec, which is
		how the example suite loads these -- raises on the class body. A
		generated module should not care how it was imported.
		"""
		fields = (["at", "next", "tag"]
		          + [part_name(part.name) for part in grammar.tag_decode]
		          + [part_name(part.name) for part in grammar.tag_running]
		          + ["value_at", "value_len"])
		width  = max(len(name) for name in fields)
		listed = ", ".join(f'"{name}"' for name in fields)
		noted  = {part_name(part.name): part.source
		          for part in grammar.tag_decode}
		noted.update({part_name(part.name): f"carried: {part.source}"
		              for part in grammar.tag_running})

		return [
			"",
			"",
			f"class {self._tlv_item_name(placement)}:",
			f'\t"""One item of {placement.path}, and where the next starts.',
			"",
			"\tThe decoded parts are named by the schema; a backend inventing",
			'\tits own would be describing protobuf rather than this region."""',
			"",
			f"\t__slots__ = ({listed},)",
			"",
			f"\tdef __init__(self, {', '.join(f'{name}: int' for name in fields)}"
			f") -> None:",
			*[f"\t\tself.{name.ljust(width)} = {name}"
			  + (f"\t# {noted[name]}" if name in noted else "")
			  for name in fields],
			"",
			"\tdef __repr__(self) -> str:",
			f'\t\treturn ("{self._tlv_item_name(placement)}("',
			*[f'\t\t        f"{name}={{self.{name}}}'
			  + (')")' if name == fields[-1] else ', "') for name in fields],
			"",
		]

	def _tlv_tag_varint(self, placement: Placement) -> ast.VarintDecl | None:
		return next((decl for decl in self.schema.varints()
		             if decl.name == placement.tlv_tag_varint), None)

	def _tlv_item_name(self, placement: Placement) -> str:
		holder = placement.path.partition(".")[0]
		return f"{py_name(holder)}_{py_name(placement.name)}_item"

	def _tlv_tag_read(self, placement: Placement, tag_varint: ast.VarintDecl | None) -> list[str]:
		"""The tag, read as the type the schema named (26.664).

		A declared varint by its own encoding; a scalar as that scalar, in
		the region's byte order. C's copy carries the reasoning.
		"""
		bits = placement.tlv_tag_bits
		if bits is None:
			return [
				f"\t\tread = {varint_stem(tag_varint)}_get(data, at,"
				f" {varint_limits(tag_varint)})",
				"\t\tif read is None:",
				f'\t\t\traise BoundsError(f"the tag at {{at}} runs past'
				f' the region")',
				"\t\ttag, used = read",
				*self._tlv_spelled(tag_varint, "tag", "\t\t"),
			]

		width = (bits + 7) // BITS_PER_BYTE
		order = self._order_argument(placement)
		return [
			f"\t\tif len(data) - at < {width}:",
			f'\t\t\traise BoundsError(f"the tag at {{at}} runs past the'
			f' region")',
			f"\t\ttag  = int.from_bytes(data[at:at + {width}], {order})",
			f"\t\tused = {width}",
		]

	def _tlv_carried(self, struct: ResolvedStruct, grammar: TlvGrammar,
			part: TagPart) -> str:
		"""One carried value, over `previous` and this item's own parts.

		The parts are recomputed here as the dispatch recomputes the
		selector, so the expression reads `tag` through them. Bounded
		leaves and one clamp (14.2b), matching the other three.
		"""
		leaves = {one.name: (f"part_{one.name}" if grammar.extend
		                     else f"({one.source})")
		          for one in grammar.tag_decode}
		leaves["previous"] = f"{part.name}_in"
		return "nonneg(" + self._over_fields(
			struct, part.source, "self", bounded=True, extra=leaves) + ")"

	def _tlv_extensions(self, grammar: TlvGrammar,
			placement: Placement) -> list[str]:
		"""The parts as locals, those `tag_extend` names read on from after
		the tag into `used` (C's copy, 26.1262). Nothing where a region has
		no extension, whose parts stay expressions over the tag."""
		if not grammar.extend:
			return []
		lines = [f"\t\tpart_{part.name} = ({_pythonic(part.source)})"
		         for part in grammar.tag_decode]
		order = self._order_argument(placement)
		for part, cases in grammar.extend:
			for index, (label, wide, bias) in enumerate(cases):
				lines += [
					f"\t\t{'if' if index == 0 else 'elif'} part_{part} == {label}:",
					f"\t\t\tif len(data) - (at + used) < {wide}:",
					'\t\t\t\traise BoundsError(f"an extended tag part at'
					' {at} runs past the region")',
					f"\t\t\tpart_{part} = int.from_bytes(data[at + used:at + used"
					f" + {wide}], {order}) + {bias}",
					# The largest an item has room for, as in the other
					# three (26.1955).
					*([f"\t\t\tpart_{part} = min(part_{part}, 0xFFFFFFFF)"]
					  if wide >= 4 else []),
					f"\t\t\tused = used + {wide}",
				]
		return lines

	def _tlv_read(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, name: str) -> list[str]:
		"""Read the item at `at`: its tag, its parts, and where its value ends."""
		item     = self._tlv_item_name(placement)
		tag_varint = self._tlv_tag_varint(placement)
		# `_pythonic`, because the schema's operators are C's: `/` is
		# integer division there and float division here, so a part with
		# `n / 13` in it came out 0.846 and the dispatch compared it
		# against 0. The same translation the size expressions get, and
		# this splice was the one path that bypassed it (26.666).
		#
		# A part past the 32 bits the other three have for it is the largest
		# of them, which is no field `known` names (26.1955).
		wide     = tlv_wide_parts(grammar, tag_varint, placement.tlv_tag_bits)
		held     = {part.name: (f"part_{part.name}" if grammar.extend
		                        else f"({_pythonic(part.source)})")
		            for part in grammar.tag_decode}
		decoded  = [(f"\t\t\t{part_name(part.name)} = min({held[part.name]}, 0xFFFFFFFF),"
		             if part.name in wide else
		             f"\t\t\t{part_name(part.name)} = {held[part.name]},")
		            for part in grammar.tag_decode]
		carried  = "".join(f", {part.name}_in: int"
		                   for part in grammar.tag_running)
		decoded += [f"\t\t\t{part_name(part.name)} = "
		            f"{self._tlv_carried(struct, grammar, part)},"
		            for part in grammar.tag_running]

		lines = [
			"",
			f"\tdef _{name}_read(self, at: int{carried}) -> \"{item}\":",
			f'\t\t"""The item at `at`.',
			"",
			"\t\tRaises BoundsError where the region ends or an item runs past",
			"\t\tit, and ConstraintError for a wire type this schema does not",
			'\t\tdescribe."""',
			"\t\tdata = self._span",
			"\t\tif at >= len(data):",
			f'\t\t\traise BoundsError(f"no item at {{at}}: the region ends at'
			f' {{len(data)}}")',
			"",
			*self._tlv_tag_read(placement, tag_varint),
			# The tag `end` names closes the region (26.1261).
			*([f"\t\tif tag == {grammar.end}:",
			   '\t\t\traise BoundsError(f"the region ends at {at}")']
			  if grammar.end is not None else []),
			*self._tlv_extensions(grammar, placement),
			"\t\tstart = at",
			"\t\tat = at + used",
			"",
		]

		lines.extend(self._tlv_value_extent(struct, grammar, tag_varint,
		                                    placement))
		lines.extend([
			"",
			"\t\tif size > len(data) - at:",
			f'\t\t\traise BoundsError(f"an item of {{size}} bytes at {{at}}'
			f' runs past the region")',
			"",
			f"\t\treturn {item}(",
			"\t\t\tat = start,",
			"\t\t\tnext = at + size,",
			"\t\t\ttag = tag,",
			*decoded,
			"\t\t\tvalue_at = at,",
			"\t\t\tvalue_len = size,",
			"\t\t)",
		])
		if grammar.end is not None:
			reading = ["\t\t\treturn 0" if "raise BoundsError(" in line
			           else line
			           for line in self._tlv_tag_read(placement, tag_varint)
			           if not line.lstrip().startswith("f\"")]
			lines += [
				"",
				f"\tdef _{name}_end_len(self, at: int) -> int:",
				f'\t\t"""The length of the end tag at `at`, or 0 where the'
				' bytes',
				'\t\tthere are not it."""',
				"\t\tdata = self._span",
				*reading,
				f"\t\treturn used if tag == {grammar.end} else 0",
				"",
				f"\tdef _{name}_len(self) -> int:",
				f'\t\t"""How many bytes `{name}` occupies, its end tag included:',
				'\t\twhat places a member after it (26.1261)."""',
				f"\t\tbegin = {self._offset_expression(struct, placement)}",
				"\t\tend = begin",
				f"\t\tfor item in self.{name}():",
				"\t\t\tend = item.next",
				"\t\tif begin > len(self._span):",
				"\t\t\treturn 0",
				f"\t\tmarker = self._{name}_end_len(end)",
				"\t\tif end < len(self._span) and marker:",
				"\t\t\treturn end + marker - begin",
				"\t\treturn len(self._span) - begin",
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
		lines = [f"\t\tchosen = part_{selector.name}"
		         if selector and grammar.extend else
		         f"\t\tchosen = "
		         f"({_pythonic(selector.source) if selector else 'tag'})"]

		first = True
		for rule in grammar.rules:
			if rule.label is None:
				continue
			lines.append(f"\t\t{'if' if first else 'elif'} chosen"
			             f" == {rule.label}:")
			lines.extend(self._tlv_one_rule(struct, grammar, rule, tag_varint,
			                                placement))
			first = False

		default = next((rule for rule in grammar.rules if rule.label is None),
		               None)
		lines.append("\t\telse:" if not first else "\t\tif True:")
		if default is None or default.kind == "error":
			lines.extend([
				"\t\t\t# `default: error`: a wire type this schema does not",
				"\t\t\t# describe, so where the value ends is not knowable.",
				"\t\t\traise ConstraintError(",
				'\t\t\t\tf"wire type {chosen} is not one this schema sizes")',
			])
		else:
			lines.extend(self._tlv_one_rule(struct, grammar, default,
			                                tag_varint, placement))
		return lines

	def _tlv_one_rule(self, struct: ResolvedStruct, grammar: TlvGrammar,
			rule: ValueRule, tag_varint: ast.VarintDecl | None,
			placement: Placement) -> list[str]:
		if rule.kind == "fixed":
			return [f"\t\t\tsize = {rule.size}"]

		if rule.kind == "computed":
			# The tag's own parts are the leaves, recomputed here as the
			# dispatch above recomputes the selector. Bounded leaves and one
			# clamp (14.2b), matching the other three: a part is whatever the
			# tag said.
			assert rule.source is not None
			rendered = self._over_fields(
				struct, rule.source, "self", bounded=True,
				# Raw here on purpose: `_over_fields` translates the
				# whole rendered string afterwards, so a part spliced in
				# as a leaf is translated with it. Translating twice
				# would turn `//` into `////`.
				extra = {part.name: (f"part_{part.name}" if grammar.extend
				                     else f"({part.source})")
				         for part in grammar.tag_decode})
			return [f"\t\t\tsize = nonneg({rendered})"]
		if rule.kind == "error":
			return ["\t\t\traise ConstraintError(",
			        '\t\t\t\tf"wire type {chosen} is not one this schema sizes")']
		if rule.kind == "self_delimiting":
			# The value carries its own extent, so reading it is measuring it.
			return [
				f"\t\t\tcarried = {varint_stem(tag_varint)}_get(data, at,"
				f" {varint_limits(tag_varint)})",
				"\t\t\tif carried is None:",
				'\t\t\t\traise BoundsError(',
				'\t\t\t\t\tf"a self-delimiting value at {at} runs past the'
				' region")',
				*self._tlv_spelled(tag_varint, "carried[0]", "\t\t\t"),
				"\t\t\tsize = carried[1]",
			]
		return self._tlv_prefixed_size(rule.length_type or "u8", "\t\t\t",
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
			f"{indent}if {'used' if held != 'carried[0]' else 'carried[1]'}"
			f" != {varint_stem(declared)}_len({varint_measure(declared, held)}):",
			f"{indent}\traise ConstraintError(",
			f'{indent}\t\tf"a number at {{at}} is spelled longer than it needs")',
		]

	def _tlv_prefixed_size(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: a length in T, then that many bytes.

		The placement rather than its endian, because the order may not be
		static: 26.833. All four backends thread it this way so that the
		tag, the length and a table entry cannot disagree.
		"""
		order = self._order_argument(placement)
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)

		if declared is not None:
			return [
				f"{indent}prefix = {varint_stem(declared)}_get(data, at,"
				f" {varint_limits(declared)})",
				f"{indent}if prefix is None:",
				f'{indent}\traise BoundsError(',
				f'{indent}\t\tf"a length prefix at {{at}} runs past the region")',
				f"{indent}length, used = prefix",
				f"{indent}at = at + used",
				f"{indent}if length > len(data) - at:",
				f'{indent}\traise BoundsError(',
				f'{indent}\t\tf"a value of {{length}} bytes at {{at}} runs past'
				f' the region")',
				*self._tlv_spelled(declared, "length", indent),
				f"{indent}size = length",
			]

		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		return [
			f"{indent}if len(data) - at < {width}:",
			f'{indent}\traise BoundsError(',
			f'{indent}\t\tf"a length prefix at {{at}} runs past the region")',
			f"{indent}size = int.from_bytes(data[at:at + {width}], {order})",
			f"{indent}at = at + {width}",
		]

	def _tlv_cursor(self, grammar: TlvGrammar, name: str, start: str,
			item: str, admitted: tuple[int, ...] | None = None,
			single: tuple[int, ...] = (), ordered: bool = False,
			typed: tuple[TypedTag, ...] = ()) -> list[str]:
		"""The cursor, the generator over it, and the value's bytes.

		Annotated, like everything else this backend emits. These were not,
		so a caller who runs mypy over the module -- which is the only way a
		type hint is worth writing -- got `no-untyped-def` on the walk and
		`no-untyped-call` at every use of it (26.35).
		"""
		seeds  = "".join(", 0" for _ in grammar.tag_running)
		onward = "".join(f", item.{part_name(part.name)}"
		                 for part in grammar.tag_running)
		keyed  = f"item.{part_name(grammar.identity)}" if grammar.identity else "item.tag"
		# No trailing tabs on the blank line: the generated module is held
		# to this tree's own whitespace rules, and a docstring built by
		# joining indented fragments is where one gets left behind.
		seeded = ('\n\n\t\tThe carried values start at zero, which is what'
		          ' makes the first\n\t\titem\'s own delta its first number.'
		          if grammar.tag_running else "")
		return [
			"",
			f"\tdef {name}_first(self) -> {item}:",
			f'\t\t"""The first item. Raises BoundsError if the region is'
			f' empty.{seeded}"""',
			f"\t\treturn self._{name}_read({start}{seeds})",
			"",
			f"\tdef {name}_next(self, item: {item}) -> {item}:",
			f'\t\t"""The item after this one."""',
			f"\t\treturn self._{name}_read(item.next{onward})",
			"",
			f"\tdef {name}_value(self, item: {item}) -> memoryview:",
			f'\t\t"""This item\'s value. Zero copy, like every other read'
			f' here."""',
			"\t\treturn self._span[item.value_at:item.value_at + item.value_len]",
			"",
			f"\tdef {name}(self) -> Iterator[{item}]:",
			f'\t\t"""Every item, in order.',
			"",
			"\t\tA generator: the region is walked either way, and stopping",
			"\t\tearly should not have cost a walk to the end. Ends at the",
			'\t\tfirst item that does not parse, like the cursor does."""',
			f"\t\ttry:",
			f"\t\t\titem = self.{name}_first()",
			"\t\t\twhile True:",
			"\t\t\t\tyield item",
			f"\t\t\t\titem = self.{name}_next(item)",
			"\t\texcept (BoundsError, ConstraintError):",
			"\t\t\treturn",
			"",
			# A property, like every other count this backend emits. It was a
			# method here alone -- `view.cells_count` beside
			# `view.fields_count()` -- which is one question with two spellings
			# in one language, found by asking the four backends the same
			# question and having to spell this one differently.
			"\t@property",
			f"\tdef {name}_count(self) -> int:",
			f'\t\t"""How many items are present. A walk: nothing in the region',
			'\t\trecords a count."""',
			f"\t\treturn sum(1 for _ in self.{name}())",
			"",
			# What `validate` asks and the count cannot say: the generator
			# stops at the first item it cannot read, so a cut item and a
			# `default: error` arm both read as the region ending there
			# (26.737). A property because `validate` relabels an access
			# that raises, `_ = self.x`, with the member's id.
			"\t@property",
			f"\tdef {name}_whole(self) -> None:",
			f'\t\t"""Raise unless the items fill the region exactly: the'
			' error that',
			"\t\tstopped the walk -- BoundsError for an item the frame cuts"
			" short,",
			"\t\tConstraintError for one the schema says is an error"
			+ ('."""' if not (admitted or single or ordered) else ", or"),
			*(["\t\tfor a tag outside `known`, which `unknown = error`"
			   + (" refuses, or" if single or ordered else ' refuses."""')]
			  if admitted else []),
			*(["\t\tfor a second item with a tag `duplicate_tags = error`"
			   + (" admits once, or" if ordered else ' admits once."""')]
			  if single else []),
			*(['\t\tfor an item out of `ordering = ascending` order."""']
			  if ordered else []),
			*([f"\t\tself.{name}_whole_within(0)", "",
			   f"\tdef {name}_whole_within(self, situ_deep: int) -> None:",
			   f'\t\t"""`{name}_whole`, `situ_deep` messages down."""']
			  if any(one.bound is not None for one in typed) else []),
			f"\t\tend = {start}",
			# 26.740: one count per tag admitted once, in the same walk.
			*([f"\t\tseen: dict[int, int] = {{}}"] if single else []),
			*(["\t\tlast = 0"] if ordered else []),
			"\t\ttry:",
			f"\t\t\titem = self.{name}_first()",
			"\t\t\twhile True:",
			# 26.738: matched on decision 0023's part, as `find` is.
			*([f"\t\t\t\tif {keyed} not in {set(admitted)!r}:",
			   f'\t\t\t\t\traise ConstraintError(f"{name}: tag'
			   f' {{{keyed}}} is not one `known` names")']
			  if admitted else []),
			*([f"\t\t\t\tif {keyed} in {set(single)!r}:",
			   f"\t\t\t\t\tseen[{keyed}] = seen.get({keyed}, 0) + 1",
			   f"\t\t\t\t\tif seen[{keyed}] > 1:",
			   f'\t\t\t\t\t\traise ConstraintError(f"{name}: tag'
			   f' {{{keyed}}} appears more than once")']
			  if single else []),
			*([f"\t\t\t\tif {keyed} < last:",
			   f'\t\t\t\t\traise ConstraintError(f"{name}: tag'
			   f' {{{keyed}}} after {{last}}, against `ordering = ascending`")',
			   f"\t\t\t\tlast = {keyed}"] if ordered else []),
			*[line for one in typed for line in _typed_check(
				one, keyed, name, grammar.selector)],
			"\t\t\t\tend  = item.next",
			f"\t\t\t\titem = self.{name}_next(item)",
			"\t\texcept (BoundsError, ConstraintError):",
			"\t\t\tif end >= len(self._span):",
			"\t\t\t\treturn",
			*([f"\t\t\tif self._{name}_end_len(end):",
			   "\t\t\t\treturn"] if grammar.end is not None else []),
			"\t\t\traise",
		]

	def _tlv_by_name(self, grammar: TlvGrammar, name: str,
			item: str) -> list[str]:
		"""`find`, and one accessor per tag the schema names."""
		if not grammar.known:
			return []

		keyed = f"item.{part_name(grammar.identity)}" if grammar.identity else "item.tag"
		named = (f"the part `{grammar.identity}` decodes to" if grammar.identity
		         else "the raw tag")

		lines = [
			"",
			f"\tdef {name}_find(self, tag: int) -> {item}:",
			f'\t\t"""The first item whose tag is `tag`, matched against {named}',
			"\t\t(decision 0023).",
			"",
			"\t\tO(n): the region is walked from the start, which is what",
			'\t\t`access = Sequential` costs."""',
			f"\t\tfor item in self.{name}():",
			f"\t\t\tif {keyed} == tag:",
			"\t\t\t\treturn item",
			f'\t\traise BoundsError(f"no item with tag {{tag}} in this region")',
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
				f"\tdef {py_name(known.name)}(self) -> {item}:",
				f'\t\t"""`{known.name}`: {described}."""',
				f"\t\treturn self.{name}_find({known.tag})",
			])

		return lines

	def _typed_reads(self, placement: Placement) -> tuple[TypedRead, ...]:
		"""How each `known` item of a region is read as its `type`."""
		return tlv_read.typed_reads(placement, self.schema,
		                            self.resolved.structs,
		                            self._tlv_tag_varint(placement))

	def _tlv_typed(self, placement: Placement, grammar: TlvGrammar, name: str,
			item: str) -> list[str]:
		"""A `known` item's value, read as its `type` (`situc.tlv_read`)."""
		keyed = f"item.{part_name(grammar.identity)}" if grammar.identity else "item.tag"
		lines: list[str] = []
		for held in self._typed_reads(placement):
			known  = held.known
			said   = known.type_name
			unlike = [f"{keyed} != {known.tag}"]
			if held.wires is not None:
				labels = ", ".join(str(label) for label in held.wires)
				unlike.append(f"item.{part_name(grammar.selector or '')} not in ({labels},)")
			self._next_emitted = self._next_emitted or held.run
			lines += [
				"",
				*([f"\tdef {name}_next_{known.name}(self, item: {item},",
				   f"\t\t\tcursor: _situ_cursor) -> {self._typed_hint(held)}:",
				   f'\t\t"""The next `{said}` in the value of a `{known.name}`',
				   "\t\titem: the first for a new `Cursor()`, BoundsError once the",
				   "\t\tvalue is over. ConstraintError where the item is not one",
				   '\t\tof these, or its value ends inside an element."""']
				  if held.run else
				  [f"\tdef {name}_value_{known.name}(self,"
				   f" item: {item}) -> {self._typed_hint(held)}:",
				   f'\t\t"""The value of a `{known.name}` item, one `{said}`.',
				   "",
				   "\t\tRaises ConstraintError where the item is not one of these,",
				   '\t\tor its value is not exactly one."""']),
				"\t\tself._check()",
				f"\t\tif {' or '.join(unlike)}:",
				"\t\t\traise ConstraintError(",
				f'\t\t\t\tf"the item at {{item.at}} is no `{known.name}`")',
				*(["\t\tif cursor.at >= item.value_len:",
				   f'\t\t\traise BoundsError("no more `{said}` in this value")',
				   "\t\tat   = item.value_at + cursor.at",
				   "\t\troom = item.value_len - cursor.at"] if held.run else
				  ["\t\tat = item.value_at"]),
				*self._typed_value(held, placement),
			]
		return lines

	def _typed_hint(self, held: TypedRead) -> str:
		"""What a typed read hands back."""
		if held.element == "struct":
			return py_name(held.known.type_name or "")
		if held.enum is not None:
			return f"{py_name(held.enum)} | int"
		return ("float" if held.scalar is not None and _is_float(held.scalar)
		        else "int")

	def _typed_value(self, held: TypedRead,
			placement: Placement) -> list[str]:
		"""The body: the value held to its extent, and read."""
		wrong = ["\t\t\traise ConstraintError(",
		         f'\t\t\t\tf"the value at {{at}} does not hold a whole'
		         f' `{held.known.type_name}`")' if held.run else
		         f'\t\t\t\tf"the value at {{at}} is {{item.value_len}} bytes,'
		         f' and not one `{held.known.type_name}`")']

		def on(width: str) -> list[str]:
			return ([f"\t\tcursor.at += {width}", "\t\tcursor.n  += 1"]
			        if held.run else [])

		def named(value: str) -> str:
			return (f"as_enum({py_name(held.enum)}, {value})"
			        if held.enum is not None else value)

		if held.element == "varint":
			assert held.varint is not None
			value = ("zigzag_decode(raw)" if held.varint.transform
			         is ast.VarintTransform.ZIGZAG else "raw")
			if held.scalar is not None:
				value = f"{value} & {hex((1 << held.scalar.bits) - 1)}"
				if held.scalar.signed:
					sign  = hex(1 << (held.scalar.bits - 1))
					value = f"(({value}) ^ {sign}) - {sign}"
			end = "at + room" if held.run else "at + item.value_len"
			return [
				f"\t\tread = {varint_stem(held.varint)}_get(self._span[:{end}],"
				f" at, {varint_limits(held.varint)})",
				"\t\tif read is None"
				+ ("" if held.run else " or read[1] != item.value_len") + ":",
				*wrong,
				"\t\traw, used = read",
				*self._tlv_spelled(held.varint, "raw", "\t\t"),
				*on("used"),
				f"\t\treturn {named(value)}"]

		if held.element == "struct":
			made = py_name(held.known.type_name or "")
			size = str(held.width) if held.run else "item.value_len"
			short = (f"room < {held.width}" if held.run else
			         f"item.value_len {'<' if held.fills else '!='} {held.width}")
			return [
				*([f"\t\tif {short}:", *wrong] if held.width else []),
				*on(size),
				f"\t\treturn {made}(self._msg, self._at + at, {size})"]

		assert held.scalar is not None
		one = tlv_read.element_placement(placement, held)
		if held.element == "number":
			return [
				f"\t\tif item.value_len > {held.width}:", *wrong,
				"\t\tif item.value_len == 0:",
				f"\t\t\treturn {named('0')}",
				"\t\treturn " + named(
					f"self._read(at, item.value_len,"
					f" signed={held.scalar.signed}, big={_order(one.endian)})")]
		return [
			(f"\t\tif room < {held.width}:" if held.run
			 else f"\t\tif item.value_len != {held.width}:"), *wrong,
			*on(str(held.width)),
			f"\t\treturn {self._load(one, held.scalar, 'at')}"]

	def _reads_varint(self, placement: Placement) -> bool:
		"""Whether this backend can read the varint this member is.

		A member sized by one it cannot has no length either, so the refusal
		reaches the offset chain rather than naming an accessor nobody wrote.
		Both encodings are read now; the check stays because the next one to
		arrive should reach the same place rather than find it removed.
		"""
		return any(decl.name == placement.varint
		           for decl in self.schema.varints())

	def _dirty_constants(self, struct: ResolvedStruct) -> list[str]:
		"""One class constant per obligation over this struct's bytes.

		The numbering is `traverse.obligations`, shared with the other three:
		a caller reading a bit out of one language's generated code and
		checking it against another's must find the same answer. This backend
		had no constants at all and wrote the literal into each setter --
		`msg.mark_dirty(1)` -- so the bit was a magic number here and a named
		one everywhere else.
		"""
		held = obligations(self.schema, struct)
		if not held:
			return []

		lines = ["",
		         "\t# Dirty bits. A covered write sets one; the message is not",
		         "\t# transmittable until it is cleared -- a tag by being",
		         "\t# recomputed and finalized, a derived field by its recompute."]
		lines.extend(f"\tDIRTY_{py_name(one.local).upper()} = {hex(1 << one.bit)}"
		             for one in held)
		lines.append(f"\tDIRTY_MASK = {hex(dirty_mask(held))}")
		return lines

	def _let_setters(self, struct: ResolvedStruct,
			only: str | None = None) -> list[str]:
		"""A setter per named value that splits back into its fields
		(26.1061): `traverse.let_split` decides which, once for all four. A
		value with a bit none of the fields holds is refused, not cut."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		if decl is None or not decl.lets:
			return []
		lines: list[str] = []
		for let in decl.lets:
			if only is not None and let.name != only:
				continue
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
			lines += [
				"",
				f"\t@{py_name(let.name)}.setter",
				f"\tdef {py_name(let.name)}(self, value: int) -> None:",
				f'\t\t"""Split back into {names} (26.1061)."""',
				f"\t\tif value < 0 or value & ~{mask:#x}:",
				"\t\t\traise ConstraintError(",
				f'\t\t\t\tf"{let.name}: {{value:#x}} sets a bit none of'
				f' {names} holds")',
			]
			for name, shift, bits in split:
				lines.append(f"\t\tself.{py_name(name)} ="
				             f" (value >> {shift}) & {(1 << bits) - 1:#x}")
		return lines

	def _lets(self, struct: ResolvedStruct) -> list[str]:
		"""A property per named value (26.1056). Python's integers do not
		wrap, so each operation is masked to 64 bits -- which is what makes
		this agree with the three that do -- and a division by zero or a
		shift by 64 is 0, as in all four."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		if decl is None or not decl.lets:
			return []
		fields = {getattr(member, "name", None): member
		          for member in decl.members}
		mask = "0xFFFFFFFFFFFFFFFF"

		def read(name: str) -> str:
			# A nested struct's number or a varint, as a size reads it.
			if name in struct.layout.let_elements:
				return f"({self._over_fields(struct, name, 'self')} & {mask})"
			held = fields[name]
			assert isinstance(held, ast.Field) \
				and held.type_ref.scalar is not None
			# A text number through `_value`, which is 0 wherever the
			# checked getter raises (26.1079).
			got = (f"self.{self._argument_ident(traverse.argument_named(struct, name))}"
			       if held.parameter else
			       f"self.{py_name(name)}_value" if held.radix is not None
			       else f"self.{py_name(name)}")
			if held.type_ref.scalar.signed:
				return f"({got} & {mask})"
			return got

		held_tokens = let_tokens(self.schema, decl)

		def token(name: str, index: int) -> str:
			set_name = held_tokens[name][0]
			return (f"(1 if {py_name(set_name)}.which(self.{py_name(name)})"
			        f" == {index} else 0)")

		def binary(op: str, left: str, right: str) -> str:
			if op in ("/", "%"):
				spelled = "//" if op == "/" else "%"
				return f"(0 if {right} == 0 else {left} {spelled} {right})"
			if op in ("<<", ">>"):
				shifted = (f"(({left} << {right}) & {mask})" if op == "<<"
				           else f"({left} >> {right})")
				if re.fullmatch(r"\d+", right) and int(right) < 64:
					return shifted
				return f"(0 if {right} >= 64 else {shifted})"
			return f"(({left} {op} {right}) & {mask})"

		spell = LetSpelling(
			read = read,
			literal = lambda value: f"{value}",
			binary = binary,
			negate = lambda inner: f"((-{inner}) & {mask})",
			invert = lambda inner: f"((~{inner}) & {mask})",
			compare = lambda op, left, right:
				f"(1 if {left} {op} {right} else 0)",
			# No signed cast in Python: the sign bit flipped orders the
			# 64-bit values as signed ones (26.1431).
			compare_signed = lambda op, left, right:
				f"(1 if ({left} ^ {SIGN64:#x}) {op} ({right} ^ {SIGN64:#x})"
				" else 0)",
			token = token,
			lookup = lambda index, values: python_spelling(
				ast.LOOKUP, [index, *map(str, values)]),
			element = lambda source, index:
				f"({self._element(struct, source, index, 'self')} & {mask})")
		orderable = let_ranges(struct, decl)
		consts = dict(self.resolved.layout.env.consts)
		lines: list[str] = []
		for let in read_lets(self.resolved.structs, struct, decl):
			scalar = let.type_ref.scalar
			assert scalar is not None
			bits = scalar.bits
			held = (f"({let_source(let.expr, spell, consts, held_tokens, orderable)})"
			        f" & {(1 << bits) - 1:#x}")
			lines += [
				"",
				"\t@property",
				f"\tdef {py_name(let.name)}(self) -> int:",
				f'\t\t"""`{expr_to_source(let.shown)}`, computed modulo 2^64 and',
				"",
				'\t\theld to its width (26.1056)."""',
				f"\t\tvalue = {held}",
				*([f"\t\treturn value - {1 << bits:#x} if value >> {bits - 1}"
				   " else value"] if scalar.signed else ["\t\treturn value"]),
			]
			# Directly after its getter, which is where a type checker
			# requires a property's setter to be.
			lines += self._let_setters(struct, only=let.name)
		return lines

	def _opaque(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""Treat-as-bytes, the whole of what an `opaque` region supports (9.4).

		It reached the fallthrough note, which claims the language does not
		support the construct.
		"""
		name   = py_name(local_name(struct, placement))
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
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the region is."]

		return [
			"",
			"\t@property",
			f"\tdef {name}(self) -> memoryview:",
			f'\t\t"""{placement.path}: bytes and nothing more.',
			"",
			"\t\tAn opaque region has no interior to address -- that is what",
			'\t\tit trades for carrying anything at all (9.4)."""',
			"\t\tself._check()",
			# Held to the frame, as any run is, for a caller who did not
			# `validate` (26.1835).
			f"\t\tstart = min({start}, self._len)",
			*([f"\t\tcount = min({length}, self._len - start)"]
			  if not placement.is_fixed_size else
			  [f"\t\tcount = {length} if self._len - start >= {length} else 0"]),
			"\t\tstart += self._at",
			"\t\treturn self._msg.buffer[start:start + count]",
		]

	def _tag(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A tag's bytes, the span it covers, and its dirty bit (14.2).

		This backend marked the bit on a covered write and then said "not
		emitted by this backend yet" about the tag itself, so a caller could be
		told a write left the tag stale and had no way to reach the tag, ask
		whether it was stale, or say it no longer was.
		"""
		name  = py_name(local_name(struct, placement))
		count = placement.array_count or 0
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the tag sits."]

		# A sub-byte checksum is one VALUE: USB's five-bit CRC sits at bit 11
		# and reads with the bit load every other sub-byte field here uses.
		# Only the accessor changes -- the covered span and the dirty bit
		# below belong to the tag and stay (26.371).
		if bit_addressed_tag(placement) and placement.scalar is not None:
			lines = [
				"",
				# A property, like every other scalar here: the four-way
				# driver reads `view.crc` and a bare method gave it a bound
				# method where a number was wanted.
				"\t@property",
				f"\tdef {name}(self) -> int:",
				f'\t\t"""{placement.path}: {placement.size_bits} bits, read'
				' as a value.',
				"",
				"\t\tThe algorithm is the caller's to run -- situ says which",
				"\t\tbytes it covers and when the result has gone stale.",
				'\t\t"""',
				f"\t\treturn {self._raw_load(placement, placement.scalar)}",
			]
			if placement.offset_bits is not None:
				msb = placement.bit_order is not ast.BitOrder.LSB_FIRST
				lines.extend([
					"",
					f"\tdef {name}_store(self, value: int) -> None:",
					f'\t\t"""Put a computed {placement.tag_codec or "sum"}'
					f' into `{placement.name}`.',
					"",
					"\t\tThe byte-string form is written through its own",
					"\t\tslice; this one is bits. Writing the tag does not",
					"\t\tmark it dirty -- that is what `finalize` says it no",
					'\t\tlonger is."""',
					f"\t\tself._set_bits({placement.offset_bits},"
					f" {placement.size_bits}, value, msb={msb})",
				])
			return lines + self._tag_rest(struct, placement, name)

		lines = [
			"",
			"\t@property",
			f"\tdef {name}(self) -> memoryview:",
			f'\t\t"""{placement.path}: {count} bytes.',
			"",
			"\t\tThe algorithm is the caller's to run -- situ says which bytes",
			"\t\tit covers and when the result has gone stale, not how to",
			'\t\tcompute it."""',
			"\t\tself._check()",
			*([] if self._fits(struct, placement, count) is None else [
				f"\t\tif not ({self._fits(struct, placement, count)}):",
				"\t\t\t# Its offset is a sum of lengths the message chose,"
				" and the",
				"\t\t\t# frame does not reach it. `validate` reports such a"
				" message.",
				"\t\t\treturn self._msg.buffer[0:0]",
			]),
			f"\t\tstart = self._at + ({start})",
			f"\t\treturn self._msg.buffer[start:start + {count}]",
		]

		return lines + self._tag_rest(struct, placement, name)

	def _tag_rest(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""The covered span, the dirty bit and the codec helpers.

		Split out when a sub-byte checksum took the other accessor: these
		belong to the TAG rather than to its shape (26.371).
		"""
		lines: list[str] = []
		# `covers(before)`: every byte of the message ahead of the tag, in
		# the struct that declares it (26.1050). The range is the MESSAGE's,
		# from 0, where every other `_covered` answers from the view.
		before = placement.tag_before and len(placement.path.split(".")) == 2
		if before:
			start = self._offset_expression(struct, placement) or "0"
			lines.extend([
				"",
				f"\tdef {name}_covered(self) -> tuple[int, int]:",
				f'\t\t"""The bytes {placement.name} covers: every byte of the',
				"",
				"\t\tMESSAGE ahead of it, so the range starts at 0 of the",
				'\t\tmessage rather than of this view (26.1050)."""',
				"\t\tself._check()",
				# The tag's own bytes inside the frame (26.1062); see C.
				f"\t\tif ({start}) + {((placement.size_bits or 0) + 7) // 8}"
				" > self._len:",
				f'\t\t\traise BoundsError("{placement.name} does not fit'
				' this frame")',
				f"\t\treturn 0, self._at + ({start})",
			])
		# Its twins (26.1117): from the end of this struct to the message's
		# end, and the whole message -- absolute, as `before`'s range is.
		top = len(placement.path.split(".")) == 2
		if top and (placement.tag_after or placement.tag_message):
			start = self._offset_expression(struct, placement) or "0"
			wide  = ((placement.size_bits or 0) + 7) // 8
			# A struct of one size may have no `_extent`: a file's header, whose
			# tables are where it says (26.2067).
			past  = (str(struct.layout.size_bytes)
			         if struct.layout.is_fixed_size else "self._extent")
			body  = ([
				f"\t\tlo  = self._at + {past}",
				"\t\tend = len(self._msg.buffer)",
				"\t\tif lo > end:",
				f'\t\t\traise BoundsError("{placement.name}: this struct'
				' runs past the message")',
				"\t\treturn lo, end - lo",
			] if placement.tag_after else [
				f"\t\tif ({start}) + {wide} > self._len:",
				f'\t\t\traise BoundsError("{placement.name} does not fit'
				' this frame")',
				"\t\treturn 0, len(self._msg.buffer)",
			])
			said = ("every byte of the MESSAGE after this struct"
			        if placement.tag_after else
			        "every byte of the MESSAGE, its own read as SELF_AS")
			lines.extend([
				"",
				f"\tdef {name}_covered(self) -> tuple[int, int]:",
				f'\t\t"""The bytes {placement.name} covers: {said},',
				"\t\tas a range of the message rather than of this view",
				'\t\t(26.1117)."""',
				"\t\tself._check()",
				*body,
			])
		run = covered_run(struct, placement)
		if run is not None:
			first, last = run
			lines.extend([
				"",
				f"\tdef {name}_covered(self) -> tuple[int, int]:",
				f'\t\t"""The bytes {placement.name} covers:'
				f' {", ".join(placement.tag_covers)}.',
				"",
				"\t\tWrite the result over the slice above and then call",
				f"\t\t{name}_finalize. A gap in the coverage raises rather than",
				"\t\tbeing papered over with a range covering bytes the tag",
				'\t\tdoes not."""',
				"\t\tself._check()",
				*self._covered_fits(struct, placement),
				f"\t\tstart = {self._region_start(struct, first)}",
				f"\t\tend   = {self._region_end(struct, last)}",
				"",
				"\t\tif end < start or end > self._len:",
				f'\t\t\traise BoundsError(',
				f'\t\t\t\tf"{placement.name} covers {{start}}..{{end}},'
				f' which is not inside this frame")',
				"\t\treturn start, end - start",
			])

		if placement.tag_prefix is not None:
			lines.extend(self._tag_prefix(placement))

		filler = _self_as(placement.attrs)
		if filler is not None:
			# A checksum defined over its own field runs the algorithm with
			# those bytes taken as a constant. They are still there, so what
			# the compiler hands out is where they are and what they read as
			# (14.2); substituting them is the caller's loop.
			lines.extend([
				"",
				f"	SELF_AS_{py_name(placement.name).upper()} = {filler:#04x}",
				"",
				f"	def {name}_self_span(self) -> tuple[int, int]:",
				f'		"""Where {placement.name}\'s own bytes sit inside what it',
				"		covers. Sum the covered span, substituting",
				f"		SELF_AS_{py_name(placement.name).upper()} for these bytes.",
				'		RFC 1071 is the case this exists for."""',
				"		self._check()",
				f"		at = {self._offset_expression(struct, placement) or '0'}",
				f"		n  = {placement.size_bits // BITS_PER_BYTE}",
				"",
				"		if at + n > self._len:",
				f'			raise BoundsError("{placement.name}: outside this frame")',
				"		return at, n",
			])

		# A span that is not whole bytes -- USB's eleven-bit token -- which
		# `covered_run` refuses rather than truncating (26.367, 26.374).
		bitspan = covered_bit_span(struct, placement)
		if bitspan is not None:
			at, extent = bitspan
			lines.extend([
				"",
				f"\tdef {name}_covered_bits(self) -> tuple[int, int]:",
				f'\t\t"""The BITS {placement.name} covers:'
				f' {", ".join(placement.tag_covers)}.',
				"",
				"\t\tA span of this many bits rather than of bytes: it is",
				"\t\tnot a whole number of them, so a byte range would be",
				'\t\tshort at one end or the other."""',
				f"\t\tif self._at * 8 + {at + extent} > len("
				"self._msg.buffer) * 8:",
				"\t\t\traise BoundsError("
				f'"{placement.path}: the frame does not hold the span")',
				f"\t\treturn {at}, {extent}",
			])

		# The PATH, not the leaf: `covered_by` and an obligation's
		# label record the path now, because two nested members can
		# both hold a tag called `sig` (26.467).
		held = obligation(self.schema, struct,
		                  placement.path[len(struct.name) + 1:])
		if held is not None:
			bit = f"self.DIRTY_{py_name(held.local).upper()}"
			lines.extend([
				"",
				f"\tdef {name}_is_dirty(self) -> bool:",
				f'\t\t"""Whether {placement.name} no longer matches the bytes'
				f' it covers."""',
				f"\t\treturn bool(self._msg.dirty & {bit})",
				"",
				f"\tdef {name}_finalize(self) -> None:",
				f'\t\t"""Say it does again, once it has been recomputed."""',
				f"\t\tself._msg.clear_dirty({bit})",
			])
			# `compute` and `check` read the span through `_covered`, which
			# is not emitted where the coverage has no single range. Python
			# is the quietest of the four about it: the call type-checks and
			# raises `AttributeError` the first time somebody asks (26.367).
			if covered_run(struct, placement) is None and bitspan is None \
					and not before and not (top and (placement.tag_after
					                                 or placement.tag_message)):
				if placement.tag_codec is not None:
					lines.extend([
						"",
						f"\t# No {placement.tag_codec} helpers for"
						f" `{placement.name}`: they run over the",
						"\t# covered span, and this one has no single range.",
					])
			elif placement.tag_codec in self._unimplemented_codecs():
				lines.extend([
					"",
					f"\t# No {placement.tag_codec} helpers for"
					f" `{placement.name}`: this backend does not",
					"\t# write that kernel, and there is no linker here to"
					" supply it.",
				])
			elif (placement.size_bits or 0) % BITS_PER_BYTE \
					and placement.offset_bits is None:
				lines.extend([
					"",
					f"\t# No {placement.tag_codec} helpers for"
					f" `{placement.name}`: the stored value is",
					f"\t# {placement.size_bits} bits at an offset the message"
					" decides,",
					"\t# and the bit load needs a static one.",
				])
			else:
				lines.extend(self._checksum_codec(struct, placement, name))

		return lines

	def _unimplemented_codecs(self) -> frozenset[str]:
		"""Codecs named by a checksum that this backend cannot write a body
		for.

		`derived.generate`, the standalone path, has emitted a note for one
		since it was written. This path asserted instead, so a schema naming
		`crc7_mmc` -- a codec in situ's own standard library -- crashed the
		compiler rather than being declined. Python inlines the
		implementation, so unlike C there is no linker to supply it: the
		helpers that would call it have to go with it (26.368).
		"""
		from situc.codegen.python import derived as kernels

		return frozenset(
			decl.name for decl in self.schema.codecs()
			if decl.kernel is not None
			and kernels._for_kernel(decl, "situ") is None)

	def _derived_codecs(self) -> list[str]:
		"""The implementations a `checksum ... is <codec>` needs, inline.

		C leaves these to `gen-derived` and the linker. Python has no
		linker, and expecting a name from a module this file cannot import
		would invent a path convention the caller has to satisfy -- so the
		function is defined in the module that calls it (0053).

		Only where a checksum names one, and once per codec however many
		checksums name it.
		"""
		from situc.codegen.python import derived as kernels

		wanted = sorted({placement.tag_codec
		                 for struct in self.resolved.structs.values()
		                 for placement in struct.layout.placements
		                 if placement.tag_codec}
		                | self._region_codecs()
		                | {placement.codec
		                   for struct in self.resolved.structs.values()
		                   for placement in struct.layout.placements
		                   if placement.codec and not placement.coded_covers
		                   and traverse.stated_region(placement) is not None
		                   and decodes_in_room(self.schema, placement.codec)})
		if not wanted:
			return []

		# The helper both families read every byte through. Emitted here
		# rather than by `derived.generate`, which this path never calls:
		# a single file gets one copy however many codecs it carries.
		lines: list[str] = ([] if all(decodes_in_room(self.schema, one)
		                              for one in wanted)
		                    else list(kernels.span_byte()))
		# And bit access, where a codec here reads bits: a region's table
		# code does, where no checksum did (26.996).
		if any(decl.name in wanted and decl.kernel is not None
		       and kernels._reads_bits(decl)
		       for decl in self.schema.codecs()):
			lines.extend(kernels.bits_access())
		for decl in self.schema.codecs():
			if decl.name not in wanted:
				continue
			body = kernels._for_kernel(decl, "situ")
			if body is None:
				# What `derived.generate` says on the same condition, and
				# not what the assertion here claimed: `crc7_mmc` IS
				# derived, and what was declined is its WIDTH -- a
				# non-reflected code narrower than a byte needs a
				# left-aligned loop no backend writes yet (0046, 26.368).
				assert decl.kernel is not None
				lines.extend([
					"",
					f"# No implementation for `{decl.name}`: a "
					f"{decl.kernel.family.value} kernel is described",
					"# but not yet generated in Python. Its properties are",
					"# derived and correct, and the checksum helpers that",
					"# would call it are not emitted either.",
				])
				continue
			lines.extend(body)
		return lines

	def _region_codecs(self) -> set[str]:
		"""Derived codecs a coded region decodes through, inline (26.996).

		A region's decode was left to C (0017) after 0017's own amendment
		of 2026-09-04 made `derived` native: the kernel is generated, so a
		Python rendering is a spelling of the same description rather than
		a second implementation. A tier-1 `extern` is still the caller's.
		"""
		return {placement.codec
		        for struct in self.resolved.structs.values()
		        for placement in own_members(struct)
		        if placement.kind == "coded" and placement.codec
		        and self._native_decode(placement)}

	def _native_decode(self, placement: Placement) -> bool:
		"""Whether a coded region's decode is a derived kernel this backend
		generates, with the `(in, count, out) -> count` shape."""
		from situc.codegen.python import derived as kernels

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

	def _prefix_bytes(self, placement: Placement) -> int | None:
		"""How many bytes the prefix struct is, where that is a constant.

		`None` where the schema names a prefix whose size the message
		decides, which no pseudo-header in this repository does and which
		the generated code therefore cannot check a length against. It
		says so rather than checking against a number it made up.
		"""
		if placement.tag_prefix is None:
			return None
		held = self.resolved.structs.get(placement.tag_prefix)
		if held is None or not held.layout.is_fixed_size:
			return None
		return held.layout.size_bytes

	def _tag_prefix(self, placement: Placement) -> list[str]:
		"""Bytes the algorithm covers before this message's (14.2a).

		TCP's and UDP's pseudo-header: the addresses belong to the IP
		layer, so no accessor here can reach them and none is emitted.
		What situ contributes is the layout and the length, which is
		exactly what a caller cannot safely guess and exactly what a schema
		compiler is for.
		"""
		prefix = placement.tag_prefix or ""
		size   = self._prefix_bytes(placement)
		upper  = py_name(placement.name).upper()

		lines = [
			"",
			f"\t# {placement.name} also covers `{prefix}`, which this message",
			"\t# does not contain: the algorithm runs over those bytes first,",
			"\t# then over the span above.",
			"\t#",
			f"\t# Build one with the `{py_name(prefix)}` class in this module,",
			"\t# in a buffer of your own, and hand the bytes to the compute",
			"\t# below. Their contents are not situ's to supply -- they come",
			"\t# from a layer this schema does not describe, which is the",
			"\t# whole reason the clause exists.",
		]
		if size is not None:
			lines.append(f"\tPREFIX_BYTES_{upper} = {size}")
		return lines

	def _checksum_codec(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`is crc32` -- compute the sum, and compare it (0053).

		The implementation is defined in this module by `_derived_codecs`,
		so the call is a plain one and the file is self-contained.

		Where the placement carries `[self_as]` or names a `prefix(...)`,
		the call is to the codec's `_spans` entry point instead. A checksum
		covering its own field runs the algorithm with those bytes taken as
		a constant (14.2); the bytes are still there and generated code
		never allocates a copy, so the hole is passed as parameters rather
		than punched into a buffer -- which is what the `_self_span`
		accessor beside this has always described and nothing had ever
		called. Without it IPv4, ICMP and UDP could not bind a codec at
		all: their checksum is inside its own coverage, so a sum over the
		span as it stands reads the stored value and is wrong for every
		message.

		A `prefix(...)` is the other half of the same shape: bytes the
		algorithm reaches before this message's and that this message does
		not contain (14.2a). They are the caller's to build, so `compute`
		and `check` take them -- summed as the first span, which is what
		puts the hole's index against the concatenation rather than
		against the datagram.

		Neither is called by `validate`: a coverage may run to the end of
		the message, and a constraint walk that costs a file read is not the
		flat model 0051 settled on.
		"""
		if placement.tag_codec is None:
			return []

		order = ("little" if placement.tag_codec_endian is ast.Endian.LITTLE
		         else "big")
		codec  = py_name(placement.tag_codec)
		span   = ("bytes(self._msg.buffer"
		          "[self._at + at:self._at + at + n])")
		# `covers(before)` answers from the message's start (26.1050), and
		# its twins likewise (26.1117).
		if placement.tag_before or placement.tag_after \
				or placement.tag_message:
			span = "bytes(self._msg.buffer[at:at + n])"
		filler = _self_as(placement.attrs)
		before = placement.tag_prefix
		# The prefix is a parameter rather than a member: a bytes object
		# carries its own length, so the signature says less than C's and
		# means the same. What it cannot carry is whether it is the RIGHT
		# length, which is the one thing the schema knows -- so the length
		# is checked against it and a wrong one is a BoundsError rather
		# than a sum over a pseudo-header of somebody's own design.
		taken  = "self" if before is None else "self, prefix: bytes"
		passed = "" if before is None else "prefix"
		guard: list[str] = []
		if before is not None:
			size = self._prefix_bytes(placement)
			if size is None:
				# A prefix whose size the message decides. Nothing to check
				# a length against, and inventing one would be worse.
				guard = [
					f"\t\t# `{before}` has no constant size, so there is no",
					"\t\t# length to hold the prefix to.",
				]
			else:
				held = f"self.PREFIX_BYTES_{py_name(placement.name).upper()}"
				guard = [
					f"\t\tif len(prefix) != {held}:",
					"\t\t\traise BoundsError(",
					f'\t\t\t\tf"{placement.path}: the `{before}` prefix is '
					f'{{{held}}} bytes, '
					'not {len(prefix)}")',
				]

		if filler is None and before is None:
			call = [f"\t\treturn {codec}({span})"]
		else:
			# The prefix is summed first, so the hole's index is measured
			# against the concatenation rather than against the message.
			# `_self_span` and `_covered` both count from `self._at`, so
			# the hole's offset inside the message span is one subtraction.
			head = 'b""' if before is None else "prefix"
			hole = ("hole_at - at" if before is None
			        else "len(prefix) + (hole_at - at)")
			# `_self_span` counts from the view and a message-wide span
			# from byte 0 of the message (26.1117).
			if placement.tag_message:
				hole = "self._at + hole_at - at"
			if filler is None:
				call = [f"\t\treturn {codec}_spans({head}, {span}, 0, 0, 0)"]
			else:
				call = [
					f"\t\tspan = {span}",
					f"\t\thole_at, hole_n = self.{name}_self_span()",
					f"\t\treturn {codec}_spans({head}, span,"
					f" {hole}, hole_n, {filler:#04x})",
				]

		# A span of BITS, which is USB's token: the codec counts them and
		# the offset is measured from the message's first bit (26.373).
		if covered_bit_span(struct, placement) is not None:
			call  = [f"\t\treturn {codec}_bits("
			         "bytes(self._msg.buffer[self._at:]), at, n)"]
			guard = []
			reads = f"the BITS `{name}_covered_bits` names"
			asks  = f"\t\tat, n = self.{name}_covered_bits()"
		else:
			reads = f"the bytes `{name}_covered` names"
			asks  = f"\t\tat, n = self.{name}_covered()"

		return [
			"",
			f"\tdef {name}_compute({taken}) -> int:",
			f'\t\t"""{placement.tag_codec} over {reads}."""',
			asks,
			*guard,
			*call,
			"",
			f"\tdef {name}_check({taken}) -> None:",
			'\t\t"""Raise `ChecksumError` where the stored sum disagrees.',
			"",
			"\t\tNot a `TagError`: that one means a cryptographic gate",
			"\t\trefused, and this means the message is corrupt or",
			'\t\ttruncated."""',
			# A value narrower than a byte is the accessor's own answer: it
			# is an int rather than a memoryview, and `bytes(an int)` is
			# that many zero bytes -- which compared 0 against the sum and
			# called every message corrupt. MMC's seven-bit CRC is the
			# shape that produced it (26.372).
			(f"\t\tstored = self.{name}"
			 if (placement.size_bits or 0) % BITS_PER_BYTE else
			 f"\t\tstored = int.from_bytes(bytes(self.{name}), \"{order}\")"),
			f"\t\tfound  = self.{name}_compute({passed})",
			# A stored zero is "no sum" where the codec says so (26.754).
			("\t\tif stored != found and stored != 0:"
			 if zero_means_none(self.schema, placement.tag_codec)
			 else "\t\tif stored != found:"),
			f"\t\t\traise ChecksumError("
			f'f"{placement.path}: stored {{stored:#x}}, '
			'computed {found:#x}")',
		]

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
			return found if found is not None else '0'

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
					return found
		return "self._len"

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
				chain = (f"({size} if int({self._version_of(field)}) >= {since}"
				         f" else {chain})")
			return f"({self._region_start(struct, region)} + {chain})"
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
				return found

		# Nothing follows, so the region ends where its last member does.
		last   = members[index]
		base   = self._offset_expression(struct, last)
		# A field of a fixed width behind something variable, which was
		# taken to run to the frame's end (26.1817).
		if base is not None and last.offset_bits is None \
				and traverse.occupies_fixed_bytes(last):
			fixed = traverse.fixed_span_bits(last) // BITS_PER_BYTE
			return f"({base} + {fixed})"
		length = self._length_expression(struct, last)
		if base is not None and length is not None:
			return f"({base} + ({length}))"
		if last.is_fixed_size and last.offset_bits is not None:
			return str(last.offset_bytes + last.size_bits // BITS_PER_BYTE)
		return "self._len"

	def _offsets(self, struct: ResolvedStruct) -> list[str]:
		"""Every dynamic offset in this struct, resolved in one pass.

		A scan makes reaching member N a rescan of the N-1 before it, and the
		per-member offset does that on every call. This is that sum once.

		A dict rather than a record type, which is where this backend departs
		from the other three: the caller has one already and a class per struct
		would be three lines of ceremony for a mapping Python spells inline.
		The keys are the member names, so a reader of one language's generated
		code recognises the other's.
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
			        f"\t# No offset cache for {struct.name}: a member has no",
			        "\t# length this can compute, so the offsets after it",
			        "\t# cannot be resolved in one pass any more than one at",
			        "\t# a time."]

		steps: list[str] = []
		for step in plan:
			if step.kind == "record":
				assert step.placement is not None
				name = py_name(local_name(struct, step.placement))
				if step.placement.skip:
					# Past the lead, which is where the MEMBER starts; `at`
					# is where its whitespace does. The advance below reads
					# the lead again as part of the stride rather than
					# consuming it here, so `at` stays the value every other
					# term is measured from.
					held = name.replace(".", "_")
					steps.append(f'\t\tfound["{name}"] = at'
					             f' + self.{held}_lead(at)')
				else:
					steps.append(f'\t\tfound["{name}"] = at')
			elif step.kind == "align":
				steps.append(f"\t\tat = align_up(at, {step.size}, self._len)")
			elif step.placement is None:
				steps.append(f"\t\tat += {step.size}")
			else:
				length = self._length_expression(struct, step.placement,
				                                 running="at")
				steps.append(f"\t\tat += {length}")

		listed = ", ".join(f"`{py_name(local_name(struct, held))}`"
		                   for held in dynamic)

		return [
			"",
			"\tdef resolve_offsets(self) -> dict[str, int]:",
			f'\t\t"""Where each dynamically-placed member of {struct.name}'
			f' starts: {listed}.',
			"",
			"\t\tThe per-member offset resolves one by summing what precedes",
			"\t\tit, so it rescans every delimited member ahead of the one",
			"\t\tasked for, on every call. This is that sum once, for all of",
			'\t\tthem."""',
			"\t\tself._check()",
			"\t\tfound: dict[str, int] = {}",
			"\t\tat = 0",
			"",
			*steps,
			"",
			"\t\treturn found",
		]

	def _fixed_text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Digits in a field of declared width, padded (section 8.6.2).

		The bracket is a width in bytes and not a count, which is what the
		array branch read it as.
		"""
		scalar = placement.scalar
		if scalar is None:
			return []

		name  = py_name(local_name(struct, placement))
		width = placement.array_count or \
			self._length_expression(struct, placement)
		limit = placement.radix_max or 0
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the digits start."]
		sized = placement.array_count is None
		# A count the message states is held to the frame (26.924), and so is
		# a written one behind a member the message sizes: the frame's
		# minimum reaches neither (26.1790).
		apart = sized or placement.offset_bits is None
		reach = (f"min({width}, max(0, self._len - ({start})))"
		         if apart else width)
		width = "as many as the message says" if sized else width

		return [
			"",
			"\t@property",
			f"\tdef {name}_digits(self) -> memoryview:",
			f'\t\t"""{placement.path}: the {width} bytes as written."""',
			"\t\tself._check()",
			f"\t\tstart = self._at + ({start})",
			f"\t\treturn self._msg.buffer[start:start + {reach}]",
			"",
			"\t@property",
			f"\tdef {name}(self) -> int:",
			*([f'\t\t"""{placement.path}: one {scalar.name}, its'
			   f" {'high' if placement.radix == ast.BYTES else 'low'} byte"
			   " first.", "",
			   '\t\tRaises ConstraintError where the type does not hold it."""']
			  if placement.is_bytes else [
				f'\t\t"""{placement.path}: {width} digits, padded, holding'
				f' 0..{limit}.',
				"",
				f"\t\tThe range is the field's rather than {scalar.name}'s:"
				f" {width} bytes",
				f"\t\tcannot hold what {scalar.name} can, and a check against the",
				"\t\ttype would accept a value the field cannot represent.",
				"",
				'\t\tRaises ConstraintError where the bytes are not digits."""']),
			*([f"\t\tif {placement.array_count or self._length_expression(struct, placement)}"
			   f" > max(0, self._len - ({start})):",
			   f'\t\t\traise BoundsError("{placement.path}: the digits are '
			   'not all here")'] if apart else []),
			f"\t\tvalue = {_uint_parser(placement)}(self.{name}_digits,"
			f" {placement.radix}, {limit})",
			"\t\tif value is None:",
			f'\t\t\traise ConstraintError(',
			f'\t\t\t\t"{placement.path} is past what {scalar.name} holds")'
			if placement.is_bytes else
			f'\t\t\t\tf"{placement.path} is not {width} digits in base'
			f' {placement.radix}")',
			"\t\treturn value",
			# `_nested_text_values` has the rest, reading at a constant: this
			# is the one with no constant, and `d[n]` behind a variable member
			# named a property nothing defined.
			*([] if placement.offset_bits is not None and not sized else [
				"",
				"\t@property",
				f"\tdef {name}_value(self) -> int:",
				f'\t\t"""{placement.path}, where an error cannot be raised."""',
				"\t\ttry:",
				f"\t\t\treturn self.{name}",
				"\t\texcept (BoundsError, ConstraintError):",
				"\t\t\treturn 0",
			]),
		]

	def _varint_run(self, struct: ResolvedStruct, placement: Placement,
			declared: "ast.VarintDecl", name: str, start: str,
			width: int, read: str, decoded: str,
			encoded: str) -> list[str]:
		"""`uvar v[n]` -- a run of varints, walked (26.683).

		The C emitter's `_varint_run` carries the reasoning; this is the
		same four accessors. `_span` places every member after the run,
		`_span_min` is what `required` asks (a truncated element makes the
		span SHORTER, and a short span reads as a complete message), and
		`_at` walks because an element's offset is the sum of the lengths
		before it.
		"""
		# `uvar v[remaining]`: the frame says how many BYTES and nothing
		# says how many varints, so the count is a walk to the end of the
		# view, and an element the frame cuts short is not counted --
		# `check` refuses that frame (26.742).
		if walks_to_the_frame_end(placement):
			counted = [
				f"\t\tat    = {start}",
				"\t\tdata  = self._span",
				"\t\tseen  = 0",
				"\t\twhile at < len(data):",
				f"\t\t\tread = {read}",
				"\t\t\tif read is None:",
				"\t\t\t\tbreak",
				"\t\t\t_, used = read",
				"\t\t\tat   += used",
				"\t\t\tseen += 1",
				"\t\treturn seen",
			]
			says = [
				f'\t\t"""How many `{placement.varint}`s {placement.path} holds:'
				" the",
				"\t\twhole ones from its start to the end of the frame, which",
				"\t\tis what sizes it. One the frame cuts short is not counted",
				'\t\t(26.742)."""',
			]
		else:
			total = self._count_expression(struct, placement)
			if total is None:
				return ["", f"\t# {placement.path}: this backend cannot"
				        " resolve how many elements it holds."]
			counted = [f"\t\treturn {total}"]
			says    = [
				f'\t\t"""How many `{placement.varint}`s {placement.path} holds:'
				' the',
				'\t\tcount the message declares, bounded (14.2b)."""',
			]

		refuse = ([
			"",
			f"\t\t\t# `{placement.varint}` is `minimal`: a padded element"
			" is a",
			"\t\t\t# second encoding of one value, which this schema does"
			" not",
			"\t\t\t# admit.",
			f"\t\t\tif used != {encoded}:",
			"\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\tf"{placement.path}[{{seen}}] is encoded in'
			' {used} bytes"',
			'\t\t\t\t\tf" and needs {' + encoded + '}; `minimal` admits'
			' one")',
		] if declared.minimal else [])

		walk = [
			"\t\tself._check()",
			f"\t\tstart = {start}",
			f"\t\tn     = self.{name}_count",
			"\t\tdata  = self._span",
			"\t\tat    = start",
			"\t\tseen  = 0",
			"",
			"\t\twhile seen < n:",
			"\t\t\tif at >= len(data):",
			"\t\t\t\tbreak",
			f"\t\t\tread = {read}",
			"\t\t\tif read is None:",
			"\t\t\t\tbreak",
			"\t\t\traw, used = read",
		]
		advance = [
			"\t\t\tat   += used",
			"\t\t\tseen += 1",
		]
		at_body = [
			*walk,
			*refuse,
			"\t\t\tif seen == index:",
			f"\t\t\t\treturn {decoded}",
			*advance,
			f'\t\traise BoundsError(f"{placement.path}[{{index}}] is past'
			' its {n} elements")',
		]
		return [
			"",
			"\t@property",
			f"\tdef {name}_count(self) -> int:",
			*says,
			"\t\tself._check()",
			*counted,
			"",
			"\t@property",
			f"\tdef {name}_span(self) -> int:",
			f'\t\t"""How far {placement.path} reaches, in bytes: the sum of',
			f"\t\teach element's own length, 1 to {width} apiece. This is",
			'\t\twhat places every member after the run."""',
			*walk,
			*advance,
			"\t\treturn at - start",
			"",
			"\t@property",
			f"\tdef {name}_span_min(self) -> int:",
			f'\t\t"""How far {placement.path} reaches AT LEAST: the bytes of',
			"\t\tthe elements that are whole, plus one for each that is not",
			"\t\tthere yet. `required` asks this one, because a truncated",
			"\t\telement makes the span above SHORTER and a short span reads",
			'\t\tas a complete message."""',
			*walk,
			*advance,
			"\t\tif seen < n:",
			"\t\t\t# The walk stopped early, so the run needs MORE than",
			"\t\t\t# what is here: every byte present plus one, and then",
			"\t\t\t# one for each element it never started.",
			"\t\t\treturn max(0, len(data) - start) + 1 + (n - seen - 1)",
			"\t\treturn at - start",
			"",
			f"\tdef {name}_at(self, index: int) -> int:",
			f'\t\t"""The `index`th `{placement.varint}` of'
			f' {placement.path},',
			"\t\treached by walking: this run is Sequential and the walk is",
			"\t\tthe cost the capability names; `_next` walks the whole run",
			"\t\tin one pass.",
			"",
			"\t\tRaises BoundsError where `index` is past the count or the",
			"\t\tframe ends mid-element"
			+ (", and ConstraintError where an\n\t\telement is padded and"
			   " `minimal` is declared."
			   if declared.minimal else ".")
			+ '"""',
			*at_body,
			*self._varint_cursor_of(name, at_body,
			                        walks_to_the_frame_end(placement)),
		]

	def _varint_cursor_of(self, name: str, body: list[str],
			to_frame_end: bool) -> list[str]:
		"""A varint run's `_next`, derived from its `_at` (26.1173).

		The C backend's derivation: resumed where the element after the
		one handed out last starts, with `seen = index`; a run sized by
		the frame leaves out the count, whose walk stops exactly where
		this one does. Nothing is emitted for a body without each keyed
		line exactly once.
		"""
		starts = [line for line in body if line == "\t\tat    = start"]
		counts = [line for line in body if line.startswith("\t\tn     = ")]
		seens  = [line for line in body if line == "\t\tseen  = 0"]
		yields = [line for line in body if line.startswith("\t\t\t\treturn ")]
		if not all(len(found) == 1 for found in (starts, counts, seens, yields)):
			return []

		lines = ["\t\tindex = cursor.n"]
		for line in body:
			if line == starts[0]:
				lines.append("\t\tat    = start if index == 0 else cursor.at")
			elif line == counts[0] and to_frame_end:
				lines.extend([
					"\t\t# No count: counting walks to the frame's end, and the",
					"\t\t# walk below stops exactly where counting would.",
					"\t\tn     = index + 1",
				])
			elif line == seens[0]:
				lines.append("\t\tseen  = index")
			elif to_frame_end and line.startswith("\t\traise ") \
					and "{n}" in line:
				# Every element before `index` was whole, so where this
				# walk stops `index` IS the count `_at` names.
				lines.append(line.replace("{n}", "{index}"))
			elif line == yields[0]:
				lines.extend([
					"\t\t\t\tcursor.at = at + used",
					"\t\t\t\tcursor.n  = index + 1",
					line,
				])
			else:
				lines.append(line)
		self._next_emitted = True
		return [
			"",
			f"\tdef {name}_next(self, cursor: _situ_cursor) -> int:",
			'\t\t"""The element after the one `cursor` last handed out, or the',
			"\t\tfirst for a new `Cursor()`; BoundsError once the run is over,",
			"\t\tand whatever `_at` refuses an element for. A pass over the",
			"\t\twhole run is linear, where one over the indexed accessor",
			'\t\twalks from the start every call."""',
			*lines,
		]

	def _varint_field(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Decode a varint field, and say how wide it turned out to be.

		It classified as `NOTHING` and this backend emitted nothing at all --
		not an accessor and not a note. A property that raises is the shape
		here: a caller who ignores a return code is the thing this backend
		refuses to make easy, and a truncated varint is exactly that case.
		"""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == placement.varint), None)
		if declared is None:
			return []

		name  = py_name(local_name(struct, placement))
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where it starts."]

		width   = declared.max_bytes
		signed  = declared.transform is ast.VarintTransform.ZIGZAG
		decoded = "zigzag_decode(raw)" if signed else "raw"
		stem    = varint_stem(declared)

		read    = f"{stem}_get(data, at, {varint_limits(declared)})"
		encoded = f"{stem}_len({varint_measure(declared, 'raw')})"

		# A RUN of varints, whose `access` `project.md` documents as
		# Sequential. A run is sized by the data, so the shared classifier
		# answered VARIABLE and this backend emitted a byte region for it:
		# the run's bytes, with no way to read an element (26.683).
		if is_varint_run(placement):
			return self._varint_run(struct, placement, declared, name,
			                        start, width, read, decoded, encoded)

		minimal = ([
			"",
			"\t\t# `minimal` is declared, so a padded encoding is a second",
			"\t\t# encoding of one value and this schema does not admit it.",
			f"\t\tif used != {encoded}:",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\tf"{placement.path} is encoded in {{used}} bytes and needs"',
			f'\t\t\t\tf" {{{encoded}}}; `minimal` admits one encoding")',
		] if declared.minimal else [])

		return [
			"",
			"\t@property",
			f"\tdef {name}(self) -> int:",
			f'\t\t"""{placement.path}: a `{placement.varint}`, 1 to {width}'
			f' bytes, and',
			"\t\thow many is in the bytes themselves.",
			"",
			"\t\tRaises BoundsError where the frame ends mid-value"
			+ (", and\n\t\tConstraintError where a padded encoding is refused."
			   if declared.minimal else ".")
			+ '"""',
			"\t\tself._check()",
			f"\t\tat   = {start}",
			"\t\tdata = self._span",
			"",
			"\t\tif at >= len(data):",
			f'\t\t\traise BoundsError(f"{placement.path} starts at {{at}},'
			f' past the frame")',
			"",
			f"\t\tread = {read}",
			"\t\tif read is None:",
			f'\t\t\traise BoundsError(f"{placement.path} runs past the frame")',
			f"\t\traw, {'used' if declared.minimal else '_'} = read",
			*minimal,
			"",
			f"\t\treturn {decoded}",
			"",
			"\t@property",
			f"\tdef {name}_len(self) -> int:",
			f'\t\t"""How many bytes {placement.path} occupies. Zero where it',
			"\t\tcannot be read at all, which keeps every offset derived from",
			'\t\tit inside the frame."""',
			"\t\tself._check()",
			f"\t\tat   = {start}",
			"\t\tdata = self._span",
			"",
			"\t\tif at >= len(data):",
			"\t\t\treturn 0",
			f"\t\tread = {read}",
			"\t\treturn 0 if read is None else read[1]",
			"",
			"\t@property",
			f"\tdef {name}_value(self) -> int:",
			f'\t\t"""The same value where an exception cannot be raised: the',
			"\t\tlength arithmetic downstream is not fallible, and making it",
			"\t\tso would put a try around every accessor after this one.",
			"",
			"\t\tPublic, like the same accessor in the other three. It was",
			"\t\t`_"
			f"{name}_value` here, so the number every length in this",
			"\t\tstruct is derived from was the one thing a Python caller",
			'\t\tcould not ask for without touching a private name."""',
			"\t\ttry:",
			f"\t\t\treturn self.{name}",
			"\t\texcept (BoundsError, ConstraintError):",
			"\t\t\treturn 0",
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
			return [f"\t# `{codec}` has no `impl`, so there is nothing to"
			        f" call yet."]

		unit = ("bits" if decode_counts_bits(self.codecs.get(codec))
		        else "bytes")
		return [f"\t# Decode the bytes above by calling `{symbol}` from"
		        f" the C runtime;",
		        f"\t# its count is in {unit} (decision 0017)."]

	def _coded_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The encoded bytes of a coded region, and its decode.

		The bytes need no transform to reach and this backend hands them
		back. A derived codec decodes natively, through the kernel this
		module defines (26.996); a tier-1 `extern` one is the caller's C,
		which this backend would have to load from a path situ has no
		convention for, so the note says what to call instead.
		"""
		name  = py_name(local_name(struct, placement))
		start = self._offset_expression(struct, placement)
		# A size the message states is the extent, `remaining` included
		# (26.1503): a PNG zTXt's text runs to its chunk's end.
		if start is None or placement.size_bits % BITS_PER_BYTE \
				or (placement.size_max_bits is None
				    and traverse.stated_region(placement) is None):
			return ["", f"\t# No accessor for {placement.path}: its encoded",
			        f"\t# extent is {placement.codec}'s to report.",
			        *self._undecoded_note(placement)]

		# The interior's extent through the codec's expansion
		# (`traverse.region_extent`), not the region's minimum: a region whose
		# interior the data sizes reported zero bytes, in all four backends
		# and with no refusal (26.35). A fixed interior is unaffected -- its
		# minimum is its extent.
		size = self._region_length(struct, placement)
		if size is None:
			return ["", f"\t# No accessor for {placement.path}: its encoded",
			        f"\t# extent is {placement.codec}'s to report.",
			        *self._undecoded_note(placement)]

		lines = [
			"", "\t@property",
			f"\tdef {name}(self) -> memoryview:",
			f'\t\t"""{placement.path}: `{placement.codec}` output.',
			"",
			"\t\tThe bytes on the wire rather than the value. What they mean",
			'\t\tis behind the transform (13.5)."""',
			"\t\tself._check()",
			f"\t\tstart = self._at + ({start})",
			# Clamped to the view: the length is the interior's, and the
			# interior is sized by fields the message chose.
			f"\t\tstop  = start + min({size},"
			f" max(0, self._len - ({start})))",
			"\t\treturn self._msg.buffer[start:stop]",
		]

		return lines + self._decode_note(struct, placement, f"self.{name}")

	def _coded_delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A region found by scanning and then decoded (section 13.6).

		Scan first, decode second: a stuffing code protects its own terminator,
		so the sequence is unambiguous in the encoded bytes and would not be in
		the decoded ones. This backend emitted the bytes and said nothing about
		the transform, so a reader had no way to know they were not the value.
		"""
		return [
			"",
			f"\t# {placement.path} is `{placement.codec}` output, and the bytes",
			"\t# above are the encoded form. The scan runs on those, which is",
			"\t# the order the format specifies -- a stuffing code protects its",
			"\t# own terminator, so the sequence is unambiguous there and would",
			"\t# not be after decoding.",
			*self._decode_note(
				struct, placement,
				f"self.{py_name(local_name(struct, placement))}_raw"),
		]

	def _takes_a_decoder(self) -> bool:
		"""Whether any decode here takes the caller's decoder: a stated
		region over a tier-1 codec, outside a `covers` clause."""
		return any(
			traverse.stated_region(placement) is not None
			and not placement.coded_covers
			and decoder_symbol(self.schema, placement.codec or "") is not None
			for struct in self.resolved.structs.values()
			for placement in struct.layout.placements)

	def _stated_decode(self, struct: ResolvedStruct, placement: Placement,
			source: str, symbol: str) -> list[str]:
		"""A stated region's decode, through a decoder the caller hands in
		(26.1498, 26.1503): C, C++ and Rust bind `{symbol}_decode`; Python
		takes a callable instead, `decoder(data, room)` answering at most
		`room` bytes and raising to refuse, and holds it to their contract.
		It is offered one byte past what the message allows, so more output
		than that is seen -- the bomb -- without asking it to produce all of
		it; less than an exact size is the mismatch. Empty where neither the
		interior's size nor a `[max]` is one this can state."""
		name = py_name(local_name(struct, placement))
		rule = traverse.decoded_extent(struct, placement,
		                               self.codecs.get(placement.codec or ""),
		                               self.resolved.structs)
		lengths = ([self._length_expression(struct, one)
		            for one in rule.variable] if rule is not None else [None])
		most = traverse.stated_maximum(placement, self.resolved.layout.env)
		# What was decoded is checked as the message was, where the
		# interior is one struct (26.1509).
		inner = traverse.decoded_struct(struct, placement,
		                                self.resolved.structs)
		check = ([f"\t\t{py_name(inner.name)}.at(Message(bytearray(got)), 0,"
		          " len(got)).validate()"] if inner is not None else [])
		# Generated here, and the caller's where one is passed (26.1532).
		own = decodes_in_room(self.schema, placement.codec or "")
		head = [
			"",
			f"\tdef {name}_decode(self, decoder: Callable[[bytes, int],"
			+ (f"\n\t\t\tbytes] = {py_name(placement.codec or '')}_decode)"
			   " -> bytes:" if own else " bytes]) -> bytes:"),
			(f'\t\t"""{placement.path}, decoded from `{placement.codec}`'
			 " by the generated" if own else
			 f'\t\t"""{placement.path}, decoded by the caller\'s'
			 f" `{placement.codec}`."),
			*(["\t\tdecoder, or by a faster one handed in."] if own else []),
			"",
			"\t\t`decoder(data, room)` answers at most `room` bytes and"
			" raises",
			f"\t\tto refuse -- what `{symbol}_decode` is to C. Offered one"
			" byte",
			"\t\tpast what the message allows: more is the bomb"
			f' (26.1498)."""',
		]
		if rule is not None and all(one is not None for one in lengths):
			want = " + ".join([str(rule.constant)]
			                  + [f"({one})" for one in lengths])
			return [
				"", "\t@property",
				f"\tdef {name}_decoded_len(self) -> int:",
				'\t\t"""What decoding must give: the interior\'s own'
				' extent (26.1498)."""',
				f"\t\treturn nonneg({want})",
				*head,
				f"\t\twant = self.{name}_decoded_len",
				f"\t\tgot  = decoder(bytes({source}), want + 1)",
				"\t\tif len(got) > want:",
				f'\t\t\traise BoundsError("{placement.path}: decodes past'
				' the size the message states")',
				"\t\tif len(got) != want:",
				f'\t\t\traise ConstraintError("{placement.path}: decodes'
				' short of the size the message states")',
				*check,
				"\t\treturn bytes(got)",
			]
		if most is not None:
			return [
				"",
				f"\t{name.upper()}_DECODED_MAX = {most}",
				*head,
				f"\t\tgot = decoder(bytes({source}), {most} + 1)",
				f"\t\tif len(got) > {most}:",
				f'\t\t\traise BoundsError("{placement.path}: decodes past'
				' its [max]")',
				*check,
				"\t\treturn bytes(got)",
			]
		return []

	def _decode_note(self, struct: ResolvedStruct, placement: Placement,
			source: str) -> list[str]:
		"""The decoded bytes, or where they are.

		A derived codec's decode is a method here, calling the kernel this
		module defines (26.996). A tier-1 `extern` one is the caller's C,
		and calling it means loading a shared object from a path this
		generator would have to invent, so the note names the symbol and
		the size instead. `source` is the expression for the encoded bytes.
		"""
		codec = self.codecs.get(placement.codec or "")
		if codec is None:
			return []

		name   = py_name(local_name(struct, placement))
		bound  = decode_bound(codec, placement)
		# NOT "scaled by the codec's ratio". For a stuffing code the declared
		# ratio is the ENCODER's worst case, so a reader following that advice
		# scaled DOWN -- `dot_stuffing` is 4:3, and a body with nothing
		# stuffed decodes 1:1. The other three backends emitted the same
		# mistake as arithmetic and overran the buffer; here it was only ever
		# prose, which is why it survived the fix to `decode_ratio` and needs
		# saying separately.
		ratio  = decode_ratio(codec)
		if bound is not None:
			sized = f"{bound} bytes is what it needs"
		elif ratio is None:
			# Neither a ratio nor length-preservation, so the decoded size
			# genuinely is not computable ahead of the decode. The old text
			# said "scaled by the codec's ratio" here too, for a codec that
			# has none.
			sized = (f"nothing bounds the decoded size ahead of the decode;"
			         f" `{name}_len` gives the encoded length")
		elif ratio == (1, 1):
			sized = f"it needs the encoded length, which `{name}_len` gives"
		else:
			sized = (f"it needs the encoded length -- which `{name}_len`"
			         f" gives -- scaled by {ratio[1]}/{ratio[0]}")

		# A tier-1 codec is the user's own, bound to a symbol and to 13.2a's
		# ABI. The note names that rather than a `situ_` function nobody
		# wrote: the other three backends call it now, and a Python reader
		# should be told what they call (26.35).
		symbol = decoder_symbol(self.schema, placement.codec or "")
		if symbol is not None and not placement.coded_covers \
				and traverse.stated_region(placement) is not None:
			held = self._stated_decode(struct, placement, source, symbol)
			if held:
				return held
		if symbol is not None:
			# A `covers` clause changes which bytes go through the codec, so
			# the note has to say so: a Python reader comparing this against
			# the C the other three backends emit would otherwise see a call
			# over a span this comment did not describe (14.1a).
			preamble = [
				"",
				f"\t# No `{name}_decode`: the codec is the caller's, and",
				"\t# calling it from here means loading a shared object from",
				"\t# a path this generator would have to invent (0017).",
			]

			if not placement.coded_covers:
				return [*preamble,
					f"\t# `{symbol}_decode(in, in_len, out, out_cap,"
					" &out_len)`",
					f"\t# is the ABI this schema binds (13.2a); {sized}.",
				]

			# A `covers` clause binds the *scattered* pair instead (13.2b),
			# so naming 13.2a's signature here would send a Python reader to
			# write the wrong two functions.
			runs   = coded_spans(struct, placement)
			covers = ", ".join(f"`{one}`" for one in placement.coded_covers)
			if runs is None:
				return [*preamble,
					f"\t# The schema asks it to cover {covers} as well, and",
					"\t# one of those has no offset this layout can fix, so",
					"\t# no span list can be built for it.",
				]

			# 14.1b: where a tag covers what this transforms, the schema
			# had to say which order, and the note repeats it -- a Python
			# reader sequencing calls by hand needs it more than the three
			# backends whose signatures carry it.
			order = next((attr.value.name for attr in placement.attrs
			              if attr.name == "tag_order"
			              and isinstance(attr.value, ast.NameRef)), None)
			tags = sorted({tag for held in struct.layout.placements
			               if held is placement
			               or held.name in placement.coded_covers
			               for tag in held.covered_by})
			sequence = ([] if not tags else
			            ["\t# `tag_order = before`: the tag covers this"
			             " transform's",
			             f"\t# output, so applying it leaves"
			             f" {', '.join(tags)} stale.",
			             "\t# Transform first, then recompute."]
			            if order == "before" else
			            ["\t# `tag_order = after`: the tag covers this"
			             " transform's",
			             f"\t# input. Compute {', '.join(tags)} first, then"
			             " transform."])
			return [*preamble,
				f"\t# `{symbol}_encode_spans(spans, count)` and"
				f" `{symbol}_decode_spans`",
				"\t# are the ABI this schema binds (13.2b): in place, over a",
				f"\t# list of spans, because the transform also runs over"
				f" {covers}.",
				f"\t# {len(runs)} span(s) here, which the other three backends"
				" build",
				"\t# and pass in one call.",
				*sequence,
			]

		if not self._native_decode(placement):
			return []

		# Native, as `derived` is in every backend since 0017's amendment of
		# 2026-09-04: the kernel is defined in this module (26.996).
		assert ratio is not None
		kernel  = f"{py_name(placement.codec or '')}_decode"
		bitwise = decode_counts_bits(codec)
		count   = "len(data) * 8" if bitwise else "len(data)"
		took    = "written // 8" if bitwise else "written"
		return [
			"",
			f"\tdef {name}_decode(self) -> bytes:",
			f'\t\t"""The decoded bytes of {placement.path}, through'
			f" `{placement.codec}`.",
			"",
			"\t\tEmpty where the codec refuses the encoded form, as the",
			'\t\tgenerated C returns no bytes for it."""',
			f"\t\tdata    = bytes({source})",
			f"\t\tout     = bytearray(len(data) * {ratio[1]} // {ratio[0]})",
			f"\t\twritten = {kernel}(data, {count}, out)",
			f"\t\treturn bytes(out[:{took}])",
		]

	def _arm_accessors(self, struct: ResolvedStruct) -> list[str]:
		"""Each variant arm's members, guarded by the discriminant (9.6).

		Walked explicitly because an arm's member is nested by path and the
		own-member walk rightly leaves it out -- an arm is not a type, so
		there is no other class it could be emitted on.
		"""
		lines: list[str] = []
		for variant in own_members(struct):
			if variant.kind != "variant":
				continue
			if offset_unresolvable(self.resolved.structs, struct, variant):
				lines.extend(["", f"\t# No accessors for the arms of"
				              f" `{variant.name}`: it stands behind",
				              "\t# a member nobody can measure."])
				continue
			for arm, member in arm_members(struct, variant):
				if member is not None:
					# An argued run in an arm builds its elements through
					# `_make_<member>` as a run of the struct's own does
					# (0068 step 4), and the arm's walks call it.
					lines.extend(self._maker(struct, member))
					held = self._arm_member(struct, variant, arm, member)
					lines.extend(held)
					lines.extend(self._measured_from(struct, member, held))
		return lines

	def _arm_hint(self, placement: Placement, scalar: ScalarType | None) -> str:
		"""What an arm accessor hands back, as an annotation.

		An enum-typed arm answers what the MEMBER path answers -- the enum
		where the value names one and the plain number where it does not,
		which is what `as_enum` hands back and section 8.7 requires. It
		said `int` until 26.420, so an arm and a member of the same enum
		type disagreed about what they returned.
		"""
		# A delimited arm hands back its span, not a number (26.423). Tested
		# before the scalar shape below, which it otherwise matches.
		if placement.delimiters and scalar is not None:
			return "memoryview"
		# `data_sized` as `_scalar_arm` asks it: ISO-BMFF's `u8 data[max(size,
		# 8) - 8]` names neither a count nor a size, and its accessor, which
		# returns the bytes, was annotated `int` (26.1180).
		if scalar is not None and placement.array_count is None \
				and placement.sized_by is None and not data_sized(placement):
			if placement.type_name in self.enums:
				return f"{py_name(placement.type_name)} | int"
			return "float" if traverse.is_float(placement) else "int"
		if scalar is not None:
			return "memoryview"
		return py_name(placement.type_name or "object")

	def _region_reads(self, struct: ResolvedStruct,
			variant: Placement) -> dict[str, str] | None:
		"""How an arm's guard reads a discriminant inside a waived sealed
		region: its members are this view's, under the region's prefix,
		and `_over_fields` names them by path (26.760)."""
		if not in_a_region(struct, variant):
			return None
		region = variant.path.rsplit(".", 1)[0] + "."
		return {held.name: f"self.{py_name(c_name(local_name(struct, held)))}"
		        for held in struct.layout.placements
		        if held.path.startswith(region)
		        and "." not in held.path[len(region):]
		        and held.scalar is not None and held.array_count is None
		        and held.sized_by is None and held.radix is None
		        and held.varint is None}

	def _arm_guard(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm,
			placement: Placement | None = None) -> tuple[str, str] | None:
		"""Two tests: this arm is NOT the one present, and this arm IS.

		Both from one place. The accessors ask the first and `validate` asks
		the second, and a negation written out twice is two places that have
		to go on agreeing about what a `default` arm is -- which is not a
		value of its own but the negation of every `case` beside it.

		A `default` arm with no `case` beside it is present ALWAYS: there is
		nothing it is the negation of, so it is selected whatever the
		discriminant holds. That is the one way to frame a single struct by a
		length the message carries -- `variant body[len] switch (len) {
		default: rec r; }` -- and this said None for it, read as "present
		always and never at once": `_arm_member` wrote no accessor while
		`validate` went on reading one, so `verify` died on an
		AttributeError and the C did not compile (openmlx4, 2026-11-19).
		`False` is the absent test it gets, and the accessor leaves it out.
		"""
		held = self._disc(struct, variant, "self",
		                         extra=self._region_reads(struct, variant))

		# `[since]` ON THE ARM, in both sentences (26.424). An arm the
		# message's own version predates is ABSENT in exactly the sense
		# this pair already answers, so the version test belongs here
		# rather than in each caller -- and the two polarities need it
		# spelled opposite ways, which is the reason this helper returns
		# both rather than one and a negation.
		#
		# A version-1 message was otherwise judged by a version-2 rule:
		# `case 2: u8 b [since = 2, must_eq = 9]` refused `ver = 1` for
		# holding the wrong byte, when at version 1 the field is not there
		# at all.
		absent = present = ""
		if placement is not None and placement.since \
				and placement.version_field:
			reads   = self._over_fields(struct, placement.version_field,
			                            "self")
			absent  = f" or {reads} < {placement.since}"
			present = f" and {reads} >= {placement.since}"

		if arm.value is None:
			matched = matched_values(variant)
			if not matched:
				return (absent[len(" or "):] or "False",
				        present[len(" and "):] or "True")
			no  = " and ".join(_is_not(held, one.value) for one in matched)
			yes = " or ".join(_is(held, one.value) for one in matched)
			return (f"({yes}){absent}" if absent else yes,
			        f"({no}){present}" if present else no)
		return (f"{_is_not(held, arm.value)}{absent}",
		        f"{_is(held, arm.value)}{present}")

	def _scalar_arm(self, struct: ResolvedStruct, placement: Placement) -> bool:
		"""Whether this arm is the plain scalar one, whose accessor is a
		property handing back an `int`.

		Asked by `validate` as well as by the emitter, because `validate`
		reads that property: a second spelling of the same dispatch is how a
		check comes to name an accessor this backend declined to write.
		`data_sized` is in it for 26.47's reason -- `i32 run[n + 1]` names
		neither a count nor a size and is still a run rather than a scalar.
		"""
		scalar = placement.scalar
		return (scalar is not None and placement.array_count is None
		        and placement.sized_by is None and not data_sized(placement)
		        and self._offset_expression(struct, placement) is not None)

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
			if line.startswith("\t\t\traise VersionError("):
				kept += [f"\t\tif ({length}) < {needs}:",
				         f'\t\t\traise BoundsError("{placement.path}: past the'
				         ' size the variant states")']
		return kept

	def _versioned_member(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""The accessors of a `[since]` run of structs or varint: C's
		`_versioned_member` says why they are its member's own (26.1792)."""
		arm    = entry.placement
		own    = traverse.as_a_member(struct, arm)
		stem   = py_name(local_name(struct, own))
		reads  = self._over_fields(struct, arm.version_field or "", "self")
		gate   = [f"\t\tif {reads} < {arm.since}:",
		          f'\t\t\traise VersionError("{own.path}: this message is of'
		          f' a version before {arm.since}")']
		if own.radix is not None and own.is_fixed_size \
				and own.offset_bits is not None:
			gate += [f"\t\tif self._len - {own.offset_bytes}"
			         f" < {own.size_bits // BITS_PER_BYTE}:",
			         f'\t\t\traise BoundsError("{own.path}: the frame stops'
			         ' before it")']
		lines: list[str] = []
		asked  = counted = False
		signed = quoted = False
		# Its eraser asks the version itself, and is written once.
		shown = replace(own, attrs=tuple(
			attr for attr in own.attrs if attr.name != "secret"))
		for line in self._member(struct, replace(entry, placement=shown)):
			# After the docstring, which has to stay the first statement.
			if asked and signed and not quoted:
				if line.lstrip().startswith('"""'):
					quoted = True
					if line.count('"""') == 2:
						asked = False
						lines.extend([line, *gate])
						continue
				else:
					lines.extend(gate)
					asked = False
			elif asked and quoted and '"""' in line:
				asked = False
				lines.extend([line, *gate])
				continue
			lines.append(line)
			if line.startswith("\tdef "):
				asked = line.startswith(tuple(
					f"\tdef {stem}{end}(self" for end in ("", "_at", "_next", "_table", "_raw",
					            "_digits")))
				signed = quoted = False
				counted = counted or line.startswith(f"\tdef {stem}_count(")
			signed = signed or line.endswith(":")
		if counted:
			lines.extend([
				"",
				"\t@property",
				f"\tdef {stem}{traverse.ASKED_COUNT}(self) -> int:",
				f'\t\t"""How many a message from version {arm.since} on has;'
				' VersionError',
				'\t\tfrom an older one, which has no such member to count."""',
				*gate,
				f"\t\treturn self.{stem}_count",
			])
			self._versioned_counts.append(stem)
		return lines

	def _arm_member(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""`_arm_member_lines`, less a guard that cannot fire.

		An arm that is always present -- a `default` with no `case` beside
		it -- gets `False` as its absent test from `_arm_guard`, and an
		`if False: raise` is a line a reader has to reason away. Dropped
		here, once, rather than in each of the shapes below.
		"""
		held  = next(entry for entry in struct.entries
		             if entry.placement.path == placement.path)
		erase = self._secret_erase(struct, held) \
			if placement.name.startswith(HELD) else []
		if traverse.keeps_its_accessors(self.resolved.structs, placement):
			return self._versioned_member(struct, held) + erase
		lines = self._arm_in_window(struct, variant, placement, self._arm_member_lines(struct, variant, arm, placement))
		kept: list[str] = []
		skip = False
		for line in lines:
			if skip:
				skip = False
				continue
			if line.strip() == "if False:":
				skip = True
				continue
			kept.append(line)
		return kept + erase

	def _arm_run(self, struct: ResolvedStruct, placement: Placement,
			name: str, test: str, start: str) -> list[str]:
		"""A run of records in an arm: `<run>_count`, `<run>(index)` and
		`<run>_next(cursor)`, walked as `validate` walks it (26.2064).

		Only a `[remaining]` run in a variant that states its size had them
		(26.1155): one the message counts was walked to the variant's end
		whatever its count, and one a terminator ends past that. `situc
		verify` opens a run element by element through exactly these, and
		without them VPD's RV checksum, in a keyword run inside VPD-R's arm,
		went unchecked (openmlx4, inbox 20261122T1432Z).
		"""
		variant = own_variant_of(struct, placement)
		if variant is None:
			return []
		local = name.replace(".", "_")
		end   = "self._len"
		ends: list[str] = []
		if variant.size_expr is not None:
			size = self._stated_size(struct, variant.size_expr)
			end  = f"_{local}_arm_end"
			ends = [f"\t\t{end} = min(self._len, ({start}) + max(0, {size}))"]
		walk = self._element_validation(
			struct, placement, start, end=end,
			each=[f"\t\t\tstarts.append(_{local}_at)"])
		if not walk:
			return []
		if ends:
			walk = [re.sub(r"\bself\._len\b", end, line) for line in walk]
		inner = py_name(placement.type_name or "")
		made  = self._made(struct, placement, inner, "index")
		size_ = traverse.one_stride(self.resolved.structs, placement)
		if size_ is not None:
			room = f"max(0, {end} - ({start})) // {size_}"
			if placement.sized_by != "remaining":
				room = (f"min({self._count_expression(struct, placement)},"
				        f"\n\t\t\t{room})")
			handed = [f"\t\treturn {made}self._msg, self._at + START, {size_})"]
			self._next_emitted = True
			return [
				"", "\t@property",
				f"\tdef {name}_count(self) -> int:",
				f'\t\t"""How many whole `{placement.type_name}`s the arm holds."""',
				f"\t\tif {test}:",
				f'\t\t\traise VersionError("{placement.path}: that arm is not'
				' the one present")',
				"\t\tself._check()",
				*ends,
				f"\t\treturn {room}",
				"",
				f"\tdef {name}(self, index: int) -> {inner}:",
				f'\t\t"""Record `index` of {placement.path}, found by its'
				' number."""',
				f"\t\tif not 0 <= index < self.{name}_count:",
				f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
				*[line.replace("START", f"({start}) + index * {size_}")
				  for line in handed],
				"",
				f"\tdef {name}_next(self, cursor: _situ_cursor) -> {inner}:",
				'\t\t"""The record after the one `cursor` last handed out, or the',
				"\t\tfirst for a new one. IndexError once the run is over.\"\"\"",
				"\t\tindex = cursor.n",
				"\t\tif index == 0 or cursor.total is None:",
				f"\t\t\tcursor.total = self.{name}_count",
				"\t\tif index >= cursor.total:",
				f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
				f"\t\tcursor.at = {start} if index == 0 else cursor.at + {size_}",
				"\t\tcursor.n  = index + 1",
				*[line.replace("START", "cursor.at") for line in handed],
			]
		body  = [
			f"\tdef {name}(self, index: int) -> {inner}:",
			f'\t\t"""Record `index` of {placement.path}, walked to."""',
			f"\t\tstarts = self._{name}_walk()",
			"\t\tif not 0 <= index < len(starts) - 1:",
			f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
			f"\t\treturn {made}self._msg, self._at + starts[index],"
			" starts[index + 1] - starts[index])",
		]
		return [
			"",
			f"\tdef _{name}_walk(self) -> _situ_list[int]:",
			f'\t\t"""Where each `{placement.type_name}` of {placement.path}'
			" starts,",
			'\t\tand where the last one ends."""',
			f"\t\tif {test}:",
			f'\t\t\traise VersionError("{placement.path}: that arm is not'
			' the one present")',
			"\t\tself._check()",
			"\t\tstarts: _situ_list[int] = []",
			*ends,
			*walk,
			f"\t\tstarts.append(_{local}_at)",
			"\t\treturn starts",
			"",
			"\t@property",
			f"\tdef {name}_count(self) -> int:",
			f'\t\t"""How many whole `{placement.type_name}`s the arm holds."""',
			f"\t\treturn len(self._{name}_walk()) - 1",
			"",
			*body,
			*self._cursor_of(name, inner, body),
		]

	def _arm_member_lines(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""One arm member, raising where the arm is not the one present.

		Raises rather than returning a code, which is this backend's
		convention: `VersionError` is what an unrecognised discriminant gets,
		and reading the arm that is not there is the same mistake from the
		other end.
		"""
		guard = self._arm_guard(struct, variant, arm, placement)
		if guard is None:
			return []
		test, _present = guard

		placement = traverse.opaque_as_bytes(placement)

		# A `pad_to(n)` ARM gets no accessor, as a pad MEMBER does not
		# (26.848). The scalar branch below answers ONE byte of a span it
		# bounds-checks whole -- `pad_to(4)` after one byte reads `raw[1]`
		# of three -- and a pad is a reserved RUN that nothing is meant to
		# read. The extent arithmetic after the arm does not need one
		# either: a pad's length comes from `pad_to`, not from the data.
		#
		# `situc diff` probed it in all four languages, so the four-way
		# differential compared that accessor and the four AGREED, on one
		# byte of three -- agreement on a wrong answer, which is the one
		# thing a differential cannot report. `differ._arms` declines it
		# now for the same reason.
		if placement.pad_to is not None:
			return [""] + self._pad_arm_note(placement)

		name   = py_name(local_name(struct, placement))
		# AN ARM PLACED BY `at`: the located member, behind the arm's test.
		# See the C backend (26.1044).
		if placement.located is not None:
			located = self._located(struct, placement)
			opened  = located.index(f"\tdef {name}(self) -> memoryview:")
			closed  = next(at for at in range(opened + 1, len(located))
			               if located[at].rstrip().endswith('"""'))
			return [
				*located[:closed + 1],
				f"\t\tif {test}:",
				f'\t\t\traise VersionError("{placement.path}: that arm is not'
				' the one present")',
				*located[closed + 1:],
			]

		scalar = placement.scalar
		start  = self._offset_expression(struct, placement)
		if start is None:
			return []

		head = [
			"", "\t@property",
			f"\tdef {name}(self) -> {self._arm_hint(placement, scalar)}:",
			f'\t\t"""{placement.path}, present when the discriminant selects',
			f'\t\t`{arm_label(arm)}`. Raises VersionError otherwise."""',
			f"\t\tif {test}:",
			f'\t\t\traise VersionError("{placement.path}: that arm is not'
			' the one present")',
		]

		# `data_sized` is in `_scalar_arm`, not just the two spellings that
		# name a count: `i32 run[n + 1]` sets neither `array_count` nor
		# `sized_by`, so an arm that is a run of values looked exactly like a
		# scalar arm and got a getter for the first element. The same
		# sentence 26.47 wrote about the ordinary member dispatch, in the
		# parallel one an arm has. It is a named predicate rather than a
		# condition here because `validate` asks it too (26.414).
		# A DELIMITED ARM (26.423), before the scalar branch below, which it
		# otherwise satisfies: `u8 line[] until "\n"` has a `scalar` and no
		# `array_count`, so it took that branch and answered ONE BYTE -- 104
		# for `"hello\n"`, the letter `h` -- where the identical member
		# answers a five-byte memoryview. Not one of the four arm emitters
		# mentioned delimiters at all.
		#
		# Three accessors, as the member has: `_len` and `_span` ungated,
		# because the extent arithmetic reaches them only inside its own
		# test on the discriminant; and the bytes through a gated property
		# that raises `VersionError` for the arm that is not present.
		if placement.delimiters and placement.scalar is not None:
			if traverse.framed_inside(struct, placement):
				# C's says why (26.1840).
				return ["", f"\t# No accessor for `{placement.path}`: it ends"
				        " where its", "\t# variant does, whose size is read"
				        " from inside the region. What", "\t# `inside()` gives"
				        " reads both."]
			at    = self._offset_expression(struct, placement)
			if at is None:
				return [*head, f"\t\t# ...and `{placement.name}` starts where"
				        " this backend cannot resolve.",
				        "\t\traise VersionError(\"unreachable\")"]
			# The CAP, which the arm ignored while the identical MEMBER
			# applied it (26.431): `until " " max 4` bounds the scan, and
			# without it the arm ran to the end of the frame. Measured on
			# `wide_delim_arm`, where the four answered len=6 over an
			# unterminated frame and the walker answered 4.
			room = self._scan_limit(struct, placement, f"({at})")
			# What a member asks the scan, an arm asks: C's 26.1836.
			many  = len(placement.delimiters) > 1
			scan  = f"{name}_raw_len" if placement.trimmed else f"{name}_len"
			data  = f"self._msg.buffer[self._at + ({at}):]"
			shown = _doc(" or ".join(render_delimiter(one)
			                         for one in placement.delimiters))
			value = "self._msg.buffer[self._at + start:self._at + stop]"
			trims: list[str] = []
			if placement.trimmed:
				kept  = self._trim_set(placement)
				value = f"trim({value}, {kept})"
				trims = [
					"\t@property",
					f"\tdef {name}_len(self) -> int:",
					'\t\t"""The value\'s length: `[trim]` makes the whitespace',
					'\t\tat either end framing rather than value."""',
					f"\t\treturn len(trim(self.{name}_raw, {kept}))",
					"",
				]
			return [
				*head,
				f"\t\tstart = {at}",
				f"\t\tstop  = start + self.{scan}",
				f"\t\treturn {value}",
				"",
				"\t@property",
				f"\tdef {scan}(self) -> int:",
				f'\t\t"""To the first {shown}, or the whole run."""',
				"\t\treturn "
				+ self._scan_call(placement, data, room, 0 if many else None),
				"",
				"\t@property",
				f"\tdef {name}_span(self) -> int:",
				# `before` is a SEPARATOR belonging to neither side and
				# `until` a terminator belonging to the member it ends
				# (26.291). The arm span added the delimiter either way, so
				# `before` answered as `until` inside an arm alone (26.444).
				*(['\t\t"""Content plus the delimiter: where the next member',
				   "\t\tstarts. Where the delimiter is missing there is"
				   " nothing",
				   '\t\tto add -- the arm ran to the end of the frame."""',
				   *(["\t\tcontent, took = "
				      + self._scan_call(placement, data, room),
				      "\t\treturn content + took"] if many else
				     [f"\t\tcontent = self.{scan}",
				      f"\t\treturn content + ({len(placement.delimiter)}"
				      f" if content < {room} else 0)"])]
				  if placement.delimiter_consumed else
				  ['\t\t"""The content alone: `before` makes the delimiter',
				   '\t\ta separator belonging to neither side."""',
				   f"\t\treturn self.{scan}"]),
				"",
				# The delimiter is THERE, and the content UNGATED. A
				# delimited member has had both all along and an arm had
				# neither, so the arm's own checks named two properties
				# nothing defined (26.423). Found by running the generated
				# module, not by reading it: this backend raises
				# `AttributeError` at the call rather than failing to
				# compile, so it is the one of the four where the gap
				# survives every build and waits for a message.
				"\t@property",
				f"\tdef {name}_terminated(self) -> bool:",
				'\t\t"""Whether the delimiter is within the frame: one that',
				"\t\tdoes not hold it was cut short, and the scan above",
				'\t\tstopped at the end rather than at the member\'s end."""',
				f"\t\treturn self.{scan} < {room}",
				"",
				*trims,
				"\t@property",
				f"\tdef {name}_raw(self) -> bytes:",
				'\t\t"""The content, ungated -- what the arm\'s own checks',
				"\t\tread. The gated property beside it is the caller's and",
				"\t\traises for the arm that is not present; a check already",
				'\t\tinside its own discriminant test has no use for that."""',
				f"\t\tstart = {at}",
				f"\t\tstop  = start + self.{scan}",
				"\t\treturn bytes(self._msg.buffer[self._at + start:"
				"self._at + stop])",
			]

		if self._scalar_arm(struct, placement):
			assert scalar is not None		# `_scalar_arm` asked it
			# The arm question and the frame question are two. A struct's
			# minimum is its shortest arm's, so an arm past that minimum sits
			# outside a frame acquisition accepted -- `dnsname`'s `label` is
			# one byte at its smallest and `body_pointer_low` reads byte 1.
			# Python does not read past its buffer, but it answers something
			# where the other three now answer Bounds (26.325).
			span  = byte_span(placement)
			touch = (span[1] if span is not None
			         else (placement.size_bits + 7) // BITS_PER_BYTE)
			# The same two questions behind a variable member, where the
			# offset is an expression: an arm with no constant to compare
			# answered zero for a byte past the frame, where C and C++ said
			# Bounds (26.885).
			bound = ([f"\t\tif self._len < {span[0]} + {touch}:",
			          f'\t\t\traise BoundsError("{placement.path}: outside'
			          ' the frame")']
			         if span is not None else
			         [] if placement.offset_bits is not None else
			         [f"\t\tat = {start}",
			          f"\t\tif self._len < at + {touch}:",
			          f'\t\t\traise BoundsError("{placement.path}: outside'
			          ' the frame")'])
			# The offset EXPRESSION where the arm's is dynamic, and the
			# default only where it is a constant. `_raw_load` falls back
			# to `placement.offset_bytes`, whose own assertion reads
			# *offset is dynamic* -- so an arm placed after ANY data-sized
			# member raised `AssertionError` out of `situc build`. Not a
			# diagnostic and not a wrong byte: a traceback. Three of four
			# backends had it; C alone did not (26.412).
			# `_load` and not `_raw_load`: the member path's read, which
			# wraps an enum in `as_enum` and a BCD field in `bcd_decode`.
			# The arm used the raw one, so an enum-typed arm handed back a
			# plain number where the member of the same type hands back the
			# enum -- the value right, the type the schema declared gone
			# (26.420).
			return [*head, *bound,
			        f"\t\treturn {self._load(placement, scalar, 'at' if placement.offset_bits is None else None)}"]

		if scalar is not None and indexed_elements(placement):
			# A run of values wider than a byte, which the slice below is not
			# available to: the element is ValueConverted, so the bytes handed
			# back whole would not be the values. The count and the indexed
			# getter an ordinary run gets, with the arm test on the count --
			# which the getter reaches through, so both refuse.
			length = (self._length_expression(struct, placement)
			          if placement.array_count is None
			          else str(traverse.fixed_run_bytes(placement)))
			if length is not None:
				load = self._run_element(placement, scalar, f"({start})")
				held = self._elements_here(
					struct, placement,
					f"min(({length}),\n"
					f"\t\t\tmax(0, self._len - ({start})))")
				return [
					"", "\t@property",
					f"\tdef {name}_count(self) -> int:",
					f'\t\t"""How many {scalar.name} elements of'
					f' {placement.path} are here,',
					f'\t\twhen the discriminant selects'
					f' `{arm_label(arm)}`."""',
					f"\t\tif {test}:",
					f'\t\t\traise VersionError("{placement.path}: that arm is'
					' not the one present")',
					f"\t\treturn {held}",
					"", f"\tdef {name}(self, index: int) -> "
					f"{'float' if _is_float(scalar) else 'int'}:",
					f'\t\t"""Element `index`, an {scalar.name}.',
					"",
					"\t\tNo slice accessor: the element is ValueConverted, so"
					" bytes",
					'\t\thanded back whole would not be the values."""',
					f"\t\tif not 0 <= index < self.{name}_count:",
					f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
					f"\t\treturn {load}",
				]

		if scalar is not None and scalar.bits == BITS_PER_BYTE:
			# A constant count is a length too, and `_length_expression`
			# answers only for the ones the data decides -- so `u8
			# gateway[4]`, an ICMP redirect's whole payload, got no accessor
			# and no note in three backends out of four.
			length = (self._length_expression(struct, placement)
			          if placement.array_count is None
			          else str(placement.array_count))
			if length is None:
				return [*head, f"\t\t# ...and its length is not one this"
				        " backend can compute."]
			return [
				*head,
				"\t\tself._check()",
				f"\t\tstart = self._at + ({start})",
				# Clamped to the *view*, not to the buffer. A slice already
				# stops at the end of the message, which is why this backend
				# was the one that did not crash or overrun -- but a view is
				# a window on a larger buffer, and bytes after its limit are
				# not this member's however many the arm declares.
				f"\t\tstop  = start + min(({length}),"
				f" max(0, self._len - ({start})))",
				"\t\treturn self._msg.buffer[start:stop]",
			] + ([
				# The SAME derived accessor a member with this attribute
				# gets (26.422). `validate` asks a nul-terminated run for
				# its content length, and without this the arm's check
				# named an attribute that did not exist -- an
				# `AttributeError` out of generated code, which is the one
				# failure a generator should never ship.
				"", "\t@property",
				f"\tdef {name}_len(self) -> int:",
				f'\t\t"""Content length: to the first zero byte, or'
				f' {length}."""',
				f"\t\treturn nul_len(self.{name}, {length})",
			] if any(attr.name == "nul_terminated"
			         for attr in placement.attrs) else [])

		# A struct-typed arm -- `case msg_type.hello: Hello hello;`, section
		# 9.6's own example. Its members belong to its type, so handing back
		# one of those is the whole of the work.
		nested = self.resolved.structs.get(placement.type_name or "")

		# A RUN of records in an arm is not one record. The branch below
		# took `piece recs[n]` for a single `piece` -- an accessor handing
		# back the first element under the run's name, an extent of one
		# element, and a `validate` that checked that element and no other.
		# C, C++ and Rust decline it with this sentence; `validate` walks
		# the run itself (26.689).
		if is_struct_run(self.resolved.structs, placement):
			walked = self._arm_run(struct, placement, name, test, start)
			if walked:
				return walked
			return [
				f"\t# ...and `{placement.name}` is not a shape this backend "
				f"reaches into yet.",
			]

		# AN ARM OF A VARIANT THAT STATES ITS SIZE (26.1040) is read within
		# those bytes, whatever its own type would measure: `remaining`
		# inside it ends where the variant does, as MQTT's payload must.
		if nested is not None and variant.size_expr is not None:
			made = (self._child(struct, placement)[0] if placement.arguments
			        else py_name(nested.name))
			args = self._child(struct, placement)[1]
			size = self._stated_size(struct, variant.size_expr)
			base = py_name(local_name(struct, placement))
			return [
				"", "\t@property",
				f"\tdef {base}_extent(self) -> int:",
				f'\t\t"""How many bytes {placement.path} occupies: the'
				' variant\'s own size."""',
				f"\t\treturn {_no_less_than_0(size)}",
				*head,
				f"\t\tstart = {start}",
				f"\t\tsize  = {_no_less_than_0(size)}",
				"\t\tif self._len - start < size:",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not reach it")',
				# A window narrower than the struct can be is no struct
				# (26.1466): Rust asked its minimum, as C does now.
				*([f"\t\tif size < {floor}:",
				   f'\t\t\traise BoundsError("{placement.path}: shorter than'
				   f' any {nested.name}")'] if (floor := traverse.size_floor(
				       self.resolved.structs, nested.name)) else []),
				f"\t\treturn {made}(self._msg, self._at + start, size{args})",
			]

		# A *variable-size* struct arm, measured from its own bytes. C has
		# emitted one since variants landed and the other three required the
		# arm's type to have a single size -- while `validate` called the
		# accessor regardless, so a schema with such an arm produced a module
		# that raised `AttributeError` on the first check. MQTT is four of
		# them: CONNECT, PUBLISH, SUBSCRIBE and UNSUBSCRIBE all end in
		# something the data sizes (26.55).
		if nested is not None and not nested.layout.is_fixed_size \
				and has_computable_extent(self.resolved.structs, nested):
			inner = py_name(nested.name)
			base  = py_name(local_name(struct, placement))
			# An arm that IS the recursion -- `case 1: node kid`, which is
			# how a tagged tree is written and how JSON's value reaches its
			# object. The depth travels with it.
			deep = descends(self.resolved.structs, struct, nested.name)
			return [
				# How many bytes this arm occupies, for the switch that places
				# whatever follows the variant. The length chain names it and
				# only the ordinary nested member emitted one, so the first
				# schema with a variable-size arm named an attribute nothing
				# defines -- MQTT's CONNECT, three times over.
				*self._arm_extent_from(struct, placement, base, deep),
				*([] if not deep else [
					"",
					f"\tdef {base}_extent_at(self, depth: int) -> int:",
					f'\t\t"""How many bytes {placement.path} occupies here,',
					'\t\tat this depth in the recursion."""',
					f"\t\tstart = {start}",
					f"\t\treturn {self._child(struct, placement)[0]}(self._msg, self._at + start,",
					f"\t\t\tmax(0, self._len - start){self._child(struct, placement)[1]})"
					"._extent_at(depth + 1)",
				]),
				"", "\t@property",
				f"\tdef {base}_extent(self) -> int:",
				f'\t\t"""How many bytes {placement.path} occupies here."""',
				*([f"\t\treturn self.{base}_extent_at(0)"] if deep else [
					f"\t\tstart = {start}",
					f"\t\treturn {self._child(struct, placement)[0] if placement.arguments else inner}(self._msg, self._at + start,",
					f"\t\t\tmax(0, self._len - start){self._child(struct, placement)[1]})._extent",
				]),
				*head,
				f"\t\twhole = {self._child(struct, placement)[0] if placement.arguments else inner}(self._msg, self._at + ({start}),",
				f"\t\t\tmax(0, self._len - ({start})){self._child(struct, placement)[1]})",
				"\t\tsize  = whole._extent",
				f"\t\tif self._len - ({start}) < size:",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not reach it")',
				# An arm at the frame's end measures 0, and fewer bytes than
				# one can take is none (26.1466).
				*([f"\t\tif size < {floor}:",
				   f'\t\t\traise BoundsError("{placement.path}: shorter than'
				   f' any {nested.name}")'] if (floor := traverse.size_floor(
				       self.resolved.structs, nested.name)) else []),
				f"\t\treturn {self._child(struct, placement)[0] if placement.arguments else inner}(self._msg, self._at + ({start}), size{self._child(struct, placement)[1]})",
			]

		if nested is not None and nested.layout.is_fixed_size:
			inner = py_name(nested.name)
			return [
				*head,
				# The same bounds question a nested member asks (26.31): an arm
				# sits at an offset the discriminant chose, and a view claiming
				# the struct's size whatever the frame holds is 20.2's
				# acquisition check skipped one level in.
				f"\t\tif self._len - ({start}) < {inner}.SIZE_BYTES:",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not reach it")',
				f"\t\treturn {self._child(struct, placement)[0] if placement.arguments else inner}(self._msg, self._at + ({start}),",
				f"\t\t\t{inner}.SIZE_BYTES{self._child(struct, placement)[1]})",
			]

		# Said rather than skipped, which is C's rule next door: "a header
		# that simply lacked the accessor would leave a reader looking for a
		# typo". This returned `[]`, so an arm whose type has no measurable
		# extent -- `packet.body.publish` in `example/mqtt`, and four more --
		# appeared in the generated Python as neither an accessor nor a note.
		# C and C++ both wrote one; this backend and Rust wrote nothing, and
		# the test that compares what the four refuse could not see the
		# difference because an empty refusal set reads as "emitted it"
		# (26.190).
		# ...and the offset is not the extent. C has emitted one all along
		# while the other three emitted nothing, which the four-backend gate
		# recorded as a divergence it could not resolve (26.190). The map
		# settles it: `packet.body.publish` is `offset=Dynamic`, so it has an
		# offset the message decides, and the members inside it are
		# `FrameStatic` from there. A caller holding the offset can reach
		# them; a caller holding nothing cannot, which is the difference
		# between a member that is hard to use and one that is absent.
		#
		# Unguarded, as C's is: it is arithmetic over the length fields ahead
		# of the arm and says nothing about which arm is present. The
		# docstring says so, because a reader who asks for it while another
		# arm is selected gets a number that means nothing.
		# Only where the arm names a *struct* whose extent cannot be computed,
		# which is the case the map settles. `netlink`'s default arm is an
		# `opaque rest[nlmsg_len - 16]` at a static offset, and C emits
		# nothing for it at all -- so emitting an offset here would trade one
		# divergence for another. All four decline that one together, which
		# is agreement and needs no exemption.
		# The condition's text is "not a struct", which names every arm
		# member whose type is not one -- twelve of the corpus's seventy. What
		# it means is the one that reaches here, and the eleven scalar arms are
		# spared not by this line but by the three branches above returning
		# first. The two readings agree on a sample of one, `nl_message.body`'s
		# `rest`; `test_the_arm_shapes_are_the_ones_the_condition_was_written_`
		# `for` holds the population so a twelfth cannot arrive unnoticed.
		if self.resolved.structs.get(placement.type_name or "") is None:
			return [
				# C's wording exactly, and C++'s. The four decline this
				# member together, and the gate next door scores a refusal
				# by finding a *phrase* -- so saying the same thing two
				# ways registered as a divergence that is not there.
				f"\t# ...and `{placement.name}` is not a shape this backend "
				f"reaches into yet.",
			]

		return [
			f"\t# No view for `{placement.path}`: one "
			f"`{placement.type_name}` is not measurable here, so nothing "
			f"can say where it ends. Its offset is below.",
			"", "\t@property",
			f"\tdef {name}_offset(self) -> int:",
			f'\t\t"""Where {placement.path} would start.',
			"",
			"\t\tArithmetic over the lengths ahead of it, so it is a number",
			"\t\twhether or not this arm is the one present -- ask the",
			"\t\tdiscriminant first. The members inside are at fixed offsets",
			'\t\tfrom here, which is what this is for."""',
			f"\t\treturn {start}",
		]

	def _nested_text_values(self, struct: ResolvedStruct) -> list[str]:
		"""The non-failing read of a *nested* text number.

		A member of a nested struct can drive a length -- `u8
		name[header.namesize]` in a cpio entry -- and an expression over it
		names a helper on *this* struct. The nested struct has its own, at its
		own offsets; this one reads the digits where they sit here. Nothing
		emitted it, so the generated code called a function that does not
		exist.
		"""
		lines: list[str] = []
		for entry in struct.entries:
			placement = entry.placement
			within = traverse.counted_digits_within(
				struct, self.resolved.structs, placement)
			if within is not None:
				held = ".".join(py_name(step.path.rsplit(".", 1)[1])
				                for step in within)
				last = py_name(placement.path.rsplit(".", 1)[1])
				name = py_name(local_name(struct, placement))
				lines.extend([
					"",
					"\t@property",
					f"\tdef {name}_value(self) -> int:",
					f'\t\t"""{placement.path}, as its own view reads it, where an',
					"\t\terror cannot be raised: a field there counts the"
					' digits."""',
					"\t\ttry:",
					f"\t\t\treturn self.{held}.{last}_value",
					"\t\texcept SituError:",
					"\t\t\treturn 0",
				])
				continue
			if placement.radix is None or placement.offset_bits is None:
				continue
			# Nested *or* the struct's own. Restricting this to nested
			# members assumed the fixed-width form beside it emitted its own
			# `_value`, and it does not: `decimal u32 n[4]; u16 d[n]` named a
			# property nothing defined. Every text driver in `example/` is
			# either delimited or nested, which are the two forms that had it.
			scalar = placement.scalar
			if scalar is None or placement.array_count is None \
					or traverse.out_of_the_parents_reach(
						struct, self.resolved.structs, placement):
				continue

			name  = py_name(local_name(struct, placement))
			limit = (1 << scalar.bits) - 1
			at    = placement.offset_bits // BITS_PER_BYTE
			lines.extend([
				"",
				"\t@property",
				f"\tdef {name}_value(self) -> int:",
				f'\t\t"""{placement.path}, where an error cannot be raised:',
				"\t\tthe offset arithmetic after it is not fallible, and",
				"\t\t`validate` refuses a frame whose digits are not"
				' digits."""',
				"\t\tself._check()",
				f"\t\traw = self._msg.buffer[self._at + {at}:"
				f"self._at + {at + placement.array_count}]",
				f"\t\tvalue = {_uint_parser(placement)}(raw, {placement.radix}, {limit})",
				"\t\treturn 0 if value is None else value",
			])
		return lines

	def _explained(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""One member, and where it has no setter, why.

		Section 1: the absence of an operation is "deliberate, explained, and
		assertable". This backend explained a weakened `mutate` for a scalar
		and said nothing for a delimited or variable member, which is the
		commonest case there is (26.35).
		"""
		lines  = [*self._maker(struct, entry.placement),
		          *self._member(struct, entry),
		          *self._holds_view(struct, entry.placement)]
		mutate = entry.vector.get(Axis.MUTATE)

		if not lines or mutate.base in ("InPlaceFixed", "InPlaceSlack"):
			return lines
		# COMMENT LINES ONLY. The explanation this guards against repeating
		# is a comment -- `# No <name> setter: mutate is ...` -- and a bare
		# substring over every line matched a MEMBER called `setter`, whose
		# own `def setter_offset` carries the word. The explanation was then
		# dropped, silently, while C, C++ and Rust each still wrote theirs:
		# four backends disagreeing about whether an absence is explained,
		# and section 1's "deliberate, explained, and assertable" failing on
		# the third clause with nothing to notice it (26.704).
		if any("mutate is" in line or "setter" in line
		       for line in lines if line.lstrip().startswith("#")):
			return lines
		# A ValueConverted run has no memoryview but is read through its
		# indexed getter, so it is read-accessible-but-unwritable the same way
		# a byte run is -- and said so about nobody until a `u16` utf16 run was
		# the only unwritable member in a schema (0044).
		wide_run = any("would not be the values" in line for line in lines)
		if not (any("memoryview" in line for line in lines) or wide_run):
			return lines

		name = py_name(local_name(struct, entry.placement))
		if wide_run and not any("memoryview" in line for line in lines):
			return lines + [
				"",
				f"\t# No {name} setter: mutate is {mutate.render()}. The indexed",
				"\t# getter above reads it; making room for more elements is a",
				"\t# rewrite of the frame rather than a store.",
			]
		return lines + [
			"",
			f"\t# No {name} setter: mutate is {mutate.render()}. The bytes",
			"\t# above are where they are; making room for more of them is a",
			"\t# rewrite of the frame rather than a store.",
		]

	def _member(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		# A parameter is the argument the caller supplied to `at`, stored on
		# the view there (0050). `self.arg_<name>` IS the value, so it gets
		# no accessor: a property over it would read the BUFFER at its
		# offset, which is where the member after it begins -- a parameter
		# occupies nothing.
		#
		# It would also have SHADOWED the argument, a property being a data
		# descriptor, so `view.n = n` in `at` would have raised. 26.706
		# prefixed the attribute and a property `n` now sits beside
		# `arg_n` shadowing nothing, which leaves the wrong byte as the
		# whole of the reason.
		if entry.placement.parameter:
			return []

		bounds = self._value_bounds(struct, entry.placement) \
			if entry.placement.kind == "field" else []
		lead = self._lead_methods(struct, entry.placement)
		body = self._member_body(struct, entry)
		# Its builder fills the pad ahead of it to here, as in C++ and Rust
		# (26.1415), and raised `AttributeError` asking (26.1424).
		if behind_a_sized_pad(struct, entry.placement) and body:
			name  = py_name(local_name(struct, entry.placement))
			start = self._offset_expression(struct, entry.placement)
			if start is not None and not any(
					line.startswith(f"\tdef {name}_offset(") for line in body):
				body = [*body, "", "\t@property",
				        f"\tdef {name}_offset(self) -> int:",
				        '\t\t"""Where it starts, for the pad ahead of it."""',
				        f"\t\treturn {start}"]
		return (bounds + lead + body
		        + self._measured_from(struct, entry.placement, body)
		        + self._secret_erase(struct, entry))

	def _secret_erase(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A way to erase a `[secret]` member (section 14.6).

		`project.md` says `[secret]` "emits zeroization on scope exit or via
		an explicit `situ_zeroize()`", and said it without naming a target
		while one backend of four did it. This one emitted a plain reader
		whose docstring said "zero copy and writable" and nothing about the
		field being secret at all (26.314).

		**And it is the weakest of the four, which the docstring says rather
		than leaves for somebody to discover.** It clears the caller's
		buffer, which is the only storage this backend owns. It cannot
		reach a copy the interpreter has already made -- `bytes(view.key)`
		is one, and so is anything that took a slice rather than a
		memoryview -- and it cannot stop the allocator handing those pages
		on. C and C++ write through a volatile pointer the compiler may not
		drop; Rust adds a borrow the checker enforces; here the write is an
		ordinary one and Python is free to have copied first.

		Saying so is the point. A backend that erased nothing while the
		document promised zeroization was the worse of the two failures,
		and a backend that erases what it can while naming what it cannot
		is the honest version.
		"""
		since     = entry.placement.since \
			if entry.placement.version_field else None
		reads     = self._over_fields(
			struct, entry.placement.version_field or "", "self") \
			if since else ""
		asks      = [f"\t\tif {reads} < {since}:", "\t\t\treturn"] \
			if since else []
		placement = traverse.as_a_member(struct, entry.placement)
		if not any(attr.name == "secret" for attr in placement.attrs):
			return []
		if placement.offset_bits is None or placement.size_bits is None:
			return []		# no constant span to erase

		name  = py_name(local_name(struct, placement))
		at    = placement.offset_bits // BITS_PER_BYTE
		width = placement.size_bits // BITS_PER_BYTE

		# `size_bits` is ZERO, not None, for a member the data sizes -- so
		# the guard above passes `u8 key[n] [secret]` through and the
		# constant span wrote `buffer[start:start + 0] = bytes(0)`: an
		# eraser that erases nothing, under a docstring promising erasure
		# (26.316). Clamped for the same reason every run here is, and
		# because C's unclamped one overran a five-byte buffer by 251.
		# One some messages lack is erased from a message that has it, and
		# as far as the frame goes, whose minimum it is no part of (26.1790):
		# the slice below grew a buffer it was past the end of.
		if not placement.size_bits or since:
			length = (str(width) if placement.size_bits
			          else self._length_expression(struct, placement))
			if length is None:
				return []		# nothing honest to erase
			body = [
				f"\t\tn = min(({length}), max(0, self._len - {at}))",
				"\t\tself._msg.buffer[start:start + n] = bytes(n)",
			]
		else:
			body = [f"\t\tself._msg.buffer[start:start + {width}]"
			        f" = bytes({width})"]

		return [
			"",
			f"\tdef {name}_zeroize(self) -> None:",
			f'\t\t"""Erase {placement.path}, which is `[secret]`.',
			"",
			"\t\tNo debug or format accessor is generated for it: that is",
			"\t\tthe most common way key material reaches a log.",
			"",
			"\t\tThis clears the caller's buffer, which is the only storage",
			"\t\tthis backend owns. It cannot reach a copy the interpreter",
			"\t\thas already made -- `bytes(view.{})` is one -- and it".format(name),
			"\t\tcannot stop the allocator handing those pages on. C and",
			"\t\tC++ write through a volatile pointer the compiler may not",
			'\t\tdrop; this write is an ordinary one."""',
			"\t\tself._check()",
			*asks,
			f"\t\tstart = self._at + {at}",
			*body,
		]

	def _trim_set(self, placement: Placement) -> str:
		"""What `[trim]` removes for this member, as a bytes literal.

		The set stated by the file the MEMBER is written in, or space and
		tab where that file states none.
		Passed rather than known, because the runtime used to hold the
		answer and a format calling CR and LF whitespace -- JSON does --
		kept them in the value.
		"""
		return repr(bytes(placement.trim_set))

	def _lead_methods(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`skip`: the whitespace in front of a member, and what it costs.

		Four methods, and each is a different question. `_lead` is how many
		bytes of it there are at a given point; `_start` is where it begins,
		which is the sum of what precedes the member; `_stride_from` is how
		far the member reaches from there, lead included, which is what the
		members after it add; and `_stride` is that from its own base, for
		the extent.

		A set rather than a delimiter, and `skip_run` rather than `scan`:
		this stops at the first byte NOT in the set, where a scan stops at
		the first place a sequence matches.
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

		name  = py_name(local_name(struct, placement)).replace(".", "_")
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

		suffix = "_at" if deep else ""
		carry  = ", depth: int" if deep else ""
		shown = " ".join(placement.skip_shown) or "the declared set"
		reach = [
			"",
			f"\tdef {name}_stride_from{suffix}(self, at: int{carry}) -> int:",
			f'\t\t"""How far {placement.path} reaches from `at`: the',
			'\t\twhitespace, and then the member."""',
			f"\t\tlead = self.{name}_lead(at)",
			f"\t\treturn lead + ({content})",
		]
		return [
			"",
			f"\tdef {name}_lead(self, at: int) -> int:",
			f'\t\t"""The whitespace in front of {placement.path}:'
			f' {_doc(shown)}.',
			"",
			"\t\tThose bytes are the member's own, so the struct still",
			"\t\tpartitions its bytes exactly. What the lead costs is the",
			'\t\toffset, which is a scan from here on rather than a number."""',
			f"\t\treturn skip_run(self._msg.buffer[self._at + at:],"
			f" max(0, self._len - at), {tuple(placement.skip)})",
			"",
			f"\tdef {name}_start(self) -> int:",
			'\t\t"""Where the whitespace begins, which is where the member',
			'\t\tbefore this one ended."""',
			*chain,
			*reach,
			*self._marked_copy(struct, reach),
			"",
			*([] if deep else ["\t@property"]),
			f"\tdef {name}_stride{suffix}(self{carry}) -> int:",
			f"\t\treturn self.{name}_stride_from{suffix}(self.{name}_start()"
			f"{', depth' if deep else ''})",
		]

	def _nested_extent_from(self, struct: ResolvedStruct,
			placement: Placement, name: str, make: str, args: str,
			deep: bool) -> list[str]:
		"""The same for a nested member of a type that can contain this one,
		which an extent measuring by cursor is the one caller of (26.909)."""
		if not self._passes(struct):
			return []
		if not deep:
			return self._marked_copy(struct, [
				"", f"\tdef {name}_extent_from(self, start: int) -> int:",
				f"\t\treturn {make}(self._msg, self._at + start,",
				f"\t\t\tmax(0, self._len - start){args})._extent"])
		held = ["",
		        f"\tdef {name}_extent_from_at(self, start: int,"
		        " depth: int) -> int:",
		        f"\t\treturn {make}(self._msg, self._at + start,",
		        f"\t\t\tmax(0, self._len - start){args})._extent_at(depth + 1)"]
		return [*held, *self._marked_copy(struct, held)]

	def _arm_extent_from(self, struct: ResolvedStruct, placement: Placement,
			base: str, deep: bool) -> list[str]:
		"""How far an arm reaches from a start the caller has: an extent
		measured by cursor holds the variant's, and deriving it here would
		measure everything in front of it again (26.909)."""
		if not self._passes(struct):
			return []
		make, args = self._child(struct, placement)
		held = ["",
		        f"\tdef {base}_extent_from"
		        + ("_at(self, start: int, depth: int) -> int:" if deep
		           else "(self, start: int) -> int:"),
		        f"\t\treturn {make}(self._msg, self._at + start,",
		        f"\t\t\tmax(0, self._len - start){args})"
		        + ("._extent_at(depth + 1)" if deep else "._extent")]
		return [*held, *self._marked_copy(struct, held)]

	def _value_bounds(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`[min]`/`[max]` as class constants a caller can share (26.125).
		The decision is `declared_value_bounds`; this is Python's spelling."""
		low, high = declared_value_bounds(placement, self.resolved.layout.env)
		if low is None and high is None:
			return []
		name  = py_name(local_name(struct, placement)).replace(".", "_").upper()
		lines = [""]
		if low is not None:
			lines.append(f"\t{name}_VALUE_MIN = {low}")
		if high is not None:
			lines.append(f"\t{name}_VALUE_MAX = {high}")
		return lines

	def _member_body(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement

		kind = classify(struct, placement, self.structs)

		if kind is Member.OPAQUE:
			return self._opaque(struct, placement)
		if kind is Member.TAG:
			return self._tag(struct, placement)
		if kind is Member.MARKER:
			return self._marker(struct, placement)
		if kind is Member.RESERVED:
			return ["", f"\t# {placement.path} is reserved: no accessor, and",
			        "\t# validate() holds it to the pattern the schema declares."]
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
			if placement.unverified_ok:
				return self._waived_interior(struct, placement)
			return ["",
			        f"\t# {placement.path} is sealed by"
			        f" {placement.codec}: it has no accessor",
			        f"\t# of its own, and its interior is reached through the"
			        " gate below,",
			        f"\t# which opens only once the tag has verified (14.3)."]

		if placement.kind == "variant":
			late = traverse.carried_arm(struct, placement)
			if late is not None:
				return ["", f"\t# {placement.path} is in a message from version"
				        f" {late.since} on, and no",
				        "\t# part of an older one."]
			return ["",
			        f"\t# {placement.path} is a variant: exactly one arm is",
			        "\t# present, and each is above behind the discriminant",
			        "\t# that selects it. The variant itself has no accessor."]
		return ["", f"\t# {placement.path}: not emitted by this backend yet."]

	def _marker(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The byte-order marker's constants and accessors (section 8.3).

		Compared as a byte sequence rather than decoded as a number: it has to
		be readable before its own byte order is known.

		This backend said "not emitted by this backend yet" for the marker and
		then read every field it governs big-endian regardless, so a
		little-endian TIFF -- which is most of them -- came back byte-swapped
		with no exception raised. The map said
		`ConditionallyConverted(byte_order)` on those fields the whole time.
		"""
		marker = self.markers.get(placement.type_name or placement.name)
		scalar = placement.scalar
		if marker is None or scalar is None:
			return []

		env    = self.resolved.layout.env
		little = evaluate(marker.little, env)
		big    = evaluate(marker.big, env)
		width  = scalar.bits
		name   = py_name(local_name(struct, placement))
		digits = width // 4
		size   = width // BITS_PER_BYTE

		return [
			"",
			f"\t{name.upper()}_LITTLE = 0x{little:0{digits}X}",
			f"\t{name.upper()}_BIG    = 0x{big:0{digits}X}",
			f"\t{name.upper()}_HOST   = ("
			f"{name.upper()}_BIG if sys.byteorder == \"big\"",
			f"\t\telse {name.upper()}_LITTLE)",
			"",
			"\t@property",
			f"\tdef {name}(self) -> int:",
			'\t\t"""The marker as read, big-endian whatever it says: what a',
			'\t\tmember hands a struct that takes its order as an argument."""',
			f"\t\treturn self._read({placement.offset_bytes}, {size},"
			f" signed=False, big=True)",
			"",
			"\t@property",
			f"\tdef {name}_is_little(self) -> bool:",
			f'\t\t"""{placement.path}: which byte order the rest of this frame',
			"\t\tuses, read from the data (8.3). Compared as a byte sequence",
			"\t\trather than decoded as a number -- it has to be readable",
			'\t\tbefore its own order is known."""',
			f"\t\treturn self._read({placement.offset_bytes}, {size},"
			f" signed=False, big=True) \\",
			"\t\t\tin (" + ", ".join(
				f"0x{one:0{digits}X}" for one in
				traverse.marker_literals(marker, "little",
				                         self.resolved.layout.env)) + ",)",
		]

	def _marker_predicate(self, placement: Placement) -> str:
		# Or the argument it was handed (`parameter magic order;`): the
		# caller's marker as the caller read it, against the literal the
		# marker declares.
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
			return (f"(self.{self._argument_ident(given)} in ("
			        + ", ".join(f"0x{one:0{width // 4}X}" for one in
			                    traverse.marker_literals(
			                        marker, "little", self.resolved.layout.env))
			        + ",))")
		if found is not None and found.path.count(".") > 1 \
				and found.scalar is not None and found.offset_bits is not None:
			width = found.scalar.bits
			return (f"(self._read({found.offset_bytes}, {width // BITS_PER_BYTE},"
			        " signed=False, big=True) in ("
			        + ", ".join(f"0x{one:0{width // 4}X}" for one in
			                    traverse.marker_literals(
			                        self.markers[found.type_name or found.name],
			                        "little", self.resolved.layout.env))
			        + ",))")
		name = placement.marker or "" if found is None else found.name
		return f"self.{py_name(name)}_is_little"

	def _order_argument(self, placement: Placement) -> str:
		"""The `int.from_bytes` order argument for a read inside `placement`.

		**A struct whose order comes from an `endian_marker` has no static
		answer, and `_byte_order` has no branch for that** -- it keys on
		`BIG` and sends everything else to `little`, so a marker struct's
		table entries, TLV tags and length prefixes were read little-endian
		whatever the marker said. The field path has been conditional all
		along, two methods below this one; these three consumers of the same
		byte order were simply not wired to it (26.833).

		The predicate is the same one the field getters use, so a reader
		cannot disagree with itself about what the marker said.
		"""
		if placement.marker is not None:
			return (f'("little" if {self._marker_predicate(placement)}'
			        ' else "big")')
		return _byte_order(placement.endian)

	def _scalar(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar
		assert scalar is not None

		name   = py_name(local_name(struct, placement))
		hint   = self._hint(placement)
		offset = (None if placement.offset_bits is not None
		          else self._offset_expression(struct, placement))

		# The layout solver refuses a bit-packed field at a dynamic offset, so
		# this asserts that rule rather than declaring a gap this backend has.
		assert not (placement.offset_bits is None and scalar.is_bit_packed), \
			f"{placement.path}: bit-packed at a dynamic offset"

		if placement.offset_bits is None and offset is None:
			return ["", f"\t# {placement.path}: its offset cannot be resolved."]

		# A scalar whose offset the message decides answers zero where it does
		# not fit. Python cannot read out of bounds -- the slice is short --
		# but a short slice read as an integer is a number nobody wrote, and
		# the other three answer zero (26.27).
		fits = self._fits(struct, placement,
		                  max(1, (scalar.bits + BITS_PER_BYTE - 1)
		                      // BITS_PER_BYTE))

		if placement.since is not None and placement.version_field is not None:
			lines = self._versioned(struct, placement, entry, name, hint, scalar,
			                        offset, fits)
		elif fits is not None:
			lines = ["", "\t@property", f"\tdef {name}(self) -> {hint}:",
			         *self._field_doc(entry),
			         f"\t\tif not ({fits}):",
			         "\t\t\t# Its offset is a sum of lengths the message"
			         " chose, and the",
			         "\t\t\t# frame does not reach it. `validate` reports"
			         " such a message.",
			         "\t\t\treturn 0",
			         f"\t\treturn {self._load(placement, scalar, offset)}"]
		else:
			lines = ["", "\t@property", f"\tdef {name}(self) -> {hint}:",
			         *self._field_doc(entry),
			         f"\t\treturn {self._load(placement, scalar, offset)}"]

		# The accessor again for a caller that knows where the field is, its
		# offset being every member in front of it measured over (26.909).
		# Ahead of the property: its setter has to follow it directly, or
		# mypy reads `@x.setter` as a second `x`.
		if offset is not None and any(placement.path == held.path
		                              for held in self._reads(struct)):
			lines = ["",
			         f"\tdef {name}_from(self, at: int) -> {hint}:",
			         *(one.replace(offset, "at")
			           for one in lines[3 + len(self._field_doc(entry)):]),
			         *lines]

		if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
			lines.extend([
				"",
				f"\t# No {name} setter: mutate is"
				f" {entry.vector.get(Axis.MUTATE).render()}.",
			])
			return lines

		# A covered write leaves a tag stale, so it is not an assignment and is
		# not spelled as one. The C backend makes the same refusal, and the two
		# have to agree: a schema that means one thing in C must not mean
		# another here.
		if placement.covered_by:
			tags = ", ".join(placement.covered_by)
			# ...and where the offset is the message's, the frame is not known
			# to hold it. The plain setter below has said so since 26.27 and
			# the covered one beside it did not, so the one write that carries
			# a security obligation was the one without the bound.
			guard = ([] if fits is None else [
				f"\t\tif not ({fits}):",
				"\t\t\t# Its offset is a sum of lengths the message chose, and",
				"\t\t\t# the frame does not reach it.",
				"\t\t\treturn",
			])
			# ...and a member present from a VERSION is not there to write
			# in an older message. The plain setter below refuses that;
			# this one wrote it anyway (26.765).
			if placement.since is not None \
					and placement.version_field is not None:
				version = self._version(struct, placement)
				guard = [
					f"\t\tif {version} < {placement.since}:",
					"\t\t\traise VersionError(",
					f'\t\t\t\tf"{placement.path} is not in a version '
					f'{{{version}}} message")',
					*self._versioned_bounds(placement, fits),
					*guard,
				]
			lines.extend([
				"",
				f"\t# No {name} setter: writing it leaves {tags} stale.",
				f"\t# Use set_{name}(msg, value), which marks the bit.",
				"",
				f"\tdef set_{name}(self, msg: Message, value: {hint}) -> None:",
				f'\t\t"""Write {placement.path} and mark {tags} stale."""',
				*guard,
				f"\t\t{self._store(placement, scalar, offset)}",
				f"\t\tmsg.mark_dirty({self._tag_bit(struct, placement)})",
			])
			return lines

		gate = []
		if placement.since is not None and placement.version_field is not None:
			# Writing it to an earlier message puts these bytes past that
			# message's end. The getter refused this from the start and the
			# setter did not, in every backend, until one of them was checked.
			version = self._version(struct, placement)
			gate = [
				f"\t\tif {version} < {placement.since}:",
				"\t\t\traise VersionError(",
				f'\t\t\t\tf"{placement.path} is not in a version '
				f'{{{version}}} message")',
				# The declared version is the message's claim, not a
				# fact about the buffer: `ver = 2` in three bytes passed
				# this and stored into a slice that stops before it.
				#
				# `fits` carries the same check where the offset is one the
				# message chose rather than a constant -- the case that had
				# no check at all on either the read or the write.
				*self._versioned_bounds(placement, fits),
			]

		# A write at an offset the message chose does nothing, which is what
		# the other backends do: the slice assignment would raise here rather
		# than corrupt anything, and four backends answering three ways about
		# one message is the disagreement they exist to avoid (26.27).
		# Section 12.3: a write that can move a later member invalidates
		# every view of this message, and one that cannot does not. Nothing
		# in this backend bumped the generation at all, so the check on
		# every access could not fire and a sub-view held across such a
		# write read the bytes that used to be there (26.306).
		moves = local_name(struct, placement) in self._invalidating.get(
			struct.name, set())
		touch = ["\t\tself._msg.touch()\t# 12.3: this moves what follows"] \
			if moves else []

		# A value whose first byte the reader skips is refused rather than
		# written: the reader would pass over it and take the next byte for
		# this member (26.1432), as a builder refuses it (26.1430).
		lead = skipped_lead(placement)
		skipped = [] if lead is None else [
			f"\t\tif (value >> {lead[1]}) & 0xFF in {lead[0]!r}:",
			f'\t\t\traise ConstraintError("{placement.path}: begins with a '
			'byte its reader skips")']

		lines.extend([
			"",
			f"\t@{name}.setter",
			f"\tdef {name}(self, value: {hint}) -> None:",
			*gate,
			*skipped,
			*([f"\t\t{self._store(placement, scalar, offset)}", *touch]
			  if fits is None else [
				f"\t\tif not ({fits}):",
				"\t\t\t# Its offset is a sum of lengths the message chose,"
				" and the",
				"\t\t\t# frame does not reach it. `validate` reports such a"
				" message.",
				"\t\t\treturn",
				f"\t\t{self._store(placement, scalar, offset)}",
				*touch,
			]),
		])
		return lines

	def _versioned(self, struct: ResolvedStruct, placement: Placement,
			entry: Resolved, name: str,
			hint: str, scalar: ScalarType, offset: str | None,
			fits: str | None) -> list[str]:
		"""A member present only from a given version (section 19.4).

		A property that raises, not one that returns a sentinel. There is no
		value to hand back when the field is not there, and returning the
		bytes that follow would give another member's -- which is the bug the
		construct exists to prevent, so it is not available to write.
		"""
		version = self._version(struct, placement)
		self._emitted.add(placement.path)
		return [
			"",
			"\t@property",
			f"\tdef {name}(self) -> {hint}:",
			*self._field_doc(entry),
			f"\t\tif {version} < {placement.since}:",
			"\t\t\traise VersionError(",
			f'\t\t\t\tf"{placement.path} arrives in version '
			f'{placement.since}; this message is version "',
			f"\t\t\t\tf\"{{{version}}}\")",
			*self._versioned_bounds(placement, fits),
			*(["\t\tif not (" + fits + "):",
			   "\t\t\t# Its offset is a sum of lengths the message chose,",
			   "\t\t\t# and the frame does not reach it. Zero, because that",
			   "\t\t\t# is what every other scalar the message places",
			   "\t\t\t# answers (26.27) -- a versioned member is not a",
			   "\t\t\t# second convention, it is the same one with a gate",
			   "\t\t\t# in front (26.73).",
			   "\t\t\treturn 0"]
			  if placement.offset_bits is None and fits is not None else []),
			f"\t\treturn {self._load(placement, scalar, offset)}",
		]

	def _versioned_bounds(self, placement: Placement,
			fits: str | None) -> list[str]:
		"""And the frame has to hold it, which the acquiring check did not say.

		The one place 20.2's argument does not reach: a versioned struct's
		minimum is its *first* version's, so a message declaring version 2 in
		three bytes is a well-formed question about a member that is not
		there. All four backends asked the version and stopped -- C read past
		the view, Rust panicked, and this read a short slice as an integer,
		which is a number nobody wrote.

		That was fixed for a member at a constant offset and not for one the
		message places, because `offset_bytes` is None there and this returned
		nothing at all. So a versioned member behind a delimiter or a counted
		run had no check in this backend while the other three kept theirs,
		and the four disagreed about what a short frame holds -- which is the
		composed sweep's versioning axis reporting on its first sample.
		`fits` is the same expression the unversioned path guards with.
		"""
		scalar = placement.scalar
		if scalar is None:
			return []

		# Only where the offset is a constant. A member the *message* places
		# clamps instead, in the getter above and through the setter's own
		# guard below -- 26.73 settled that a versioned member at a dynamic
		# offset follows 26.27 like every other dynamically placed scalar,
		# rather than being a second convention that four backends then have
		# to agree about.
		if placement.offset_bits is None:
			return []

		width = max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
		return [
			f"\t\tif self._len - {placement.offset_bytes} < {width}:",
			f'\t\t\traise BoundsError("{placement.path}: the frame stops'
			' before it")',
		]

	def _tag_bit(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""The bits every obligation over this field stands for, ORed.

		Every one of them, not the first. A field under a tag *and* an
		invariant leaves both stale when it is written, and marking one of the
		two is a message that reports itself ready to send while a covered byte
		no longer matches what authenticates it.

		The numbering is `traverse.obligations`, which is also where C gets it.
		This used to index a list of tags alone and fall back to bit 0 for
		anything it did not find -- and bit 0 is the first tag's, so an
		invariant marked the tag dirty and nothing else.
		"""
		# Named rather than numbered. The constants are emitted on the class
		# and the other three backends name theirs; this wrote the literal, so
		# a reader comparing `mark_dirty(1)` here against `DIRTY_MAC` there had
		# to work out that they were the same bit.
		named = [("self" if holder is struct else py_name(holder.name))
		         + f".DIRTY_{py_name(one.local).upper()}"
		         for holder, one in traverse.obligations_of(
			         self.schema, self.resolved.structs, struct, placement)]
		return " | ".join(named) if named else "0x1"

	def _field_doc(self, entry: Resolved) -> list[str]:
		"""What the property syntax hides, said where a reader will find it."""
		vector = entry.vector
		axes   = " ".join(f"{axis.value}={vector.get(axis).render()}"
		                  for axis in (Axis.OFFSET, Axis.SIZE, Axis.REPR,
		                               Axis.MUTATE))
		return [f'\t\t"""{entry.placement.path}: {axes}."""']

	def _load(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None, bits: str | None = None) -> str:
		raw = self._raw_load(placement, scalar, offset, bits)

		if scalar.is_bcd:
			raw = f"bcd_decode({raw}, {scalar.digits})"
		if placement.type_name in self.enums:
			return f"as_enum({py_name(placement.type_name)}, {raw})"
		if _is_float(scalar):
			# The value 8.1 names, as the other three hand it back
			# (26.1350); `f16` stays its bits, as in C.
			return f"float_from_bits({raw}, {scalar.bits})"
		return raw

	def _number(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None) -> str:
		"""The integer a field states, for a length or an expression: an
		enum's is its bytes, and packed decimal's is not -- `bcd2 t; u8 x[t]`
		over 0x12 is twelve and was eighteen (26.1396)."""
		raw = self._raw_load(placement, scalar, offset)
		return f"bcd_decode({raw}, {scalar.digits})" if scalar.is_bcd else raw

	def _raw_load(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None, bits: str | None = None) -> str:
		big = _order(placement.endian)

		if scalar.is_bit_packed:
			first = bits if bits is not None else placement.offset_bits
			if first is None:
				return "0  # dynamic bit offset: not resolved by this backend"
			msb = placement.bit_order is not ast.BitOrder.LSB_FIRST
			return (f"self._bits({first}, {scalar.bits},"
			        f" msb={msb}, signed={scalar.signed})")

		at = offset if offset is not None else str(placement.offset_bytes)

		# A field the data decides the order of. Without this it read every
		# one big-endian whatever the marker said.
		if placement.marker is not None:
			return (f"self._read({at}, {scalar.bits // BITS_PER_BYTE},"
			        f" signed={scalar.signed},"
			        f" big=not {self._marker_predicate(placement)})")

		return (f"self._read({at}, {scalar.bits // BITS_PER_BYTE},"
		        f" signed={scalar.signed}, big={big})")

	def _store(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None) -> str:
		big   = _order(placement.endian)
		value = "int(value)"
		if _is_float(scalar):
			value = f"float_to_bits(value, {scalar.bits})"

		if scalar.is_bcd:
			value = f"bcd_encode({value}, {scalar.digits})"

		if scalar.is_bit_packed:
			msb = placement.bit_order is not ast.BitOrder.LSB_FIRST
			return (f"self._set_bits({placement.offset_bits}, {scalar.bits},"
			        f" {value}, msb={msb})")

		at = offset if offset is not None else str(placement.offset_bytes)

		# The write has to agree with the read, or a round trip through this
		# view swaps the value: the getter branched on the marker and the
		# setter did not.
		if placement.marker is not None:
			return (f"self._write({at}, {scalar.bits // BITS_PER_BYTE},"
			        f" {value}, signed={scalar.signed},"
			        f" big=not {self._marker_predicate(placement)})")

		return (f"self._write({at}, {scalar.bits // BITS_PER_BYTE}, {value},"
		        f" signed={scalar.signed}, big={big})")

	def _hint(self, placement: Placement) -> str:
		"""An enum field may hold a value that is not a member.

		Section 8.7's `default = error` says such a value is rejected on parse,
		not that a getter cannot return it -- and a `default = pass` schema
		admits it outright. So the hint is honest about both.
		"""
		if placement.type_name in self.enums:
			name = py_name(placement.type_name)
			if name in self._shadowed_enums():
				name = f"_situ_{name}"
			return f"{name} | int"
		if placement.scalar is not None and _is_float(placement.scalar):
			return "float"
		return "int"

	def _located(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A member the data positions, reached from the message (9.8).

		This backend needs no extra parameter, unlike C, C++ and Rust: a
		`View` already holds the `Message` it came from, so where offset zero
		is is something it can already answer. The asymmetry is worth naming
		rather than hiding -- the other three carry a frame and nothing else.
		"""
		name   = py_name(local_name(struct, placement))
		offset = self._over_fields(
			struct, asked_as_truths(placement.located or ""), "self")
		if placement.located_from_self:
			# Counted from this struct's start, which is the view's place in
			# the message (26.1600).
			offset = f"self._at + ({offset})"
		length = self._length_expression(struct, placement)
		if length is None and placement.is_fixed_size \
				and placement.size_bits % BITS_PER_BYTE == 0:
			length = str(placement.size_bits // BITS_PER_BYTE)
		# A STRUCT the data sizes is measured where the message places it,
		# by its own extent over the message from `at` on: the length above
		# named `first_extent`, a frame-relative helper never emitted for a
		# located member (26.967). Not by `required`, for C++'s reason
		# (26.1376).
		# A run to the end reaches the end of the MESSAGE from `at`, as C's
		# does: this measured the frame past the member's frame offset,
		# which a member placed elsewhere does not have, and read that
		# many bytes at `at` -- none at all, the struct's frame ending
		# before it (26.1333).
		if isinstance(placement.length_ast, ast.Remaining):
			length = "max(0, len(self._msg.buffer) - at)"
		inner   = self.resolved.structs.get(placement.type_name or "")
		measure: list[str] = []
		if inner is not None and not placement.is_fixed_size:
			if not has_computable_extent(self.resolved.structs, inner):
				length = None
			else:
				make, args = self._child(struct, placement)
				length  = "_measured"
				measure = [
					"\t\tif not 0 <= at <= len(self._msg.buffer):",
					f'\t\t\traise BoundsError("{placement.path}: '
					f'`{placement.located_shown}` points outside the message")',
					f"\t\t_measured = {make}(self._msg, at,"
					f" len(self._msg.buffer) - at{args})._extent",
				]
		if length is None:
			return ["",
			        f"\t# No accessor for {placement.path}: it is placed by",
			        f"\t# `{placement.located_shown}`, and how long it is is not",
			        "\t# something this backend can work out."]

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
			"", "\t@property",
			f"\tdef {name}(self) -> memoryview:",
			f'\t\t"""{placement.path}, at `{placement.located_shown}` bytes from the',
			"",
			"\t\tstart of the *message* rather than of this view. The offset is",
			"\t\tthe message's, so nothing about this frame says it is inside",
			"\t\tthe buffer -- checked here, on every read, which is what",
			'\t\ta message-relative offset costs."""',
			"\t\tself._check()",
			*([f"\t\tif not ({' and '.join(reaches)}):",
			   f'\t\t\traise BoundsError("{placement.path}: the frame does'
			   f' not reach `{placement.located_shown}`")'] if reaches else []),
			f"\t\tat = {offset}",
			*measure,
			f"\t\tn  = {length}",
			*([f"\t\tif n < {floor}:",
			   f'\t\t\traise BoundsError("{placement.path}: shorter than'
			   f' any {placement.type_name}")'] if (
			       floor := traverse.located_floor(
			           self.resolved.structs, placement)) else []),
			# Below zero as well, which a slice takes from the far end.
			"\t\tif at < 0 or at + n > len(self._msg.buffer):",
			f'\t\t\traise BoundsError("{placement.path}: `{placement.located_shown}`'
			' points outside the message")',
			"\t\treturn self._msg.buffer[at:at + n]",
			# Where it is, which the bytes above cannot say: a memoryview
			# keeps no offset into the buffer it was cut from, and a writer
			# placing the run has to ask (26.1025). C++ and Rust answer it by
			# pointer difference, C by the run's own view.
			"", "\t@property",
			f"\tdef {name}_offset(self) -> int:",
			f'\t\t"""Where {placement.path} starts in the message."""',
			"\t\tself._check()",
			*([f"\t\tif not ({' and '.join(reaches)}):",
			   f'\t\t\traise BoundsError("{placement.path}: the frame does'
			   f' not reach `{placement.located_shown}`")'] if reaches else []),
			f"\t\treturn {offset}",
			*self._located_value(placement, name),
			*self._located_view(struct, placement, name, offset),
		]

	def _located_view(self, struct: ResolvedStruct, placement: Placement,
			name: str, offset: str) -> list[str]:
		"""`<name>_view`: a struct placed by `at`, as the struct (26.976).

		The accessor above hands back its bytes, and a caller took the
		struct over them by hand -- the offset again, the length, and every
		argument the member hands its type. C has had `_view` for this.
		"""
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None:
			return []
		_, handed = self._child(struct, placement)
		cls   = py_name(inner.name)
		fixed = inner.layout.is_fixed_size
		return [
			"", "\t@property",
			f"\tdef {name}_view(self) -> \"{cls}\":",
			f'\t\t"""{placement.path} as a `{inner.name}`, where `{placement.located_shown}`',
			'\t\tplaces it in the message."""',
			f"\t\theld = self.{name}",
			f"\t\treturn {cls}.at(self._msg, {offset}"
			f"{'' if fixed else ', len(held)'}{handed})",
		]

	@staticmethod
	def _located_value(placement: Placement, name: str) -> list[str]:
		"""`<name>_value`: the number a placed scalar holds, read through
		the bytes property above so its bounds check stays the only one
		(26.959). C's `_located_value` says which scalars get one."""
		if not located_value(placement):
			return []
		scalar = placement.scalar
		assert scalar is not None
		order  = "little" if placement.endian is ast.Endian.LITTLE else "big"
		return [
			"",
			"\t@property",
			f"\tdef {name}_value(self) -> int:",
			f'\t\t"""{placement.path}\'s value, read where `{name}` says it is."""',
			f"\t\treturn int.from_bytes(self.{name}, {order!r},"
			f" signed={scalar.signed})",
		]

	def _nested(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		name   = py_name(local_name(struct, placement))
		nested = py_name(placement.type_name or "")
		inner  = self.resolved.structs.get(placement.type_name or "")
		start  = self._offset_expression(struct, placement)
		make, args = self._child(struct, placement)

		if inner is not None and not inner.layout.is_fixed_size and start is not None:
			# `SIZE_BYTES` is a class attribute only where a struct has one
			# size, so this raised `AttributeError` on the first access -- a
			# crash at the point of use rather than at generation, which is
			# the worst place for it to arrive. `_extent` is the same trap one
			# round further on: emitted only where the struct can be measured
			# from its own bytes, and read here whether it was or not.
			if not has_computable_extent(self.resolved.structs, inner):
				return [
					"",
					f"\t# No accessor for {placement.path}: one "
					f"`{placement.type_name}` has no",
					"\t# extent this backend can compute, so nothing can say"
					" where it ends.",
				]
			# A member typed as something that can contain this struct: the
			# helper carries the depth on, exactly as a run's span does.
			# Without it the cycle's counter reset here and `[depth]` bought
			# nothing for a mutual pair -- the case a self-cycle never
			# reaches, because its recursion is always through a run.
			deep = descends(self.resolved.structs, struct, placement.type_name or "")
			return [
				*([] if not deep else [
					"",
					f"\tdef {name}_extent_at(self, depth: int) -> int:",
					f'\t\t"""How many bytes {placement.path} occupies here,',
					'\t\tat this depth in the recursion."""',
					f"\t\tstart = self._at + ({start})",
					f"\t\treturn {make}(self._msg, start,",
					f"\t\t\tmax(0, self._len - ({start})){args})._extent_at(depth + 1)",
				]),
				*self._nested_extent_from(struct, placement, name, make, args,
				                          deep),
				*([] if deep else [
					"",
					f"\tdef {name}_extent_from(self, start: int) -> int:",
					f'\t\t"""How many bytes {placement.path} occupies, measured',
					"\t\tat an offset the caller already has.",
					"",
					"\t\tSumming these forward is what keeps an offset chain",
					"\t\tlinear. Without it `_extent` re-derived its own",
					"\t\tstart, and each earlier member did the same, so one",
					'\t\taccess cost 3**k (26.555)."""',
					f"\t\treturn {make}(self._msg, self._at + start,",
					f"\t\t\tmax(0, self._len - start){args})._extent",
				]),
				"", "\t@property",
				f"\tdef {name}_extent(self) -> int:",
				f'\t\t"""How many bytes {placement.path} occupies here.',
				"",
				"\t\tRead from the bytes: the member has no one size, and",
				'\t\tneither does the offset of whatever follows it."""',
				*([f"\t\treturn self.{name}_extent_at(0)"] if deep else
				  # The accumulating chain as STATEMENTS, not
				  # `_offset_expression`. C reaches its own `_offset`
				  # FUNCTION here, which accumulates, and that is why C went
				  # linear while this stayed at 2**k: an expression cannot
				  # hold a running total, so every term in it re-derived its
				  # own start (26.555). `_chain_body` is that sum already,
				  # and now that its terms use `_extent_from` it is one
				  # forward pass.
				  ((chain[:-1] + [f"\t\treturn self.{name}_extent_from(at)"])
				   if (chain := self._chain_body(struct, placement)) is not None
				   else [f"\t\treturn self.{name}_extent_from({start})"])),
				"",
				"\t@property",
				f"\tdef {name}(self) -> {nested}:",
				f'\t\t"""{placement.path}, sized from its own contents.',
				"",
				"\t\tRaises BoundsError where the frame does not contain it:",
				"\t\tevery accessor on the result trusts that its own bytes",
				"\t\tare all here, which is 20.2's acquisition check one",
				'\t\tlevel in (26.31)."""',
				f"\t\tif self._len - ({start}) < self.{name}_extent:",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not reach it")',
				# Fewer bytes than one can take is none: after a run the
				# frame cut, the extent of nothing is 0 (26.1466).
				*([f"\t\tif self.{name}_extent < {floor}:",
				   f'\t\t\traise BoundsError("{placement.path}: shorter than'
				   f' any {placement.type_name}")']
				  if (floor := self._nested_floor(placement)) else []),
				f"\t\treturn {make}(self._msg, self._at + ({start}),",
				f"\t\t\tself.{name}_extent{args})",
			]

		# A fixed-size nested struct, at whatever offset the members before it
		# leave. This asked the placement for a constant one and crashed the
		# compiler on the assertion inside `offset_bytes` for the most
		# ordinary shape a protocol has -- a header, a variable-length field,
		# and another header. C reads its own offset function here; the other
		# three each had this line.
		if start is None:
			return ["", f"\t# No accessor for {placement.path}: this backend"
			        " cannot resolve where it starts."]
		where = f"({start})"

		return [
			"", "\t@property", f"\tdef {name}(self) -> {nested}:",
			f'\t\t"""{placement.path} at {placement.offset_bytes}.'
			if placement.offset_bits is not None else
			f'\t\t"""{placement.path}, at an offset the message decides.',
			"",
			"\t\tRaises BoundsError where the frame does not contain it",
			'\t\t(26.31)."""',
			f"\t\tif self._len - {where} < {nested}.SIZE_BYTES:",
			f'\t\t\traise BoundsError("{placement.path}: the frame does not'
			' reach it")',
			f"\t\treturn {make}(self._msg, self._at + {where},",
			f"\t\t\t{nested}.SIZE_BYTES{args})",
		]

	def _scalar_array(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType) -> list[str]:
		"""`u16 samples[4]`: one getter taking an index.

		No slice: the element is `ValueConverted`, so bytes handed back whole
		would not be the values. Index them individually, which is C's rule and
		the reason it gives.
		"""
		name  = py_name(local_name(struct, placement))
		count = placement.array_count or 0
		width = scalar.bits // BITS_PER_BYTE
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the array starts."]

		load = self._run_element(placement, scalar, f"({start})")

		# The index check above is about the ARRAY. Whether the frame reaches
		# the element is a different question, and at a dynamic offset it is
		# one index 0 can fail, the offset being a sum the message chose.
		# Without it this read whatever the buffer held there and answered a
		# number, where C answers zero -- and C++, doing the same, was a
		# heap-buffer-overflow under AddressSanitizer. A static offset sits
		# inside the minimum the view checked, so it keeps its plain load.
		reach = ([] if placement.offset_bits is not None else [
			f"\t\tif self._len - (({start}) + index * {width}) < {width}:",
			"\t\t\t# Its offset is a sum of lengths the message chose, and",
			"\t\t\t# the frame does not reach this element. `validate`",
			"\t\t\t# reports such a message as malformed.",
			"\t\t\treturn 0",
		])

		return [
			"",
			f"\tCOUNT_{name.upper()} = {count}",
			"",
			f"\tdef {name}(self, index: int) -> "
			f"{'float' if _is_float(scalar) else 'int'}:",
			f'\t\t"""Element `index` of {count}, an {scalar.name}.',
			"",
			"\t\tNo slice accessor: the element is ValueConverted, so bytes",
			'\t\thanded back whole would not be the values."""',
			f"\t\tif not 0 <= index < {count}:",
			f'\t\t\traise IndexError(f"{placement.path}[{{index}}]'
			f' of {count}")',
			*reach,
			f"\t\treturn {load}",
		]

	def _array(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		name   = py_name(local_name(struct, placement))
		scalar = placement.scalar
		count  = placement.array_count or 0

		# A wide scalar element: an indexed getter, which is what C emits.
		# No pointer, for the reason C gives -- the element is ValueConverted,
		# so a view into it would alias bytes that are not the value.
		if scalar is not None and scalar.bits != BITS_PER_BYTE \
				and (traverse.bit_run(placement)
				     or not scalar.is_bit_packed):
			return self._scalar_array(struct, placement, scalar)

		if scalar is None or scalar.bits != BITS_PER_BYTE:
			nested = py_name(placement.type_name or "")
			if placement.type_name not in self.structs:
				return ["", f"\t# {placement.path}: element type"
				        f" {placement.type_name} is not emitted yet."]
			# `offset_bytes` asserts on a member the message places, so a
			# `rec run[2]` behind a variable-length member raised `offset
			# is dynamic` rather than building -- the third path to that
			# assertion after the byte array and the wide scalar. C and
			# C++ have always used the offset function and bounded the
			# sub-view with it.
			start = self._offset_expression(struct, placement)
			if start is None:
				return ["", f"\t# {placement.path}: its offset is a sum this"
				        " backend cannot render."]

			# A static offset is inside the minimum acquisition checked. A
			# dynamic one is a sum the message chose and can land past the
			# end, where a view over absent bytes is what `BoundsError`
			# exists to refuse -- the same guard the single nested member
			# carries.
			# So can a constant one behind that minimum: a run some messages
			# lack, by their version or by the arm they chose (26.1790).
			if placement.offset_bits is not None \
					and not traverse.past_the_minimum(struct, placement):
				reach: list[str] = []
				at = f"{placement.offset_bytes} + index * {nested}.SIZE_BYTES"
			else:
				at = f"({start}) + index * {nested}.SIZE_BYTES"
				reach = [
					f"\t\tif self._len - ({at}) < {nested}.SIZE_BYTES:",
					f"\t\t\traise BoundsError(\"{placement.path}[\""
					"\n\t\t\t\tf\"{index}]: the frame does not reach it\")",
				]

			return [
				"", f"\tdef {name}(self, index: int) -> {nested}:",
				f'\t\t"""Element `index` of {count}. Bounded by the count as',
				'\t\twell as the extent: bytes after the array are inside the',
				'\t\tview and are not elements."""',
				f"\t\tif not 0 <= index < {count}:",
				f"\t\t\traise IndexError(f\"{placement.path}[{{index}}] of {count}\")",
				*reach,
				f"\t\treturn {self._made(struct, placement, nested, 'index')}self._msg,",
				f"\t\t\tself._at + {at}, {nested}.SIZE_BYTES)",
			]

		# `_offset_expression`, not `offset_bytes`, which asserts on a member
		# the message places. Every other accessor asks it; this branch read
		# the property, so `u8 head[2]` after any variable-length member
		# raised `offset is dynamic` rather than building -- a shape C has
		# always handled and no corpus schema happens to carry.
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: its offset is a sum this"
			        " backend cannot render."]

		# A static offset sits inside the minimum the view already checked.
		# A dynamic one is a sum the message chose, and a Python slice past
		# the end TRUNCATES rather than refusing -- so a `label[2]` starting
		# one byte from the end came back as one byte, where C, C++ and Rust
		# all answer empty. The differential caught it on a 51-byte buffer
		# the same run it caught C++ handing back the frame's base. Same
		# guard the scalar path uses, and the same reason.
		guard = ([] if placement.offset_bits is not None else [
			f"\t\tif not (self._len - ({start}) >= {count}):",
			"\t\t\t# Its offset is a sum of lengths the message chose, and",
			"\t\t\t# the frame does not reach it. `validate` reports such a",
			"\t\t\t# message; a short slice would be a quiet wrong answer.",
			"\t\t\treturn self._msg.buffer[0:0]",
		])

		lines = [
			"", "\t@property", f"\tdef {name}(self) -> memoryview:",
			f'\t\t"""{placement.path}: {count} bytes, zero copy and writable."""',
			"\t\tself._check()",
			*guard,
			f"\t\tstart = self._at + {start}",
			f"\t\treturn self._msg.buffer[start:start + {count}]",
		]

		if any(attr.name == "nul_terminated" for attr in placement.attrs):
			lines.extend([
				"", "\t@property", f"\tdef {name}_len(self) -> int:",
				f'\t\t"""Content length: to the first zero byte, or {count}."""',
				f"\t\treturn nul_len(self.{name}, {count})",
			])
		return lines

	def _variable(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		name   = py_name(local_name(struct, placement))
		start  = self._offset_expression(struct, placement)
		length = self._length_expression(struct, placement)

		nested = self.resolved.structs.get(placement.type_name or "")

		# The length is the member's total extent, which a walk does not need:
		# it steps element by element. Asking for it first refused a run of
		# variable-size records before the branch that walks them ran (26.36).
		if start is None or (length is None and (nested is None
		                                         or nested.layout.is_fixed_size)):
			return ["", f"\t# {placement.path}: sized by"
			        f" `{sized_shown(placement)}`, which this backend cannot",
			        "\t# resolve yet."]
		# Accumulating, like the delimited members' own offset elsewhere in
		# this file. This summed instead, and every term in the sum re-derived
		# its base by rescanning the members before it -- so the fix of 26.30
		# had reached the delimited members here and nothing placed after them.
		lines  = ["", "\t@property", f"\tdef {name}_offset(self) -> int:",
		          f'\t\t"""{placement.path}: offset and extent both from the data."""',
		          *(self._offset_body(struct, placement)
		            or [f"\t\treturn {start}"])]

		if nested is None:
			# An element wider than a byte, which is the same array `x[4]` is
			# with its count in the message. This handed back a memoryview of
			# the raw bytes, three lines under a generated comment saying why
			# that is not the member: the element is ValueConverted, so a
			# caller casting the slice gets host byte order for a schema that
			# names its own. C indexed it from the start.
			if indexed_elements(placement):
				# Not None here: the refusal above only lets a missing length
				# through for a variable-size struct element, which this is not.
				assert length is not None
				lines.extend(self._variable_elements(struct, placement, length))
				return lines

			lines.extend([
				"", "\t@property", f"\tdef {name}(self) -> memoryview:",
				"\t\tself._check()",
				f"\t\tstart = self._at + self.{name}_offset",
				f"\t\treturn self._msg.buffer[start:start + ({length})]",
			])
			return lines

		count = self._count_expression(struct, placement)
		inner = py_name(placement.type_name or "")

		# `x[remaining]` over elements with no single size: the bytes left are
		# known and how many elements are in them is not, so the count is the
		# walk. Without it `_count_expression` had no answer, the property
		# read `None`, and the span every member after the run is placed by
		# was never emitted at all -- an `AttributeError` at the first access
		# rather than a wrong number, which is the good failure and still a
		# schema this backend could not read.
		# Of elements that end in their frame too, the first taking the rest:
		# C counts those, and these three declined what it answered (26.1376).
		walked = (placement.sized_by == "remaining"
		          and not nested.layout.is_fixed_size
		          and has_computable_extent(self.resolved.structs, nested))
		if walked:
			# From depth zero element by element, as the `_walk`s above and
			# as the other three count them (26.904).
			count = (f"self.{name}_span_from_at(self.{name}_offset, -1, True)"
			         if descends(self.resolved.structs, struct, nested.name)
			         else f"self.{name}_span_from(self.{name}_offset,"
			              " count_only=True)")
		if count is None:
			# Declined, as C++ and Rust decline it. This emitted `return None`
			# under `-> int` and an indexed accessor comparing an index with
			# it, a TypeError at the first call: a run of ISO-BMFF boxes,
			# whose `size = 0` arm runs to the end of the frame, so one box
			# cannot be measured as an element (found 2026-11-27).
			return lines + [
				"",
				f"	# No {name}_count: one `{nested.name}` cannot be measured"
				" from its own",
				"	# bytes, so a run of them can neither be counted nor"
				" walked.",
			]

		if not nested.layout.is_fixed_size and not has_computable_extent(
				self.resolved.structs, nested):
			# The count is the message's; what it counts cannot be stepped
			# over, as C and C++ say (26.1382).
			return lines + [
				"", "\t@property", f"\tdef {name}_count(self) -> int:",
				f"\t\treturn {count}", "",
				f"\t# No `{name}`: one `{nested.name}` cannot be measured from"
				" its own",
				"\t# bytes, so a run of them cannot be walked.",
			]

		more, none = self._steps(placement, "at", "self._len", "size", "n")
		lines += self._tally_walk(struct, placement)
		lines.extend([
			"", "\t@property", f"\tdef {name}_count(self) -> int:",
			f"\t\treturn {count}",
			"", f"\tdef {name}(self, index: int) -> {inner}:",
			# WHAT IT COSTS, where it costs anything. A fixed-size element is
			# indexed and the sentence would be noise; a walked one is
			# O(index), so a loop over every element is quadratic, and
			# `access=Sequential` says the class without saying that (0060).
			*([f'\t\t"""Element `index`, bounded by the count as well as'
			   ' the extent."""']
			  if nested.layout.is_fixed_size else
			  ['\t\t"""Element `index`. An argument says how long each is, so'
			   ' the',
			   '\t\tfirst one\'s size finds any of them."""']
			  if traverse.one_size(self.resolved.structs, placement) else [
				f'\t\t"""Element `index`, bounded by the count as well as',
				"\t\tthe extent. Walked: these have no single size, so there",
				"\t\tis no stride to index by.",
				"",
				"\t\tO(index). A loop calling this for every element is",
				f"\t\tO(n^2); walk the run with `{name}_next` instead"
				' (0060)."""',
			  ]),
			# A run the frame ends is counted by the walk below, which
			# stops where the count would: asking it first walked the run
			# on every call, and `_next` made a pass quadratic (26.1217).
			(f"\t\tif index < 0:" if walked else
			 f"\t\tif not 0 <= index < self.{name}_count:"),
			f"\t\t\traise IndexError(f\"{placement.path}[{{index}}]\")",
			# And by the extent, as the docstring says and C's, C++'s and
			# Rust's `at` are: a count past the frame handed out elements
			# reading the bytes after it -- another member's, or a
			# neighbouring extension's -- where the other three refuse
			# (26.1563).
			*([f"\t\tat = self.{name}_offset + index * {inner}.SIZE_BYTES",
			   f"\t\tif self._len - at < {inner}.SIZE_BYTES:",
			   f'\t\t\traise BoundsError(f"{placement.path}[{{index}}] runs'
			   ' past the frame")',
			   f"\t\treturn {self._made(struct, placement, inner, 'index')}self._msg,",
			   "\t\t\tself._at + at,",
			   f"\t\t\t{inner}.SIZE_BYTES)"]
			  if nested.layout.is_fixed_size else [
				# No stride to index by, so the run is walked -- the
				# terminated run's walk with the count as its stopping rule.
				f"\t\tat = self.{name}_offset",
				"\t\tn  = 0",
				"",
				f"\t\twhile {more}:",
				f"\t\t\t_element = {self._made(struct, placement, inner, 'n')}self._msg, self._at + at,",
				"\t\t\t\tself._len - at)",
				"\t\t\tsize    = _element._extent",
				f"\t\t\tif {none} or size > self._len - at:",
				"\t\t\t\t# A zero-extent element would walk here forever,",
				"\t\t\t\t# and one past the limit was never in this frame.",
				"\t\t\t\tbreak",
				"\t\t\tif n == index:",
				f"\t\t\t\treturn {self._made(struct, placement, inner, 'n')}self._msg, self._at + at, size)",
				*self._step_over(placement, "index"),
				f"\t\traise IndexError(f\"{placement.path}[{{index}}]\")",
			  ]),
		])

		head = f"\tdef {name}(self, index: int) -> {inner}:"
		lines.extend(self._cursor_of(name, inner, lines[lines.index(head):]))
		if placement.tally_each is not None and nested.layout.is_fixed_size:
			# Its count is a walk, and `x(i)` holds an index to it (26.1984).
			self._next_emitted = True
			lines.extend([
				"",
				f"\tdef {name}_next(self, cursor: _situ_cursor) -> {inner}:",
				'\t\t"""The element after the one `cursor` last handed out, or'
				' the',
				"\t\tfirst for a new `Cursor()`; IndexError once the run is"
				" over.",
				"\t\tThe indexed accessor counts the run on every call, and"
				" this",
				'\t\tonce, so a pass over the whole run is linear."""',
				"\t\tindex = cursor.n",
				"\t\tif index == 0 or cursor.total is None:",
				f"\t\t\tcursor.total = self.{name}_count",
				"\t\tif not 0 <= index < cursor.total:",
				f"\t\t\traise IndexError(f\"{placement.path}[{{index}}]\")",
				f"\t\tat = (self.{name}_offset if index == 0",
				f"\t\t\telse cursor.at + {inner}.SIZE_BYTES)",
				f"\t\tif self._len - at < {inner}.SIZE_BYTES:",
				f'\t\t\traise BoundsError(f"{placement.path}[{{index}}] runs'
				' past the frame")',
				"\t\tcursor.at = at",
				"\t\tcursor.n  = index + 1",
				f"\t\treturn {self._made(struct, placement, inner, 'index')}"
				"self._msg,",
				"\t\t\tself._at + at,",
				f"\t\t\t{inner}.SIZE_BYTES)",
			])
		lines.extend(self._table(name, placement, nested))

		if not nested.layout.is_fixed_size and count is not None:
			lines.extend(self._counted_run_span(
				struct, placement, None if walked else count))
		return lines

	def _table(self, name: str, placement: Placement,
			nested: ResolvedStruct) -> list[str]:
		"""A run of fixed records read at once, each a tuple (26.1550).

		A view and a property a field is what one record is worth and not
		what 236,427 are: anti-avx read a `.pdata` in 4.4 s through them and
		0.17 s through `struct`, with the layout written out again by hand.
		Nothing where a member is not one whole-byte number or a run of
		bytes, or two members differ in byte order: `struct` says neither."""
		if not nested.layout.is_fixed_size:
			return []
		names: list[str] = []
		kinds: list[str] = []
		codes = ""
		order = ""
		at    = 0
		for held in own_members(nested):
			scalar = held.scalar
			if held.offset_bits != at or held.kind not in ("field", "reserved") \
					or scalar is None or held.radix is not None \
					or held.varint is not None or held.marker is not None \
					or held.parameter or held.peek or held.since \
					or held.located is not None or held.from_end is not None \
					or held.size_bits % BITS_PER_BYTE:
				return []
			at += held.size_bits
			if held.kind == "reserved":
				codes += f"{held.size_bits // BITS_PER_BYTE}x"
				continue
			names.append(held.name)
			if held.array_count is not None:
				if scalar.bits != BITS_PER_BYTE or scalar.signed:
					return []
				codes += f"{held.array_count}s"
				kinds.append("bytes")
				continue
			floats = {32: "f", 64: "d"}
			whole  = {8: "B", 16: "H", 32: "I", 64: "Q"}
			code = (floats if _is_float(scalar) else whole).get(scalar.bits)
			if code is None or held.size_bits != scalar.bits \
					or scalar.kind.name not in ("UINT", "SINT", "FLOAT"):
				return []
			if scalar.bits > BITS_PER_BYTE:
				mine = {ast.Endian.LITTLE: "<", ast.Endian.BIG: ">"}.get(
					held.endian)  # type: ignore[arg-type]
				if mine is None or order not in ("", mine):
					return []
				order = mine
			codes += code.lower() if scalar.signed else code
			kinds.append("float" if _is_float(scalar) else "int")
		if not names or at != nested.layout.size_bits:
			return []
		return [
			"", f"\tdef {name}_table(self) "
			f"-> _situ_list[tuple[{', '.join(kinds)}]]:",
			f'\t\t"""Every element at once, a tuple of its members as numbers',
			"\t\tand bytes, for a run too long to read a view at a time:",
			f"\t\t{', '.join(names)}.",
			"",
			"\t\tWhat `validate` checks is not checked here. Raises",
			'\t\tBoundsError where the frame does not hold the run."""',
			f"\t\treturn self._table(\"{order or '<'}{codes}\","
			f" self.{name}_offset, self.{name}_count, \"{placement.path}\")",
		]

	def _variable_elements(self, struct: ResolvedStruct, placement: Placement,
			length: str) -> list[str]:
		"""`u16 x[n]`: a count the message gives, and a getter taking an index.

		The count is clamped to what the frame holds, which is what the byte
		spelling gets for free from slicing and this has to say: a caller
		looping to the declared count would otherwise read past the end of the
		message on a length the message chose (invariant 41).
		"""
		name   = py_name(local_name(struct, placement))
		scalar = placement.scalar
		assert scalar is not None
		load   = self._run_element(placement, scalar, f"self.{name}_offset")
		held   = self._elements_here(
			struct, placement,
			f"min({length},\n\t\t\tmax(self._len - self.{name}_offset, 0))")

		return [
			"", "\t@property", f"\tdef {name}_count(self) -> int:",
			f'\t\t"""How many {scalar.name} elements of {placement.path} are'
			' here.',
			"",
			"\t\tThe message says how many there are; this says how many the",
			'\t\tframe holds, which is the one a caller may loop to."""',
			f"\t\treturn {held}",
			"", f"\tdef {name}(self, index: int) -> "
			f"{'float' if _is_float(scalar) else 'int'}:",
			f'\t\t"""Element `index`, an {scalar.name}.',
			"",
			"\t\tNo slice accessor: the element is ValueConverted, so bytes",
			'\t\thanded back whole would not be the values."""',
			f"\t\tif not 0 <= index < self.{name}_count:",
			f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
			f"\t\treturn {load}",
		]

	def _counted_run_span(self, struct: ResolvedStruct, placement: Placement,
			count: str | None) -> list[str]:
		"""How far a counted run of variable elements reaches.

		The count says how many there are and each one says how long it is, so
		this is the indexing walk with no index to stop at -- and it is what
		places every member after the run. Nothing emitted it, so this backend
		declined those members and said their offsets could not be resolved,
		which was true only because the walk that resolves them was missing.
		"""
		name  = py_name(local_name(struct, placement))
		inner = py_name(placement.type_name or "")

		# `None` where the run is `[remaining]`: there is no count to stop at,
		# the frame is the bound, and the walk is what *produces* the count.
		# `count_only` is that second caller -- one walk with two questions,
		# rather than two walks that would have to agree.
		# The count once, before the loop: asked in its condition it was
		# read again for every element, and a count placed behind another
		# run -- bitcoin's outputs, behind the inputs -- walked that run
		# each time (26.1218).
		stop = "" if count is None else "n < total and "
		total = count
		# A run that ends at a sum adds as it steps, in place of counting by
		# a walk of its own and then taking it again (26.1980).
		adding: list[str] = []
		if placement.tally_each is not None:
			held    = tallies.parts(placement.size_expr or "")
			element = self.resolved.structs.get(placement.type_name or "")
			assert held is not None and element is not None
			total  = self._tally_goal(struct, held[1])
			stop   = "so_far < total and "
			adds   = self._over_fields(element, placement.tally_each,
			                           "_element", bounded=True)
			adding = [f"			so_far += nonneg({adds})"]
		cap  = traverse.cap_count(self.resolved.structs, placement)
		each = traverse.hands_its_index(placement)
		more, none = self._steps(placement, "at", "self._len", "size", "n")

		walked = [
			"",
			(f"	def {name}_span_from(self, start: int,"
			 if not descends(self.resolved.structs, struct, placement.type_name or "") else
			 f"	def {name}_span_from_at(self, start: int, depth: int = 0,"),
			"			count_only: bool = False) -> int:",
			f'		"""The walk, from a base the caller already knows -- the'
			' same',
			'		helper every other walked run has."""',
			"		self._check()",
			"		at = start",
			"		n  = 0",
			*(["		so_far = 0"] if adding else []),
			*([] if count is None else [f"		total = {total}"]),
			"",
			f"		while {stop}{more}:",
			f"			_element = {self._made(struct, placement, inner, 'n')}self._msg, self._at + at,"
			" self._len - at)",
			("			size    = _element._extent"
			 if not descends(self.resolved.structs, struct, placement.type_name or "") else
			 "			size    = _element._extent_at(depth + 1)"),
			f"			if {none} or size > self._len - at:",
			"				break",
			*self._step_over(placement, "total"),
			*adding,
			"",
			"		return n if count_only else at - start",
		]
		return [
			*walked,
			*self._marked_copy(struct, walked),
			# Whether every declared element is inside the frame, which
			# `validate` asks and a span cannot answer: a span is summed
			# into the enclosing extent, so an unsatisfiable value there
			# overflows past it -- 4294967298 against a pinned 27, which is
			# how the first attempt at this was caught (26.676). A zero
			# extent is a `[depth]` cap or a degenerate element rather than
			# a short frame, so stopping there answers True and leaves the
			# message to the nesting guard.
			#
			# And for a `[remaining]` run, with no count: it walks to the
			# end of the frame, and an element that runs past it is the
			# answer False (26.736).
			*([
				"",
				f"	def {name}_fits(self"
				+ (", depth: int = 0) -> bool:" if descends(self.resolved.structs, struct, placement.type_name or "")
				   else ") -> bool:"),
				f'		"""Whether every one of `{name}`\'s declared'
				' elements is',
				"		inside the frame. A span cannot answer it, being"
				" summed into",
				"		the enclosing extent (26.676); a zero extent is a"
				" `[depth]`",
				"		cap or a degenerate element rather than a short"
				" frame, so",
				"		stopping there answers True and leaves it to the"
				' nesting guard."""',
				"		self._check()",
				*([f"		at    = self.{name}_offset",
				   *([] if cap is None and not each else ["		n     = 0"]),
				   "",
				   "		while at < self._len:",
				   # At most `max N` elements (26.1802).
				   *([] if cap is None else [
					f"			if n == {cap}:",
					"				return False"])] if count is None else
				  [f"		total = {count}",
				   f"		at    = self.{name}_offset",
				   "		n     = 0",
				   "",
				   "		while n < total:",
				   f"			if not {more}:" if more != "at < self._len"
				   else "			if at >= self._len:",
				   "				return False"]),
				f"			_element = {self._made(struct, placement, inner, 'n')}self._msg, self._at + at,"
				" self._len - at)",
				("			size    = _element._extent"
				 if not descends(self.resolved.structs, struct, placement.type_name or "") else
				 "			size    = _element._extent_at(depth + 1)"),
				f"			if {none}:",
				("				return False"
				 if cap is not None or none != "size == 0"
				 or never_empty(self.resolved.structs, placement)
				 else "				return True"),
				"			if size > self._len - at:",
				"				return False",
				*(["			at += size"]
				  if count is None and cap is None and not each
				  else self._step_over(placement, "total")),
				"",
				"		return True",
			]),
			*( ["",
			    "	@property",
			    f"	def {name}_span(self) -> int:",
			    f"		return self.{name}_span_from(self.{name}_offset)"]
			   if not descends(self.resolved.structs, struct, placement.type_name or "") else
			   # The element names itself, so the walk descends and the depth
			   # travels with it. The plain forms start it at zero for a
			   # caller with no business knowing it exists.
			   ["",
			    f"	def {name}_span_from(self, start: int,",
			    "			count_only: bool = False) -> int:",
			    f"		return self.{name}_span_from_at(start, 0, count_only)",
			    "",
			    f"	def {name}_span_at(self, depth: int) -> int:",
			    f"		return self.{name}_span_from_at("
			    f"self.{name}_offset, depth)",
			    "",
			    "	@property",
			    f"	def {name}_span(self) -> int:",
			    f"		return self.{name}_span_from_at("
			    f"self.{name}_offset, 0)"] ),
		]

	# -- dynamic arithmetic --------------------------------------------

	# -- delimited members (section 8.6) --------------------------------

	def _scan_call(self, placement: Placement, data: str, limit: str,
			part: int | None = None) -> str:
		delim = placement.delimiter
		assert delim is not None

		if len(placement.delimiters) > 1:
			# `scan_any` hands back the pair, and the two callers take the
			# half they want -- `[0]` for the content and `[1]` for the
			# length of whichever alternative matched.
			table = ", ".join(repr(one) for one in placement.delimiters)
			call = f"scan_any({data}, {limit}, ({table}))"
			# With an escaping form, the fifth scan (26.955).
			extra = "".join(
				f", {key}={value}" for key, value in (
					("quote", placement.delimiter_quote),
					("escape", placement.delimiter_escape))
				if value is not None)
			if extra:
				call = f"scan_any_relaxed({data}, {limit}, ({table}){extra})"
			return call if part is None else f"{call}[{part}]"

		args = [data, limit, repr(delim)]

		if placement.delimiter_quote is not None:
			args.append(f"quote={placement.delimiter_quote}")
		if placement.delimiter_escape is not None:
			args.append(f"escape={placement.delimiter_escape}")
		return f"scan({', '.join(args)})"

	def _scan_limit(self, struct: ResolvedStruct, placement: Placement,
			start: str) -> str:
		"""How far the scan may run: to the cap, to the end of the variant
		whose arm this is, or to the end of the frame (26.1900)."""
		room = self._framed(struct, placement, f"max(0, self._len - {start})")
		return room if placement.delimiter_cap is None else \
			f"min({placement.delimiter_cap}, {room})"

	def _delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The same three numbers every backend gives, as properties.

		`_len` is the content, `_span` is content plus delimiter -- what the
		next member's offset is computed from -- and `_terminated` is neither.
		Properties rather than methods for the reason the rest of this backend
		gives: a caller who has to write `packet.line_len()` writes the parser
		by hand instead, and a backend nobody uses enforces nothing.
		"""
		assert placement.delimiters
		name  = py_name(local_name(struct, placement))
		delim = placement.delimiter
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the scan starts."]

		# Saturating. `start` is a sum of length fields the message chooses,
		# so it can exceed the frame -- `u16 n` claiming 65535 in a ten-byte
		# view puts the scan base past the end, and an unsaturating
		# subtraction then hands `scan` about four billion bytes to search.
		# Measured as an AddressSanitizer SEGV before this line changed; the
		# C backend has been saturating here since the `[remaining]` fix and
		# these three were not.
		limit = self._scan_limit(struct, placement, f"({start})")
		data  = f"self._msg.buffer[self._at + ({start}):]"

		# The same two over a base handed in, so the loops that accumulate
		# offsets stop re-deriving one per term.
		limit_at = self._scan_limit(struct, placement, "at")
		data_at  = "self._msg.buffer[self._at + at:]"

		# With `[trim]` the framing and the value are different numbers: the
		# scan says where the next member starts, and the value is what is
		# left after the whitespace at either end.
		scan = f"{name}_raw_len" if placement.trimmed else f"{name}_len"
		many     = len(placement.delimiters) > 1
		consumed = placement.delimiter_consumed

		lines = [
			"",
			f"\t@property",
			f"\tdef {name}_offset(self) -> int:",
			f'\t\t"""{placement.path}: where the scan starts."""',
			*(self._offset_body(struct, placement) or [f"\t\treturn {start}"]),
			"",
			f"\tdef {scan}_from(self, at: int) -> int:",
			f'\t\t"""The scan, from a base the caller already knows."""',
			f"\t\treturn {self._scan_call(placement, data_at, limit_at, 0 if many else None)}",
			"",
		] + ([
			f"\tdef {name}_took_from(self, at: int) -> int:",
			'\t\t"""How long the alternative that matched is.',
			"",
			"\t\tWith several the span's delimiter is a property of the",
			'\t\tmessage rather than of the schema."""',
			f"\t\treturn {self._scan_call(placement, data_at, limit_at, 1)}",
			"",
		] if many else []) + [
			"\t@property",
			f"\tdef {scan}(self) -> int:",
			('\t\t"""To the first '
			 + _doc(" or ".join(render_delimiter(one)
			                    for one in placement.delimiters))
			 + ', or the whole run."""'),
			f"\t\treturn self.{scan}_from(self.{name}_offset)",
			"",
			f"\tdef {name}_terminated_from(self, at: int) -> bool:",
			f"\t\treturn self.{scan}_from(at) < ({limit_at})",
			"",
			f"\tdef {name}_span_from(self, at: int) -> int:",
			f'\t\t"""Content plus delimiter, from a known base."""',
			# `before` adds nothing; see the C backend.
			# One scan for both halves: C's 26.1232.
			(f"\t\treturn self.{scan}_from(at)" if not consumed else
			 f"\t\tend, took = {self._scan_call(placement, data_at, limit_at)}\n"
			 "\t\treturn end + took" if many else
			 f"\t\tend = self.{scan}_from(at)\n"
			 f"\t\treturn end + ({len(delim)} if end < ({limit_at}) else 0)"),
			"",
			"\t@property",
			f"\tdef {name}_terminated(self) -> bool:",
			f'\t\t"""Whether the delimiter is there at all. It is not when the'
			' frame was cut short."""',
			f"\t\treturn self.{scan} < ({limit})",
			"",
			"\t@property",
			f"\tdef {name}_span(self) -> int:",
			f'\t\t"""Content plus delimiter: where the next member starts."""',
			f"\t\treturn self.{name}_span_from(self.{name}_offset)",
			"",
			"\t@property",
			f"\tdef {name}_raw(self) -> memoryview:",
			f'\t\t"""The member\'s bytes, before anything is trimmed."""',
			"\t\tself._check()",
			f"\t\tstart = self._at + self.{name}_offset",
			f"\t\treturn self._msg.buffer[start:start + self.{scan}]",
		]

		if placement.trimmed:
			lines.extend([
				"",
				"\t@property",
				f"\tdef {name}_len(self) -> int:",
				f'\t\t"""The value\'s length: `[trim]` makes the whitespace at',
				'\t\teither end framing rather than value."""',
				f"\t\treturn len(trim(self.{name}_raw, {self._trim_set(placement)}))",
			])

		value = (f"trim(self.{name}_raw, {self._trim_set(placement)})" if placement.trimmed
		         else f"self.{name}_raw")

		if placement.radix is None:
			lines.extend([
				"",
				"\t@property",
				f"\tdef {name}(self) -> memoryview | bytes:",
				f"\t\treturn {value}",
				"",
				f"\tdef {name}_eq(self, other: bytes) -> bool:",
				f'\t\t"""Whether {placement.path} is a given token, compared '
				+ ("folding" if placement.case_insensitive else "byte for"),
				("\t\tASCII case." if placement.case_insensitive
				 else "\t\tbyte."),
				"",
				"\t\tThe length is part of the comparison, so a prefix is not",
				'\t\ta match."""',
				(f"\t\treturn ascii_ci_eq({value}, other)"
				 if placement.case_insensitive
				 else f"\t\treturn bytes({value}) == other"),
			])
			return lines

		return lines + self._text_number(struct, placement, value)

	def _text_number(self, struct: ResolvedStruct, placement: Placement,
			value: str) -> list[str]:
		"""Digits, read through something that can say they are not digits.

		Raising rather than returning None, for the reason `validate` raises:
		idiom is not a capability, and a None a caller silently drops is worse
		than an exception they have to catch. `_value` is the same digits
		where nothing can be raised -- the offset arithmetic after this field
		is not fallible.
		"""
		assert placement.radix is not None
		scalar = placement.scalar
		assert scalar is not None

		name  = py_name(local_name(struct, placement))
		limit = (1 << scalar.bits) - 1
		raw   = value

		# A signed text number takes the other parse -- an optional leading
		# `-`, then digits -- and its range is the type's own rather than
		# 0..limit. Only the delimited form can be signed; a fixed-width
		# signed text number is refused, so the two sites above stay
		# unsigned by construction.
		signed = scalar.signed
		if placement.scaled:
			return self._scaled_number(placement, name, scalar, raw)
		if signed:
			call = (f"parse_int({raw}, {placement.radix},"
			        f" {placement.radix_min}, {placement.radix_max})"
			        if not placement.radix_signs else
			        f"parse_int_signs({raw}, {placement.radix},"
			        f" {placement.radix_min}, {placement.radix_max},"
			        f" {placement.radix_signs})")
			span = f"{placement.radix_min}..{placement.radix_max}"
		else:
			call = f"{_uint_parser(placement)}({raw}, {placement.radix}, {limit})"
			span = f"0..{limit}"

		return [
			"",
			"\t@property",
			f"\tdef {name}(self) -> int:",
			f'\t\t"""{placement.path}: digits, in the range of'
			f' {scalar.name}, {span}.',
			"",
			"\t\tThe only property here that can raise. Every other conversion",
			"\t\tis total; a decimal parse is not, and returning 0 for `12x4`",
			'\t\twould hand back a number nobody wrote."""',
			"\t\tself._check()",
			f"\t\tvalue = {call}",
			"\t\tif value is None:",
			f"\t\t\traise ConstraintError(",
			f'\t\t\t\tf"{placement.path} is not a {scalar.name} written in '
			f'base {placement.radix}")',
			"\t\treturn value",
			"",
			"\t@property",
			f"\tdef {name}_value(self) -> int:",
			f'\t\t"""The same digits where nothing may raise.',
			"",
			"\t\tThe offset arithmetic after this field is not fallible, and",
			"\t\tmaking it so would put a try/except in every accessor after",
			"\t\tit. `validate` refuses a frame whose digits are not digits,",
			'\t\tso a validated one always parses here."""',
			f"\t\tvalue = {call}",
			"\t\treturn 0 if value is None else value",
		]

	def _scaled_number(self, placement: Placement, name: str,
			scalar: ScalarType, raw: str) -> list[str]:
		"""A decimal with a point and an exponent, as an exact pair.

		Three properties where an integer text number has two, because the
		value is two numbers. A float would be this module choosing a
		rounding for every caller, which `0.1` is the standing example of
		(0056).
		"""
		call = (f"parse_scaled({raw},"
		        f" {placement.radix_min}, {placement.radix_max})")
		span = f"{placement.radix_min}..{placement.radix_max}"

		return [
			"",
			"\t@property",
			f"\tdef {name}(self) -> tuple[int, int]:",
			f'\t\t"""{placement.path}: an exact decimal, as a significand'
			" and a",
			"\t\tpower of ten -- the value is `significand *"
			" 10**exponent`,",
			f"\t\twith the significand in {span}.",
			"",
			"\t\tA pair rather than a float, and not for want of a parser:",
			"\t\trounding is where four backends drift, C's `strtod`"
			" answers",
			"\t\tdifferently under different locales, and whoever wants a",
			'\t\tfloat should own the error."""',
			"\t\tself._check()",
			f"\t\theld = {call}",
			"\t\tif held is None:",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\tf"{placement.path} is not a decimal number written'
			" in text\")",
			"\t\treturn held",
			"",
			"\t@property",
			f"\tdef {name}_significand(self) -> int:",
			'\t\t"""The same digits where nothing may raise, which is the',
			"\t\tbargain every infallible accessor here makes: `validate`",
			'\t\trefuses a frame these cannot parse."""',
			f"\t\theld = {call}",
			"\t\treturn 0 if held is None else held[0]",
			"",
			"\t@property",
			f"\tdef {name}_exponent(self) -> int:",
			f'\t\t"""The power of ten `{placement.name}`\'s significand'
			' carries."""',
			f"\t\theld = {call}",
			"\t\treturn 0 if held is None else held[1]",
		]

	def _size_term(self, struct: ResolvedStruct, path: str) -> str | None:
		"""`size(member)` or `size(s)`: `traverse.size_term` (26.981).

		A variant is measured as the struct's own extent measures it, with a
		run in an arm walked: `[fills_frame]` over one stopped the compiler
		(26.1869). A `tlv` region has the rest of the frame: C said it had no
		bytes, and the others stopped (26.2097)."""
		return traverse.size_term(
			self.resolved, struct, path,
			lambda one, held: f"max(0, self._len - ({self._offset_expression(one, held)}))"
			if held.kind == "tlv" else self._length_expression(one, held)
			if held.kind == "variant" else self.size(one, held))

	def _tally_goal(self, struct: ResolvedStruct, goal: str,
			held: str = "self") -> str:
		"""The number a run's sum ends at (26.1979)."""
		# Of `self` and then named: `sum(run)` is read of nothing else.
		number = self._over_fields(struct, goal, "self", bounded=True)
		return f"nonneg({number.replace('self.', f'{held}.')})"

	def _tally_call(self, struct: ResolvedStruct, run: str, goal: str,
			held: str) -> str:
		"""How many elements of `run` add up to `goal` (26.1979)."""
		member = traverse.member_named(struct, run)
		name   = py_name(local_name(struct, member))
		start  = self._offset_expression(struct, member)
		if start is None:
			raise UnknownName(run)
		return (f"{held}._{name}_tally({start.replace('self.', f'{held}.')},"
		        f" {self._tally_goal(struct, goal, held)})")

	def _tally_walk(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The walk behind it: C's `_tally_walk` says what it answers."""
		element = self.resolved.structs.get(placement.type_name or "")
		if placement.tally_each is None or element is None:
			return []
		name  = py_name(local_name(struct, placement))
		inner = py_name(element.name)
		adds  = self._over_fields(element, placement.tally_each, "_element",
		                          bounded=True)
		return [
			"",
			f"\tdef _{name}_tally(self, start: int, goal: int) -> int:",
			f'\t\t"""How many elements of `{placement.name}` add up to `goal`,',
			f"\t\tby `{placement.size_shown}`: one more than the frame holds",
			'\t\twhere it ends first."""',
			"\t\tself._check()",
			"\t\tat    = start",
			"\t\tn     = 0",
			"\t\ttotal = 0",
			"",
			"\t\twhile at < self._len and total < goal:",
			f"\t\t\t_element = {self._made(struct, placement, inner, 'n')}self._msg, self._at + at,"
			" self._len - at)",
			(f"\t\t\tsize    = {inner}.SIZE_BYTES"
			 if element.layout.is_fixed_size else
			 "\t\t\tsize    = _element._extent"),
			"\t\t\tif size == 0 or size > self._len - at:",
			"\t\t\t\tbreak",
			"\t\t\tat    += size",
			"\t\t\tn     += 1",
			f"\t\t\ttotal += nonneg({adds})",
			"\t\treturn n + 1 if total < goal else n",
		]

	def _sum_run(self, struct: ResolvedStruct, run: str) -> str:
		"""`sum(run)`: the elements added, from the bytes (26.896)."""
		found = self.resolved.find(f"{struct.name}.{run}")
		assert found is not None
		member = found.placement
		start  = self._offset_expression(struct, member)
		count  = self._count_expression(struct, member)
		width  = summed_width(member)
		big    = member.endian is ast.Endian.BIG
		return (f"sum_run(self._msg.buffer[self._at + ({start}):], {count},"
		        f" {width}, {big}, self._len - ({start}))")

	def _element(self, struct: ResolvedStruct, source: str, index: str,
			held: str) -> str:
		"""One element of a run, `table[k].length` (26.1895)."""
		read = elements.of_text(source, struct.name, self.resolved.structs)
		text = self._element_of(
			struct, read, "0" if read.arm is not None else
			self._over_fields(struct, index, "self", bounded=True))
		return text if held == "self" \
			else re.sub(r"\bself\.", f"{held}.", text)

	def _element_of(self, struct: ResolvedStruct,
			read: "elements.ElementRead", where: str) -> str:
		if read.through:
			# As the holder's struct reads it, over its own view, and 0 where
			# the frame does not hold it (26.1939).
			holder = read.through[0]
			start  = self._offset_expression(struct, holder)
			least  = traverse.least_bytes(self.resolved.structs, holder)
			child, handed = self._child(struct, holder)
			inner = re.sub(r"\bself\.", "_inside.", self._element_of(
				self.resolved.structs[holder.type_name],
				replace(read, through=read.through[1:]), "_which"))
			return (f"((lambda _inside, _which: {inner})({child}(self._msg,"
			        f" self._at + ({start}), self._len - ({start}){handed}),"
			        f" {where}) if self._len - ({start}) >= {least} else 0)")
		start = self._offset_expression(struct, read.run)
		room  = f"self._len - ({start})"
		if read.arm is not None:
			# A run of the one arm chosen; C's copy says more (26.1896).
			count = f"int({self._arm_present(struct, read.run, read.arm)})"
			if read.run.size_expr is not None:
				room = f"min({room}, {self._length_expression(struct, read.run)})"
		else:
			count = str(self._count_expression(struct, read.run))
		load  = (f"_situ_element(self._msg.buffer[self._at + ({start}):],"
		         f" {where}, {count}, {read.stride}, {read.first},"
		         f" {read.width}, {read.big}, {room})")
		return element_value(load, read.shift, read.bits, read.signed,
		                     read.width)

	def _disc(self, struct: ResolvedStruct, variant: Placement, held: str,
			bounded: bool = False,
			extra: dict[str, str] | None = None) -> str:
		"""A variant's discriminant over `held`. `switch (remaining)`
		(26.1125) reads the bytes from the variant's start to the end of
		the view, as a size does (26.986); C's copy says more."""
		source = variant.discriminant or ""
		if "remaining" in source:
			at = next(one for one in struct.layout.placements
			          if one.path == variant.path)
			start = self._offset_expression(struct, at)
			assert start is not None, variant.path
			start = start.replace("self.", f"{held}.")
			extra = {**(extra or {}),
			         "remaining": f"max(0, {held}._len - ({start}))"}
		text = self._over_fields(struct, asked_as_truths(source), held, bounded, extra)
		if variant.discriminant_written is not None:
			return traverse.numbered(
				variant, text, lambda part: self._over_fields(
					struct, part, held, bounded, extra))
		# `a > b == 1` is a chain in Python, asking `b == 1` too (26.1882).
		return f"int({text})" if is_truth(parsed(source)) else text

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
		room = self._framed(struct, placement, f"self._len - ({start})")
		return {"remaining": f"max(0, {room})"}

	def _framed(self, struct: ResolvedStruct, placement: Placement,
			room: str) -> str:
		"""`remaining` for a member: an arm's ends where its variant does."""
		variant = traverse.framing_variant(struct, placement)
		return room if variant is None else \
			f"min({room}, {self._length_expression(struct, variant)})"

	def _let_reads(self, struct: ResolvedStruct) -> dict[str, str]:
		"""Each `let` of the struct as its getter, for a `when` that reads one
		(26.1102): a let is a value of the view as a field is, computed modulo
		2^64 and held to its width by that getter alone."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		return {let.name: f"self.{py_name(let.name)}"
		        for let in (decl.lets if decl is not None else ())}

	def _lets_named(self, struct: ResolvedStruct, source: str, held: str
			) -> dict[str, tuple[str, bool]]:
		"""Each `let` of `struct` that `source` names, as its getter, and
		whether it is signed: C's says why (26.2027)."""
		return {let.name: (
			f"{held}.{py_name(let.name)}",
			let.type_ref.scalar is not None and let.type_ref.scalar.signed)
			for let in traverse.lets_named(self.schema, struct.name, source)}

	def _over_fields(self, struct: ResolvedStruct, source: str,
			held: str, bounded: bool = False,
			extra: dict[str, str] | None = None) -> str:
		"""`bounded` holds every leaf to `LEAF_MAX`, which a size expression
		asks for (14.2b). Python's integers do not overflow, so this is here
		to *agree* with the three backends that do rather than for its own
		sake -- a bound applied in three places and not the fourth is a
		disagreement waiting for a lying message."""
		counted = tallies.parts(source)
		if counted is not None:
			return self._tally_call(struct, *counted, held)
		if bounded or ("&&" in source or "||" in source) \
				and counts_a_truth(parsed(source)):
			source = asked_as_truths(source)
		if bounded:
			source = exact.sized(self.resolved, struct, source)
		def in_held(text: str | None) -> str | None:
			# A rule over a run's elements read the size of the run's own
			# struct's member there (26.2046).
			return text and re.sub(r"\bself\b", held, text)

		if "sum(" in source or "size(" in source:
			source, sums = with_sums(
				source, lambda run: self._sum_run(struct, run),
				lambda path: in_held(self._size_term(struct, path)))
			extra = {**(extra or {}), **sums}
		signs: dict[str, tuple[str, bool]] = {}
		if "[" in source:
			source, signs = with_elements(
				source, lambda text, index: (self._element(
					struct, text, index, held), False))
			extra = {**(extra or {}), **{token: token for token in signs}}
		# `offset(s)` in a `when`: where this view starts in its message
		# (26.1045). See the C backend.
		source, here = traverse.with_offset_self(source, struct.name)
		if here:
			extra = {**(extra or {}), traverse.HERE: f"{held}._at"}
		source, extra = with_index(source, extra)

		# Its own scalars and its nested structs': `at file.pixel_offset`
		# names a field of a header nested in this struct, and the dotted
		# path was emitted verbatim -- an attribute Python does not have.
		def leaf(text: str) -> str:
			return f"leaf({text})" if bounded else text

		by_local = readable_by_name(struct)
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
		          if name not in by_local}
		source = constants_written(source, {
			name: value for name, value in consts.items()
			if name not in (extra or {})})

		def read(local: str) -> str:
			if extra is not None and local in extra:
				# A name the caller supplies as a Python expression rather
				# than a field of this struct. Only where the caller says
				# so: `remaining` means nothing in a size expression, and a
				# name that resolves everywhere is a name that resolves
				# where it should not.
				return leaf(extra[local])
			if local in lets:
				return leaf(lets[local][0])
			if local in consts:
				return str(consts[local])
			placement = by_local[local]
			# A parameter is the argument the caller gave `at`, which the
			# view carries (0050). `self.<name>` is that value; reading the
			# buffer at its offset would read the member AFTER it, since a
			# parameter occupies nothing.
			if placement.parameter:
				return leaf(f"{held}.{self._argument_ident(placement)}")
			# A byte-run enum a variant switches on is the word each case
			# was folded to (26.1468): its property is a memoryview, which
			# equals no number, so every arm read as absent.
			width = traverse.run_word(self.resolved.layout.env.byte_enums,
			                          placement)
			if "." not in local and width is not None:
				run = f"{held}.{py_name(local)}"
				return leaf(f"(int.from_bytes({run}, 'big')"
				            f" if len({run}) == {width} else 0)")
			if placement.since is not None and placement.scalar is not None:
				raw = self._versioned_read(struct, placement)
				return leaf(raw if held == "self"
				            else re.sub(r"\bself\.", f"{held}.", raw))
			if "." not in local:
				# A varint's own property raises on a truncated encoding;
				# `_value` is the read that cannot, which is what the count
				# form already uses -- and a text number's raises for the
				# same reason, which only the nested branch below knew.
				suffix = ("_value"
				          if placement.varint is not None
				          or placement.radix is not None else "")
				return leaf(f"{held}.{py_name(local)}{suffix}")
			# By the struct's own read, over the struct's own view (26.920).
			through = read_through_its_struct(struct, placement)
			if through is not None:
				start = self._offset_expression(struct, through)
				if start is None:
					raise UnknownName(local)
				child, handed = self._child(struct, through)
				rest  = local.split(".", 1)[1]
				one   = (f"{child}(self._msg, self._at + ({start}),"
				         f" self._len - ({start}){handed})")
				if "." not in rest and (placement.varint is not None
				                        or placement.radix is not None):
					value = f"{one}.{py_name(rest)}_value"
				else:
					# As that struct reads it, over its own view (26.1393).
					inner = self._over_fields(
						self.resolved.structs[through.type_name or ""],
						rest, "_inside")
					# No name a schema can give a struct: `one` was
					# taken for the struct of that name (26.1844).
					value = f"(lambda _inside: {inner})({one})"
				least = traverse.least_bytes(self.resolved.structs, through)
				gated = (f"({value} if self._len - ({start}) >= {least}"
				         " else 0)")
				return leaf(gated if held == "self"
				            else re.sub(r"\bself\.", f"{held}.", gated))
			# Its offset counts from a struct the message places, so the
			# read starts there, and answers zero where the frame stops
			# short, as any read at such an offset does (26.916).
			nest = behind_a_length(struct, local)
			if nest is not None:
				start = self._offset_expression(struct, nest[0])
				if start is None:
					raise UnknownName(local)
				# A label of bytes is read as the word it is (26.1970).
				placement = traverse.run_word_placement(
					self.resolved.layout.env.byte_enums, placement) or placement
				assert placement.scalar is not None
				at    = f"{start} + {nest[1]}"
				width = bytes_of_a_read(placement, placement.scalar)
				load  = self._number(placement, placement.scalar, at)
				if placement.scalar.is_bit_packed:
					load = load.replace(
						f"self._bits({placement.offset_bits},",
						f"self._bits(({start}) * {BITS_PER_BYTE}"
						f" + {placement.offset_bits},")
				gated = f"({load} if self._len - ({at}) >= {width} else 0)"
				return leaf(gated if held == "self"
				            else re.sub(r"\bself\.", f"{held}.", gated))
			# A text number is digits, not bytes of an integer. Reading it
			# where it sits gave `situ_get_be32` over eight ASCII characters
			# -- a plausible number nobody wrote, which is the shape 26.32
			# rates worst. The value helper parses them.
			if placement.radix is not None:
				return leaf(f"{held}.{py_name(local)}_value")
			# A nested member has no attribute of this struct's own, and its
			# offset is a constant here, so it is read where it sits.
			# Through the view the caller names: `required` is static and
			# asks a probe, and `self` there is no name at all (26.1394).
			assert placement.scalar is not None
			placement = traverse.run_word_placement(
				self.resolved.layout.env.byte_enums, placement) or placement
			assert placement.scalar is not None
			loaded = f"({self._number(placement, placement.scalar)})"
			return leaf(loaded if held == "self"
			            else re.sub(r"\bself\.", f"{held}.", loaded))

		return filled(expand_calls(
			_pythonic(over_fields([*by_local, *consts, *lets, *(extra or {})],
			                      source, sheltered(read, ("leaf(",), signs))),
			python_spelling), signs)

	def _element_condition(self, element: ResolvedStruct,
			placement: Placement, cursor: str, limit: str,
			marked: bool = False) -> str:
		"""The predicate, as Python over the element's own view.

		Plus `remaining`, which is not a field of the element and is the
		only thing that can stop a stream with no count and no sentinel: a
		WOZ2 file is a header, a checksum over the rest, and chunks to the
		end. `situc wire` accepted `while (remaining > 0)` and every backend
		died on it with `UnknownName` -- a traceback where every other
		refusal situ gives is a diagnostic (reported by respec, 26.253).

		A `while` asks about the element just read, so at the point the
		condition runs `cursor` has advanced past it: `remaining` is the
		bytes after the element, which is exactly the question "is there
		another one". `limit` differs between the walk and the framing pass
		-- the frame this view holds, against what has arrived -- and that
		is the whole reason both are the caller's to name.

		Clamped, because a cursor at the limit must read zero rather than a
		negative: `situ_remaining_u32` does the same in C, and a condition
		asking `remaining > 0` would otherwise be true past the end.
		"""
		rendered = self._over_fields(
			element, placement.repeat_while or "", "_element",
			extra = {"remaining": f"max(0, {limit} - {cursor})"})
		return (self._reading_marks(element, rendered, "_element", "read")
		        if marked else rendered)

	def _repeat_while(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run ending after the element that fails a condition (8.6.6)."""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element):
			return ["", f"\t# No accessors for {placement.path}: one"
			        f" `{placement.type_name}` has no extent",
			        "\t# this backend can compute."]

		name  = py_name(local_name(struct, placement))
		inner = py_name(placement.type_name or "")
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the run starts."]

		cond = self._element_condition(element, placement, "at", "self._len")
		# `starts` holds the elements read so far, so the cap is `<`: with
		# `<=` this walk took one element more than `max N` allows and than
		# C, C++, Rust and both walkers take, and read whatever followed the
		# run from the wrong bytes (26.784).
		cap  = ("" if placement.repeat_cap is None
		        else f" and len(starts) < {placement.repeat_cap}")

		# A `while` run of a recursive element carries the depth, exactly as
		# the counted run's span does. It did not: `_extent_at` called
		# `{name}_span_at` and this emitter defined only `_span`, so
		# `struct node [depth] { u8 more; node kids[] while (...); }`
		# generated a module that raised AttributeError on its own extent.
		# The counted form was the one the corpus and the suite exercised.
		deep = descends(self.resolved.structs, struct, placement.type_name or "")
		step = ("_element._extent_at(depth + 1)" if deep
		        else "_element._extent")
		# The walk asks the element about itself from what measuring it
		# found, or the question measures it again (26.909).
		found = self._reads(element) if deep else []
		if found:
			step = "_element._extent_marked_at(depth + 1, read)"
			cond = self._element_condition(element, placement, "at",
			                               "self._len", True)

		walked = [
			"",
			f"\tdef _{name}_walk_from(self, start: int"
			+ (", depth: int = 0" if deep else "") + ") -> list[int]:",
			f'\t\t"""Where each `{placement.type_name}` starts, and where the'
			" run ends,",
			"\t\tfrom a base the caller already knows.",
			"",
			f"\t\tThe run ends after the element for which",
			f"\t\t`{placement.repeat_while}` is false -- that element is part",
			"\t\tof it, because the condition is asked once it has been read.",
			"",
			"\t\tBounded twice, by the buffer and by refusing to advance on a",
			'\t\tzero-extent element."""',
			"\t\tself._check()",
			*([f"\t\tread   = [0] * {len(found)}"] if found else []),
			"\t\tat     = start",
			"\t\tstarts: _situ_list[int] = []",
			"",
			f"\t\twhile at < self._len{cap}:",
			f"\t\t\t_element = {self._made(struct, placement, inner, 'len(starts)')}self._msg, self._at + at, self._len - at)",
			f"\t\t\tsize    = {step}",
			"\t\t\tif size == 0 or size > self._len - at:",
			"\t\t\t\tbreak",
			"\t\t\tstarts.append(at)",
			"\t\t\tat += size",
			f"\t\t\tif not ({cond}):",
			"\t\t\t\tbreak",
			"",
			"\t\tstarts.append(at)",
			"\t\treturn starts",
		]
		spans = [] if not deep or self._cursor(struct) is None else [
			"",
			f"\tdef {name}_span_from_at(self, at: int, depth: int) -> int:",
			f"\t\treturn self._{name}_walk_from(at, depth)[-1] - at",
		]
		marked = self._marked_copy(struct, walked)
		plain  = self._element_condition(element, placement, "at", "self._len")
		ended = [
			"",
			f"\tdef _{name}_ended(self) -> bool:",
			'\t\t"""Whether the last element read says the run is over: a frame',
			'\t\tthat stops first cut it short."""',
			f"\t\tstarts = self._{name}_walk()",
			# `| end`: a walk that reached the frame's end ended the run;
			# one that stopped short of it stopped at an element it could
			# not read, and did not.
			*(["\t\tif starts[-1] >= self._len:",
			   "\t\t\treturn True"] if placement.repeat_or_end else []),
			"\t\tif len(starts) < 2:",
			"\t\t\treturn False",
			*([f"\t\tif len(starts) > {placement.repeat_cap}:",
			   "\t\t\treturn True"] if placement.repeat_cap is not None else []),
			"\t\tat = starts[-1]",
			f"\t\t_element = {self._made(struct, placement, inner, 'len(starts) - 2')}self._msg,"
			" self._at + starts[-2],",
			"\t\t\tself._len - starts[-2])",
			f"\t\treturn not ({plain})",
		] if asks_its_end(placement) else []
		return [
			*walked,
			*marked,
			*ended,
			*spans,
			*self._marked_copy(struct, spans),
			"",
			# Element by element from depth zero where the element recurses:
			# the walk spends `depth + 1` on each, and an element asked for
			# itself is measured from zero in the other three. From one, a
			# message past `[depth]` counted another number of elements here
			# alone (26.904).
			f"\tdef _{name}_walk(self) -> _situ_list[int]:",
			f"\t\treturn self._{name}_walk_from({start}"
			+ (", -1" if deep else "") + ")",
			"",
			"\t@property",
			f"\tdef {name}_count(self) -> int:",
			f"\t\treturn len(self._{name}_walk()) - 1",
			"",
			f"\tdef {name}_span_from(self, at: int) -> int:",
			'\t\t"""The walk, from a base the caller already knows: the same',
			"\t\thelper every delimited member has. An accumulating pass holds",
			"\t\tthe base already, and the plain `_span` re-resolves it by",
			'\t\trescanning every member before the run."""',
			f"\t\treturn self._{name}_walk_from(at)[-1] - at",
			"",
			"\t@property",
			f"\tdef {name}_span(self) -> int:",
			f"\t\treturn self.{name}_span_from({start})",
			*([] if not deep else [
				"",
				f"\tdef {name}_span_at(self, depth: int) -> int:",
				f"\t\treturn self._{name}_walk_from({start}, depth)[-1]"
				f" - ({start})",
			]),
			"",
			*(while_body := [
				f"\tdef {name}(self, index: int) -> {inner}:",
				f"\t\tstarts = self._{name}_walk()",
				"\t\tif not 0 <= index < len(starts) - 1:",
				f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
				f"\t\treturn {self._made(struct, placement, inner, 'index')}self._msg, self._at + starts[index],",
				"\t\t\tstarts[index + 1] - starts[index])",
			]),
			*self._cursor_of(name, inner, while_body),
			*self._run_index(struct, placement, inner),
		]

	def _cursor_of(self, name: str, inner: str, body: list[str]) -> list[str]:
		"""A run's `_next`, derived from its indexed accessor (0060).

		Two shapes, each keyed on lines that must be there exactly once, or
		nothing is emitted. A run this backend walks in one pass -- `while`
		and record runs, whose accessor indexes `starts` -- keeps that walk
		on the cursor from its first call. A counted run walks to `index`
		as C does, so its cursor is C's: resumed from the element handed
		out last, read again, and the next handed out. Either way the walk
		is the accessor's own.
		"""
		head  = f"\tdef {name}(self, index: int) -> {inner}:"
		if not body or body[0] != head:
			return []
		code  = body[1:]
		if code and code[0].startswith('\t\t"""'):
			close = next((k for k, line in enumerate(code)
			              if line.rstrip().endswith('"""')), None)
			if close is None:
				return []
			code = code[close + 1:]

		walked = [line for line in code
		          if re.fullmatch(r"\t\tstarts = self\._\w+_walk\(\)", line)]
		starts = [line for line in code if line.startswith("\t\tat = ")]
		counts = [line for line in code if line == "\t\tn  = 0"]
		yields = "\t\t\tif n == index:"
		lines  = []
		if len(walked) == 1 and not starts:
			returns = [line for line in code if line.startswith("\t\treturn ")]
			if len(returns) != 1:
				return []
			for line in code:
				if line == walked[0]:
					lines.extend([
						"\t\tif cursor.n == 0 or cursor.starts is None:",
						"\t\t\tcursor.starts = " + line.split(" = ", 1)[1],
						"\t\tstarts = cursor.starts",
						"\t\tindex  = cursor.n",
					])
				elif line == returns[0]:
					lines.extend([
						"\t\tcursor.at = starts[index]",
						"\t\tcursor.n  = index + 1",
						line,
					])
				else:
					lines.append(line)
		elif len(starts) == 1 and len(counts) == 1 and code.count(yields) == 1:
			base = starts[0].removeprefix("\t\tat = ")
			lines.append("\t\tindex = cursor.n")
			for line in code:
				if line == starts[0]:
					lines.append(f"\t\tat = {base} if index == 0 else cursor.at")
				elif line == counts[0]:
					lines.append("\t\tn  = 0 if index == 0 else index - 1")
				elif line == yields:
					lines.extend([
						yields,
						"\t\t\t\tcursor.at = at",
						"\t\t\t\tcursor.n  = index + 1",
					])
				elif re.fullmatch(r"\t\tif not 0 <= index < self\.\w+_count:",
				                  line):
					# The count once per pass, on the cursor: asked per call,
					# bitcoin's outputs' count, behind the inputs, walked
					# them for every output (26.1221).
					counted = line.removeprefix(
						"\t\tif not 0 <= index < ").removesuffix(":")
					lines.extend([
						"\t\tif index == 0 or cursor.total is None:",
						f"\t\t\tcursor.total = {counted}",
						"\t\tif not 0 <= index < cursor.total:"])
				else:
					lines.append(line)
		else:
			return []

		self._next_emitted = True
		return [
			"",
			f"\tdef {name}_next(self, cursor: _situ_cursor) -> {inner}:",
			'\t\t"""The element after the one `cursor` last handed out, or the',
			"\t\tfirst for a new `Cursor()`; IndexError once the run is over.",
			"\t\tA pass over the whole run is linear, where one over the",
			'\t\tindexed accessor walks from the start every call."""',
			*lines,
		]

	def _run_index(self, struct: ResolvedStruct, placement: Placement,
			inner: str) -> list[str]:
		"""The second family for a run: every element, walked once (0022).

		`x(i)` rebuilds the walk on every call, so visiting all of them is
		quadratic. This walks once and hands back the elements.

		No `max` is needed, unlike C. The cap there is how many offsets to
		hold, because generated C never allocates; here the list is the
		language's and the schema's bound on the walk still bounds it. The
		same decision reaches a different construct in each -- which is what
		it means for the family to be the consumer's rather than the
		schema's.
		"""
		if not self.materialize:
			return []

		name = py_name(local_name(struct, placement))
		return [
			"",
			f"\tdef {name}_all(self) -> _situ_list[{inner}]:",
			f'\t\t"""Every `{placement.type_name}` in `{placement.path}`,',
			"",
			"\t\twalked once. The map calls this run `access = Sequential`,",
			"\t\twhich is the cost of reaching element N by reading the N-1",
			'\t\tbefore it -- paid once here rather than once per index."""',
			f"\t\tstarts = self._{name}_walk()",
			f"\t\treturn [{self._made(struct, placement, inner, 'i')}self._msg, self._at + starts[i],",
			"\t\t\tstarts[i + 1] - starts[i])",
			"\t\t\tfor i in range(len(starts) - 1)]",
		]

	@staticmethod
	def _record_guard(at: str, delims: tuple[bytes, ...],
			simple: bool) -> str:
		"""How far a record run's walk may go: see C's `_record_prologue`."""
		return (f"{at} + {len(delims[0])} <= self._len" if simple
		        else f"{at} < self._len")

	@staticmethod
	def _record_match(at: str, delims: tuple[bytes, ...],
			simple: bool, lead: tuple[int, ...] = ()) -> str:
		"""Whether one of the terminators stands at `at`.

		Past the element's lead where it has one, stepping `at` over it on
		a match: see C's (26.995).
		"""
		if lead:
			skip = (f"(_lead := skip_run(self._msg.buffer[self._at + {at}:],"
			        f" max(0, self._len - {at}), {lead!r}))")
			past = " or ".join(
				f"({at} + _lead + {len(delim)} <= self._len and bytes("
				f"self._msg.buffer[self._at + {at} + _lead:self._at + {at}"
				f" + _lead + {len(delim)}]) == {delim!r})" for delim in delims)
			return (f"({skip} >= 0 and ({past}) and "
			        f"(({at} := {at} + _lead) >= 0))")
		def one(delim: bytes, guarded: bool) -> str:
			test = (f"bytes(self._msg.buffer[self._at + {at}:"
			        f"self._at + {at} + {len(delim)}]) == {delim!r}")
			return (f"({at} + {len(delim)} <= self._len and {test})"
			        if guarded else test)
		if simple:
			return one(delims[0], False)
		return " or ".join(one(delim, True) for delim in delims)

	@staticmethod
	def _record_took(at: str, delims: tuple[bytes, ...], consumed: bool,
			simple: bool) -> str:
		"""What the terminator the walk stopped at adds, as an expression.

		Nothing for `before`, whose terminator is the next member's, and
		the longest alternative standing there otherwise, as a byte scan
		takes it (26.930).
		"""
		if not consumed:
			return "0"
		if simple:
			# Where it stands, not merely where there is room: see C's.
			width = len(delims[0])
			return (f"({width} if {at} + {width} <= self._len and "
			        f"{Emitter._record_match(at, delims, True)} else 0)")
		return ("max((len(_one) for _one in " + repr(delims)
		        + f" if {at} + len(_one) <= self._len and bytes("
		        f"self._msg.buffer[self._at + {at}:self._at + {at}"
		        " + len(_one)]) == _one), default=0)")

	def _record_run(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of records, ending where the terminator would be an element."""
		assert placement.delimiters
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element):
			return ["", f"\t# No accessors for {placement.path}: one"
			        f" `{placement.type_name}` has no extent",
			        "\t# this backend can compute, so the run cannot be walked."]

		# The depth counter the other run emitters carry (26.428): a run
		# of a RECURSIVE record needs it, and this emitter never had it, so
		# `_extent_at` called a `_span_at` nothing defined.
		deep = descends(self.resolved.structs, struct, placement.type_name or "")

		name   = py_name(local_name(struct, placement))
		delims = tuple(placement.delimiters)
		simple = record_simple(delims, record_open(placement))
		inner  = py_name(placement.type_name or "")
		start = self._offset_expression(struct, placement)
		each  = traverse.hands_its_index(placement)
		if start is None:
			return ["", f"\t# {placement.path}: this backend cannot resolve"
			        " where the run starts."]

		walked = traverse.capped_walk([
			"",
			(f"\tdef _{name}_walk_from(self, start: int)"
			 " -> _situ_list[int]:" if not deep else
			 f"\tdef _{name}_walk_from_at(self, start: int, depth: int)"
			 " -> _situ_list[int]:"),
			f'\t\t"""Where each `{placement.type_name}` starts, and where the run'
			" ends,",
			"\t\tfrom a base the caller already knows.",
			"",
			f"\t\tThe terminator only terminates where an element would start;",
			"\t\tinside one it is that element's own byte. Bounded twice over,",
			"\t\tby the buffer and by refusing to advance on a zero-extent",
			"\t\telement -- a record whose members are all delimited and all",
			'\t\tempty occupies no bytes, and this would not return."""',
			"\t\tself._check()",
			"\t\tat     = start",
			"\t\tstarts: _situ_list[int] = []",
			"",
			f"\t\twhile {self._record_guard('at', delims, simple)}:",
			f"\t\t\tif {self._record_match('at', delims, simple, traverse.element_lead(self.resolved.structs, placement))}:",
			"\t\t\t\tbreak",
			f"\t\t\t_element = {self._made(struct, placement, inner, 'len(starts)')}self._msg, self._at + at, self._len - at)",
			("\t\t\tsize    = _element._extent" if not deep else
			 "\t\t\tsize    = _element._extent_at(depth + 1)"),
			"\t\t\tif size == 0 or size > self._len - at:",
			"\t\t\t\tbreak",
			"\t\t\tstarts.append(at)",
			"\t\t\tat += size",
			"",
			("\t\tstarts.append(at + "
			 + self._record_took("at", delims, placement.delimiter_consumed,
			                     simple) + ")"),
			"\t\treturn starts",
		], placement, "at     = ",
			"_run_end = min(self._len, at + CAP)", "self._len", "_run_end")
		spans = [] if not deep or self._cursor(struct) is None else [
			"",
			f"\tdef {name}_span_from_at(self, at: int, depth: int) -> int:",
			f"\t\treturn self._{name}_walk_from_at(at, depth)[-1] - at",
		]
		marked = self._marked_copy(struct, walked)
		ended = traverse.capped_walk([
			"",
			f"\tdef _{name}_ended(self) -> bool:",
			'\t\t"""Whether the terminator stands where the walk ends: a frame'
			" that",
			'\t\truns out first was cut short, as for any delimited member."""',
			f"\t\tat = {start}",
			*(["\t\tn  = 0"] if each else []),
			f"\t\twhile {self._record_guard('at', delims, simple)}:",
			f"\t\t\tif {self._record_match('at', delims, simple, traverse.element_lead(self.resolved.structs, placement))}:",
			"\t\t\t\treturn True",
			f"\t\t\t_element = {self._made(struct, placement, inner, 'n')}self._msg,"
			" self._at + at, self._len - at)",
			("\t\t\tsize    = _element._extent" if not deep else
			 "\t\t\tsize    = _element._extent_at(0)"),
			"\t\t\tif size == 0 or size > self._len - at:",
			"\t\t\t\treturn False",
			"\t\t\tat += size",
			*(["\t\t\tn  += 1"] if each else []),
			"\t\treturn False",
		], placement, "at = ",
			"_run_end = min(self._len, at + CAP)", "self._len", "_run_end") if must_be_terminated(placement) else []
		return [
			*walked,
			*marked,
			*ended,
			*spans,
			*self._marked_copy(struct, spans),
			"",
			*( [
				f"\tdef _{name}_walk(self) -> _situ_list[int]:",
				f"\t\treturn self._{name}_walk_from({start})",
			] if not deep else [
				f"\tdef _{name}_walk_from(self, start: int)"
				" -> _situ_list[int]:",
				f"\t\treturn self._{name}_walk_from_at(start, 0)",
				"",
				f"\tdef _{name}_walk(self) -> _situ_list[int]:",
				f"\t\treturn self._{name}_walk_from_at({start}, -1)",
				"",
				f"\tdef {name}_span_at(self, depth: int) -> int:",
				f'\t\t"""The span, carrying the depth an element spends'
				' (26.428)."""',
				f"\t\treturn self._{name}_walk_from_at({start},"
				" depth)[-1] - " + str(start),
			]),
			"",
			"\t@property",
			f"\tdef {name}_count(self) -> int:",
			f"\t\treturn len(self._{name}_walk()) - 1",
			"",
			f"\tdef {name}_span_from(self, at: int) -> int:",
			'\t\t"""Every element plus the terminator, from a base the caller',
			"\t\talready knows -- the same helper every delimited member has,",
			'\t\tand for the same reason."""',
			f"\t\treturn self._{name}_walk_from(at)[-1] - at",
			"",
			"\t@property",
			f"\tdef {name}_span(self) -> int:",
			f'\t\t"""Every element plus the terminator: where the next member'
			' starts."""',
			f"\t\treturn self.{name}_span_from({start})",
			"",
			*(record_body := [
				f"\tdef {name}(self, index: int) -> {inner}:",
				f'\t\t"""Element `index`. Walked, not indexed: a view is a value and',
				"\t\tnothing here keeps a table of offsets, which is what",
				'\t\t`access = Sequential` in the map is telling you."""',
				f"\t\tstarts = self._{name}_walk()",
				"\t\tif not 0 <= index < len(starts) - 1:",
				f'\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
				"\t\tsize = starts[index + 1] - starts[index]",
				# The walk ends past the terminator, which is no byte of the
				# last element (26.1934).
				*(["\t\tif index == len(starts) - 2:",
				   f"\t\t\tsize = {self._made(struct, placement, inner, 'index')}"
				   "self._msg, self._at + starts[index], size)._extent"]
				  if placement.delimiter_consumed else []),
				f"\t\treturn {self._made(struct, placement, inner, 'index')}self._msg, self._at + starts[index],"
				" size)",
			]),
			*self._cursor_of(name, inner, record_body),
		]

	def _required(self, struct: ResolvedStruct) -> list[str]:
		"""Framing: is a whole message here, and if not how many bytes? (20.3)

		Raises rather than returning a pair, which is this backend's
		convention everywhere else -- and `TruncatedError` carries `needed`,
		so the caller who wants the number has it without a tuple to unpack.

		A classmethod over raw bytes: framing is asked before there is a view
		to ask. The length expressions are instance reads, so it builds one
		over the prefix, which costs a `Message` and a `View` and nothing
		else.
		"""
		if struct.layout.register is not None:
			return []

		name = py_name(struct.name)
		head = [
			"", "\t@classmethod",
			# The arguments, in `at`'s own shape (0050). How far a message
			# reaches can follow one, so a framer that could not be told
			# would answer about a different message -- the reason the
			# other three backends' `required` all take it. Python's did
			# not, and could not have been noticed: until the corpus
			# carried a parameter nothing generated this branch.
			f"\tdef required(cls, data: bytes | bytearray | memoryview"
			f"{self._argument_signature(struct)}) -> int:",
			f'\t\t"""How many bytes a whole `{struct.name}` needs, given these.',
			"",
			"\t\tReturns the total length when a complete one is present, and",
			"\t\traises `TruncatedError` otherwise -- whose `needed` is a lower",
			'\t\tbound on that total, so the next read can be sized."""',
			"\t\thave = len(data)",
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
			body = [*([f"\t\tif have < {version_readable_from(field)}:",
			           f'\t\t\traise TruncatedError("{struct.name}: incomplete",'
			           f" {base})"] if not field.parameter else []),
			        "\t\tprobe = cls(Message(bytearray(data)), 0, have)",
			        *[f"\t\tprobe.{self._argument_ident(one)} ="
			          f" {self._argument_ident(one)}"
			          for one in self._arguments(struct)],
			        "\t\tversion = int("
			        + (self._argument_ident(field) if field.parameter
			           else f"probe.{py_name(field.name)}") + ")",
			        f"\t\tat = {base}"]
			for since, end in after:
				body.extend([f"\t\tif version >= {since}:",
				             f"\t\t\tat = {end}"])
			return [*head, *body, "\t\tif have < at:",
			        f'\t\t\traise TruncatedError("{struct.name}: incomplete",'
			        " at)", "\t\treturn at"]

		if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
			return [*head,
			        "\t\tif have < cls.SIZE_BYTES:",
			        f'\t\t\traise TruncatedError("{struct.name}: "',
			        '\t\t\t\tf"{cls.SIZE_BYTES} bytes needed, {have} here",',
			        "\t\t\t\tcls.SIZE_BYTES)",
			        "\t\treturn cls.SIZE_BYTES"]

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
			steps.extend(["", f"\t\tif have < {floor}:",
			              f'\t\t\traise TruncatedError("{struct.name}: '
			              f'incomplete", {floor})'])
		# WHERE EACH MEMBER SITS, derived rather than asked for (26.684):
		# `at` is a running TOTAL and includes every fixed member, the ones
		# after this one included, so it is not an offset. The C emitter's
		# `_required` carries the reasoning and the proof.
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
					steps.append(f"\t\t{cursor} = min({cursor} + {held}, 0xFFFFFFFF)")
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
					f"\t\t# {placement.path}: a pad reads nothing. Its",
					f"\t\t# length is the bytes from its own base to the next",
					f"\t\t# multiple of {pad}, and `at` is a total rather than",
					"\t\t# an offset (0043).",
					f"\t\tlen_ = pad_to({cursor}, {pad})",
					"\t\tat  = min(at + len_, 0xFFFFFFFF)",
					*([f"\t\t{ahead} = min({ahead} + len_, 0xFFFFFFFF)"]
					  if ahead else []),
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
				f"\t\t# {placement.path}: reading its length means reading",
				"\t\t# bytes that have to be here first.",
				*([f"\t\tif have < {ready}:",
				   f'\t\t\traise TruncatedError("{placement.path}: '
				   'incomplete", at)'] if ready != "0" else []),
				*([f"\t\tif at < 0xFFFFFFFF:",
				   f"\t\t\tat -= {floor}  # its own length goes in below"]
				  if floor else []),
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
				# The walk advanced both itself, element by element, so
				# only the fixed bytes after the run are left to add.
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
				width = py_name(local_name(struct, placement)) + "_len"
				steps.extend([
					f"\t\tif probe.{width} == 0:",
					"\t\t\t# ... and never below the total the walk has",
					"\t\t\t# already accounted: the two are different",
					"\t\t\t# quantities and neither bounds the other",
					"\t\t\t# (26.726).",
					f'\t\t\traise TruncatedError("{placement.path}:'
					f' mid-varint", {self._partial_need(cursor)})',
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
			# Saturating at `0xFFFFFFFF`, like C's `situ_need_u32` and
			# Rust's `saturating_add`. A plain `+=` is where this backend
			# differs by construction: its integers do not overflow, so
			# the total simply grew past `u32` and reported a need the
			# other three cannot express. It did not show while the leaf
			# bound held every length to `LEAF_MAX`, because `5 +
			# 0x7FFFFFFF` fits; `required` dropping that bound (26.651)
			# is what made the four disagree, at 0x100000004 here against
			# 0xFFFFFFFF everywhere else.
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

			rendered = length.replace("self.", "probe.")
			if cursor is None:
				steps.append(f"\t\tat = min(at + {rendered}, 0xFFFFFFFF)")
			else:
				steps.extend([
					f"\t\tlen_ = {rendered}",
					"\t\tat  = min(at + len_, 0xFFFFFFFF)",
					*([f"\t\t{ahead} = min({ahead} + len_,"
					   " 0xFFFFFFFF)"] if ahead else []),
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
				f"\t\t# The members `{struct.name}`'s version adds (19.4).",
				*([f"\t\tif have < {'at' if ends is None else ends}:",
				   f'\t\t\traise TruncatedError("{struct.name}: incomplete",'
				   " at)"] if ends != 0 else []),
				"\t\tat = min(at + "
				f"{self._version_tail(brought, 'probe')}, 0xFFFFFFFF)",
			]

		return self._bounded_framing(struct, [
			*head,
			f"\t\tat = {constant + sum(floors)}",
			*([f"\t\t{cursor} = {gaps[0]}"]
			  if cursor and gaps and uses_local(steps, cursor)
			  else []),
			# No floor from `SIZE_MIN`: see the C backend's note at the
			# same site. It is derived from the declared constraints and
			# this function is handed unvalidated bytes, so the two
			# disagree for a message that violates a `[min]` and the walk
			# is the only number computed from what arrived (26.693).
			"",
			"\t\t# A view over what has arrived, so every length below reads",
			"\t\t# through the same bounds the accessors do.",
			# Built directly rather than through `at`, which would apply
			# `at`'s own minimum-length check and refuse the very short
			# buffer this is measuring -- so the arguments have to be put
			# on it here, the one thing `at` would otherwise have done.
			# Without that the probe had no `block` attribute at all and
			# the first size expression raised `AttributeError` naming a
			# field the class does declare.
			"\t\tprobe = cls(Message(bytearray(data)), 0, have)",
			*[f"\t\tprobe.{self._argument_ident(one)} ="
			  f" {self._argument_ident(one)}"
			  for one in self._arguments(struct)],
			*steps,
			"",
			"\t\tif have < at:",
			f'\t\t\traise TruncatedError("{struct.name}: incomplete", at)',
			"\t\treturn at",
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
		version = self._over_fields(struct, field.name, "probe")
		return [
			*(["",
			   f"\t\t# The version decides whether `{arm.path.rsplit('.', 1)[0]}`"
			   " is there (19.4).",
			   f"\t\tif have < {ends}:",
			   f'\t\t\traise TruncatedError("{struct.name}: incomplete", at)']
			  if first else [""]),
			f"\t\tif {version} >= {arm.since}:",
			*[f"\t{line}" if line else line for line in body],
			*gap,
		]

	def _bounded_framing(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""`required` carrying the depth, for a recursive struct (26.1174).

		C's `_required_at`: each level of the cycle is a call, so a hostile
		message nested a frame per byte -- here until `RecursionError`,
		where `validate` refuses it at the format's bound. `required_at`
		takes the depth and refuses past the bound; `required` starts it at
		zero.
		"""
		if not is_recursive(self.resolved.structs, struct.name):
			return lines
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		refused  = "DepthError" if limit < declared else "ConstraintError"
		bound    = min(declared, limit)
		signed   = (f"\tdef required(cls, data: bytes | bytearray | memoryview"
		            f"{self._argument_signature(struct)}) -> int:")
		have     = "\t\thave = len(data)"
		if lines.count(signed) != 1 or lines.count(have) != 1:
			return lines
		out: list[str] = []
		for line in lines:
			if line == signed:
				out.append(f"\tdef required_at(cls, data: bytes | bytearray"
				           f" | memoryview{self._argument_signature(struct)},"
				           " depth: int) -> int:")
			elif line == have:
				out.extend([
					line,
					f"\t\t# `{struct.name}` nests at most {bound} deep and each"
					" level is a call:",
					"\t\t# past the bound the message is refused, which no"
					" further byte",
					"\t\t# can change, and the stack stays bounded (20.1).",
					f"\t\tif depth > {bound}:",
					f'\t\t\traise {refused}("{struct.name}: nested past'
					f' {bound} levels")',
				])
			else:
				out.append(line)
		given = "".join(f", {self._argument_ident(one)}={self._argument_ident(one)}"
		                for one in self._arguments(struct))
		return [
			*out,
			"",
			"\t@classmethod",
			signed,
			'\t\t"""`required_at` from the top: refused where the message nests',
			'\t\tpast its bound."""',
			f"\t\treturn cls.required_at(data{given}, depth=0)",
		]

	def _framed_call(self, struct: ResolvedStruct,
			inner: ResolvedStruct) -> tuple[str, str]:
		"""The `required` a framing step calls, and the depth it hands on:
		C's `_framed_call`, through the same `descends` (26.1174)."""
		if is_recursive(self.resolved.structs, struct.name) \
				and carries_framing_depth(self.resolved.structs, inner) \
				and descends(self.resolved.structs, struct, inner.name):
			return f"{py_name(inner.name)}.required_at", ", depth=depth + 1"
		return f"{py_name(inner.name)}.required", ""

	def _gap_step(self, cursor: str | None, gaps: list[int] | None,
			index: int) -> list[str]:
		"""Step the cursor over the fixed bytes after this member."""
		if cursor is None or gaps is None or index + 1 >= len(gaps):
			return []
		gap = gaps[index + 1]
		return [] if gap == 0 else [f"\t\t{cursor} += {gap}"]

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
		if not frameable(self.resolved.structs, inner):
			return None

		return [
			"",
			f"\t\t# {placement.path}: a nested `{inner.name}` frames",
			"\t\t# itself. Its EXTENT shrinks when the bytes run out, so",
			"\t\t# adding that reported a complete message (26.684).",
			*self._framing_guard(placement, cursor, cursor, checked, known),
			"\t\ttry:",
			f"\t\t\tlen_ = {self._framed_call(struct, inner)[0]}"
			f"(data[{cursor}:]{self._child(struct, placement, 'probe')[1]}"
			f"{self._framed_call(struct, inner)[1]})",
			"\t\texcept TruncatedError as short:",
			f'\t\t\traise TruncatedError("{placement.path}: incomplete",',
			"\t\t\t\tmin(at + short.needed, 0xFFFFFFFF)) from None",
			"\t\tat  = min(at + len_, 0xFFFFFFFF)",
			*([f"\t\t{ahead} = min({ahead} + len_, 0xFFFFFFFF)"]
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
		return [f"\t\tif have < {value}:",
		        f'\t\t\traise TruncatedError("{placement.path}:'
		        ' incomplete", at)']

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
		# A variant that states its size is framed by it, as C and Rust
		# frame it: through the arm, `body[size]` holding a run of pairs
		# needed ONE pair, and a default arm the rest of what had arrived,
		# so `verify` called a whole message surplus (openmlx4's MFA TOC,
		# inbox 20261122T1445Z, 26.1157).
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
					and frameable(self.resolved.structs, inner):
				# What the arm hands its type travels with the call, as in
				# C's (26.904).
				called, deeper = self._framed_call(struct, inner)
				plan.append((arm, called, "",
				             self._child(struct, member, "probe")[1] + deeper))
			elif member.is_fixed_size:
				plan.append((arm, None,
				             str(member.size_bits // BITS_PER_BYTE), ""))
			elif member.delimiters and inner is None \
					and (sized := self._length_expression(
						struct, member, leaf_bounded=False)) is not None:
				# A run to a delimiter, waited for as a member's is (26.2107).
				awaited[id(arm)] = self._awaited(struct, member, cursor)
				plan.append((arm, None, sized.replace("self.", "probe."),
				             "sized"))
			elif not member.delimiters \
					and not is_run(member, self.resolved.structs) \
					and (inner is None or a_run_of_fixed_structs(
						self.resolved.structs, member)) \
					and (sized := self._length_expression(
						struct, member, leaf_bounded=False)) is not None:
				# An arm the data sizes -- VPD's small resource,
				# `u8 small_data[item_low]` beside a large one that frames
				# itself. Giving up on it sent the whole variant back to
				# the EXTENT, which shrinks when the bytes run out: two
				# bytes of a large resource answered 47, reading one byte
				# of its `u16` length as the whole of it, where the other
				# three answered 3 (26.1052). Its length reads fields as
				# the other three read them, once the discriminant is in:
				# a stricter guard answered netlink's need as 20 where
				# all three read `nlmsg_len` and said 0x80000003.
				plan.append((arm, None, sized.replace("self.", "probe."),
				             "sized"))
			else:
				return None
		if not awaited and not any(call for _, call, _, _ in plan):
			return None

		disc  = self._disc(struct, placement, "probe")
		# Guarded where the discriminant ends rather than where the
		# variant begins: the arm is chosen from it, and an arm with no
		# bytes yet answers its floor (26.946).
		chosen = traverse.discriminant_readable_from(
			struct, placement, self.resolved.layout.env.named_constants)
		opens = f"{chosen}" if chosen is not None else cursor
		# A peeked discriminant behind a lead has to have arrived, as in
		# C's (`traverse.peeked_at_the_cursor`).
		peeked = (traverse.peeked_at_the_cursor(struct, placement)
		          if chosen is None else None)
		guard  = ([f"\t\tif have < {cursor} + {peeked}:",
		           f'\t\t\traise TruncatedError("{placement.path}:'
		           f' incomplete", max(at, {cursor} + {peeked}))']
		          if peeked else
		          self._framing_guard(placement, opens, cursor, checked,
		                              known))
		lines = [
			"",
			f"\t\t# {placement.path}: the arm the discriminant selects",
			"\t\t# frames itself -- reported by bbq-predictor against a",
			"\t\t# variant arm, whose extent shrank (26.684).",
			*guard,
		]
		# Worked out once, and not again for every arm it is not (26.1984).
		if " " in disc and len(plan) > 1:
			lines.append(f"\t\tarm_ = {disc}")
			disc = "arm_"
		opened = False
		for case, call, size, handed in plan:
			value = getattr(case, "value", None)
			if value is None:
				head = "\t\telse:" if opened else "\t\tif True:"
			else:
				head = (f"\t\telif {disc} == {value}:" if opened
				        else f"\t\tif {disc} == {value}:")
			lines.append(head)
			opened = True
			if call is None:
				lines.extend(f"\t{line}" for line in awaited.get(id(case), ()))
				lines.append(f"\t\t\tlen_ = {size}")
			else:
				lines.extend([
					"\t\t\ttry:",
					f"\t\t\t\tlen_ = {call}(data[{cursor}:]{handed})",
					"\t\t\texcept TruncatedError as short:",
					f'\t\t\t\traise TruncatedError("{placement.path}:'
					' incomplete",',
					"\t\t\t\t\tmin(at + short.needed, 0xFFFFFFFF)) from None",
				])
		# A chain with no `default:` arm leaves `len_` unbound for an
		# unexpected discriminant, which is a NameError at run time here
		# and "possibly-uninitialized" in Rust. Zero is what the other
		# two answer, being what `_length_expression`'s chain opens with.
		if not any(getattr(case, "value", None) is None
		           for case, _call, _size, _handed in plan):
			lines.extend(["\t\telse:", "\t\t\tlen_ = 0"])
		lines.extend([
			"\t\tat  = min(at + len_, 0xFFFFFFFF)",
			*([f"\t\t{ahead} = min({ahead} + len_, 0xFFFFFFFF)"]
			  if ahead else []),
		])
		return lines

	@staticmethod
	def _partial_need(cursor: str | None, unspent: int | None = None) -> str:
		"""What a member still arriving owes: one byte past what is here,
		on top of `at` -- C's `_partial_need` says why (26.952)."""
		if cursor is None:
			return "max(have + 1, at)"
		if unspent is not None:
			ahead = cursor if not unspent else f"{cursor} - {unspent}"
			return (f"min(max(at + max(have - {ahead}, 0), have + 1),"
			        " 0xFFFFFFFF)")
		return f"min(at + max(have - {cursor}, 0) + 1, 0xFFFFFFFF)"

	def _awaited(self, struct: ResolvedStruct, placement: Placement,
			cursor: str | None) -> list[str]:
		"""`required` of a run its delimiter ends, until that is here: a
		member's, and an arm's, which was its extent, and that stops with the
		bytes (26.2107)."""
		local = py_name(local_name(struct, placement))
		most = traverse.capped_scan(placement, cursor)
		return [
			f"\t\tif not probe.{local}_terminated"
			+ (f" and have - {cursor} < {most}" if most is not None
			   else "") + ":",
			"\t\t\t# The delimiter is not in what we have, and how"
			" much more",
			"\t\t\t# is the sender's to know. One byte is the honest"
			" bound.",
			"\t\t\t# ... and never below the total the walk has",
			"\t\t\t# already accounted: the two are different",
			"\t\t\t# quantities and neither bounds the other",
			"\t\t\t# (26.726).",
			f'\t\t\traise TruncatedError("{placement.path}: '
			'no delimiter yet", '
			f"{self._partial_need(cursor, traverse.unspent(placement))})",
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

		`TruncatedError` carries the bound, so the element's own is re-raised
		with this member's offset added to it rather than replaced.
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or not frameable(self.resolved.structs, element):
			return None

		inner = py_name(element.name)
		called, deeper = self._framed_call(struct, element)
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
			# Python's slice is forgiving where Rust panics and C reads
			# past the end, so without this it answers from an empty
			# slice and the four disagree (26.678).
			"\t\t\tif have < pos:",
			'\t\t\t\traise TruncatedError(f"{at} bytes needed, "'
				'f"{have} here", at)',
			"\t\t\ttry:",
			f"\t\t\t\tpart = {called}(data[pos:]{self._child(struct, placement, 'probe', 'seen')[1]}{deeper})",
			"\t\t\texcept TruncatedError as short:",
			f'\t\t\t\traise TruncatedError("{placement.path}: incomplete",',
			"\t\t\t\t\tmin(at + short.needed, 0xFFFFFFFF)) from None",
		]
		cap     = placement.repeat_cap if placement.repeat_while else None
		counted = is_counted_run(self.resolved.structs, placement)
		each    = traverse.hands_its_index(placement)
		# The count once, ahead of the walk: read in the loop, a count placed
		# behind another run -- bitcoin's outputs, behind the inputs --
		# walked that run for every element (26.1218).
		asked   = f"probe.{py_name(local_name(struct, placement))}_count"
		count   = f"{py_name(local_name(struct, placement))}_total"
		total   = count
		# A run that ends at a sum adds as it frames, its count being a walk
		# of its own (26.1979).
		summed: list[str] = []
		so_far  = f"{py_name(local_name(struct, placement))}_sum"
		if placement.tally_each is not None:
			held = tallies.parts(placement.size_expr or "")
			assert held is not None
			asked  = self._tally_goal(struct, held[1], "probe")
			count  = f"(seen + 1 if {so_far} < {total} else seen)"
			adds   = self._over_fields(element, placement.tally_each,
			                           "_element", bounded=True)
			where_ = self._made(struct, placement, py_name(element.name), "seen")
			summed = [f"\t\t\t_element = {where_.replace('self.', 'probe.')}"
			          "probe._msg, probe._at + pos, part)",
			          f"\t\t\t{so_far} += nonneg({adds})"]
		body: list[str] = []

		empty = [] if not traverse.may_be_empty(
			self.resolved.structs, element.name) else [
			f"\t\t\tif {self._steps(placement, 'pos', 'have', 'part', 'seen')[1]}:",
			'\t\t\t\traise TruncatedError(f"{have + 1} bytes needed, "'
				'f"{have} here", have + 1)',
		] if traverse.passes_empty(self.resolved.structs, placement) else [
			"\t\t\t# An element of no bytes is followed by itself: the run ends",
			"\t\t\t# here, as every walk of it does (26.1592).",
			"\t\t\tif part == 0:",
			"\t\t\t\tbreak",
		]
		if placement.repeat_while is not None:
			# `have` rather than the view's length: this is framing, so the
			# bound is what has arrived. C's framing view sets `limit` to
			# the same thing for the same reason.
			cond = self._element_condition(element, placement, "at", "have")
			body.extend([
				*read,
				# A whole element of nothing never advances: the run ends
				# there, as C's does (found 2026-11-24, a spin).
				"\t\t\tif part == 0:",
				"\t\t\t\tbreak",
				f"\t\t\t_element = {self._child(struct, placement, 'probe', 'seen')[0]}"
				f"(probe._msg, pos, part{self._child(struct, placement, 'probe', 'seen')[1]})",
				"\t\t\tat  = min(at + part, 0xFFFFFFFF)",
				"\t\t\tpos = min(pos + part, 0xFFFFFFFF)",
				"",
				"\t\t\t# The condition is asked about the element just"
				" read, which",
				"\t\t\t# is the whole difference from a delimiter -- and"
				" only once",
				"\t\t\t# that element is known to be entirely here.",
				f"\t\t\tif not ({cond}):",
				"\t\t\t\tbreak",
				*([] if cap is None and not each else ["\t\t\tseen += 1"]),
				*([] if cap is None else [
					f"\t\t\tif seen == {cap}:",
					"\t\t\t\tbreak",
				]),
			])
		elif counted:
			# A counted run of variable-size elements is framed the same way
			# and was not: `is_run` names the two spellings that end where the
			# bytes decide, and a count ends where the count says -- which
			# reads as a different question and is the same one. Each element
			# still has to be whole, and the accessors' walk stops at the end
			# of the buffer indistinguishably from the end of the run, so two
			# of five declared elements came back complete (26.557).
			body.extend([
				f"\t\t\tif seen >= {count}:",
				"\t\t\t\tbreak",
				"\t\t\tif have < pos:",
				"\t\t\t\t# Each element still owed is at least its floor",
				"\t\t\t\t# once the count is read (26.946).",
				f"\t\t\t\towed = min(at + ({count} - seen) * {floor},"
				" 0xFFFFFFFF)",
				'\t\t\t\traise TruncatedError(f"{owed} bytes needed, "'
					'f"{have} here", owed)',
				"\t\t\ttry:",
				f"\t\t\t\tpart = {called}(data[pos:]{self._child(struct, placement, 'probe', 'seen')[1]}{deeper})",
				"\t\t\texcept TruncatedError as short:",
				"\t\t\t\t# The element is short, so its own lower bound is"
				" part of",
				"\t\t\t\t# this run's -- and so is a minimum for each"
				" element the",
				"\t\t\t\t# count still promises after it -- the"
				" STRUCTURAL",
				"\t\t\t\t# minimum, every value constraint ignored, so"
				" that it",
				"\t\t\t\t# agrees with what each of those elements will"
				" itself",
				"\t\t\t\t# report once reached (26.724).",
				f'\t\t\t\traise TruncatedError("{placement.path}:'
				' incomplete",',
				"\t\t\t\t\tmin(at + short.needed",
				f"\t\t\t\t\t+ ({count} - seen - 1) * {floor},"
				" 0xFFFFFFFF)) from None",
				*empty,
				*summed,
				"\t\t\tat  = min(at + part, 0xFFFFFFFF)",
				"\t\t\tpos = min(pos + part, 0xFFFFFFFF)",
				"\t\t\tseen += 1",
			])

		else:
			delim = placement.delimiter
			assert delim is not None
			capped = traverse.capped_framing(placement)
			loose  = capped is not None and capped.open_end
			need   = "max(at, have + 1)" if loose else f"at + {len(delim)}"
			ends   = [] if capped is None else [
				f"\t\t\tif run_end - pos < {len(delim) if capped.simple else 1}:",
				"\t\t\t\tbreak"]
			inside = "" if capped is None or capped.simple \
				else f"run_end - pos >= {len(delim)} and "
			if capped is not None:
				caught = next(at for at, line in enumerate(read)
				              if line.startswith("\t\t\texcept "))
				read = [*read[:caught + 1],
				        "\t\t\t\t# It does not fit in what the run has left, so it",
				        "\t\t\t\t# is not the run's.",
				        "\t\t\t\tif short.needed > run_end - pos:",
				        "\t\t\t\t\tbreak", *read[caught + 1:],
				        "\t\t\tif part > run_end - pos:", "\t\t\t\tbreak"]
				if loose:
					read = [line.replace(
						"min(at + short.needed, 0xFFFFFFFF)", need)
						for line in read]
			body.extend([
				*ends,
				f"\t\t\tif {inside}have < pos + {len(delim)}:",
				f'\t\t\t\traise TruncatedError("{placement.path}:'
				' no terminator yet",',
				f"\t\t\t\t\t{need})",
				"",
				"\t\t\t# The terminator only terminates where an element"
				" would",
				"\t\t\t# start. It belongs to this member, as a delimiter"
				" does.",
				f"\t\t\tif {inside}bytes(data[pos:pos + {len(delim)}]) == {delim!r}:",
				# `at` always; the cursor only where something reads it after this
				# break, and Rust's `-D warnings` says so outright.
				f"\t\t\t\tat += {len(delim)}",
				# The cursor too, where a member after the run reads it:
				# framed from the terminator itself, `tail` read its
				# atom one byte early in all four (26.757).
				*([f"\t\t\t\tpos += {len(delim)}"] if ahead else []),
				"\t\t\t\tbreak",
				"",
				*read,
				*empty,
				"\t\t\tat  = min(at + part, 0xFFFFFFFF)",
				"\t\t\tpos = min(pos + part, 0xFFFFFFFF)",
				*(["\t\t\tseen += 1"] if each else []),
			])

		# WHERE THIS ELEMENT STARTS, which is not the running total
		# (26.685). `at` is the sum of every fixed member including the
		# ones AFTER this run, so slicing from it read each element that
		# many bytes late -- `withtail { u8 n; one d[n]; u16 t; }` called a
		# six-byte message complete at five.
		# The CALLER's cursor where there is one -- and in Python that is
		# not a preference: there are no blocks, so a second `pos = ...`
		# at this indentation CLOBBERS the running offset `required`
		# carries. The other three shadow it in a block and merely fail
		# to advance it; here it would be overwritten outright.
		own = cursor is None
		start = ""
		if own:
			base = self._offset_expression(struct, placement)
			if base is None:
				return None	# no base, so no cursor, so no walk
			start = base.replace("self.", "probe.")
		loop = ["\t\twhile True:", *body]
		loop = [*([f"\t\tpos = {start}"] if own else []),
		        *([f"\t\trun_end = pos + {placement.delimiter_cap}"]
		          if traverse.capped_framing(placement) is not None else []),
		        *(["\t\tseen = 0"] if cap is not None or counted or each
		          else []),
		        *([f"\t\t{total} = {asked}"] if counted else []),
		        *([f"\t\t{so_far} = 0"] if summed else []),
		        *loop]

		return [
			"",
			f"\t\t# {placement.path}: a run of `{element.name}`, framed one",
			"\t\t# element at a time -- the walk the accessors use cannot"
			" tell the",
			"\t\t# end of the run from the end of the bytes, and this asks"
			" each",
			"\t\t# element whether it is whole.",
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
			f"\t# No `required`: {reason}.",
			"\t# Framing such a message is the layer below's job.",
		]

	def _no_element_extent(self, element: ResolvedStruct) -> bool:
		"""Whether a run of `element` cannot be walked, one having no length."""
		return self._extent_expression(element) is None \
			or not has_computable_extent(self.resolved.structs, element)

	def _extent_expression(self, struct: ResolvedStruct,
			depth: str | None = None) -> str | None:
		"""How many bytes one instance of a variable struct occupies."""
		# The arithmetic and the refusals are shared
		# (traverse.extent_parts); rendering one length is Python's business.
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
				chain = (f"({end} if int({self._version_of(field)}) >= {since}"
				         f" else {chain})")
			return f"({base} if self._len < {base} else {chain})"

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
			later = (f" + {self._version_tail(tail, 'self')}" if tail else "")
			if sized and None not in sized:
				return (f"max({' + '.join([str(front), *map(str, sized)])},"
				        f" self._len){later}")
			return (f"max({least}, self._len)" if least else "self._len") \
				+ later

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
			terms.append(self._version_tail(tail, "self"))
		return " + ".join(terms)

	def _version_of(self, field: Placement, holder: str = "self") -> str:
		"""What a version field holds, in a view or handed to it."""
		return f"{holder}." + (self._argument_ident(field) if field.parameter
		                       else py_name(field.name))

	def _version_tail(self, tail: tuple[Placement, int,
	                                    tuple[tuple[int, int], ...]],
			holder: str) -> str:
		"""The bytes of the `[since]` tail this message's version carries.

		`versioned_tail` takes the tail out of the constant and this puts
		back what the version reaches (26.768): none where the version has
		not arrived to be read.
		"""
		field, _, steps = tail
		read  = f"int({self._version_of(field, holder)})"
		chain = "0"
		carried = 0
		for since, added in steps:
			carried += added
			chain = f"({carried} if {read} >= {since} else {chain})"
		# One the data places answers zero where it is not here.
		if field.parameter or field.offset_bits is None:
			return chain
		ends  = (field.offset_bits + field.size_bits) // BITS_PER_BYTE
		return f"(0 if {holder}._len < {ends} else {chain})"

	def _extent_by_cursor(self, struct: ResolvedStruct,
			steps: list[CursorStep], limit: int,
			doc: list[str]) -> list[str]:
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
		body  = [f"\t\tmarks[{index}] = self._len"
		         for index in range(len(reads))]
		body.extend([f"\t\tif depth >= {limit}:",
		             "\t\t\treturn self._len\t# `[depth]`/`[limit]`: the rest (26.1127)"])
		if parts[0] and parts[1]:
			body.extend([f"\t\tif self._len < {parts[0]}:",
			             f"\t\t\treturn {parts[0]}"])
		body.extend([f"\t\textent = {parts[0]}", "\t\tat = 0"])
		for step in steps:
			if step.kind == "advance":
				body.append(f"\t\tat = advance(at, {step.size}, self._len)")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = py_name(local_name(struct, member)).replace(".", "_")
					where = f"advance(at, self.{lead}_lead(at), self._len)"
				body.append(f"\t\tmarks[{index}] = {where}")
				continue
			# A pad's length is how far `at` is from the next multiple, which
			# only the cursor knows: it has no expression, and `0` here left
			# the padding out of the sum `at` had just moved past.
			if step.kind == "pad":
				# Held to the frame, as C's says (26.1902).
				body.extend([f"\t\textent += align_up(at, {step.size},"
				             " self._len) - at",
				             f"\t\tat = align_up(at, {step.size}, self._len)"])
				continue
			rendered = self._length_expression(struct, member, "at",
			                                   depth="depth")
			assert rendered is not None, "`_cursor` asked"
			length = self._reading_marks(struct, rendered)
			for one in self._measures.get(member.path, ()):
				length = re.sub(rf"\bself\.{one}\b(?![(_])",
				                f"self.{one}_from(at)", length)
			# A length that says where it starts says the same thing.
			if member.offset_bits is None:
				length = length.replace(
					self._offset_expression(struct, member) or "\0", "at")
			body.extend([f"\t\tterm = {length}", "\t\textent += term",
			             "\t\tat = advance(at, term, self._len)"])
		body.append("\t\treturn extent")
		lines = ["",
		         ("\tdef _extent_marked_at(self, depth: int,"
		          " marks: _situ_list[int]) -> int:" if reads
		          else "\tdef _extent_at(self, depth: int) -> int:"),
		         *doc, *body]
		if reads:
			lines.extend(["", "\tdef _extent_at(self, depth: int) -> int:",
			              f"\t\treturn self._extent_marked_at(depth, [0] * {len(reads)})"])
		return [*lines, "", "\t@property", "\tdef _extent(self) -> int:",
		        "\t\treturn self._extent_at(0)"]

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
		body = [f"\t\tmarks = [self._len] * {len(reads)}", "\t\tat = 0"]
		for step in steps:
			if step.kind == "advance":
				body.append(f"\t\tat = advance(at, {step.size}, self._len)")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = py_name(local_name(struct, member)).replace(".", "_")
					where = f"advance(at, self.{lead}_lead(at), self._len)"
				body.append(f"\t\tmarks[{index}] = {where}")
				continue
			if step.kind == "pad":
				body.append(f"\t\tat = align_up(at, {step.size}, self._len)")
				continue
			# A variant's arms from the cursor, as every other step is: an
			# arm's property derives its own start, and that start reads the
			# discriminants this pass exists to find, so `_walked` asked
			# itself again. hull's `exec` -- `peek u32 after_ch` choosing an
			# arm, a second variant after it -- recursed until Python gave up
			# (26.992). `_passes` holds wherever this is emitted, so every
			# arm that needs one has its `_from`.
			rendered = (self._variant_length(struct, member, None, "at")
			            if member.kind == "variant"
			            else self._length_expression(struct, member, "at"))
			assert rendered is not None, "`_walk` asked"
			length = self._reading_marks(struct, rendered)
			if member.offset_bits is None:
				length = length.replace(
					self._offset_expression(struct, member) or "\0", "at")
			body.append(f"\t\tat = advance(at, {length}, self._len)")
		return ["", "\tdef _walked(self) -> _situ_list[int]:",
		        '\t\t"""Where the fields the lengths read are, in one pass."""',
		        *body, "\t\treturn marks"]

	def _reading_marks(self, struct: ResolvedStruct, text: str,
			held: str = "self", marks: str = "marks") -> str:
		"""`text` with each read behind the recursion taken from `marks`,
		and each helper that makes one handed them."""
		for index, member in enumerate(self._reads(struct)):
			name = py_name(local_name(struct, member))
			# By name as well, since a walk can be emitted ahead of the element
			# it asks about.
			for one in {*self._measures.get(member.path, ()), f"{name}_value"}:
				text = re.sub(rf"\b{held}\.{one}\b(?![(_])",
				              f"{held}.{one}_from({marks}[{index}])", text)
			text = re.sub(rf"\b{held}\.{name}\b(?!\()",
			              f"{held}.{name}_from({marks}[{index}])", text)
			# A count reads its field where it sits rather than through the
			# property, so what it names is the offset.
			if held == "self":
				text = text.replace(
					self._offset_expression(struct, member) or "\0",
					f"{marks}[{index}]")
		for helper in self._marked.get(struct.name, ()):
			text = re.sub(rf"\b{held}\.{helper}\(",
			              f"{held}.{helper}_marked({marks}, ", text)
		return text

	def _is_read_label(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""A label of bytes a length reads: its own bytes, which a cursor
		asks for where it has found them, `m_from(marks[0])` (26.2019)."""
		return placement.array_count is not None and any(
			one.path == placement.path for one in self._reads(struct))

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
				         or arm_of(struct, placement) is None)
				    and not self._is_read_label(struct, placement)):
			return []
		base = self._offset_expression(struct, placement)
		if base is None:
			return []
		call = f"self.{py_name(local_name(struct, placement))}_offset"
		held = {found.group(1): found.group(0).replace(call, base)
		        for found in re.finditer(
		            r"\tdef (\w+)\(self\) -> [^\n]*\n"
		            r"(?:\t\t[^\n]*\n|\n(?=\t\t))*",
		            "\n".join(lines) + "\n")}
		names: set[str] = set()
		while True:
			more = {name for name, body in held.items()
			        if name not in names and (base in body or any(
			            re.search(rf"\bself\.{one}\b(?![(_])", body)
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
				f"def {name}(self)", f"def {name}_from(self, known: int)", 1)
			for one in names:
				body = re.sub(rf"\bself\.{one}\b(?![(_])",
				              f"self.{one}_from(known)", body)
			copies.extend(["", *body.rstrip("\n").split("\n")])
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
		name  = py_name(local_name(struct, placement))
		found = re.search(rf"^\tdef {name}_span_from\(.*?^\t\treturn [^\n]*$",
		                  "\n".join(copies), re.M | re.S)
		if found is None:
			return []
		copy = self._marked_copy(
			struct, found.group(0).replace(
				f"self.{name}_count", count).split("\n"))
		return ["", *copy] if copy else []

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
		found = re.search(r"def (\w+)\(self", held)
		assert found is not None
		self._marked.setdefault(struct.name, []).append(found.group(1))
		return held.replace(found.group(0),
		                    f"def {found.group(1)}_marked(self,"
		                    " marks: _situ_list[int]", 1).split("\n")

	def _extent_property(self, struct: ResolvedStruct) -> list[str]:
		"""Emitted only for a type something walks a run of."""
		# A run walks them and a nested member sizes itself from one -- and a
		# *count*-driven run of elements with no single size walks them too,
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

		doc = [f'\t\t"""How many bytes one `{struct.name}` occupies.',
		       "",
		       "\t\tA run of these is walked, and the walk needs to know where",
		       '\t\teach one ends."""']
		if not is_recursive(self.resolved.structs, struct.name):
			return ["", "\t@property", "\tdef _extent(self) -> int:",
			        *doc, f"\t\treturn {extent}"]

		# A struct that names itself (0054): the depth bounds the recursion
		# by the schema rather than by the message's own length. Python's
		# own recursion limit would otherwise be the only thing stopping a
		# hostile message, and a RecursionError is not a verdict on bytes.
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
			return self._extent_by_cursor(struct, steps, limit, doc)
		deep  = self._extent_expression(struct, depth="depth")
		# C and C++'s floor (26.901), for agreement rather than for safety:
		# an argument-sized member adds to the sum without reading, so on a
		# frame shorter than the fixed part this answered more than they do
		# and `required` said another number (26.904).
		parts = extent_parts(self.resolved.structs, struct)
		floor = ([f"\t\tif self._len < {parts[0]}:",
		          f"\t\t\treturn {parts[0]}"]
		         if parts is not None and parts[0] and parts[1] else [])
		return ["",
		        "\tdef _extent_at(self, depth: int) -> int:",
		        *doc,
		        f"\t\tif depth >= {limit}:",
		        "\t\t\treturn self._len\t# `[depth]`/`[limit]`: the rest (26.1127)",
		        *floor,
		        f"\t\treturn {deep or extent}",
		        "",
		        "\t@property",
		        "\tdef _extent(self) -> int:",
		        "\t\treturn self._extent_at(0)"]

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
		                    f"max(0, self._len - {start})")

	def _nesting_probe(self, struct: ResolvedStruct) -> list[str]:
		"""The depth counter `validate` reads.

		The extent cannot answer it: at its cap it returns zero, which is
		also what an absent run returns, so a message nesting too far
		measures short and validates clean. See the C backend.

		Python's own recursion limit would otherwise be the only thing
		stopping a hostile message, and a `RecursionError` is not a verdict
		on bytes -- it is a traceback where a refusal belongs.
		"""
		if not is_recursive(self.resolved.structs, struct.name):
			return []
		cap = min(depth_limit(self.schema, struct.name),
		          declared_depth(self.schema, struct.name)) + 1
		# `cap + 1` in the sentence below is deliberate: it is the value it SATURATES at, which is one above the depth the walk stops descending at -- measured, not read off the guard: a chain of four returns 5 and so does a chain of nine. Naming the guard here instead said 4 for a function that returns 5, in three backends, while C said 5.
		lines = [
			"",
			"\tdef nesting_at(self, depth: int) -> int:",
			f'\t\t"""How deep this `{struct.name}` nests, capped at {cap + 1}."""',
			"\t\tdeepest = depth",
			f"\t\tif depth > {cap}:",
			"\t\t\treturn depth",
		]
		# A view shorter than the struct can be holds no child (26.1901).
		least = traverse.size_floor(self.resolved.structs, struct.name)
		if least:
			lines.extend([f"\t\tif self._len < {least}:",
			              "\t\t\treturn depth"])
		# The cycle, not this struct, and `own_members` rather than the
		# flattened `entries` -- see the C backend's probe, which had both
		# faults and the same two consequences.
		#
		# And it navigates by FRAME: an element view sized by the extent is
		# a window the bound has already closed, so the probe could not see
		# past the thing it exists to see past. Invisible in a self-cycle,
		# where one restart per level has a whole `[depth]` of headroom;
		# fatal in a mutual one, where a turn costs two levels and the
		# truncation compounds until `nesting` saturates AT the bound.
		cycle = set(recursion_cycle(self.resolved.structs, struct.name))
		for placement, guard in self._recursive_members(struct, cycle):
			name  = py_name(local_name(struct, placement)).replace(".", "_")
			each = "nth" if traverse.hands_its_index(placement) else None
			made, handed = self._child(struct, placement, index=each)
			# A varint cut short ahead of it leaves it unplaced (26.1135).
			cut = [f"self.{py_name(local_name(struct, held))}_len == 0"
			       for held in traverse.cut_short_ahead(struct, placement)
			       if self._reads_varint(held)]
			if cut:
				lines.extend([f"\t\tif {' or '.join(cut)}:",
				              "\t\t\treturn deepest"])
			if placement.located is not None:
				# Placed by `at`: reached from the message, as `validate`
				# reaches it, and a chain pointing outside it is no level --
				# `validate` refuses that itself. See the C backend's probe.
				# An arm's guard comes first, since the view of another arm
				# raises VersionError (26.1044).
				held = f"_element_{name}"
				pad  = "\t" if guard is not None else ""
				lines.extend([
					*([f"\t\tif {guard}:"] if guard is not None else []),
					f"\t\t{pad}try:",
					f"\t\t\t{pad}{held} = self.{name}_view",
					f"\t\t{pad}except BoundsError:",
					f"\t\t\t{pad}pass",
					f"\t\t{pad}else:",
					f"\t\t\t{pad}found = {held}.nesting_at(depth + 1)",
					f"\t\t\t{pad}if found > deepest:",
					f"\t\t\t\t{pad}deepest = found",
				])
				continue
			if holds_of(placement) in cycle:
				lines.extend([
					f"\t\tfound = self.{name}_view.nesting_at(depth + 1)",
					"\t\tif found > deepest:",
					"\t\t\tdeepest = found",
				])
				continue
			start = self._offset_expression(struct, placement)
			if start is None:
				continue

			if classify(struct, placement, self.structs) is Member.NESTED:
				room  = self._probe_room(struct, placement, "start")
				limit = "self._len" if room is None else "end"
				reach = (f"start < {limit}" if guard is None
				         else f"start < {limit} and ({guard})")
				# One local per member, not one per function. Python has no
				# block scope, so two arms descending into two different
				# structs would be two assignments to one name -- and mypy
				# reads the first as the variable's type and calls the
				# second an error. A JSON value has six arms and three of
				# them are structs.
				held = f"_element_{name}"
				lines.extend([
					f"\t\tstart = {start}",
					*([] if room is None else [f"\t\tend = start + {room}"]),
					f"\t\tif {reach}:",
					f"\t\t\t{held} = {made}(self._msg, self._at + start,",
					f"\t\t\t\t{limit} - start{handed})",
					f"\t\t\tfound = {held}.nesting_at(depth + 1)",
					"\t\t\tif found > deepest:",
					"\t\t\t\tdeepest = found",
				])
				continue

			held = f"_element_{name}"
			# A fixed-size element has `SIZE_BYTES` and no `_extent_at`, as
			# in C++ and Rust (26.1361); Python met it on a run of two.
			element_struct = self.resolved.structs.get(
				placement.type_name or "")
			measured = (f"{held}.SIZE_BYTES" if element_struct is not None
			            and element_struct.layout.is_fixed_size
			            else f"{held}._extent_at(depth + 1)")
			lines.extend([
				f"\t\tat = {start}",
				f"\t\tfor {each or '_'} in range(self.{name}_count):",
				"\t\t\tif at >= self._len:",
				"\t\t\t\tbreak",
				f"\t\t\t{held} = {made}(self._msg, self._at + at,",
				f"\t\t\t\tself._len - at{handed})",
				f"\t\t\tfound = {held}.nesting_at(depth + 1)",
				"\t\t\tif found > deepest:",
				"\t\t\t\tdeepest = found",
				f"\t\t\tsize = {measured}",
				"\t\t\tif size == 0 or size > self._len - at:",
				"\t\t\t\tbreak",
				"\t\t\tat += size",
			])
		# Stop at the first "too deep": every such answer is `cap + 1`, and
		# probing the siblings after it re-measured one level's bytes per
		# level -- see the C backend's `_nesting_probe`; a run of CBOR maps took
		# Python 159 s for 40 maps.
		stopped: list[str] = []
		for line in lines:
			stopped.append(line)
			if line.strip() == "deepest = found":
				indent = line[:len(line) - len(line.lstrip())]
				stopped.extend([f"{indent}if deepest > {cap}:",
				                f"{indent}\treturn deepest  # too deep: nothing further changes that"])
		lines = stopped
		lines.extend(["\t\treturn deepest",
		              "",
		              "\t@property",
		              "\tdef nesting(self) -> int:",
		              "\t\treturn self.nesting_at(0)"])
		return lines + self._loop_probe(struct, cap)

	def _loops(self, struct: ResolvedStruct) -> bool:
		"""Whether the over-limit branch asks `loops`. See the C backend."""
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
		name  = py_name(local_name(struct, link))
		own   = py_name(struct.name)
		return [
			"",
			f'\tdef _link(self) -> "{own} | None":',
			f'\t\t"""The `{struct.name}` the chain goes on to, where it goes on."""',
			*([f"\t\tif not ({guard}):", "\t\t\treturn None"]
			  if guard is not None else []),
			"\t\ttry:",
			f"\t\t\treturn self.{name}_view",
			"\t\texcept BoundsError:",
			"\t\t\treturn None",
			"",
			"\tdef loops(self) -> bool:",
			f'\t\t"""Whether the chain links back to a `{struct.name}` it has'
			" passed:",
			"",
			"\t\tendless, so malformed, where one merely past `[limit]` is",
			"\t\twell formed and refused as DEPTH. Two cursors, one twice as",
			'\t\tfast, meet if it loops."""',
			f'\t\tslow: "{own} | None" = self',
			f'\t\tfast: "{own} | None" = self',
			# As many steps as the message has bytes (26.1496): C's
			# reasoning.
			"\t\tfor _ in range(len(self._msg.buffer) + 1):",
			"\t\t\tfast = None if fast is None else fast._link()",
			"\t\t\tfast = None if fast is None else fast._link()",
			"\t\t\tslow = None if slow is None else slow._link()",
			"\t\t\tif fast is None or slow is None:",
			"\t\t\t\treturn False",
			"\t\t\tif fast._at == slow._at and fast._len == slow._len:",
			"\t\t\t\treturn True",
			"\t\treturn False",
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
			disc = self._disc(struct, placement, "self")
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
				              " and ".join(_is_not(disc, one.value)
				                        for one in matched_values(placement))
				              or None))
		return found

	def _one_pass(self, body: list[str]) -> list[str]:
		"""Each cycle's one-pass check (26.1200), where it can be derived:
		its methods at the end of each class, and `validate` trying it
		before the probe."""
		if not self.one_pass:
			return body
		from situc.codegen.python.one_pass import OnePass, _class
		lines = "\n".join(body).split("\n")
		# The flat set first, so a cycle's leaf arm can be checked by its
		# leaf's fast check (C's 26.1228); inserted after the cycles'.
		flat = self._flat_derive(lines)
		leaves: set[str] = set()
		for leaf, made in flat[1].items():
			text = "\n".join(made.methods)
			if made.worth or any(
					called != leaf and re.search(
						rf"\b{called}\([^\n]*\)\._check_fast\(", text)
					for called in flat[1]):
				leaves.add(leaf)
		done: set[str] = set()
		for name in sorted(self.resolved.structs):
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
			if derived is None or not all(
					self._tries_fast(lines, self.resolved.structs[peer],
					                 apply=False) for peer in derived):
				continue
			for peer, built in derived.items():
				self._tries_fast(lines, self.resolved.structs[peer])
				found = _class(lines, peer)
				assert found is not None
				end = found[1]
				while end > found[0] and not lines[end - 1].strip():
					end -= 1
				lines[end:end] = [*built.methods,
				                  *self._walks_for(peer, built.methods)]
		return self._flat_pass(lines, flat)

	def _walks_for(self, name: str, text: list[str]) -> list[str]:
		"""C++'s `_walks_for` (26.1877)."""
		held = self._uncalled.get(name, {})
		return [line for walk in walks_called(held, text) for line in held[walk]]

	def _flat_derive(self, lines: list[str]) -> _FlatSet:
		"""C's one-pass check for a struct nothing recurses through
		(26.1206), in Python (26.1208): derived children first, each
		struct's walk calling its children's fast checks, and `validate`
		trying it first where it gains -- a run of the set's structs, or a
		member behind a struct."""
		from situc.codegen.python.one_pass import OnePass, Refused, _Fast, _class
		structs = self.resolved.structs
		def holds_a_struct(name: str) -> bool:
			# Not a leaf: in Python a leaf's fast check -- a view made, a
			# method called, an exception caught -- costs more than
			# measuring it again, and a DNS name walking its labels' fast
			# checks ran at 0.72 of its old speed.
			struct = structs[name]
			for member in own_members(struct):
				held = [member.type_name,
				        *(arm.type_name for _, arm in
				          arm_members(struct, member) if arm is not None)]
				if any(one in structs and not structs[one].layout.is_fixed_size
				       for one in held):
					return True
			return False

		from situc.traverse import occupies_fixed_bytes

		def placed_by_a_measure(name: str) -> bool:
			# A leaf placing a member behind one of no one size: each check
			# of `validate` re-derives that offset -- radiotap read 1,633
			# presence bits for 36 bytes. Taken in for its own `validate`
			# only, never as a parent's callee (26.1213).
			behind = False
			for member in own_members(structs[name]):
				if behind and member.offset_bits is None:
					return True
				behind = behind or member.offset_bits is None \
					or not occupies_fixed_bytes(member)
			return False

		candidates = [name for name in sorted(structs)
		              if not is_recursive(structs, name)
		              and not self._arguments(structs[name])
		              and not structs[name].layout.is_fixed_size
		              and _class(lines, name) is not None]
		below = [name for name in candidates if holds_a_struct(name)]
		leaves = {name for name in candidates
		          if name not in below and placed_by_a_measure(name)}
		below.extend(sorted(leaves))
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
			one_pass.cycle = {*(one for one in derived if one not in leaves),
			                  name}
			try:
				derived[name] = one_pass._struct(structs[name])
			except Refused as why:
				self.flat_refused[name] = str(why)
		return order, derived

	def _flat_pass(self, lines: list[str], flat: _FlatSet) -> list[str]:
		"""The flat set `_flat_derive` derived, put into its classes."""
		from situc.codegen.python.one_pass import _class
		order, derived = flat
		for name in order:
			if name not in derived:
				continue
			found = _class(lines, name)
			assert found is not None
			if derived[name].worth and not self._tries_flat(lines, name):
				continue
			found = _class(lines, name)
			assert found is not None
			end = found[1]
			while end > found[0] and not lines[end - 1].strip():
				end -= 1
			lines[end:end] = [*derived[name].methods,
			                  *self._walks_for(name, derived[name].methods)]
		return lines

	def _tries_flat(self, lines: list[str], name: str) -> bool:
		"""A flat struct's `validate` asking its fast check first."""
		from situc.codegen.python.one_pass import _class
		found = _class(lines, name)
		assert found is not None
		check = next((at for at in range(*found)
		              if lines[at] == "\tdef validate(self) -> None:"), None)
		if check is None or not lines[check + 1].lstrip().startswith('"""'):
			return False
		end = next(at for at in range(check + 1, found[1])
		           if lines[at].rstrip().endswith('"""')
		           and (at > check + 1 or lines[at].count('"""') == 2))
		marks = len(self._reads(self.resolved.structs[name]))
		lines[end + 1:end + 1] = [
			f"\t\tif self._check_fast(False, [0] * {marks}, 0) >= 0:",
			"\t\t\treturn",
		]
		return True

	def _tries_fast(self, lines: list[str], struct: ResolvedStruct,
			apply: bool = True) -> bool:
		"""`validate` trying the one pass before the probe; False, touching
		nothing, where it is not shaped as this expects."""
		from situc.codegen.python.one_pass import _class
		found = _class(lines, struct.name)
		depth = self._depth_checks(struct)
		if found is None or not depth:
			return False
		check = next((at for at in range(*found)
		              if lines[at] == "\tdef validate(self) -> None:"), None)
		if check is None:
			return False
		probe = next((at for at in range(check, found[1])
		              if lines[at:at + len(depth)] == depth), None)
		if probe is None:
			return False
		if apply:
			marks = len(self._reads(struct))
			lines[probe:probe] = [
				f"\t\tif self._check_fast(False, [0] * {marks}, 0) >= 0:",
				"\t\t\treturn",
			]
		return True

	def _depth_checks(self, struct: ResolvedStruct) -> list[str]:
		"""The two depth verdicts, which are different verdicts (0054)."""
		if not is_recursive(self.resolved.structs, struct.name):
			return []
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		if limit < declared:
			return [
				f"\t\t# This build follows only {limit} (`[limit]`) where"
				f" {format_allows(self.schema, struct.name)}.",
				"\t\t# A refusal by the reader, not a verdict"
				" on the bytes --",
				"\t\t# and not also judged against the format's depth,"
				" since finding",
				"\t\t# that out costs the frames the limit saves.",
				f"\t\tif self.nesting > {limit}:",
				*([f'\t\t\tif self.loops():',
				   f'\t\t\t\traise ConstraintError("{struct.name} links'
				   f' back to one it has passed")']
				  if self._loops(struct) else []),
				f'\t\t\traise DepthError("{struct.name} nests deeper than'
				f' this build follows")',
			]
		return [
			f"\t\t# `{struct.name}` nests at most {declared} deep, so past"
			" it the message",
			"\t\t# is malformed as a thirteenth month is.",
			f"\t\tif self.nesting > {declared}:",
			f'\t\t\traise ConstraintError("{struct.name} nests deeper than'
			f' the format allows")',
		]

	def _rule_start(self, struct: ResolvedStruct, run: Placement,
			accessor: str) -> str:
		"""Where a rule's run starts: a `while` run has no `_offset` here,
		its walk finding where it starts, so a rule over one where the data
		places it asks the chain (26.1577: GIF's blocks, behind a colour
		table its screen sizes)."""
		if run.offset_bits is not None:
			return f"{run.offset_bits // 8}"
		if run.repeat_while is not None or run.array_count is not None \
				or run.delimiters:	# nor has one a delimiter ends (26.2012)
			chain = self._offset_expression(struct, run)
			assert chain is not None, run.path
			return chain
		return accessor

	def _offset_expression(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""The same, as one expression, and past the lead where there is one.

		The chain appears twice in the wrapped form -- once as the base and
		once as the argument to the lead -- which is this backend's standing
		bargain rather than a new cost: every accessor here re-derives what
		precedes it, and the statement form next door is what a caller reads
		when that matters.
		"""
		walk = self._walk(struct)
		if walk is not None:
			for index, held in enumerate(walk[1]):
				if held.path == placement.path:
					return f"self._walked()[{index}]"

		if traverse.out_of_the_parents_reach(
				struct, self.resolved.structs, placement):
			return None		# its own struct places it (26.1393)
		chain = self._chain_expression(struct, placement)
		if chain is None or not placement.skip:
			return chain

		name = py_name(local_name(struct, placement)).replace(".", "_")
		return f"advance({chain}, self.{name}_lead({chain}), self._len)"

	def _alignment(self, struct: ResolvedStruct,
			other: Placement) -> str | None:
		"""What `other` aligns the running offset to, where it does."""
		pad = pad_alignment(other)
		if pad is not None:
			return str(pad)
		arms = arm_alignments(struct, other)
		if arms is None or other.discriminant is None:
			return None
		held  = self._disc(struct, other, "self")
		chain = "1"
		for arm, unit in reversed(arms):
			chain = (str(unit) if arm.value is None
			         else f"({unit} if {_is(held, arm.value)} else {chain})")
		return chain

	def _chain_expression(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		if placement.offset_bits is not None:
			return str(placement.offset_bits // BITS_PER_BYTE)
		if placement.from_end is not None:
			back = placement.from_end
			return f"(self._len - {back} if self._len >= {back} else self._len)"

		parts = preceding_parts(struct, placement)
		if parts is None:
			return None

		# Only the LEADING bytes are one constant. A pad aligns what precedes
		# it, so a byte after one has to arrive after the alignment: summed in
		# front, `u8 n; u8 a[n]; pad_to(4); u16 x; u8 y; pad_to(4); u8 z;`
		# aligned two bytes too many and read `z` from the wrong place in
		# three of the four backends. C kept the order all along (26.889).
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

		# Saturating, term by term. Python is the one backend where this is
		# not a safety question -- a short slice is short, not a read past the
		# buffer -- and it is still the same arithmetic, because four backends
		# that disagree about where a member is mean the schema means four
		# things (26.27).
		folded = str(leading) if noted is None else noted[0]
		if noted is None and traverse.leads_past_the_minimum(struct, leading):
			folded = f"min({leading}, self._len)"
		for term in terms:
			if isinstance(term, tuple):
				folded = f"align_up({folded}, {term[1]}, self._len)"
			else:
				folded = f"advance({folded}, {term}, self._len)"
		return folded

	def _version(self, struct: ResolvedStruct, placement: Placement,
			held: str = "self") -> str:
		"""The version a `[since]` member asks, of the view `held`."""
		if traverse.handed_version(struct, placement):
			return self._over_fields(struct, placement.version_field or "", held)
		return f"{held}.{py_name(placement.version_field or '')}"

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
		load   = self._number(placement, scalar, None
		                      if placement.offset_bits is not None else start)
		return f"({load} if self._len - ({start}) >= {width} else 0)"

	def _fits(self, struct: ResolvedStruct, placement: Placement,
			bytes_: int) -> str | None:
		"""Whether a fixed-size member at a *dynamic* offset is in the view."""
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
				f"self._len >= {below.placement.offset_bytes} + {bytes_}")
			least = traverse.least_bytes(self.resolved.structs,
			                             outer.placement)
			if least:
				fits = f"self._len >= {least} and {fits}"
			fits = re.sub(r"\bself\.", "_inside.", fits)
			child, given = self._child(struct, outer.placement)
			return (f"(lambda _inside: {fits})"
			        f"({child}(self._msg, self._at + ({start}),"
			        f" max(0, self._len - ({start})){given}))")
		if placement.offset_bits is not None:
			return None
		start = self._offset_expression(struct, placement)
		if start is None:
			return None
		return f"self._len - ({start}) >= {bytes_}"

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
		room  = f"self._len - ({base})"
		count = (str(placement.array_count)
		         if placement.array_count is not None
		         else f"self.{py_name(local)}_count")
		test  = (f"0 < {room} < {least}"
		         if placement.sized_by == "remaining"
		         else f"{room} < {count} * {least}")
		return [
			f"\t\t# {placement.path}: no `{element.name}` can be measured, and"
			" each is",
			f"\t\t# {least} bytes at least (26.1382).",
			f"\t\tif {test}:",
			f'\t\t\traise BoundsError("{placement.path}: the frame does not'
			' hold every declared element")',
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
		member = local_name(struct, placement)
		cap    = traverse.cap_count(self.resolved.structs, placement)
		return [
			f"\t\t# {placement.path}: every element the count declares is",
			"\t\t# in the frame. No span check can see this -- a span is how",
			"\t\t# far the run REACHED (26.676).",
			f"\t\tif not self.{member}_fits():",
			f'\t\t\traise BoundsError("{placement.path}: '
			+ ("the frame does not hold every declared element"
			   if cap is None else
			   f"the frame is not whole elements, {cap} at most") + '")',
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
		width = "self." + py_name(local_name(struct, placement)) + "_len"
		return [
			f"\t\t# {placement.path}: a varint whose bytes run out before",
			"\t\t# it ends is not one (26.778).",
			f"\t\tif {width} == 0:",
			f'\t\t\traise BoundsError("{placement.path}: the varint is cut short")',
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
		if placement.offset_bits is not None \
				and has_a_versioned_arm(struct, placement):
			# Past the end of an older message, where no bytes is as many
			# as are left (26.1790).
			base = f"min({base}, self._len)"
		# A size the schema writes: C's says why (26.1900).
		return ([] if fixed and placement.offset_bits is not None else [
			f"\t\t# {placement.path}: the arm the discriminant selects",
			"\t\t# has to fit the frame (26.777).",
			f"\t\tif self._len - ({base}) < ({length}):",
			f'\t\t\traise BoundsError("{placement.path}: the arm it selects is'
				' outside the frame")',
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
		disc   = self._disc(struct, placement, "self")
		others = [one.value for one, _ in arm_members(struct, placement)
		          if one.value is not None]
		if arm.value is not None:
			when = _is(disc, arm.value)
		elif others:
			when = " and ".join(_is_not(disc, value)
			                   for value in others)
		else:
			when = "True"
		for held, member in arm_members(struct, placement):
			if held is arm and member is not None and member.since \
					and member.version_field:
				reads = self._over_fields(struct, member.version_field, "self")
				newer = f"{reads} >= {member.since}"
				when  = newer if when == "True" else f"({when}) and {newer}"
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
			# Named for the member, as the walk's own locals are.
			end = (f"{py_name(local_name(struct, member)).replace('.', '_')}"
			       "_arm_end")
			lines.extend([
				f"\t\t# {member.path}: the run as the arm's frame ends it,",
				"\t\t# before its elements (26.1683).",
				f"\t\tif {when}:",
				f"\t\t\t{end} = ({base}) + ({length})",
				*[re.sub(r"\bself\._len\b", end, line) for line in walk],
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
		         else f"max(self._len - ({base}), 0)")
		lines: list[str] = []
		for arm, member, most in found:
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\t# {member.path}: its declared cap (26.1803).",
				f"\t\tif ({when}) and ({room}) > {most}:",
				f'\t\t\traise BoundsError("{member.path}: longer than its'
				f' declared cap of {member.remaining_cap}")',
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
				f"\t\t# {placement.path}: the arm is whole {stride}-byte elements",
				f"\t\tif ({when}) and ({length}) % {stride} != 0:",
				f'\t\t\traise BoundsError("{placement.path}: the arm is not'
				f' whole {stride}-byte elements")',
			])
		for arm, member, fixed in windows:
			when = self._arm_present(struct, placement, arm)
			needs = (str(fixed) if fixed is not None
			         else self._raw_length_expression(struct, member))
			if needs is None:
				continue
			lines.extend([
				f"\t\t# {member.path}: the arm is inside the size the variant"
				" states",
				f"\t\tif ({when}) and ({length}) < ({needs}):",
				f'\t\t\traise BoundsError("{member.path}: past the size the'
				' variant states")',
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
					f"\t\t# {member.path}: every record the count declares",
					"\t\t# is in the frame. No accessor walks a run in an",
					"\t\t# arm, so this does (26.689).",
					f"\t\tif {when}:",
					*walk,
				])
				continue
			walk = self._arm_ended_walk(struct, member, base, tail)
			if walk is not None:
				lines.extend([
					f"\t\t# {member.path}: what follows the variant is in",
					"\t\t# the frame, after the run as far as it reaches",
					"\t\t# (26.785).",
					f"\t\tif {when}:",
					*walk,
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
				length = rendered
			lines.extend([
				f"\t\t# {member.path}: the arm the discriminant selects",
				"\t\t# has to fit the frame (26.777, 26.689).",
				f"\t\tif ({when}) and self._len - ({base}) < ({length})"
				f"{f' + {tail}' if tail else ''}:",
				f'\t\t\traise BoundsError("{placement.path}: the arm it'
				' selects is outside the frame")',
			])
		return lines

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
			# A variant that states its size frames its arm: the walk
			# ends where the variant does, and an element past it is
			# refused (openmlx4, 2026-11-19).
			if placement.size_expr is not None:
				size = self._stated_size(struct, placement.size_expr)
				# A `while` or delimited run's walk reads the frame's end
				# as the view's: the variant's goes in its place (26.1683).
				end  = (f"_{py_name(local_name(struct, member)).replace('.', '_')}"
				        "_arm_end")
				walk = self._element_validation(
					struct, member, base, end=end,
					# A record past the variant ends a `while` or a
					# delimited run, as it does anywhere (26.680).
					overrun=(member.path if member.repeat_while is None
					         and not member.delimiters else None))
				walk = [
					f"\t\t{end} = min(self._len, ({base}) + max(0, {size}))",
					*[re.sub(r"\bself\._len\b", end, line) for line in walk],
				] if walk else walk
			else:
				walk = self._element_validation(struct, member, base)
			if not any(_REFUSES.match(one) or _PROPAGATES.match(one) for one in walk):
				continue
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\tif {when}:",
				*[f"\t{line}" if line else line for line in walk],
			])
		return lines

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
		name = py_name(local_name(struct, placement))
		held = f"_{name}_element"
		table = placement.index_table
		rooted = table is not None and table.base == "message"
		end    = "len(self._msg.buffer)" if rooted else "self._at + self._len"
		within = "message" if rooted else "frame"
		return [
			f"\t\t# {placement.path}: each `{element.name}` its table"
			" reaches,",
			"\t\t# through its own validator (26.792).",
			f"\t\tfor _{name}_i in range(self.{name}_count):",
			"\t\t\ttry:",
			f"\t\t\t\t{held} = self.{name}_at(_{name}_i)",
			"\t\t\texcept BoundsError:",
			f'\t\t\t\traise BoundsError("{placement.path}: an element its'
			f' table points at is outside the {within}")',
			# `_at` narrows to the element's extent without asking whether
			# the region holds it, where the other three refuse one that
			# runs past it: a cell whose payload overran the page.
			f"\t\t\tif {held}._at + {held}._len > {end}:",
			f'\t\t\t\traise BoundsError("{placement.path}: an element its'
			f' table points at runs past the {within}")',
			*([f"\t\t\t{held}.{self._child_validate(struct, element.name)}"]
			  if asks else []),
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
			end: str = "self._len",
			overrun: str | None = None,
			each: list[str] | None = None) -> list[str]:
		"""Every element of a run of structs, through its own validator, or
		`each` done at every one of them, for an arm's accessors (26.2064).

		C's `_element_validation` says why and what is left out: the run's
		own walk, each element at the extent that walk gives it, and a
		refusal naming the run (26.789). Every local is named for the run,
		because `validate` is one function and mypy reads a rebinding to
		another type as an error.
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
		inner = py_name(element.name)
		local = py_name(local_name(struct, placement)).replace(".", "_")
		at, n = f"_{local}_at", f"_{local}_n"
		held  = f"_{local}_element"
		size  = (str(element.layout.size_bits // BITS_PER_BYTE)
		         if element.layout.is_fixed_size else f"{held}._extent")
		step  = [f"\t\t\t{at} += _{local}_size", f"\t\t\t{n} += 1"]
		more, none = self._steps(placement, at, end, f"_{local}_size", n)
		scan: list[str] = []
		if placement.repeat_while is not None:
			cap  = ("" if placement.repeat_cap is None
			        else f" and {n} < {placement.repeat_cap}")
			cond = re.sub(r"\b_element\b", held,
			              self._element_condition(element, placement, at,
			                                      end))
			head = [f"\t\twhile {at} < {end}{cap}:"]
			step = [*step, f"\t\t\tif not ({cond}):", "\t\t\t\tbreak"]
		elif placement.delimiters:
			delims = tuple(placement.delimiters)
			simple = record_simple(delims, record_open(placement))
			head   = [f"\t\twhile {self._record_guard(at, delims, simple)}:"]
			scan   = [
				f"\t\t\tif {self._record_match(at, delims, simple, traverse.element_lead(self.resolved.structs, placement))}:",
				"\t\t\t\tbreak",
			]
		elif placement.sized_by == "remaining":
			head = [f"\t\twhile {at} < {end}:"]
		else:
			count = self._count_expression(struct, placement)
			if count is None:
				return []
			# The count once: read in the condition, a count placed behind
			# another run -- bitcoin's outputs, behind the inputs -- walked
			# that run for every element (26.1218).
			head = [f"\t\t_{local}_total = {count}",
			        f"\t\twhile {n} < _{local}_total and {more}:"]
		body = [
			f"\t\t# {placement.path}: each `{element.name}` the run holds,",
			"\t\t# through its own validator. A refusal names the run",
			"\t\t# or the variant it is an arm of (26.789, 26.790).",
			f"\t\t{at} = {base}",
			f"\t\t{n} = 0",
			*head,
			*scan,
			f"\t\t\t{held} = {self._made(struct, placement, inner, n)}self._msg, self._at + {at},"
			f" {end} - {at})",
			f"\t\t\t_{local}_size = {size}",
			*([f"\t\t\tif {none}:", "\t\t\t\tbreak",
			   f"\t\t\tif _{local}_size > {end} - {at}:",
			   f'\t\t\t\traise BoundsError("{overrun}: the frame does not'
			   ' hold every declared element")']
			  if overrun is not None else
			  [f"\t\t\tif {none} or _{local}_size > {end} - {at}:",
			   "\t\t\t\tbreak"]),
			*(each if each is not None else [
			f"\t\t\t{held} = {self._made(struct, placement, inner, n)}self._msg, self._at + {at},"
			f" _{local}_size)",
			f"\t\t\t{held}.{self._child_validate(struct, element.name)}",
			]),
			*step,
		]
		return traverse.capped_walk(body if each is None else body[3:], placement, f"{at} = ",
			f"{at}_end = min({end}, {at} + CAP)", end, f"{at}_end")

	def _arm_ended_walk(self, struct: ResolvedStruct, member: Placement,
			base: str, tail: int, spans: bool = False) -> list[str] | None:
		"""The tail after an arm's `while` or delimited run of records.

		C's `_arm_ended_walk` says why: the run's own walk, which an arm
		does not emit, and then the fixed members after the variant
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
		inner = py_name(element.name)
		local = py_name(local_name(struct, member)).replace(".", "_")
		# Named for the member, as `_arm_run_walk`'s are: `validate` is one
		# long function and mypy reads a rebinding as a type error.
		at, n = f"{local}_at", f"{local}_n"
		why   = (f'"{member.path}: what follows the variant is outside'
		         ' the frame"')
		scan: list[str] = []
		if member.repeat_while is not None:
			cap   = ("" if member.repeat_cap is None
			         else f" and {n} < {member.repeat_cap}")
			cond  = self._element_condition(element, member, at,
			                                "self._len")
			loop  = f"\t\t\twhile {at} < self._len{cap}:"
			after = [
				f"\t\t\t\tif not ({cond}):",
				*([f"\t\t\t\t\t{at}_ended = True"] if ended else []),
				"\t\t\t\t\tbreak",
			]
		else:
			delims = tuple(member.delimiters)
			simple = record_simple(delims, record_open(member))
			loop   = f"\t\t\twhile {self._record_guard(at, delims, simple)}:"
			scan   = [
				f"\t\t\t\tif {self._record_match(at, delims, simple, traverse.element_lead(self.resolved.structs, member))}:",
				*([f"\t\t\t\t\t{at}_ended = True"] if ended else []),
				"\t\t\t\t\tbreak",
			]
			after = []
		return traverse.capped_walk([
			f"\t\t\t{at} = {base}",
			f"\t\t\t{n} = 0",
			*([f"\t\t\t{at}_ended = False"] if ended else []),
			loop,
			*scan,
			f"\t\t\t\t_element = {self._child(struct, member, index=n)[0] if member.arguments else inner}(self._msg, self._at + {at},"
			f" self._len - {at}{self._child(struct, member, index=n)[1]})",
			"\t\t\t\tsize = _element._extent",
			f"\t\t\t\tif size == 0 or size > self._len - {at}:",
			"\t\t\t\t\tbreak",
			f"\t\t\t\t{at} += size",
			f"\t\t\t\t{n} += 1",
			*after,
			*([f"\t\t\tif not {at}_ended"
			   + ("" if member.repeat_cap is None
			      else f" and {n} < {member.repeat_cap}")
			   # `| end`: reaching the frame's end ended it too (26.927).
			   + (f" and {at} < self._len" if member.repeat_or_end else "")
			   + ":",
			   "\t\t\t\traise ConstraintError(",
			   f'\t\t\t\t\t"{member.path} does not end:'
			   ' the frame stops first")'] if ended else [
				*([] if member.repeat_while is not None else
				  [f"\t\t\t{at} += "
				   + self._record_took(at, tuple(member.delimiters),
				                       member.delimiter_consumed,
				                       record_simple(tuple(member.delimiters),
				                                     record_open(member)))]),
				*([] if spans else [
				f"\t\t\tif self._len - {at} < {tail}:",
				f"\t\t\t\traise BoundsError({why})"]),
			]),
		], member, f"{at} = ",
			f"{at}_end = min(self._len, {at} + CAP)", "self._len", f"{at}_end")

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
		step = ("_extent_at(1)" if descends(self.resolved.structs, struct, element.name)
		        else "_extent")
		inner = py_name(element.name)
		why   = (f'"{member.path}: a record the count declares is outside'
		         ' the frame"')
		# Named for the member, not `at` and `n`: `validate` is one long
		# function and mypy reads a second binding of a short local as a
		# type error rather than as a new variable.
		at = f"{py_name(local_name(struct, member)).replace('.', '_')}_at"
		n  = f"{py_name(local_name(struct, member)).replace('.', '_')}_n"
		each = traverse.hands_its_index(member)
		more, none = self._steps(member, at, "self._len", "size", n)
		return [
			*([f"\t\t\t{at} = {base}",
			   *([] if cap is None and not each else [f"\t\t\t{n} = 0"]),
			   f"\t\t\twhile {at} < self._len:",
			   # The declared cap: bytes left behind N elements (26.1802).
			   *([] if cap is None else [
				f"\t\t\t\tif {n} == {cap}:",
				f'\t\t\t\t\traise BoundsError("{member.path}: longer than'
				f' its declared cap of {cap}")'])] if to_end else
			  [f"\t\t\t{at} = {base}",
			   f"\t\t\t{n} = 0",
			   f"\t\t\twhile {n} < ({count}):"]),
			f"\t\t\t\tif not {more}:" if more != f"{at} < self._len"
			else f"\t\t\t\tif {at} >= self._len:",
			f"\t\t\t\t\traise BoundsError({why})",
			f"\t\t\t\tsize = {self._child(struct, member, index=n)[0] if member.arguments else inner}(self._msg, self._at + {at},",
			f"\t\t\t\t\tself._len - {at}{self._child(struct, member, index=n)[1]}).{step}",
			f"\t\t\t\tif {none}:",
			(f"\t\t\t\t\traise BoundsError({why})"
			 if cap is not None or none != "size == 0"
			 or never_empty(self.resolved.structs, member)
			 else "\t\t\t\t\tbreak"),
			f"\t\t\t\tif size > self._len - {at}:",
			f"\t\t\t\t\traise BoundsError({why})",
			f"\t\t\t\t{at} += size",
			*([] if to_end and cap is None and not each
			  else [f"\t\t\t\t{n} += 1"]),
			*([] if not tail else [
				f"\t\t\tif self._len - {at} < {tail}:",
				f"\t\t\t\traise BoundsError({why})",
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
			f"\t\t# {path}: the extent its codec gives the interior has to",
			"\t\t# fit the frame (26.776).",
			f"\t\tif self._len - ({base}) < ({length}):",
			f'\t\t\traise BoundsError("{path}: its region does not fit")',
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
				name = py_name(local_name(struct, member))
				lines += [
					f"\t\t# {member.path}: a nested struct whose own extent the",
					"\t\t# frame has to hold (26.1071).",
					f"\t\t_ = self.{name}",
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
		name = py_name(local_name(struct, placement))
		run  = is_varint_run(placement)
		read = f"self.{name}_at(self.{name}_count - 1)" if run else f"self.{name}"
		lines = [
			"\t\ttry:",
			f"\t\t\t{read}",
			"\t\texcept ConstraintError:",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\t"{placement.path} is spelled longer than its value'
			' needs")',
		]
		if run:
			lines = [f"\t\tif self.{name}_count:",
			         *("\t" + one for one in lines)]
		return [
			f"\t\t# {placement.path}: `{placement.varint}` is `minimal`, so a"
			" longer",
			"\t\t# spelling of the value is refused (26.1572).",
			*lines,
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
		if self._opening is not None:
			# Asked by the gate, which holds the view the region is in.
			room = room.replace("self.", "self._view.")
		lines: list[str] = []
		cap = traverse.cap_bytes(self.resolved.structs, placement)
		if cap is not None:
			lines.extend([
				f"\t\t# {placement.path}: its declared cap (26.1822).",
				f"\t\tif {room} > {cap}:",
				f'\t\t\traise BoundsError("{placement.path}: longer'
				f' than its declared cap of {placement.remaining_cap}")',
			])
		stride = remaining_stride(self.resolved.structs, placement)
		if stride is not None:
			lines.extend([
				f"\t\t# {placement.path}: whole {stride}-byte elements (26.1822).",
				f"\t\tif {room} % {stride} != 0:",
				f'\t\t\traise BoundsError("{placement.path}: the frame'
				' ends inside an element")',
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
					f"\t\t# {placement.path}: its declared cap (26.681).",
					f"\t\tif max(self._len - ({at}), 0)"
					f" > {run_cap}:",
					f'\t\t\traise BoundsError("{placement.path}: longer'
					f' than its declared cap of {placement.remaining_cap}")',
				]
		# And what the frame leaves is whole elements, which the count's
		# division cannot see: `u16 v[remaining]` over three bytes was one
		# element and a byte nobody read (26.736).
		stride = remaining_stride(self.resolved.structs, placement)
		at     = self._offset_expression(struct, placement)
		if stride is not None and at is not None:
			run_fits = run_fits + [
				f"\t\t# {placement.path}: whole {stride}-byte elements"
				" (26.736).",
				f"\t\tif max(self._len - ({at}), 0) % {stride}:",
				f'\t\t\traise BoundsError("{placement.path}: not a whole'
				' number of elements")',
			]
		# And a `[remaining]` run of varints is whole varints to the frame's
		# end: its count stops where the frame does, so the 26.735 test
		# below cannot fail, and what can be wrong is the last element, cut
		# short (26.742).
		if walks_to_the_frame_end(placement) and at is not None:
			span = f"self.{py_name(local_name(struct, placement))}_span"
			run_fits = run_fits + [
				f"\t\t# {placement.path}: whole varints, the last not cut"
				" short (26.742).",
				f"\t\tif max(self._len - ({at}), 0) != {span}:",
				f'\t\t\traise BoundsError("{placement.path}: the frame ends'
				' inside an element")',
			]
			most = traverse.cap_count(self.resolved.structs, placement)
			if most is not None:
				count = f"self.{py_name(local_name(struct, placement))}_count"
				run_fits = run_fits + [
					f"\t\t# {placement.path}: and no more than its declared"
					" cap (26.1802).",
					f"\t\tif {count} > {most}:",
					f'\t\t\traise BoundsError("{placement.path}: longer'
					f' than its declared cap of {most}")',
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
			least = f"self.{py_name(local_name(struct, placement))}_span_min"
			run_fits = run_fits + [
				f"\t\t# {placement.path}: every varint the schema counts is",
				"\t\t# in the frame, the last not cut short (26.1679).",
				f"\t\tif max(self._len - ({at}), 0) < {least}:",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not hold every counted element")',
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
				f"\t\t# {placement.path}: its offset is a sum of lengths the",
				"\t\t# message chose, so the frame is not known to contain it.",
				f"\t\tif not ({fits}):",
				f'\t\t\traise BoundsError("{placement.path}: outside the'
				' frame")',
			]

		declared = self._raw_length_expression(struct, placement)
		start    = self._offset_expression(struct, placement)
		if declared is None or start is None:
			return run_fits
		pinned = pinned_bytes(placement)
		# All of a pinned member's room has to be there, not only as much of
		# it as the message fills: behind a member the data sizes nothing
		# else asked, and the next one began past the frame (26.1417).
		room = declared if pinned is None else f"{pinned}"
		lines = [
			f"\t\t# {placement.path}: the length the message declares has to",
			"\t\t# fit the frame it is in.",
			f"\t\tif self._len - ({start}) < ({room}):",
			# `BoundsError`, which is what the other three report here: a
			# length that does not fit the frame is the message claiming bytes
			# that are not there, not a value the schema forbids. This raised
			# a constraint failure, so a receiver told the same message was
			# malformed in one language and out of bounds in three -- found by
			# diffing all four over random buffers.
			f'\t\t\traise BoundsError("{placement.path}: declared length'
			' does not fit")',
		]

		# And every varint the count declares, which the test above cannot
		# see for the same reason: `_span` is how far the walk reached, and
		# the walk stops at the frame. `_span_min` is more than the frame
		# holds exactly where the walk stopped early (26.735).
		if is_varint_run(placement) and not walks_to_the_frame_end(placement):
			least = f"self.{py_name(local_name(struct, placement))}_span_min"
			lines += [
				f"\t\t# {placement.path}: and every varint the count declares",
				"\t\t# is in the frame (26.735).",
				f"\t\tif self._len - ({start}) < {least}:",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not hold every declared element")',
			]

		# And every element the count declares, which the test above cannot
		# see: it holds the frame against how far the walk REACHED, and a
		# walk that gave up early reaches less (26.676).
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is not None
				and is_counted_run(self.resolved.structs, placement)
				and steps_over(self.resolved.structs, placement, element)):
			member = local_name(struct, placement)
			lines += [
				f"\t\t# {placement.path}: and every element the count",
				"\t\t# declares is in the frame, which the comparison above",
				"\t\t# cannot see (26.676).",
				f"\t\tif not self.{member}_fits():",
				f'\t\t\traise BoundsError("{placement.path}: the frame does'
				' not hold every declared element")',
			]

		return run_fits + lines + self._within_pin(placement, declared, pinned)

	def _within_pin(self, placement: Placement, declared: str,
			pinned: int | None) -> list[str]:
		"""A length the message declares is within its `[size = N]` (0039)."""
		if pinned is None:
			return []
		return [
			f"\t\t# {placement.path}: and within the {pinned} bytes"
			" `[size]` pins it to.",
			f"\t\tif ({declared}) > {pinned}:",
			f'\t\t\traise BoundsError("{placement.path}: declared length'
			f' exceeds its pinned {pinned} bytes")',
		]

	def _discriminant_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`default: error` -- the discriminant must select an arm.

		Section 14.5 says an unrecognised discriminant is rejected on parse,
		and no backend rejected it. It stayed invisible while a variant had no
		computable extent, because nothing walked one.

		`VersionError`, not `ConstraintError`: the runtime has named this
		condition "unknown version or variant discriminant" since it was
		written, and the other three raise it. This one raised a constraint
		failure, which tells a receiver the message is malformed where the
		other three tell it the message is newer than this code -- opposite
		remedies for the same bytes (19.4). Found by handing random buffers to
		all four and diffing what they said about `example/dnsname`, whose
		label form `2` is the reserved encoding.
		"""
		if placement.discriminant is None:
			return []
		found = traverse.discriminant_refused(
			placement, self._disc(struct, placement, "self"), " and ", " or ",
			str, "not ")
		if found is None:
			return []
		test, said = found
		return [
			f"\t\t# {placement.path}: {said}",
			f"\t\tif {test}:",
			f'\t\t\traise VersionError("{placement.path}: no arm for'
			f' this {placement.chosen_by}")',
		]

	def _stated_size(self, struct: ResolvedStruct, source: str) -> str:
		"""A variant's own size: whole where 64 bits hold it, and over the
		bounded numbers the other three compute with where not (26.1536)."""
		return self._over_fields(struct, asked_as_truths(source), "self",
		                         bounded=not traverse.stays_whole(struct, source))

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
			return _no_less_than_0(
				self._stated_size(struct, placement.size_expr))

		if not placement.arm_cases or placement.discriminant is None:
			return None

		held  = self._disc(struct, placement, "self")
		# The discriminant read ONCE, by the first comparison, and named for
		# the rest (26.1176): `held` is a property that scans the lead before
		# it, and the chain asked it once per arm -- json's `value` seven
		# times per element measured, a fifth of all the time `validate`
		# spent. A conditional evaluates its condition before either branch,
		# so the outermost comparison binds it before any other reads it.
		# Named for the variant and nothing else, so the same chain is the
		# same text wherever it is rendered: callers find an expression by
		# its text to put the running cursor in its place, and a counter
		# here made each rendering differ -- the replacement missed, every
		# offset was re-derived from the start, and sixty levels of a
		# recursion went past the call budget (the gate's polynomial test).
		named = "_situ_d_" + re.sub(r"\W", "_", placement.path)
		refused = named if traverse.takes_what_remains(placement) else "0"
		chain   = refused
		#: The arms compared, last first: the last of these binds the name.
		links: list[tuple[int, str]] = []
		for arm, member in reversed(arm_members(struct, placement)):
			if member is None and arm.opaque:
				member = traverse.rest_as_a_run(placement)
			if member is None:
				# `error`: the zero above, or under a `default` that holds
				# something that value's own (26.1911).
				if arm.value is not None and (links or chain != refused):
					links.append((arm.value, refused))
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
			else:
				# The depth travels into the arm too, or a tagged tree
				# restarts the counter at every level of itself. Unbounded
				# where `required` asks (26.651, 26.1685).
				# One to a delimiter has a form handed its start only where
				# the start is asked for (26.2110).
				begun    = None if member.delimiters \
					and placement.offset_bits is not None else running
				rendered = self._length_expression(struct, member, begun,
				                                   depth=depth,
				                                   leaf_bounded=leaf_bounded)
				if rendered is None:
					return None
				length = f"({rendered})"

			# An arm the message's version predates is ABSENT, and frames
			# as no bytes: the holder's answer to the versioned arm
			# (26.947). The accessor already treats it so (26.424).
			if since is not None and member.version_field:
				version = self._over_fields(struct, member.version_field, "self")
				length = f"(({length}) if {version} >= {since} else 0)"
			if arm.value is None:
				chain = length
			else:
				links.append((arm.value, length))
		if not links:
			return chain if chain != named else held
		for value, length in links[:-1]:
			chain = f"({length} if {named} == {value} else {chain})"
		value, length = links[-1]
		# The condition is read before either branch, whichever is taken.
		return f"({length} if ({named} := {held}) == {value} else {chain})"

	def _offset_body(self, struct: ResolvedStruct,
			placement: Placement) -> list[str] | None:
		"""Where the member starts: the chain, and then past its lead.

		Two steps because they are two facts. `_chain_body` is the sum of
		what precedes the member, which is where its whitespace begins;
		this is where the member itself does. The stride helper wants the
		first and every accessor wants the second.
		"""
		chain = self._chain_body(struct, placement)
		if chain is None or not placement.skip:
			return chain

		name = py_name(local_name(struct, placement)).replace(".", "_")
		return chain[:-1] + [
			f"\t\tat = advance(at, self.{name}_lead(at), self._len)",
			"\t\treturn at",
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

		`_offset_expression` builds `0 + a_span + b_span`, and each of those
		re-derives its own base by rescanning everything before it, so the
		expression costs far more than the terms in it. An expression cannot
		hold a running total; this is the same sum as statements, with each
		span given the offset already reached.
		"""
		if placement.offset_bits is not None:
			return None

		walk = self._walk(struct)
		if walk is not None and not placement.skip \
				and any(held.path == placement.path for held in walk[1]):
			expression = self._offset_expression(struct, placement)
			# Two lines, as the rest of this function's answers end: a caller
			# drops the last and goes on from `at`.
			return [f"\t\tat = {expression}", "\t\treturn at"]

		parts = preceding_parts(struct, placement)
		if parts is None:
			return None

		lines = ["\t\tat = 0"]
		noted = self._from_noted(struct, placement, parts)
		if noted is not None:
			lines = [f"\t\tat = noted = {noted[0]}"]
			parts = noted[2]
		for place, other in enumerate(parts):
			if isinstance(other, int):
				# The last stops at the frame's end, as the other three do;
				# a term in front of another is clamped by that one.
				if other and place == len(parts) - 1:
					lines.append(f"\t\tat = min(at + {other}, self._len)")
				elif other:
					lines.append(f"\t\tat += {other}")
				continue
			unit = self._alignment(struct, other)
			if unit is not None:
				lines.append(f"\t\tat = align_up(at, {unit}, self._len)")
				continue
			length = self._length_expression(struct, other, running="at")
			if length is None:
				return None
			if noted is not None:
				length = self._beside(struct, noted[1], length)
			# Saturating, like the expression form: the four have to place a
			# member at the same offset for the same bytes, hostile ones
			# included.
			lines.append(f"\t\tat = advance(at, {length}, self._len)")
		return [*lines, "\t\treturn at"]

	def _arm_span(self, struct: ResolvedStruct, variant: Placement,
			member: Placement, running: str | None = None) -> str | None:
		"""How far an arm's run of records reaches, from where the variant
		starts: `running`, where the caller has it."""
		start = running if running is not None \
			else self._offset_expression(struct, variant)
		if start is None:
			return None
		if member.sized_by == "remaining":
			return f"max(self._len - ({start}), 0)"
		return f"self.{py_name(local_name(struct, member))}_span_from({start})"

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
			name = py_name(local_name(struct, member))
			at   = f"{name.replace('.', '_')}_at"
			lines = [
				f"\tdef {name}_span_from(self, start: int) -> int:",
				f'\t\t"""How far {member.path} reaches from `start`, its',
				'\t\trecords walked."""',
				*[re.sub(r"raise BoundsError\(.*\)$", "break", line)[1:]
				  for line in walk],
				f"\t\treturn {at} - start",
			]
			called = f"{name}_span_from"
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
		for member in rule.variable:
			length = self._length_expression(struct, member)
			if length is None:
				return None
			terms.append(f"({length})")
		# The `[since]` tail the message's version carries (26.774).
		if rule.version is not None:
			terms.extend(f"({added} if int({self._version_of(rule.version)})"
			             f" >= {since} else 0)" for since, added in rule.steps)
		inner = " + ".join(terms)

		# `preserving` adds too, wherever the interior has a constant
		# part, so it gets the clamp for the reason the kinds below do:
		# not because this backend can wrap, but so that all four answer
		# the same number. The three that wrap were measured unreachable
		# here for this kind and fixed anyway (26.650).
		if rule.kind == "preserving":
			return inner if not rule.variable else f"nonneg({inner})"

		# The arithmetic kinds clamped once -- 14.2b. Python's integers
		# do not overflow, so this changes no answer this backend could
		# get wrong; it is here because the other three now clamp, and
		# an unclamped product here would make PYTHON the outlier by
		# one. A `ratio` codec doubling a clamped length is 2^32, which
		# saturates to `UINT32_MAX` in C, C++ and Rust and would stay
		# 4294967296 here -- a disagreement of 1, which is the shape a
		# differential is worst at making legible (26.646).
		if rule.kind == "add":
			return f"nonneg(({inner}) + {rule.add})"
		if rule.kind == "ratio":
			return f"nonneg((({inner}) * {rule.out}) // {rule.into})"
		return (f"nonneg(((({inner}) + {rule.group_in - 1})"
		        f" // {rule.group_in}) * {rule.group_out})")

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
		return f"min({found}, {pin})"

	def _raw_length_expression(self, struct: ResolvedStruct,
			placement: Placement, running: str | None = None,
			depth: str | None = None,
			leaf_bounded: bool = True) -> str | None:
		"""How many bytes a member occupies -- its lead included.

		The span rather than the size, because this is what every offset
		chain and every extent sums. `_content_length_expression` is the
		member alone, and the stride helper is where the two meet.
		"""
		if placement.skip:
			name = py_name(local_name(struct, placement)).replace(".", "_")
			# The depth rides through a lead as it does in C: a stride that
			# starts its own count measures past `[depth]` where C stops.
			deep = descends(self.resolved.structs, struct,
			                placement.type_name or "")
			if deep:
				carry = depth or "0"
				if running is not None:
					return f"self.{name}_stride_from_at({running}, {carry})"
				return f"self.{name}_stride_at({carry})"
			if running is not None:
				return f"self.{name}_stride_from({running})"
			return f"self.{name}_stride"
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
			return f"self._{py_name(local_name(struct, placement))}_len()"
		# A pad at an offset the data decides, as C's says (26.928).
		if placement.pad_to is not None and placement.offset_bits is None:
			start = running if running is not None else \
				self._offset_expression(struct, placement)
			if start is None:
				return None
			return f"(align_up({start}, {placement.pad_to}, self._len) - ({start}))"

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
		# The sibling of 26.440's branch below: that one asks the renderer
		# about a NAME, and a varint, a delimited run and a `while` run
		# have none -- their length is in their own bytes, which inside a
		# coded region are the codec's output. Asked of `traverse` so the
		# four backends cannot answer it three ways.
		if length_is_transform_output(placement):
			return None

		if placement.kind == "variant":
			# Where the arms are measured from: `arm_offset` says when.
			return self._variant_length(struct, placement, depth,
			                            arm_offset(struct, placement,
			                                       running, depth),
			                            leaf_bounded, cursor=running)

		# A run inside a variant arm has no length here, because the arm
		# emitter has no walk: an arm is emitted by a family of its own,
		# which reaches a scalar, a byte run, a run of wide values and one
		# fixed-size struct -- never a run of records. C, C++ and Rust all
		# decline such a member and say why; this backend answered, naming
		# `<arm>_span` where the arm family defines `<arm>_extent`, so
		# `piece recs[kind]` in an arm emitted a getter, a setter and a
		# `required` that all raise `AttributeError` on first use -- and
		# the gate that compares the four could not see it, because the
		# phrase the other three decline with was not one it knew (26.689).
		# A COUNTED run only, which is where the measurement landed: this
		# backend's arm family does reach a delimited byte run and a `while`
		# run, and C, C++ and Rust emit `delimited_arm.after`,
		# `separated_arm.after` and `wide_delim_arm.after` -- so the wider
		# guard those three carry would have made this backend the lone
		# refuser of three members it gets right.
		#
		# And a run of RECORDS that a condition or a delimiter ends, which
		# the arm family declines as it declines a counted one: the
		# variant's length named `body_recs_span`, which nothing defines
		# once no accessor reaches into the run (26.781).
		if arm_of(struct, placement) is not None \
				and is_unmeasured_run(self.resolved.structs, placement):
			return None
		# A counted run of elements nobody can measure has no span either,
		# and the member behind it called one (26.1382).
		if is_counted_run(self.resolved.structs, placement) and not steps_over(
				self.resolved.structs, placement,
				self.resolved.structs[placement.type_name or ""]):
			return None

		# A delimited member's extent is wherever the delimiter turns out to
		# be, and `_span` is the member's own answer. One name for "how far
		# this member reaches", whether it is a byte run or a run of records.
		if (placement.delimiters or placement.repeat_while is not None
				or is_counted_run(self.resolved.structs, placement)):
			name = py_name(local_name(struct, placement))
			# Every kind that reaches here has the `_from` form: a byte array's
			# scan, a record run's walk and a `while` run's. The runs were the
			# exception, and it cost a rescan of everything before the run on
			# every accumulating pass over it.
			# Inside a recursive extent's `_at` body the span carries the
			# depth on, or the counter restarts one level down (26.112).
			# `_at` only where the ELEMENT recurses, which is what makes
			# the form exist. A delimited byte run has no element struct and
			# no `_at` span, and this asked for one whenever a depth was in
			# scope -- so a delimited member inside a recursive struct named
			# a `_span_at` nothing defines. JSON's object key is the first
			# one in this repository.
			deep = depth is not None and descends(self.resolved.structs, struct, placement.type_name or "")
			if running is not None:
				return (f"self.{name}_span_from_at({running}, {depth})" if deep
				        else f"self.{name}_span_from({running})")
			return (f"self.{name}_span_at({depth})" if deep
			        else f"self.{name}_span")

		# Arithmetic over a field rather than a reference to one. Without this
		# the member fell through to the scalar case and this backend read one
		# byte and called it the field.
		if placement.size_expr is not None and placement.varint is None:
			# Bounded leaves and one clamp, matching the other three (14.2b).
			# A name this view cannot read is not a length (26.440): a
			# member inside a `sealed` region has its getter on the gate,
			# and this arithmetic runs where there is none. The renderer
			# raises `UnknownName` for exactly those names, and this
			# function already answers None for a length it cannot form.
			# Said whole where `required` asks and 64 bits hold it, as a
			# sized variant's size is (26.651, 26.1536, 26.1685).
			whole = not leaf_bounded and traverse.stays_whole(
				struct, placement.size_expr)
			try:
				counted = self._over_fields(struct, asked_as_truths(
				                            placement.size_expr) if whole else exact.counted(
				                                self.resolved, struct, placement),
				                            "self", bounded=not whole,
				                            extra=self._remaining_from(struct, placement))
			except UnknownName:
				return None
			return f"nonneg({traverse.run_bytes(placement, counted, '//')})"

		# A nested struct with no single size, which the sum treated as zero
		# bytes wide -- so whatever followed it was placed on top of it.
		inner = self.resolved.structs.get(placement.type_name or "")
		if (inner is not None and not inner.layout.is_fixed_size
				and placement.kind == "field"
				and placement.array_count is None
				and placement.sized_by is None):
			if not has_computable_extent(self.resolved.structs, inner):
				return None		# and so nothing after it can be placed
			name = py_name(local_name(struct, placement))
			if depth is None or not descends(self.resolved.structs, struct, placement.type_name or ""):
				# The offset the caller has accumulated, where it has one.
				# `_extent` re-derives this member's own start by summing
				# every earlier extent, and each of those did the same --
				# 3**k for one access, measured at 5.4 SECONDS for k=14
				# before this (26.555). Gated on non-recursive because that
				# is the condition the `_from` method is emitted under.
				if running is not None and not descends(self.resolved.structs, struct, placement.type_name or ""):
					return f"self.{name}_extent_from({running})"
				return f"self.{name}_extent"
			if running is not None:
				return f"self.{name}_extent_from_at({running}, {depth})"
			return f"self.{name}_extent_at({depth})"

		if placement.kind in ("coded", "sealed"):
			return self._region_length(struct, placement)

		if placement.varint is not None:
			if not self._reads_varint(placement):
				return None
			# A RUN's length is its span, and `required` asks for the
			# minimum: a run whose first element is truncated has a span
			# of zero, which reads as a complete message (26.683).
			if not is_varint_run(placement):
				which = "_len"
			elif leaf_bounded:
				which = "_span"
			else:
				which = "_span_min"
			return f"self.{py_name(local_name(struct, placement))}{which}"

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
			                    f"self._len - ({start})")
			if placement.tail_source is not None:
				left = self._over_fields(
					struct, asked_as_truths(placement.tail_source), "self")
				return (f"max(0, {room} - {placement.tail_bytes}"
				        f" - ({left}))")
			# Held at zero, as C's `situ_remaining_u32` and Rust's
			# `situ_rt::remaining` hold it: a view shorter than the bytes in
			# front of the run read a negative length, so a four-byte buffer
			# held an eight-byte ISO-BMFF box that "fitted" in Python alone
			# (26.1180).
			return (f"max(0, {room} - {placement.tail_bytes})"
			        if placement.tail_bytes
			        else f"max(0, {room})")
		if placement.sized_by is None:
			return None

		count = self._count_expression(struct, placement,
						       leaf_bounded=leaf_bounded)
		if count is None:
			return None

		if traverse.bit_run(placement):
			return f"nonneg({traverse.run_bytes(placement, count, '//')})"
		element = self._element_bytes(placement)
		if element is None:
			return None
		return f"({count})" if element == 1 else f"({count}) * {element}"

	def _count_expression(self, struct: ResolvedStruct,
			placement: Placement,
			leaf_bounded: bool = True) -> str | None:
		"""The count a run is walked by, bounded where a message gave it.

		`_count_read` finds it and says whether it came out of the
		message; this clamps it when it did. One clamp, at the exit
		(14.2b) -- the reading branches each returned their own
		expression and only the arithmetic one bounded anything, so a
		bare `[n]` over a varint read 637019603630 here against C's
		truncated 1364443822 (26.646).
		"""
		counted, from_data = self._count_read(struct, placement,
		                                      leaf_bounded=leaf_bounded)
		if counted is None or not from_data:
			return counted
		return f"nonneg({counted})"

	def _count_read(self, struct: ResolvedStruct,
			placement: Placement,
			leaf_bounded: bool = True) -> tuple[str | None, bool]:
		def leaf(text: str) -> str:
			"""The leaf bound, where the caller asked for one.

			`leaf_bounded` False is `required`'s, and it drops the bound
			without dropping the clamp: the result then saturates at the
			TYPE's maximum rather than the leaf's (26.651).
			"""
			return f"leaf({text})" if leaf_bounded else text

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
				# `bounded` holds each leaf to `LEAF_MAX`; the caller
				# clamps the sum. No stride multiplication, unlike the
				# length path: this is elements, not bytes.
				return (self._over_fields(
				struct, asked_as_truths(placement.size_expr), "self", bounded=leaf_bounded,
				                          extra=self._remaining_from(struct, placement)), True)
			except UnknownName:
				return (None, False)

		# `x[remaining]` over elements of ONE size: the bytes left are
		# known and so is the stride, so the count is a division. It
		# reached the lookup below instead, which finds no member called
		# `remaining`, returned None, and the accessor read `return None`
		# -- so `run(0)` raised comparing an int with it. The walking form
		# beside it was fixed for elements with no single size and this
		# shape was left behind (26.638).
		if placement.sized_by == "remaining" and placement.type_name:
			inner = self.resolved.structs.get(placement.type_name)
			if (inner is not None and inner.layout.is_fixed_size
					and placement.array_count is None):
				name = py_name(local_name(struct, placement))
				# Derived from the frame rather than from a leaf: already
				# non-negative, and already no larger than the bytes
				# there are. Nothing for the clamp to do.
				return (f"max(self._len - self.{name}_offset, 0)"
				        f" // {py_name(placement.type_name)}.SIZE_BYTES", False)

		driver = traverse.driver_of(self.resolved, struct, placement)
		if driver is None:
			return (None, False)

		# A `[stream]` driver is the argument the caller gave `at`, carried
		# on the view (0050). Read from the buffer it would be the member
		# after it, a parameter occupying nothing -- and this is the second
		# of the two spellings, which the comment above already names as the
		# place one of them gets missed.
		# Caller-supplied rather than read (0050), and bounded all the
		# same: C's parameter is a `uint32_t` and this one is an `int`,
		# so a caller passing 2^40 would have the two disagree for the
		# reason a lying varint did.
		if driver.placement.parameter:
			return (leaf(f"self.{self._argument_ident(driver.placement)}"), True)

		# Of a sealed region, and placed by the message (26.1833).
		if only_the_gate_reads(driver.placement):
			return (None, False)

		# A field of a struct the message places: the expression reads it
		# where it is, and a constant offset here is not one (26.916).
		if is_behind_a_length(struct, driver.placement):
			return (leaf(self._over_fields(
				struct, local_name(struct, driver.placement), "self")), True)

		# A varint driver has no scalar and no constant offset, so neither the
		# guard above nor the load below applies to it. It was refused by the
		# `scalar is None` check, which is why a length-prefixed field -- the
		# thing a varint is usually for -- could not be sized by one.
		if driver.placement.varint is not None:
			if not self._reads_varint(driver.placement):
				return (None, False)
			name = py_name(local_name(struct, driver.placement))
			return (leaf(f"self.{name}_value"), True)

		if driver.placement.scalar is None:
			return (None, False)
		if driver.placement.since is not None:
			return (leaf(self._versioned_read(struct, driver.placement)), True)

		# A text driver holds digits, not bits, and sits behind the scans of
		# everything before it -- so neither the offset check below nor the
		# raw load after it applies.
		if driver.placement.radix is not None:
			name = py_name(local_name(struct, driver.placement))
			return (leaf(f"self.{name}_value"), True)

		if driver.placement.offset_bits is None:
			# The driver is itself behind a variable-length member, so there
			# is no constant to read it at -- but its own accessor knows where
			# it is, and this backend has always emitted one. Reading at a
			# static offset was the only thing tried, so the member it sizes
			# was dropped with a note, which is the whole of what "cannot
			# resolve" meant. All three backends had it; C did not.
			name = py_name(local_name(struct, driver.placement))
			return (leaf(f"self.{name}"), True)
		return (leaf(self._number(driver.placement,
		                          driver.placement.scalar)), True)

	def _run_element(self, placement: Placement, scalar: ScalarType,
			start: str) -> str:
		"""Element `index` of a run beginning `start` bytes in (26.1837)."""
		if not traverse.bit_run(placement):
			return self._load(placement, scalar,
			                  offset=f"{start} + index * "
			                         f"{scalar.bits // BITS_PER_BYTE}")
		lead = (placement.offset_bits or 0) % BITS_PER_BYTE
		return self._load(placement, scalar,
		                  bits=f"{start} * 8 + "
		                       + (f"{lead} + " if lead else "")
		                       + f"index * {scalar.bits}")

	def _elements_here(self, struct: ResolvedStruct, placement: Placement,
			size: str) -> str:
		"""How many elements of a run `size` bytes hold: for a bit run no more
		than were counted, its last byte having room for others (26.1837)."""
		assert placement.scalar is not None
		width = placement.scalar.bits
		if not traverse.bit_run(placement):
			return f"{size} // {width // BITS_PER_BYTE}"
		fit   = f"{size} * 8 // {width}"
		count = (None if placement.sized_by == "remaining" else
		         self._count_expression(struct, placement))
		return fit if count is None else f"min({count},\n\t\t\t{fit})"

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

	# -- validation ----------------------------------------------------

	def _validate(self, struct: ResolvedStruct) -> list[str]:
		groups = self._check_groups(struct)
		ids    = [member for member, _ in groups if member]

		checks: list[str] = []
		for member, group in groups:
			checks.extend(_name_the_member(group, f"self.CHECK_{member.upper()}")
			              if member and ids else group)

		lines = [*self._nesting_probe(struct)]
		if ids:
			lines.extend([
				"",
				"\t# The ids a refusal reports, one per member `validate` can",
				"\t# refuse over. The id is the contract and the name is a",
				"\t# class attribute, so a consumer keys on the first and a",
				"\t# person reads the second (0051).",
				"\tNO_CHECK = NO_CHECK",
			])
			lines.extend(f"\tCHECK_{member.upper()} = {at}"
			             for at, member in enumerate(ids))
		# The `which` paragraph only where there are ids to report. A
		# docstring promising an identity the class does not carry is a
		# claim about the code that the code does not keep.
		lines.extend([
			"", "\tdef validate(self) -> None:",
			'\t\t"""Every constraint the schema declares, on parse.',
			"",
			"\t\tRaises ConstraintError rather than returning a code: a Python",
			"\t\tcaller drops a return value far too easily."
			+ ('' if ids else '"""'),
		])
		if ids:
			lines.extend([
				"",
				"\t\tThe exception carries `which`: the id of the member it",
				"\t\trefused over, or `NO_CHECK` where the refusal names none.",
				"\t\tThat is where the other three backends' out-parameter",
				'\t\tgoes."""',
			])

		# Before any field is read. Every check below reaches a member at an
		# offset the layout gives, and a view shorter than the struct cannot
		# hold them. Acquisition refuses a short frame already; a sub-view
		# taken at a computed extent does not go through it, which is how a
		# four-byte JSON buffer reached `value.validate` (26.322).
		if struct.layout.size_bytes and struct.layout.register is None:
			lines.extend([
				f"\t\tif self._len < {struct.layout.size_bytes}:",
				f'\t\t\traise BoundsError("{struct.name} needs at least '
				f'{struct.layout.size_bytes} bytes; "',
				'\t\t\t\tf"{self._len} given")',
			])

		# The mirror of that floor, and only where the cap was DECLARED.
		# A struct that merely has a maximum is read out of a longer
		# buffer every day; one ending in `[remaining] max N` is not,
		# because that run takes the whole remainder (0059).
		capped = frame_cap(struct)
		if capped is not None and struct.layout.register is None \
				and enforceable_max(struct) is None:
			# Python's integers would express this bound and the other three
			# backends' lengths do not, so the check goes here too: one wire
			# contract, refusing the same frames in four languages, rather
			# than a cap enforced in two of them (26.558).
			lines.extend([
				f"\t\t# No ceiling check: `{capped.path}`'s cap puts this"
				" struct's",
				f"\t\t# maximum at {struct.layout.size_max_bytes} bytes, which"
				" no 32-bit",
				"\t\t# frame length reaches. Python could compare it and the",
				"\t\t# other backends cannot, so none of them does.",
			])
		elif capped is not None and struct.layout.register is None:
			limit = (struct.layout.size_max_bits or 0) // BITS_PER_BYTE
			lines.extend([
				f"\t\tif self._len > {limit}:",
				f'\t\t\traise BoundsError("{struct.name} reaches at most '
				f'{limit} bytes; "',
				'\t\t\t\tf"{self._len} given")',
			])
		lines.extend(self._depth_checks(struct))
		refusals = [*self._refuse_checks(struct),
		            *(["\t\tself._follow()"]
		              if self._follow_check(struct) else [])]
		if not checks and not refusals and not self._depth_checks(struct) \
				and not (struct.layout.size_bytes
				         and struct.layout.register is None):
			lines.append("\t\t# Nothing in this struct is constrained.")
			lines.append("\t\treturn")
		lines.extend(checks)
		lines.extend(refusals)
		return self._probed_once(struct, self._counts_depth(struct, lines))

	def _counts_depth(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""`validate` as `validate_within`, handed how many messages deep
		this one is, and `validate` over it from the top (26.1957)."""
		if not any(traverse.follows_itself(self.schema, self.resolved.structs,
		                                   entry.placement)
		           for entry in struct.entries):
			return lines
		at   = lines.index("\tdef validate(self) -> None:")
		body = next(index for index in range(at + 1, len(lines))
		            if lines[index].rstrip().endswith('"""')) + 1
		return [
			*lines[:body],
			"\t\ttry:",
			"\t\t\tself.validate_within(0)",
			"\t\texcept RecursionError:",
			f'\t\t\traise DepthError("{struct.name}: nested deeper than'
			' Python follows, `sys.setrecursionlimit`") from None',
			"",
			"\tdef validate_within(self, situ_deep: int) -> None:",
			'\t\t"""`validate`, `situ_deep` messages down."""',
			*lines[body:],
		]

	def _joins(self, struct: ResolvedStruct) -> list[str]:
		"""C's `_join` (26.1508): of each element meeting the condition,
		its byte run, in order, as bytes -- ConstraintError past `[max]`.
		The run's own `_next` walks it, so it ends where the walk does."""
		lines: list[str] = []
		for held in traverse.join_of(self.schema, self.resolved.structs,
		                             struct):
			run  = py_name(local_name(struct, held.run))
			cond = self._over_fields(
				held.element, expr_to_source(held.condition, explicit=True),
				"join_e")
			take = py_name(local_name(held.element, held.take))
			lines.extend([
				"",
				f"\tdef {run}_join(self) -> bytes:",
				f'\t\t"""Of each element of `{held.run.path}` meeting the'
				" `join`'s condition,",
				f"\t\tits `{held.take.name}`, in order: at most {held.most}"
				' bytes (26.1508)."""',
				"\t\tjoin_cur = _situ_cursor()",
				"\t\tjoin_out = b\"\"",
				"\t\twhile True:",
				"\t\t\ttry:",
				f"\t\t\t\tjoin_e = self.{run}_next(join_cur)",
				"\t\t\texcept IndexError:",
				"\t\t\t\treturn join_out",
				f"\t\t\tif not ({cond}):",
				"\t\t\t\tcontinue",
				f"\t\t\tjoin_take = bytes(join_e.{take})",
				f"\t\t\tif len(join_out) + len(join_take) > {held.most}:",
				f'\t\t\t\traise ConstraintError("{held.run.path}: the join'
				' passes its [max]")',
				"\t\t\tjoin_out += join_take",
			])
		return lines

	def _follow_copy(self, struct: ResolvedStruct) -> list[str]:
		"""C's `_copy` (26.1482): the run's elements across its pointers,
		the pointers left out; `validate`'s walk, raising as it does."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		body = self._follow_check(struct)
		run  = py_name(local_name(struct, held.run))
		# The check's walk, keeping each element's bytes as it counts them,
		# and handing them back where it stops.
		kept = []
		for line in body:
			kept.append(line)
			if line.strip() == "follow_total += follow_e._extent":
				indent = line[:len(line) - len(line.lstrip())]
				kept.append(f"{indent}follow_out += bytes(follow_e._span)")
		text = "\n".join(kept)
		text = text.replace("\t\tfollow_total = 0\n",
		                    "\t\tfollow_total = 0\n\t\tfollow_out = b\"\"\n", 1)
		text = text.replace("\t\t\t\tbreak\n\t\t\tfollow_last = follow_seen",
		                    "\t\t\t\treturn follow_out\n\t\t\tfollow_last = follow_seen", 1)
		text = text.replace("\t\t\tif not (", "\t\t\tif not (", 1)
		lines = text.split("\n")
		# The check's last `break`, where the last element is no pointer.
		for at in range(len(lines) - 1, -1, -1):
			if lines[at] == "\t\t\t\tbreak" and lines[at - 1].startswith(
					"\t\t\tif not ("):
				lines[at] = "\t\t\t\treturn follow_out"
				break
		return ["",
		        f"\tdef {run}_copy(self) -> bytes:",
		        f'\t\t"""`{held.run.path}` across its pointers, the pointers'
		        f' left out:',
		        f"\t\tat most {held.total} bytes (26.1482)."
		        '"""',
		        *lines]

	def _follow_check(self, struct: ResolvedStruct) -> list[str]:
		"""The chain a pointer starts, as C walks it (26.1475): through the
		view's message, each pointer strictly backward, `hops` and `total`
		bounding it. A run reached through a pointer has ended where its
		last element fails its own `while`."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run     = py_name(local_name(struct, held.run))
		owner   = py_name(struct.name)
		cond    = self._over_fields(held.element, held.condition, "follow_e")
		last    = self._over_fields(held.element, held.condition, "follow_last")
		where   = self._over_fields(
			held.element, asked_as_truths(held.offset), "follow_last")
		going   = self._over_fields(held.element,
		                            held.run.repeat_while or "0 != 0",
		                            "follow_last")
		return [
			f"\t\t# {held.run.path} is followed (26.1475): a pointer strictly",
			f"\t\t# backward, at most {held.hops} of them and {held.total}"
			" bytes behind them.",
			"\t\tfollow_at = self",
			"\t\tfollow_hops = 0",
			"\t\tfollow_total = 0",
			"\t\twhile True:",
			"\t\t\tfollow_cur = _situ_cursor()",
			"\t\t\tfollow_seen = None",
			"\t\t\twhile True:",
			"\t\t\t\ttry:",
			f"\t\t\t\t\tfollow_e = follow_at.{run}_next(follow_cur)",
			"\t\t\t\texcept IndexError:",
			"\t\t\t\t\tbreak",
			"\t\t\t\tif follow_hops > 0:",
			"\t\t\t\t\tfollow_e.validate()",
			f"\t\t\t\tif not ({cond}):",
			"\t\t\t\t\tfollow_total += follow_e._extent",
			f"\t\t\t\t\tif follow_total > {held.total}:",
			"\t\t\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\t\t\t"{held.run.path}: more than {held.total} bytes'
			' behind its pointers")',
			"\t\t\t\tfollow_seen = follow_e",
			# Behind a pointer the run has to be there and end.
			"\t\t\tif follow_seen is None:",
			"\t\t\t\tif follow_hops > 0:",
			"\t\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\t\t"{held.run.path} behind a pointer is not there")',
			"\t\t\t\tbreak",
			"\t\t\tfollow_last = follow_seen",
			f"\t\t\tif follow_hops > 0 and ({going}):",
			"\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\t"{held.run.path} behind a pointer does not end")',
			f"\t\t\tif not ({last}):",
			"\t\t\t\tbreak",
			f"\t\t\tfollow_to = int({where})",
			"\t\t\tfollow_hops += 1",
			f"\t\t\tif follow_to >= follow_last._at or follow_hops > {held.hops}:",
			"\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\t"{held.run.path}: a pointer forward, to itself or'
			f' past {held.hops} hops")',
			f"\t\t\tfollow_at = {owner}(self._msg, follow_to,",
			"\t\t\t\tlen(self._msg.buffer) - follow_to)",
		]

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

	def _probed_once(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""`validate` as the probe and a call to `validate_below`, which is
		everything else (26.1175); where `_probes_once` says so."""
		if not self._probes_once(struct):
			return lines
		depth = self._depth_checks(struct)
		cut = next((at for at in range(len(lines) - len(depth) + 1)
		            if lines[at:at + len(depth)] == depth), None)
		signed = "\tdef validate(self) -> None:"
		if cut is None or lines.count(signed) != 1:
			return lines
		start = lines.index(signed)
		opened = next((at for at in range(start + 1, cut)
		               if lines[at].rstrip().endswith('"""')), None)
		if opened is None:
			return lines
		floors = lines[opened + 1:cut]
		return [
			*lines[:cut + len(depth)],
			"\t\tself.validate_below()",
			"",
			"\tdef validate_below(self) -> None:",
			'\t\t"""`validate` without the nesting probe, for a level the',
			'\t\tprobe at the top of the cycle bounds (26.1175)."""',
			*floors,
			*lines[cut + len(depth):],
		]

	def _matches_methods(self, struct: ResolvedStruct) -> list[str]:
		"""`matches(s.f, g)` in a `when` (26.1493): a method per run and
		grammar, `[matches]`'s check answering 1 or 0 rather than raising."""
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
				body: list[str] = []
				skip = False
				for line in self._matches_check(
						struct, one.run, (one.grammar, grammar.flat(dfa))):
					if skip:
						skip = False
						continue
					if line.lstrip().startswith("raise ConstraintError("):
						indent = line[:len(line) - len(line.lstrip("\t"))]
						body.append(f"{indent}return 0")
						skip = True
						continue
					body.append(line)
				lines.extend([
					"",
					f"\tdef {method}(self) -> int:",
					f'\t\t"""matches({one.run.path}, {one.grammar}): 1 where'
					' the run is a word of the grammar (26.1493)."""',
					*body,
					"\t\treturn 1",
				])
		return lines

	def _matches_method(self, struct: ResolvedStruct,
			held: "traverse.RunMatches") -> str:
		return (f"_{py_name(local_name(struct, held.run))}_is_"
		        f"{py_name(held.grammar)}")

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
				name  = py_name(local_name(struct, rule.run))
				inner = self._made(struct, rule.run,
				                   py_name(rule.element.name), "len(seen)")
				# A run at a static offset has no `_offset` of its own --
				# the first member of a struct is the case -- so its offset
				# is the constant (26.1170).
				# A fixed-size element has no `_extent`: its size is the
				# constant (found 2026-11-24, a bit-field element).
				measured = (f"{rule.element.layout.size_bytes}"
				            if rule.element.layout.is_fixed_size
				            else "_element._extent")
				start = self._rule_start(struct, rule.run, f"self.{name}_offset")
				if rule.kind == "unique":
					assert rule.key is not None
					key = rule.key
					run = (key.array_count is not None or key.delimiters
					       or key.sized_by or key.size_expr is not None)
					field = py_name(key.name)
					more, none = self._steps(rule.run, "at", "self._len",
					                         "size", "len(seen)")

					def read(view: str) -> str:
						return (f"bytes({view}.{field})" if run
						        else f"{view}.{field}")
					lines.extend([
						"",
						f"\tdef _{py_name(rule.helper)}(self) -> int:",
						f'\t\t"""`unique` over `{rule.run.path}` by'
						f' `{key.name}`, for `{when.name}`."""',
						f"\t\ttotal = {_run_total(rule.run, name)}",
						f"\t\tat    = {start}",
						"\t\tseen: list[object] = []",
						f"\t\twhile len(seen) < total and {more}:",
						f"\t\t\t_element = {inner}self._msg, self._at + at,"
						" self._len - at)",
						f"\t\t\tsize = {measured}",
						f"\t\t\tif {none} or size > self._len - at:",
						"\t\t\t\tbreak",
						f"\t\t\t_element = {inner}self._msg, self._at + at, size)",
						f"\t\t\tkey = {read('_element')}",
						"\t\t\tif key in seen:",
						"\t\t\t\treturn 0",
						"\t\t\tseen.append(key)",
						"\t\t\tat += size",
						"\t\treturn 1",
					])
					continue
				if traverse.walk_of(walks, rule) is not None:
					continue
				outer, asked = self._rule_parts(struct, rule)
				lines.extend([
					"",
					f"\tdef _{py_name(rule.helper)}(self) -> int:",
					f'\t\t"""`{rule.kind}` over `{rule.run.path}`, for'
					f' `{when.name}`: the run walked once."""',
					*self._rule_walk(struct, rule.run, rule.element, outer,
					                 asked),
					f"\t\treturn {self._rule_answer(rule)}",
				])
		for walk in walks:
			parts = [tuple(traverse.apart(one, at)
			               for one in self._rule_parts(struct, rule))
			         for at, (_, rule) in enumerate(walk.rules)]
			lines.extend([
				"",
				f"\tdef _{py_name(walk.helper)}(self) -> tuple[int, ...]:",
				f'\t\t"""Every rule over `{walk.run.path}` that '
				+ ("refuses" if walk.rules[0][0].severity
				   is ast.Severity.REFUSE else "warns or notes")
				+ ", the",
				'\t\trun walked once for them all (26.1570)."""',
				*self._rule_walk(struct, walk.run, walk.element,
				                 [line for outer, _ in parts for line in outer],
				                 [line for _, asked in parts for line in asked]),
				"\t\treturn (",
				*(traverse.apart([f"\t\t\t{self._rule_answer(rule)},"], at)[0]
				  for at, (_, rule) in enumerate(walk.rules)),
				"\t\t)",
			])
		return lines

	@staticmethod
	def _rule_answer(rule: "traverse.RunRule") -> str:
		return {"any": "1 if hits else 0", "after": "1 if hits else 0",
		        "all": f"1 if {'hits + 1 >= n' if rule.prior else 'hits == n'}"
		               " else 0", "count": "hits", "at": "hits",
		        "sum": "hits"}[rule.kind]

	def _rule_parts(self, struct: ResolvedStruct,
			rule: "traverse.RunRule") -> tuple[list[str], list[str]]:
		"""C's: a rule's lines before the walk, and those for each element."""
		asked = [self._over_fields(rule.element,
		                           unparse_expr(stage, explicit=True),
		                           "_element",
		                           extra = traverse.outer_names(rule))
		         for stage in rule.stages()]
		outer = ["\t\thits  = 0"]
		# An element read by position that is not there makes the body false
		# for every element (26.1488).
		if any(traverse.positional(one, struct, self.resolved.structs)
		       for one in rule.outer):
			outer.append("\t\tpresent = True")
			asked = [f"present and ({one})" for one in asked]
		if rule.parts > 1:
			outer.append("\t\tstage = 0")
		# What the body reads of this struct, each once before the walk
		# (26.1487).
		for at, outer_read in enumerate(rule.outer):
			assert isinstance(outer_read, ast.Access)
			positioned = traverse.positional(outer_read, struct,
			                                 self.resolved.structs)
			outer.extend(
				self._positional_read(struct, positioned, at)
				if positioned is not None else
				[f"\t\t{traverse.OUTER}{at} = "
				 f"{self._over_fields(struct, traverse.outer_path(outer_read), 'self')}"])
		# `after`, as C asks it (26.1569).
		body = asked[-1]
		early = [line for at, one in enumerate(asked[:-1]) for line in (
			f"\t\t\t{'elif' if at else 'if'} stage == {at}:",
			f"\t\t\t\tif {one}:",
			f"\t\t\t\t\tstage = {at + 1}")]
		# `at` asks element `index` alone (26.1484).
		if rule.kind == "at":
			body = f"n == {rule.index} and ({body})"
		if rule.kind == "sum":
			# `present and (...)` is False where it is not, which adds nothing.
			return outer, [*self._through_arms(rule),
			               f"\t\t\thits += int({body})"]
		# What the body reads of the element before, kept from it (26.1571).
		kept = [(f"{traverse.PRIOR}{at}", held)
		        for at, held in enumerate(rule.prior)]
		outer += [f"\t\t{name} = 0" for name, _ in kept]
		if rule.prior:
			body = f"n != 0 and ({body})"
		return outer, [
			*self._through_arms(rule),
			*early,
			f"\t\t\t{'elif' if early else 'if'} {body}:",
			"\t\t\t\thits += 1",
			*(f"\t\t\t{name} = "
			  f"int({self._over_fields(rule.element, held.name, '_element')})"
			  for name, held in kept),
		]

	def _rule_walk(self, struct: ResolvedStruct, run: Placement,
			element: ResolvedStruct, outer: list[str],
			asked: list[str]) -> list[str]:
		"""A run walked once, `asked` of each element over its own view."""
		# A member several rules compare is read once for each element. Only
		# one a rule starts with, which every element is asked for, so that
		# nothing is read that a condition before it had guarded.
		text = "\n".join(asked)
		held = [one for one in dict.fromkeys(re.findall(
			        r"(?m)^\t\t\tif \(*_element\.(\w+)(?![\w.(\[])", text))
		        if len(re.findall(rf"\b_element\.{one}(?![\w.(\[])", text)) > 1]
		for one in held:
			asked = [re.sub(rf"\b_element\.{one}(?![\w.(\[])", f"_e_{one}", line)
			         for line in asked]
		name  = py_name(local_name(struct, run))
		inner = self._made(struct, run, py_name(element.name), "n")
		# A fixed-size element has no `_extent`, and a run at a static
		# offset no `_offset` (26.1170).
		measured = (f"{element.layout.size_bytes}"
		            if element.layout.is_fixed_size else "_element._extent")
		start = self._rule_start(struct, run, f"self.{name}_offset")
		more, none = self._steps(run, "at", "self._len", "size", "n")
		return [
			f"\t\ttotal = {_run_total(run, name)}",
			f"\t\tat    = {start}",
			"\t\tn     = 0",
			*outer,
			f"\t\twhile n < total and {more}:",
			f"\t\t\t_element = {inner}self._msg, self._at + at,"
			" self._len - at)",
			f"\t\t\tsize = {measured}",
			f"\t\t\tif {none} or size > self._len - at:",
			"\t\t\t\tbreak",
			f"\t\t\t_element = {inner}self._msg, self._at + at, size)",
			*(f"\t\t\t_e_{one} = _element.{one}" for one in held),
			*asked,
			"\t\t\tat += size",
			"\t\t\tn  += 1",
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
			lines += [f"\t\t{walk.said} = self._{py_name(walk.helper)}()"]
		return lines

	def _arm_read(self, struct: ResolvedStruct, read: "traverse.ArmRead",
			when: ast.When) -> list[str]:
		"""C's (26.1551): the arm's property raises where another is there."""
		found = read.found
		assert found.arm is not None
		arm  = self._opener(struct, found)
		what = ("`, whether it is there" if read.there
		        else f".{found.member.name}`")
		return [
			"",
			f"\tdef _{py_name(read.helper)}(self) -> int:",
			f'\t\t"""`{found.arm.path}{what}, for `{when.name}`."""',
			"\t\ttry:",
			f"\t\t\tarm = self.{arm}",
			"\t\texcept (VersionError, BoundsError):",
			"\t\t\treturn 0",
			"\t\treturn " + ("int(arm is not None)" if read.there
			                 else f"int({self._over_fields(found.holder, found.member.name, 'arm')})"),
		]

	def _opener(self, struct: ResolvedStruct,
			found: "traverse.Positional") -> str:
		"""The property that opens what `found` is read through: the arm's own,
		or the view of what a run of bytes holds (26.2009)."""
		assert found.arm is not None
		name = py_name(local_name(struct, found.arm))
		return f"{name}_view" if found.framed else name

	def _through_arms(self, rule: "traverse.RunRule") -> list[str]:
		"""C's: a member of the element's own arm, through the arm's accessor,
		which raises where another is there, and whether it was (26.1548)."""
		lines: list[str] = []
		for at, found in enumerate(rule.inner):
			assert found.arm is not None
			arm = self._opener(found.element, found)
			lines += [
				"\t\t\ttry:",
				f"\t\t\t\t_arm{at} = _element.{arm}",
				f"\t\t\t\t{traverse.INNER}{at} = int("
				f"{self._over_fields(found.holder, found.member.name, f'_arm{at}')})",
				f"\t\t\t\t{traverse.THERE}{at} = 1",
				"\t\t\texcept (VersionError, BoundsError):",
				f"\t\t\t\t{traverse.INNER}{at} = {traverse.THERE}{at} = 0",
			]
		return lines

	def _positional_read(self, struct: ResolvedStruct,
			found: "traverse.Positional", at: int) -> list[str]:
		"""One element's member by position, before the walk (26.1488): the
		run walked to element N, the arm through its own accessor, which
		raises where it is not the one selected or does not fit, and
		`present` cleared where either is not there."""
		run   = py_name(local_name(struct, found.run))
		inner = self._made(struct, found.run, py_name(found.element.name),
		                   "index")
		size  = (f"{found.element.layout.size_bytes}"
		         if found.element.layout.is_fixed_size else "_item._extent")
		start = self._rule_start(struct, found.run, f"self.{run}_offset")
		name  = f"{traverse.OUTER}{at}"
		more, none = self._steps(found.run, "place", "self._len", "size",
		                         "index")
		# As a `when` reads it, 0 for what is no number (26.2012).
		read  = self._over_fields(
			found.holder if found.arm is not None else found.element,
			found.member.name,
			f"_item.{self._opener(found.element, found)}"
			if found.arm is not None else "_item")
		return [
			f"\t\t{name} = 0",
			"\t\tfound = False",
			f"\t\tplace = {start}",
			"\t\tindex = 0",
			f"\t\twhile index < {_run_total(found.run, run)} and {more}:",
			f"\t\t\t_item = {inner}self._msg, self._at + place,"
			" self._len - place)",
			f"\t\t\tsize = {size}",
			f"\t\t\tif {none} or size > self._len - place:",
			"\t\t\t\tbreak",
			f"\t\t\tif index == {found.index}:",
			f"\t\t\t\t_item = {inner}self._msg, self._at + place, size)",
			"\t\t\t\ttry:",
			f"\t\t\t\t\t{name} = int({read})",
			"\t\t\t\t\tfound = True",
			"\t\t\t\texcept (VersionError, BoundsError):",
			"\t\t\t\t\tpass",
			"\t\t\t\tbreak",
			"\t\t\tplace += size",
			"\t\t\tindex += 1",
			"\t\tpresent = present and found",
		]

	def _same_reads(self, struct: ResolvedStruct,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> dict[str, str]:
		"""Each byte-run comparison of a `when` as Python (26.1128): the two
		runs' bytes compared, where a number against a memoryview was never
		equal and so a refusal that never fired."""
		def run(placement: Placement) -> str:
			return f"bytes(self.{py_name(placement.name)})"
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		shared = {name: traverse.walk_of(walks, held)
		          for name, held in same.items()
		          if isinstance(held, traverse.RunRule)}
		return {name: (f"{found[0].said}[{found[1]}]"
		               if (found := shared.get(name)) is not None else
		               f"len(self.{py_name(held.run.name)})"
		               if isinstance(held, traverse.RunLength) else
		               f"self.{self._matches_method(struct, held)}()"
		               if isinstance(held, traverse.RunMatches) else
		               f"self._{py_name(held.helper)}()"
		               if isinstance(held, (traverse.RunRule,
		                                    traverse.ArmRead)) else
		               f"({run(held.left)} {'==' if held.equal else '!='} "
		               f"{run(held.right)})")
		        for name, held in same.items()}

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

		lines = ["\t\t# What the schema refuses this message over (0051)."]
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend(self._shared_walks(struct, same, walked))
			source = unparse_expr(expr, explicit=True)
			local  = re.sub(rf"\b{re.escape(struct.name)}\.", "", source)
			lines.extend([
				f"\t\tif {self._over_fields(struct, local, 'self', extra = {'remaining': 'self._len', **self._let_reads(struct), **self._same_reads(struct, same)})}:",
				f'\t\t\traise ConstraintError("{struct.name}: {when.name}")',
			])
		return lines

	def _messages(self, struct: ResolvedStruct) -> list[str]:
		"""0051's sibling, as a method and a class attribute per id.

		Beside `validate` rather than inside it: `validate` raises at the
		first failure because for a verdict the first failure is the answer,
		and a caller asking what a message SAYS wants all of it.

		A list rather than the buffer-and-count the other three take. The
		truncation contract those state exists because a C caller supplies
		the memory; Python's caller does not, so there is nothing to
		truncate and a cap would be ceremony. What agrees across the four is
		the ids and their order, which is the contract 0051 makes.
		"""
		held = traverse.messages(self.schema, struct.name)
		if not held:
			return []

		lines = [""]
		lines.extend(
			f"\tMSG_{py_name(when.name).upper()} = {at}"
			for at, when in enumerate(held))
		lines.extend([
			"",
			"\tdef messages(self) -> _situ_list[int]:",
			'\t\t"""Every message the schema states about this frame whose',
			"\t\tpredicate holds, in declaration order and without stopping",
			'\t\tat the first (0051)."""',
			"\t\tfound: _situ_list[int] = []",
		])
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend(self._shared_walks(struct, same, walked))
			source = unparse_expr(exact.undivided(
				self.schema, self.resolved, struct, expr, same), explicit=True)
			local  = re.sub(rf"\b{re.escape(struct.name)}\.", "", source)
			lines.extend([
				f"\t\t# {when.severity.value} {when.name}",
				f"\t\tif {self._over_fields(struct, local, 'self', extra = {'remaining': 'self._len', **self._let_reads(struct), **self._same_reads(struct, same)})}:",
				f"\t\t\tfound.append(self.MSG_{py_name(when.name).upper()})",
			])
		lines.append("\t\treturn found")

		if self.messages:
			lines.extend([
				"",
				"\tMESSAGE_TEXT = {",
			])
			for at, when in enumerate(held):
				escaped = when.text.replace("\\", "\\\\").replace('"', '\\"')
				lines.append(f'\t\t{at}: "{escaped}",')
			lines.extend([
				"\t}",
				"",
				"\tdef message_text(self, held: int) -> str | None:",
				'\t\t"""The default rendering of one id, or None for an id',
				"\t\tthis struct does not state. A consumer with its own",
				'\t\tcatalogue keys on the id and never calls this."""',
				"\t\treturn self.MESSAGE_TEXT.get(held)",
			])
		return lines

	def _delimiter_check(self, struct: ResolvedStruct,
			placement: Placement, for_arm: bool = False) -> list[str]:
		"""The delimiter is there, and a text number's digits are digits.

		Terminated first, and deliberately: for a frame cut short before the
		digits both are wrong, and "this frame stops early" is the more useful
		of the two answers. C reports it in that order and so does this.
		"""
		# `for_arm`: an ARM's delimited member is not a dotted path this
		# should drop (26.423). The line below reads as "an element's members
		# are checked under the element's own struct", which is true -- and
		# an arm is not an element. `_arm_validation` asks for the lines and
		# gates them, the way it already does for a pinned span and a run.
		if not for_arm and self._dotted(struct, placement):
			return []		# checked under the element's own struct

		name  = py_name(local_name(struct, placement))
		delim = placement.delimiter
		assert delim is not None

		# `before` asks for nothing here; see `traverse.must_be_terminated`.
		lines = [
			f"\t\tif not self.{name}_terminated:",
			f"\t\t\traise ConstraintError(",
			# `bytes` repr rather than `render_delimiter`, which is the one
			# place the two differ: the readable form holds both backslashes
			# and double quotes, and this goes inside a double-quoted Python
			# literal in generated source. `b'\r\n'` says the same thing and
			# survives the trip.
			f'\t\t\t\t"{placement.path} has no '
			f'{_doc(repr(delim))}: '
			'the frame stops first")',
		] if must_be_terminated(placement) else []
		# The encoding, over the span the scan found. See the C backend for
		# why it lives here rather than with the fixed-width check, which
		# needs a static offset and a declared count.
		named = next((attr for attr in placement.attrs
		              if attr.name == "encoding"), None)
		spelling = getattr(named.value, "name", None) if named else None
		if spelling in ("ascii", "utf8", "utf16le", "utf16be"):
			lines.extend([
				f"\t\tif not {spelling}_valid("
				f"{self._value_bytes(placement, name)}):",
				"\t\t\traise ConstraintError(",
				f'\t\t\t\t"{placement.path} is not {spelling}")',
			])
		else:
			lines.extend(self._declared_encoding_check(
				struct, placement, named, self._value_bytes(placement, name)))

		# A TEXT NUMBER on an ARM is checked now, and 26.423's reason for
		# leaving it was not laziness: the blocks below read the member's
		# parsed `self.{name}`, an arm's property of that name answers its
		# BYTES, and reusing them generated `self.held_num < 200` against a
		# `bytes` -- a TypeError waiting for a message. All four checked
		# NOTHING on a delimited arm, so they agreed, and a partial port is
		# the one outcome worse than the gap.
		#
		# What answers it is 26.850's fixed-width clause: parse the SPAN
		# rather than reusing a parsed property. The arm's own content
		# property is the span -- guarded by the discriminant, which is
		# what makes reading it safe here -- so the number is parsed from
		# it and the declared bounds compared against the result (26.852).
		if for_arm and placement.radix is not None:
			return [*lines, *self._arm_digits(struct, placement)]

		if spelling_check(placement):
			# The *digits*, which is what the predicate reads. This passed
			# `self.{name}` -- the parsed number -- and `bytes(6)` in Python is
			# six zero bytes rather than the digit `6`, so the check was
			# vacuous in both directions: `007` was minimal because none of
			# those NULs is an ASCII zero, and a code of `0` was not, because
			# `bytes(0)` is empty and no digits is not a number. No exception
			# anywhere, and three backends passing the bytes.
			digits = self._value_bytes(placement, name)
			lines.extend(self._minimal_check(placement, name, digits))
		if placement.radix is not None:
			# Reading it is the check: the property raises for digits that are
			# not digits, which is the whole of what it is for.
			lines.append(f"\t\t_ = self.{name}")
			# And whatever the schema declared about the number. This branch
			# returns before the scalar path that emits those, so a delimited
			# text number's `[min]` and `[max]` reached no backend.
			lines.extend(self._attr_checks(struct, placement, f"self.{name}"))
		lines.extend(self._token_check(placement, name))
		return lines

	def _arm_digits(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A DELIMITED text number arm's spelling, digits and bounds.

		`_arm_text_number` is this one construct over, with a width where
		this has a scan; the two parse the span for the same reason, there
		being no member accessor to ask. The spelling first and the digits
		second, which is the order every other reader emits and the order
		the ANSWERS have to keep: a field of non-digits that is also padded
		is a `[minimal]` failure before it is a parse failure.

		The caller has already asked the terminator, and that order matters
		too -- for a frame cut short before the digits both are wrong, and
		"this frame stops early" is the more useful answer.
		"""
		name  = py_name(local_name(struct, placement))
		limit = placement.radix_max or 0
		if placement.radix is None:
			return []

		local = f"{name}_parsed"
		# A signed or a scaled one by the member's own parse (26.1836).
		low   = placement.radix_min or 0
		signs = placement.radix_signs
		parse = (f"parse_scaled(self.{name}, {low}, {limit})"
		         if placement.scaled else
		         f"{_uint_parser(placement)}(self.{name}, {placement.radix},"
		         f" {limit})"
		         if placement.scalar is None or not placement.scalar.signed else
		         f"parse_int_signs(self.{name}, {placement.radix}, {low},"
		         f" {limit}, {signs})" if signs else
		         f"parse_int(self.{name}, {placement.radix}, {low}, {limit})")
		spell = (self._minimal_check(placement, name, f"self.{name}")
		         if spelling_check(placement) else [])
		return [
			*spell,
			f"\t\t{local} = {parse}",
			f"\t\tif {local} is None:",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\t"{placement.path} is not a number in base'
			f' {placement.radix}")',
			*([f"\t\t{local} = {local}[0]"] if placement.scaled else []),
			*self._attr_checks(struct, placement, local),
		]

	def _declared_encoding_check(self, struct: ResolvedStruct,
			placement: Placement, named: "ast.Attr | None",
			span: str) -> list[str]:
		"""`[encoding = from(f)]`: the check the message's own field picks.

		A token set is the mapping (0058): its arms are text keywords with
		names, so the arm names ARE the encodings and the set's own `which`
		selects the branch. `check_encoding_from` refuses a set whose arms
		are not all checkable at the element's width, so every arm has a
		branch and the fall-through is unreachable through a well-formed
		message.

		`span` is the caller's, because the two forms name their bytes
		differently -- a delimited member has a `_raw` property over the
		content, a fixed-count one the run itself -- and nothing else about
		the check differs. Taking it as an argument is what gave the
		fixed-count form a check at all.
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

		held  = py_name(decl.name)
		lines = [
			f"\t\t# `{source}` says which check this is (0058).",
			f"\t\t_said = {held}.which({self._value_bytes(held_by, source)})",
		]
		for index, arm in enumerate(
				self.resolved.layout.env.token_sets[decl.name]):
			branch = "if" if index == 0 else "elif"
			lines.extend([
				f"\t\t{branch} _said == {held}.{arm.upper()}:",
				f"\t\t\tif not {arm}_valid({span}):",
				"\t\t\t\traise ConstraintError(",
				f'\t\t\t\t\t"{placement.path} is not {arm}")',
			])
		return lines

	def _value_bytes(self, placement: Placement, name: str) -> str:
		"""Rust's `_value_bytes`: what a check reads of a delimited member."""
		return (f"trim(self.{name}_raw, {self._trim_set(placement)})"
		        if placement.trimmed else f"self.{name}_raw")

	def _token_check(self, placement: Placement, name: str) -> list[str]:
		"""A delimited member typed by a token set holds one of its arms.

		Only where the set says `default = error`; `pass` means the protocol
		has an extension point, and an unknown spelling is a message this
		reader does not understand rather than a malformed one (0055).
		"""
		decl = self.tokens.get(placement.type_name or "")
		if decl is None or decl.effective_default is not ast.EnumDefault.ERROR:
			return []

		held = py_name(decl.name)
		return [
			f"\t\tif {held}.which({self._value_bytes(placement, name)})"
			f" == {held}.UNKNOWN:",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\t"{placement.path} is not one of {decl.name}\'s '
			f'{len(decl.members)} spelling(s)")',
		]

	def _enum_check(self, placement: Placement, read: str) -> list[str]:
		"""An enum with `default = error` admits its members and nothing else.

		A helper rather than a chunk of `_member_check` because a variant ARM
		can be typed by such an enum too, and the arm's check reads a local
		where the member's reads a property (26.414). Two spellings of one
		membership test would be two places that have to agree about what
		`default = error` means.
		"""
		enum = self.enums.get(placement.type_name or "")
		if enum is None or enum.effective_default is not ast.EnumDefault.ERROR:
			return []
		return [
			f"\t\tif not known_enum({py_name(enum.name)}, int({read})):",
			f"\t\t\traise ConstraintError("
			f"f\"{placement.path} is {{int({read})}}, not a"
			f" {enum.name}\")",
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
		run, index, _member = target
		count = self._count_expression(struct, run)
		if count is None:
			return None
		return self._element_guard_lines(run, index, count)

	def _element_guard_lines(self, run: Placement, index: int,
			count: str) -> list[str]:
		return [
			f"\t\tif ({count}) <= {index}:",
			f"\t\t\traise ConstraintError(",
			f"\t\t\t\t\"{run.path}[{index}] is not present\")",
		]

	def _attr_checks(self, struct: ResolvedStruct, placement: Placement,
			read: str) -> list[str]:
		"""`[must_eq]`, `[min]` and `[max]`, against whatever reads the value.

		Both routes into a constrained member need these; only `read`
		differs -- a property, or a local bound behind a version gate.
		"""
		from situc.expr import evaluate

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
				read_as  = (read if traverse.is_float(placement)
				            else f"int({read})")

			guard = self._element_guard(struct, attr.value)
			if guard is not None:
				lines.extend(guard)

			lines.extend([
				f"\t\tif {read_as} {operator} {expected}:",
				f"\t\t\traise ConstraintError("
				f"f\"{placement.path} is {{{read}}},"
				f" {attr.name} {expected}\")",
			])
		return lines

	def _minimal_check(self, placement: Placement, name: str,
			digits: str) -> list[str]:
		"""`[minimal]`: one spelling per value.

		Shared by both forms of the text number so that the two cannot start
		disagreeing about what the predicate reads -- which they have before:
		this was passed `self.{name}`, the parsed number, and `bytes(6)` is
		six zero bytes rather than the digit `6`.
		"""
		check = spelling_check(placement)
		if check is None:
			return []
		return [
			f"\t\tif not {check[0]}({digits}, {placement.radix}"
			+ ("" if check[1] is None else f", {check[1]}") + "):",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\t"{placement.path} is not the minimal spelling of '
			'its value")',
		]

	def _names_a_member(self) -> bool:
		"""Whether any struct here publishes check ids, so the module needs
		`NO_CHECK` imported."""
		return any(member for struct in self.resolved.structs.values()
		           for member, _ in self._check_groups(struct))

	def _holds_view(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The struct a run of bytes holds, framed by those bytes (26.898)."""
		held = held_here(struct, placement)
		if held is None:
			return []
		name = py_name(local_name(struct, placement))
		spelled = py_name(held)
		least   = traverse.size_floor(self.resolved.structs, held)
		# A run that starts where the schema says has no reader for where,
		# and one of a stated length is long enough (26.2106).
		start = f"self.{name}_offset" if placement.array_count is None \
			else self._offset_expression(struct, placement)
		if placement.array_count is not None \
				and placement.offset_bits is not None:
			least = 0
		return [
			"",
			"\t@property",
			f"\tdef {name}_view(self) -> {spelled}:",
			f"\t\t\"\"\"The `{held}` {placement.path} holds, framed by its"
			" bytes.\"\"\"",
			*([f"\t\tif len(self.{name}) < {least}:",
			   f'\t\t\traise BoundsError("{placement.path}: shorter than any'
			   f' {held}")'] if least else []),
			f"\t\treturn {spelled}(self._msg, self._at + {start},",
			f"\t\t\tlen(self.{name}))",
		]

	def _holds_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a held struct says about the bytes that frame it (26.898),
		and a waived sealed region's interior about itself (26.1524)."""
		if placement.kind == "sealed" and placement.unverified_ok \
				and placement.path in self.resolved.insides:
			return [f"\t\tself.{py_name(local_name(struct, placement))}_inside()"
			        ".validate()"]
		if held_here(struct, placement) is None:
			return []
		name = py_name(local_name(struct, placement))
		return [f"\t\tself.{name}_view."
		        f"{self._child_validate(struct, held_here(struct, placement))}"]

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

	def _from_a_version(self, struct: ResolvedStruct, arm: Placement,
			lines: list[str]) -> list[str]:
		"""Statements over a member only a message from `arm`'s version on
		has, asked of no other (26.1792)."""
		if not lines:
			return lines
		version = self._over_fields(struct, arm.version_field or "", "self")
		return [f"\t\tif {version} >= {arm.since}:",
		        *[f"\t{line}" if line else line for line in lines]]

	def _carried_fits(self, member: Placement) -> list[str]:
		"""That the frame holds a carried member: `traverse.carried_end`."""
		end = traverse.carried_end(member)
		if end is None:
			return []
		return [
			f"\t\t# {member.path}: all of it is in the frame (26.1853).",
			f"\t\tif self._len < {end}:",
			f'\t\t\traise BoundsError("{member.path} is not all in the frame")',
		]

	def _check_groups(self, struct: ResolvedStruct) -> list[tuple[str, list[str]]]:
		"""One group per member that `validate` says anything about.

		C's copy carries the reasoning, and this is deliberately its shape
		rather than a shared helper: whether a member CAN refuse is a fact
		about what this backend emits, not about the schema. What must not
		diverge is the numbering, and a test compares the ids the backends
		publish.
		"""
		groups: list[tuple[str, list[str]]] = []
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
			if not any(_REFUSES.match(one) or _PROPAGATES.match(one)
			           for one in lines):
				groups.append(("", lines))
				continue
			groups.append((c_name(local_name(struct, entry.placement)), lines))
		return traverse.one_group_each(groups)

	def _ordering_check(self, struct: ResolvedStruct,
			placement: Placement, of_an_arm: bool = False,
			span: str | None = None) -> list[str]:
		"""`[ascending]`: each element's key above the one before (26.985).

		After the run's own checks, which have established that the run is
		inside the frame, so every key read here is a key the message holds.
		C's copy is the one the other two follow.
		"""
		held = traverse.run_ordering(self.resolved.structs, placement)
		if not isinstance(held, traverse.RunOrdering) \
				or not of_an_arm and "." in placement.path[len(struct.name) + 1:] \
				or placement.located is not None and span is None:
			return []
		base  = self._offset_expression(struct, placement)
		count = self._count_expression(struct, placement)
		if span is not None:
			base, count = "0", f"len({span}) // {held.stride}"
		if base is None or count is None:
			return []
		local = "_" + py_name(local_name(struct, placement)).replace(".", "_")

		def key(index: str) -> str:
			start = (f"self._at + {local}_base + ({index}) * {held.stride}"
			         f" + {held.key_at}") if span is None else (
			         f"({index}) * {held.stride} + {held.key_at}")
			raw   = (f"bytes({span or 'self._msg.buffer'}"
			         f"[{start}:{start} + {held.key_bytes}])")
			if held.key is None:
				return raw
			assert held.key.scalar is not None
			order = "big" if held.key.endian is ast.Endian.BIG else "little"
			return (f'int.from_bytes({raw}, "{order}",'
			        f" signed={held.key.scalar.signed})")

		return [
			f"\t\t# {placement.path}: each key above the one before (26.985).",
			*([f"\t\t{local}_base = {base}"] if span is None else []),
			f"\t\tfor {local}_i in range(1, {count}):",
			f"\t\t\tif not ({key(f'{local}_i')} > {key(f'{local}_i - 1')}):",
			f'\t\t\t\traise ConstraintError(f"{placement.path}: element'
			f' {{{local}_i}} is not above the one before")',
		]

	def _check(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""Everything `validate` says about one member.

		The bounds question first, and it does not replace the rest: a member
		can be both outside the frame and constrained, and returning on the
		first left `[must_eq]` unchecked for every dynamically placed field.
		"""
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
		its own accessor finds in the message: C's says why (26.1842).
		The accessor raises BoundsError where the message has not got it."""
		asked = traverse.placed_checks(self.resolved.structs, self.tokens,
		                               struct, placement)
		if not asked:
			return []
		scalar = placement.scalar
		assert scalar is not None
		name = py_name(local_name(struct, placement))
		run  = f"_{name.replace('.', '_')}_placed"

		def number() -> list[str]:
			order = _byte_order(placement.endian)
			if placement.marker is not None:
				order = (f'"little" if {self._marker_predicate(placement)}'
				         ' else "big"')
			read = f"int.from_bytes({run}, {order})"
			if scalar.bits in (32, 64):
				read = f"float_from_bits({read}, {scalar.bits})"
			return [f"\t\t{run}_value = {read}",
			        *self._attr_checks(struct, placement, f"{run}_value")]

		made = {
			"pinned":    lambda: self._pinned_run_check(
				struct, placement, pinned_runs(placement) or (), run),
			"digits":    lambda: [
				f"\t\tif not all(bcd_valid(_v, 2) for _v in {run}):",
				f"\t\t\traise ConstraintError(\"{placement.path} holds a"
				" nibble above nine\")"],
			"text":      lambda: self._array_check(struct, placement, scalar,
			                                       name, run),
			"token":     lambda: self._sized_token_check(struct, placement, run),
			"chars":     lambda: self._chars_check(struct, placement, run),
			"matches":   lambda: self._matches_check(struct, placement,
			                                         span=run),
			"ascending": lambda: self._ordering_check(struct, placement,
			                                          span=run),
			"number":    number,
		}
		checks = [line for kind in asked for line in made[kind]()]
		says   = (f"\t\t# {placement.path}: at `{placement.located_shown}` from the"
		          " start of the message.")
		if traverse.placed_held(asked):
			return [says, f"\t\t{run} = self.{name}", *checks]
		return [
			says, "\t\ttry:",
			f"\t\t\t{run}: memoryview | bytes = self.{name}",
			"\t\texcept BoundsError:",
			f'\t\t\t{run} = b""',
			*checks,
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
		fits = self._fits_check(struct, placement)
		if placement.offset_bits is not None and placement.is_fixed_size:
			end  = (placement.offset_bits + placement.size_bits + BITS_PER_BYTE - 1) \
				// BITS_PER_BYTE
			fits = [f"\t\tif self._len < {end}:",
			        f'\t\t\traise BoundsError("{placement.path} reaches past'
			        ' the frame")']
		version = self._version(struct, placement)
		return [f"\t\tif {version} >= {placement.since}:",
		        *[f"\t{line}" if line else line for line in [*fits, *lines]]]

	def _matches_check(self, struct: ResolvedStruct,
			placement: Placement,
			chosen: "tuple[str, object] | None" = None,
			span: str | None = None) -> list[str]:
		"""`[matches = g]`: the run is a word of the grammar (26.1473),
		through the DFA table `situc.grammar` builds -- literals, so the
		interpreter folds them into constants -- and the run's own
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
		name = py_name(local_name(struct, placement))
		inner = "\t\t\t" if arm else "\t\t"
		walk = [
			f"{inner}matches_state = 0",
			f"{inner}for b in matches_run:",
			f"{inner}\tmatches_state = matches_table[matches_state"
			f" * {dfa.class_count} + matches_classes[b]]",
			*([] if dfa.dead < 0 else [
				f"{inner}\tif matches_state == {dfa.dead}:",
				f"{inner}\t\tbreak"]),
			f"{inner}if not (matches_accepting[matches_state >> 3]"
			" >> (matches_state & 7)) & 1:",
			f"{inner}\traise ConstraintError(",
			f'{inner}\t\t"{placement.path} is not a word of grammar {gname}")',
		]
		# Another arm selected is nothing to check (26.1105).
		read = (["\t\ttry:",
		         f"\t\t\tmatches_run: bytes | None = bytes(self.{name})",
		         "\t\texcept VersionError:",
		         "\t\t\tmatches_run = None",
		         "\t\tif matches_run is not None:"] if arm else
		        [f"\t\tmatches_run = bytes({span or f'self.{name}'})"])
		lines = [
			f"\t\t# {placement.path} [matches = {gname}]",
			f"\t\tmatches_classes = {dfa.classes!r}",
			f"\t\tmatches_table = {dfa.table!r}",
			f"\t\tmatches_accepting = {dfa.accepting!r}",
			*read,
			*walk,
		]
		# Locals of the member's own: a second grammar in the same check
		# gave `matches_table` a tuple of another length, which mypy
		# refuses (http's `name` and `value`).
		return [re.sub(r"\bmatches_(run|state|table|classes|accepting)\b",
		               rf"matches_{name}_\1", line) for line in lines]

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
		name  = py_name(local_name(struct, placement))
		table = chars.table(held)
		# An arm's accessor raises VersionError where another arm is
		# selected, which is nothing to check (26.1105).
		read  = (["\t\ttry:",
		          f"\t\t\tchars_run = bytes(self.{name})",
		          "\t\texcept VersionError:",
		          "\t\t\tchars_run = b\"\""] if arm else
		         [f"\t\tchars_run = bytes({span or f'self.{name}'})"])
		return [
			f"\t\t# {placement.path} [chars = {chars.canonical(held)!r}]",
			f"\t\tchars_table = {table!r}",
			*read,
			"\t\tif any(not (chars_table[b >> 3] >> (b & 7)) & 1"
			" for b in chars_run):",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\t"{placement.path} holds a byte outside its class")',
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
		held = py_name(decl.name)
		name = py_name(local_name(struct, placement))
		return [
			f"\t\tif {held}.which({span or f'self.{name}'}) == {held}.UNKNOWN:",
			"\t\t\traise ConstraintError(",
			f'\t\t\t\t"{placement.path} is not one of {decl.name}\'s '
			f'{len(decl.members)} spelling(s)")',
		]

	def _tlv_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A `tlv` region's items fill it exactly (26.737), through the
		`_whole` property the cursor block defines beside the walk."""
		if "." in placement.path[len(struct.name) + 1:]:
			return []
		grammar = placement.tlv_grammar
		if placement.kind != "tlv" or grammar is None or not grammar.walkable:
			return []
		if self._offset_expression(struct, placement) is None:
			return []
		name = py_name(local_name(struct, placement))
		return [
			f"\t\t# {placement.path}: every item is whole and admitted, to"
			" the end",
			"\t\t# of the region (26.737).",
			f"\t\t_ = self.{name}_whole"
			if not traverse.follows_itself(
				self.schema, self.resolved.structs, placement) else
			f"\t\tself.{name}_whole_within(situ_deep)",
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
				found.extend(self._arm_member_checks(struct, placement,
				                                     arm, member))
				found.extend(self._chars_check(struct, member))
				found.extend(self._matches_check(struct, member))
		return self._read_once(struct, found, placement)

	def _read_once(self, struct: ResolvedStruct, lines: list[str],
			variant: Placement) -> list[str]:
		"""The discriminant held for the arms that each ask it: MQTT 5's
		twenty-eight kinds of property read it as many times (26.1570). Where
		the first is asked whatever the message holds, so nothing is read
		that was not. One at no static offset is `at_once`'s (26.1215)."""
		asks = [at for at, line in enumerate(lines)
		        if re.match(r"\t\tif self\.\w+ == \d+:$", line)]
		read = {lines[at].split()[1] for at in asks}
		if len(asks) < 3 or len(read) != 1:
			return lines
		name = f"_kind_{py_name(variant.name)}"
		told = read.pop()
		if not any(one.offset_bits is not None
		           and f"self.{py_name(one.name)}" == told
		           for one in own_members(struct)):
			return lines
		held = [line.replace(told, name, 1) if at in asks else line
		        for at, line in enumerate(lines)]
		return [*held[:asks[0]], f"\t\t{name} = {told}", *held[asks[0]:]]

	def _arm_validation(self, struct: ResolvedStruct,
			placement: Placement, variant: Placement | None = None,
			arm: Arm | None = None) -> list[str]:
		"""Validate the arm the discriminant selects, through its own type.

		Nothing did, in any backend: a variant's check was the discriminant
		and nothing else, so every constraint inside an arm was declared by
		the schema and enforced by nobody. Through the arm's own accessor,
		which already refuses the arm that is not present.
		"""
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None:
			return []
		if not inner.layout.is_fixed_size \
				and not has_computable_extent(self.resolved.structs, inner):
			return []
		# A run has no accessor to validate through: the variant's own
		# check holds it to the frame (26.779) and validates its elements
		# (26.790).
		if is_struct_run(self.resolved.structs, placement):
			return []

		# A name per arm, not one `arm` reused: the arms have different
		# types, and mypy --strict reads a second assignment to the same
		# local as a type error rather than as a new variable.
		name = py_name(local_name(struct, placement)).replace(".", "_")
		lines = [
			# Only the accessor under the `try`. A refusal from INSIDE the arm
			# is a verdict, `default: error` in the struct it holds among them,
			# and caught here it read as another arm and the message as whole,
			# where the other three refuse it (26.904).
			"\t\ttry:",
			f"\t\t\t_arm_{name} = self.{name}" + ("_view" if placement.located is not None else ""),
			"\t\texcept VersionError:",
			f"\t\t\tpass\t\t# not the arm this message carries",
			"\t\telse:",
			f"\t\t\t_arm_{name}."
			f"{self._child_validate(struct, placement.type_name)}",
		]
		# Asked first, as the accessor asks it: an arm not present raised
		# and was caught, and a JSON value raised four for each value
		# (26.1214). Where the accessor raises on exactly this test's
		# negation, skipping is what the `except` did.
		guard = self._arm_guard(struct, variant, arm, placement) \
			if variant is not None and arm is not None \
			and placement.located is None else None
		if guard is not None and guard[1] not in ("True", "False"):
			lines = [f"\t\tif {guard[1]}:",
			         *("\t" + line for line in lines)]
		return [
			f"\t\t# {placement.path}: the arm the discriminant selects",
			"\t\t# carries its own constraints, and its own validator knows",
			"\t\t# them.",
			*lines,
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
			ordered = [f"\t\tif {self._arm_present(struct, *held)}:",
			           *[f"\t{line}" if line else line for line in ordered]]
		if kind is None or start is None or size is None:
			return ordered
		scalar = placement.scalar
		assert scalar is not None
		if kind == "digits":
			said = "a nibble above nine"
			good = "bcd_valid(_v, 2) for _v in _run"
		elif kind in ("zeros", "ones"):
			said = f"a byte its [{reserved_stated(placement)}] does not allow"
			good = f"_v == {0 if kind == 'zeros' else 0xFF} for _v in _run"
		else:
			width = scalar.bits // BITS_PER_BYTE
			enum  = py_name(self.enums[placement.type_name or ""].name)
			said  = f"a value `{enum}` has no name for"
			good  = (f"known_enum({enum}, "
			         f"{self._raw_load(placement, scalar, '_at + _i')})"
			         f" for _i in range(0, _size, {width})")
		return [
			f"\t\t# {placement.path}: each element, where the message holds",
			f"\t\t# it ({'26.1790' if kind in ('enum', 'digits') else '26.1843'}).",
			f"\t\tif {self._arm_present(struct, *held)}:",
			f"\t\t\t_at, _size = {start}, {size}",
			"\t\t\tif _size > max(0, self._len - _at):",
			f'\t\t\t\traise BoundsError("{placement.path}: outside the frame")',
			*(["\t\t\t_run = self._msg.buffer[self._at + _at:"
			   "self._at + _at + _size]"] if kind != "enum" else []),
			f"\t\t\tif not all({good}):",
			f'\t\t\t\traise ConstraintError("{placement.path} holds {said}")',
			*ordered,
		]

	def _arm_member_checks(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""A FIELD arm's own constraints, behind the discriminant (26.414).

		`_arm_validation` above does this for a STRUCT arm, through the
		nested type's own `validate`. A field arm has no nested type to ask:
		it is a scalar or a byte run, and it is not a member of the enclosing
		struct either, so its `[max]`, its `[must_eq]` and its enum
		membership reached neither route. `gen-checks` meanwhile writes a
		test asserting they are enforced, so two generators disagreed about
		one schema.

		Asked CONDITIONALLY rather than not at all, which is the whole of the
		fix. `example/packet` is why the unconditional version was removed:
		it emitted the `connect` arm's magic inline and refused every packet
		that was not a CONNECT, whatever the discriminant said, and the
		four-way differential caught it. The answer to a check asked
		unconditionally is to ask it conditionally, not to delete it.
		"""
		guard = self._arm_guard(struct, variant, arm, placement)
		# Read inside a region, whose own struct asks it (26.1840, 26.1900).
		if guard is None or traverse.framed_inside(struct, placement):
			return []
		_absent, present = guard

		# A pinned SPAN -- a byte-run enum's membership (0052), or a
		# `[must_eq]` on a run. The MEMBER's own check, wrapped: a second
		# byte comparison written here would be a second place that has to
		# agree with it about what `[must_eq = "BM" | "MZ"]` means.
		pinned = pinned_runs(placement)
		if pinned is not None:
			inner = self._pinned_run_check(struct, placement, pinned)
			# ...and the span has to be HERE before it is compared. A
			# struct's minimum is its shortest arm's, so a frame exactly
			# `SIZE_MIN` long with a longer arm selected does not hold it,
			# and neither existing bounds check covers that: `_fits_check`
			# skips a dotted path, and `_arm_fits_check` answers only for an
			# arm whose length the message declares. A FIXED-size arm ending
			# past the minimum had nothing.
			#
			# Python does not read off the end -- a slice clamps -- so the
			# symptom here is not the overread C and Rust get. It is worse
			# in one way and better in another: measured, a two-byte VIEW
			# inside a longer buffer read the two bytes AFTER the frame and
			# answered OK, so the wrong verdict came from bytes the caller
			# had said were not part of the message. The other three report
			# bounds, and this is where Python says the same thing.
			start = self._offset_expression(struct, placement)
			bound = ([f"\t\tif self._len < ({start}) + {len(pinned[0])}:",
			          f'\t\t\traise BoundsError("{placement.path}: outside'
			          ' the frame")']
			         if start is not None else [])
			return [
				f"\t\t# {placement.path}: checked where the discriminant",
				"\t\t# selects this arm, and nothing to check where it does",
				"\t\t# not.",
				f"\t\tif {present}:",
				*[f"\t{one}" for one in bound],
				*[f"\t{one}" for one in inner],
			]

		# A DELIMITED arm: its terminator, its `[encoding]`, its token set
		# (26.423). The member's own check, wrapped, for the same reason the
		# two branches around it wrap rather than rewrite.
		#
		# It had nothing at all, in every backend. A delimited member's
		# checks are written by `_delimiter_check`, and that function drops
		# a dotted path -- correctly, for an element inside a run, and
		# wrongly for an arm, which is not reached by any other route. So a
		# schema could declare `[encoding = utf8]` on an arm and no
		# description of six enforced it, while `edges` carried a delimited
		# arm and an encoded member for months and never the two together.
		#
		# A delimited run of RECORDS has no `_terminated` to ask: no
		# accessor reaches into one, and the variant's check walks it
		# (26.781).
		if placement.delimiters \
				and not is_struct_run(self.resolved.structs, placement):
			inner = self._delimiter_check(struct, placement, for_arm=True)
			if not inner:
				return []
			return [
				f"\t\t# {placement.path}: checked where the discriminant",
				"\t\t# selects this arm, and nothing to check where it does",
				"\t\t# not.",
				f"\t\tif {present}:",
				*[f"\t{one}" if one.strip() else one for one in inner],
			]

		# A PAD arm, which is a reserved RUN: every byte of the aligned
		# span has to be zero (26.848's other half). Read INLINE, like
		# the text number below and for a sharper version of the same
		# reason -- there is no accessor at all, 26.853 having declined
		# the one that read a single byte of the span.
		if placement.pad_to is not None:
			return self._arm_pad_check(struct, placement, present)

		# A fixed-width TEXT NUMBER arm (26.850). Its digits, its
		# spelling and its declared range were asked by NONE of the six
		# readers: this function returns before the scalar path for it,
		# the run branch below asks a run's questions and a text number
		# has none of them, and the packer's arm pass drops everything
		# that is not `CONSTRAINED`. Meanwhile the member path asks all
		# three a few hundred lines above.
		#
		# What makes it worse than a gap is that the construct is
		# REACHED: the infallible `_value` helper the offset arithmetic
		# after the arm needs IS emitted, and its own docstring argues
		# from this check -- "`validate` refuses a frame whose digits are
		# not digits" -- while C publishes the bounds as `#define`s.
		# Section 14.5: a schema that states what the generated code does
		# not enforce is worse than one that states nothing.
		if placement.radix is not None and not placement.delimiters:
			return self._arm_text_number(struct, placement, present)

		# A RUN arm's span constraints -- a terminator, a declared encoding
		# (26.422). The MEMBER's own check, wrapped, for the same reason the
		# pinned branch above wraps rather than rewrites: `_array_check` is
		# where `nul_terminated` and `encoding` are decided for a run, and a
		# second copy here would be a second thing to be wrong.
		#
		# Emitted at all is the change. This backend asked NOTHING of a run
		# arm, so a `[nul_terminated]` arm with no terminator validated
		# clean -- while C asked both arms' questions of every message and
		# refused the ones that were fine. Three of the four were silent and
		# the fourth was wrong; the schema states the constraint either way.
		if placement.array_count is not None and placement.scalar is not None:
			if traverse.arm_elements(self.enums, placement) is not None:
				return []		# `_arm_each` has it
			inner = self._array_check(struct, placement,
			                          placement.scalar,
			                          py_name(local_name(struct, placement)))
			if not inner:
				return []
			return [
				f"\t\t# {placement.path}: checked where the discriminant",
				"\t\t# selects this arm, and nothing to check where it does",
				"\t\t# not.",
				f"\t\tif {present}:",
				*[f"\t{one}" for one in inner],
			]

		if placement.scalar is not None \
				and placement.scalar.bits > BITS_PER_BYTE \
				and data_sized(placement):
			inner = self._utf16_check(struct, placement, placement.scalar)
			return ([f"\t\t# {placement.path}: its encoding, where selected.",
			         f"\t\tif {present}:", *[f"\t{one}" for one in inner]]
			        if inner else [])

		# A byte run the MESSAGE sizes, whose `[encoding]` every branch above
		# passed by (26.1540).
		if placement.scalar is not None \
				and placement.scalar.bits == BITS_PER_BYTE \
				and (placement.sized_by is not None or data_sized(placement)) \
				and self._offset_expression(struct, placement) is not None:
			named = next((attr for attr in placement.attrs
			              if attr.name == "encoding"), None)
			spelling = getattr(named.value, "name", None) if named else None
			said  = f"self.{py_name(local_name(struct, placement))}"
			inner = ([f"\t\tif not {spelling}_valid({said}):",
			          "\t\t\traise ConstraintError(",
			          f'\t\t\t\t"{placement.path} is not {spelling}")']
			         if spelling in ("ascii", "utf8", "utf16le", "utf16be") else
			         self._declared_encoding_check(struct, placement, named,
			                                       said))
			return ([f"\t\t# {placement.path}: its encoding, where selected.",
			         f"\t\tif {present}:", *[f"\t{one}" for one in inner]]
			        if inner else [])

		# A scalar arm. The gate is the arm's own property, which already
		# raises `VersionError` for the arm that is not present -- the same
		# thing `_arm_validation` leans on, one construct down. Anything else
		# it raises is a fault in the message and propagates, which is what
		# C's `got != SITU_ERR_VERSION` says.
		if not self._scalar_arm(struct, placement):
			return []

		name  = py_name(local_name(struct, placement))
		local = f"{name}_value"
		# A RESERVED arm's policy, which neither route asked (26.848).
		# `_reserved_check` answers for a reserved member of the struct and
		# is reached from the validate loop; an arm's member is not in that
		# loop, and this branch asked the enum and the bounds only. Against
		# the value already read rather than the message: the accessor has
		# established that this arm is the one present, and a second read
		# would be a second thing to agree with it about where the field is.
		want  = reserved_want(placement)
		inner = [*([f"\t\tif {local} != {want}:",
		            f'\t\t\traise ConstraintError("{placement.path} is'
		            f' reserved [{reserved_stated(placement)}]")']
		           if want is not None else []),
		         *self._enum_check(placement, local),
		         *self._attr_checks(struct, placement, local)]
		if not inner:
			return []

		# A name per arm rather than one reused, for `_arm_validation`'s
		# reason: mypy --strict reads a second assignment to one local as a
		# type error rather than as a new variable, and the suite runs it
		# over every generated module.
		#
		# Asked first, as `_arm_validation` asks (26.1214): a scalar arm that
		# is not present raised and was caught.
		if present not in ("True", "False"):
			return [
				f"\t\t# {placement.path}: the arm the discriminant selects",
				"\t\t# carries its own constraints. A different arm is nothing to",
				"\t\t# check.",
				f"\t\tif {present}:",
				f"\t\t\t{local} = self.{name}",
				*[f"\t{one}" for one in inner],
			]
		return [
			f"\t\t# {placement.path}: the arm the discriminant selects",
			"\t\t# carries its own constraints. A different arm is nothing to",
			"\t\t# check, which is what the accessor's VersionError says.",
			"\t\ttry:",
			f"\t\t\t{local} = self.{name}",
			"\t\texcept VersionError:",
			f"\t\t\t{local} = None",
			f"\t\tif {local} is not None:",
			*[f"\t{one}" for one in inner],
		]

	def _arm_pad_check(self, struct: ResolvedStruct,
			placement: Placement, present: str) -> list[str]:
		"""A pad arm: every byte of the aligned span is zero.

		The span and not a value, which is the whole of what the scalar
		form got wrong: `pad_to(4)` after one byte spans three, and a
		scalar read takes one -- so a comparison through it caught a
		nonzero first byte and missed the other two (26.853).

		Nothing where the width is the message's to decide: `size_bits` is
		0 for such a pad, there is no span to name, and the other three
		backends and the packer say nothing about it either.
		"""
		width = (placement.size_bits or 0) // BITS_PER_BYTE
		start = self._offset_expression(struct, placement)
		if not width or start is None:
			return []

		name = py_name(local_name(struct, placement))
		return [
			f"\t\t# {placement.path} is reserved, and a pad is a run: every",
			"\t\t# byte of it is zero where the discriminant selects this",
			"\t\t# arm, and nothing to check where it does not.",
			f"\t\tif {present}:",
			f"\t\t\tif self._len < ({start}) + {width}:",
			f'\t\t\t\traise BoundsError("{placement.path}: outside'
			' the frame")',
			f"\t\t\t{name}_at = self._at + ({start})",
			f"\t\t\tif any(self._msg.buffer"
			f"[{name}_at:{name}_at + {width}]):",
			"\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\t"{placement.path} is reserved [must_be_zero]")',
		]

	def _arm_text_number(self, struct: ResolvedStruct,
			placement: Placement, present: str) -> list[str]:
		"""A fixed-width text number arm: digits, spelling, declared range.

		Read INLINE rather than through an accessor, which is the pinned
		branch's choice for the pinned branch's reason: no backend reaches
		into the member, so there is no property to read and the span is
		what the check has. `_minimal_check` and `_attr_checks` are the
		member path's own, against the digits and the value -- a second
		spelling of either would be a second place that has to go on
		agreeing about what `[minimal]` reads.

		The frame question comes first and separately. A struct's minimum
		is its shortest arm's, so a frame exactly `SIZE_MIN` long with a
		longer arm selected does not hold the span, and Python's slice
		CLAMPS rather than refusing -- which would hand `parse_uint` two
		bytes of a three-digit field and refuse a message for digits that
		are simply not there. The other three report bounds; this is where
		Python says the same thing.
		"""
		scalar = placement.scalar
		limit  = placement.radix_max or 0
		start  = self._offset_expression(struct, placement)
		name   = py_name(local_name(struct, placement))
		width  = str(placement.array_count or 0)
		wide: list[str] = []
		said   = f"{width} digits"
		if data_sized(placement):
			counted = self._raw_length_expression(struct, placement)
			if counted is None:
				return []
			width = f"{name}_size"
			wide  = [f"\t\t\t{width} = {counted}"]
			said  = "a number"
		if scalar is None or width == "0" or start is None:
			return []

		digits = f"{name}_digits"
		local  = f"{name}_value"
		inner  = [*self._minimal_check(placement, name, digits),
		          *self._attr_checks(struct, placement, local)]

		return [
			f"\t\t# {placement.path}: checked where the discriminant",
			"\t\t# selects this arm, and nothing to check where it does",
			"\t\t# not.",
			f"\t\tif {present}:",
			*wide,
			f"\t\t\tif self._len < ({start}) + {width}:",
			f'\t\t\t\traise BoundsError("{placement.path}: outside'
			' the frame")',
			f"\t\t\t{name}_at = self._at + ({start})",
			f"\t\t\t{digits} = self._msg.buffer"
			f"[{name}_at:{name}_at + {width}]",
			f"\t\t\t{local} = {_uint_parser(placement)}({digits},"
			f" {placement.radix}, {limit})",
			f"\t\t\tif {local} is None:",
			"\t\t\t\traise ConstraintError(",
			f'\t\t\t\t\t"{placement.path} is past what {scalar.name} holds")'
			if placement.is_bytes else
			f'\t\t\t\t\t"{placement.path} is not {said} in base'
			f' {placement.radix}")',
			*[f"\t{one}" for one in inner],
		]

	def _pad_arm_note(self, placement: Placement) -> list[str]:
		"""What the generated file says instead of an accessor.

		Named rather than silent, which is what every other decline in
		these emitters does: a missing accessor nobody mentions reads as an
		emitter that forgot.
		"""
		return [
			f"\t# {placement.path} is reserved: no accessor, and a pad is",
			"\t# a run the message sizes, so there is no value to hand"
			" back.",
		]

	def _arm_fits_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The arm the discriminant selects has to fit the frame it is in.

		`_fits_check` skips a dotted path and every arm member has one, so a
		variant was outside the length checks entirely -- and a DNS label
		declaring 55 bytes in a five-byte frame is the same lie
		`u8 opts[hdr.length]` tells. The accessors clamp it (26.35); this is
		the other half, without which clamping turns a lie into a truncation.

		Through the accessor rather than by re-deriving the discriminant test:
		it raises for the arm that is not present and clamps the one that is,
		so a short answer is the mismatch.
		"""
		scalar = placement.scalar
		if placement.sized_by is None or scalar is None:
			return []
		if scalar.bits != BITS_PER_BYTE:
			return []
		declared = self._length_expression(struct, placement)
		if declared is None:
			return []

		name = py_name(local_name(struct, placement))
		return [
			f"\t\t# {placement.path}: the arm the discriminant selects has to",
			"\t\t# fit the frame. The accessor clamps; this is where a message",
			"\t\t# that does not fit is called malformed.",
			"\t\ttry:",
			f"\t\t\tif len(self.{name}) < ({declared}):",
			f'\t\t\t\traise BoundsError("{placement.path}: the arm declares'
			' more than the frame holds")',
			"\t\texcept VersionError:",
			"\t\t\tpass\t\t# another arm is the one present",
		]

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
		name = py_name(local_name(struct, placement))
		return [f"\t\tif not self._{name}_ended():",
		        "\t\t\traise ConstraintError(",
		        f'\t\t\t\t"{placement.path} does not end:'
		        ' the frame stops first")']

	def _member_check(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		from situc.expr import evaluate

		placement = entry.placement
		scalar    = placement.scalar
		name      = py_name(local_name(struct, placement))

		check = classify_check(struct, placement, self.structs)
		# A marker states one of its two orders; anything else is a header
		# that names none, which every read would take as big (26.964).
		if check is Check.MARKER:
			if self._dotted(struct, placement):
				return []
			return [
				f"\t\tif self.{name} not in ("
				+ ", ".join(f"0x{one:X}" for one in [
					*traverse.marker_literals(self.markers[placement.type_name or placement.name],
					                          "little", self.resolved.layout.env),
					*traverse.marker_literals(self.markers[placement.type_name or placement.name],
					                          "big", self.resolved.layout.env)])
				+ ",):",
				f"\t\t\traise ConstraintError(f\"{placement.path} is"
				f" {{self.{name}:#x}}, neither byte order\")",
			]

		# 0052: a byte run pinned to a literal is one comparison. Above the
		# dispatch because `classify_check` calls such a member an array, and
		# an array's check is an encoding and a terminator it has neither of.
		pinned = pinned_runs(placement)
		if pinned is not None:
			return self._pinned_run_check(struct, placement, pinned)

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

		if check is Check.DISCRIMINANT:
			return self._discriminant_check(struct, placement)
		if check is Check.DELIMITED:
			return self._delimiter_check(struct, placement)
		if check is Check.NOTHING:
			return []
		if check is Check.REPEATED:
			return self._array_check(struct, placement, scalar, name)
		if check is Check.NESTED:
			# Only where the accessor exists. Validation reaching for a
			# member the emitter declined to expose is the same crash as any
			# other, arriving on the path people are least likely to test.
			inner = self.resolved.structs.get(placement.type_name or "")
			if inner is not None and not inner.layout.is_fixed_size \
					and not has_computable_extent(self.resolved.structs, inner):
				return [f"\t\t# {placement.path}: no accessor to validate through."]
			# Placed by `at`: its accessor hands back the MESSAGE's bytes,
			# bounds-checked, and `.validate()` on a memoryview was an
			# AttributeError (26.967). The struct is taken over those bytes,
			# where the message places them.
			if placement.located is not None and inner is not None:
				offset = self._over_fields(
					struct, asked_as_truths(placement.located), "self")
				if placement.located_from_self:
					offset = f"self._at + ({offset})"
				held   = py_name(inner.name)
				fixed  = inner.layout.is_fixed_size
				return [
					f"\t\t{'_' if fixed else '_bytes'} = self.{name}",
					f"\t\t{held}.at(self._msg, {offset}"
					f"{'' if fixed else ', len(_bytes)'}"
					f"{self._child(struct, placement)[1]}).validate()",
				]
			return [*self._entering_depth(struct, placement),
			        f"\t\tself.{name}."
			        f"{self._child_validate(struct, placement.type_name)}"]

		# A VARINT'S VALUE BOUNDS (26.426). It has no `scalar` -- its width
		# is in the bytes -- so every read below refuses it, and the check
		# reads the value through the property this backend already emits.
		# That property raises where the varint is truncated or overlong,
		# and a bound on a value nobody could read is nothing to check
		# rather than something that failed.
		if placement.varint is not None:
			reads  = py_name(local_name(struct, placement))
			bounds = self._attr_checks(struct, placement, "_value")
			if not bounds:
				return []
			return [
				f"\t\t# {placement.path}: the bounds on a varint's value,"
				" read through",
				"\t\t# its own property -- there is no fixed width to load"
				" from.",
				# A varint the frame does not hold is a MALFORMED message
				# rather than a bound nobody can test, so the read's own
				# error stands rather than being swallowed: both walkers
				# answer Bounds for such bytes and all four backends
				# answered OK, which `edges.bounded_varint` surfaced on its
				# first differential draw.
				f"\t\t_value = self.{reads}",
				*[one for one in bounds],
			]

		assert scalar is not None

		if check is Check.RESERVED:
			# At a dynamic offset there is no constant to load from, and
			# reaching for one crashed the compiler. For a whole-byte scalar
			# the byte comparison says the same thing in either byte order.
			# And a pad, whose element is a byte and whose bytes may be
			# three or none: loaded as its element it checked one (26.1139).
			if placement.offset_bits is None \
					or pad_alignment(placement) is not None:
				return [*self._pad_bounds_check(struct, placement),
				        *self._reserved_check(struct, placement)]
			policy = _reserved_policy(placement.attrs)
			if policy not in RESERVED_STATED:
				return []
			want = 0 if policy == "must_be_zero" else (1 << scalar.bits) - 1
			return [
				f"\t\tif {self._raw_load(placement, scalar)} != {want}:",
				f"\t\t\traise ConstraintError("
				f"\"{placement.path} is reserved [{policy}]\")",
			]

		lines: list[str] = []

		# A versioned member's property raises `VersionError` where the
		# message is older than the field. Reading it here without saying so
		# made `validate` raise that out of a message which is not malformed
		# at all -- it is simply older than the constraint.
		versioned = placement.since is not None \
		            and placement.version_field is not None

		# ...and only where the property it reads exists, which this emitter
		# recorded when it wrote it rather than working out again (26.74).
		if versioned and placement.path not in self._emitted:
			return self._fits_check(struct, placement)

		read = f"{name}_value" if versioned else f"self.{name}"
		# A PARAMETER's own bound is the solver's, and no backend checks it
		# in `validate`, which reads the message and not the argument
		# (26.805). This emitted one anyway, reading `self.n` -- a
		# property that does not exist -- so `validate` over `rv_value(n =
		# length)` raised AttributeError, and its check took id 0 where C's
		# `x` holds it (26.1051).
		if placement.parameter:
			return []
		# Placed by `at`: its value is `_value`, read where the message
		# places it, and raising BoundsError where the message does not
		# reach it -- as both walkers refuse it. `self.w > 9` compared a
		# memoryview with an int (26.967).
		if placement.located is not None:
			if not traverse.located_raw(placement):
				return []
			# An enum has no `_value`: its integer is the bytes the
			# accessor places, in the member's order (26.971).
			order = ('"little"' if placement.endian is ast.Endian.LITTLE
			         else '"big"')
			if placement.marker is not None and scalar.bits > BITS_PER_BYTE:
				order = (f'"little" if {self._marker_predicate(placement)}'
				         ' else "big"')
			elif placement.endian is ast.Endian.NATIVE:
				order = '"big" if NATIVE_BIG else "little"'
			read = (f"self.{name}_value" if traverse.located_value(placement)
			        else f"int.from_bytes(self.{name}, {order},"
			        f" signed={scalar.signed})")
			if scalar.is_bcd:
				lines.extend([
					f"\t\tif not bcd_valid({read}, {scalar.digits}):",
					f"\t\t\traise ConstraintError(\"{placement.path} holds a"
					" nibble above nine\")",
				])
				read = f"bcd_decode({read}, {scalar.digits})"

		# A fixed-width text number: the property parses the digits and
		# raises for bytes that are not digits of its radix, which is the
		# whole of the check -- and nothing was reading it, so `zzzzzzzz` in
		# a `hex u32 x[8]` validated clean here while three backends refused
		# it. `[minimal]` goes with it, since the two questions are one
		# construct's.
		if check is Check.TEXT_NUMBER:
			lines.extend(self._minimal_check(placement, name,
			                                 f"self.{name}_digits"))
			lines.append(f"\t\t_ = self.{name}")

		# An enum behind a member of the message's choosing is read at the
		# offset the bounds check above wrote out, rather than through its
		# property: the property measures every member before it again, so
		# behind a recursion it walks the subtree a second time, and the
		# one-pass check (26.1200) refuses to derive over a call it cannot
		# replace. `example/json` closing its separators (26.1202) lost the
		# fast check that way. Rust reads the bytes so already.
		enum_read = read
		start = (self._offset_expression(struct, placement)
		         if not versioned and placement.located is None
		         and placement.offset_bits is None and scalar is not None
		         and not scalar.is_bit_packed
		         and placement.type_name in self.enums else None)
		if start is not None:
			enum_read = self._raw_load(placement, scalar, start)
		lines.extend(self._enum_check(placement, enum_read))

		# A BCD field can hold a bit pattern that is not a number: a nibble
		# above nine. The getter cannot report that -- it decodes either way
		# -- so parsing is where it has to be caught. C has asked this since
		# BCD arrived and the other three never did, so `07 E1 09 1C` -- a
		# date written in binary rather than BCD, which is a defect a real
		# card caught for openmlx4 -- was refused by one description and
		# accepted by three.
		if scalar.is_bcd and placement.located is None:
			# Behind a member the data sizes, at the offset the bounds check
			# above held to the frame (26.1378).
			at = (None if placement.offset_bits is not None
			      else self._offset_expression(struct, placement))
			lines.extend([
				f"\t\tif not bcd_valid({self._raw_load(placement, scalar, at)},"
				f" {scalar.digits}):",
				f"\t\t\traise ConstraintError(\"{placement.path} holds a"
				" nibble above nine\")",
			])

		lines.extend(self._attr_checks(struct, placement, read))

		# ...and the bounds question with them, which `_check` leaves to
		# this for a `[since]` member: the accessor asks it at a static
		# offset, and nothing did at a dynamic one where the version
		# carries the member (26.768).
		if versioned:
			lines[:0] = self._fits_check(struct, placement)

		# Every versioned member: the property is the frame check, raising
		# BoundsError where the version claims the field and the frame is
		# short (26.746). With nothing else to check it is read and dropped.
		if versioned and not lines:
			return [
				f"\t\t# {placement.path} arrives in version {placement.since};"
				" the frame",
				"\t\t# must hold it wherever the version says it is carried.",
				"\t\ttry:",
				f"\t\t\tself.{name}",
				"\t\texcept VersionError:",
				"\t\t\tpass",
			]
		if versioned:
			return [
				f"\t\t# {placement.path} arrives in version {placement.since}."
				" A message older",
				"\t\t# than that does not carry it, and a field that is not"
				" there is",
				"\t\t# not a field that is wrong.",
				"\t\ttry:",
				f"\t\t\t{name}_value = self.{name}",
				"\t\texcept VersionError:",
				f"\t\t\t{name}_value = None",
				f"\t\tif {name}_value is not None:",
				*[f"\t{line}" for line in lines],
			]

		return lines

	def _pinned_run_check(self, struct: ResolvedStruct, placement: Placement,
			expected: tuple[bytes, ...], run: str | None = None) -> list[str]:
		"""`[must_eq = "WOZ2"]`: the run equals the literal, or it does not.

		One comparison rather than one per byte, and the literal is rendered
		as written so a reader can hold it against a format reference (0052).
		"""
		shown = " | ".join(f'\'{pinned_shown(run)}\'' for run in expected)
		# Read the bytes rather than the accessor, because a `preamble` has
		# none: it is anonymous, which is what makes it inaccessible (0052).
		# Naming `reserved0()` compiled here and in two other backends and
		# referred to nothing -- caught by generating a preamble and looking,
		# not by reading the emitter.
		start = "0" if run is not None else \
			self._offset_expression(struct, placement)
		if start is None:
			return [f"\t\t# {placement.path}: this backend cannot resolve"
			        " where the pinned bytes are."]
		width = len(expected[0])
		held  = (f"bytes(self._msg.buffer[at:at + {width}])" if run is None
		         else f"bytes({run})")
		# `in` over a tuple rather than a chain of comparisons: one arm and
		# six read the same, which is what makes a byte-run enum the same
		# construct as a pinned run rather than a second one.
		# The message is an f-string, so a brace the literal holds is
		# doubled: PHP's serialized mapping opens with `{`, and the raise
		# did not parse (26.1328). And a backslash too: `shown` spells a
		# byte as `\x04`, which the string literal read back as the byte
		# itself, so an ICC profile's version check said `must_eq ''`
		# with a control character between the quotes (26.1363).
		said = shown.replace("\\", "\\\\").replace("{", "{{") \
			.replace("}", "}}")
		return [
			f"\t\t# {placement.path} [must_eq = {shown}]",
			*(["\t\tself._check()",
			   f"\t\tat = self._at + ({start})"] if run is None else []),
			f"\t\tif {held} not in {tuple(expected)!r}:",
			f"\t\t\traise ConstraintError(f\"{placement.path} is "
			f'{{{held}!r}}, must_eq {said}")',
		]

	def _pad_bounds_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`pad_random(min, max)`: the pad's length falls within its bounds.

		See the C backend for why it is a check rather than only an extent.
		"""
		bounds = placement.pad_bounds
		if bounds is None or placement.array_count is not None:
			return []
		count = self._length_expression(struct, placement)
		if count is None:
			return []

		low, high = bounds
		test = (f"_pad > {high}" if low == 0
		        else f"not {low} <= _pad <= {high}")
		return [
			f"\t\t# {placement.path} pad_random({low}, {high})",
			f"\t\t_pad = {count}",
			f"\t\tif {test}:",
			f"\t\t\traise ConstraintError("
			f"\"{placement.path} is outside pad_random({low}, {high})\")",
		]

	def _reserved_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Reserved bytes hold their pattern, however many of them there are.

		A run the *message* sizes -- the padding after a variable-length
		member -- reached the scalar branch and read a static offset it has
		not got, which crashed the compiler rather than diagnosing anything.
		"""
		policy = _reserved_policy(placement.attrs)
		scalar = placement.scalar
		if policy not in RESERVED_STATED or scalar is None:
			return []
		if scalar.is_bit_packed or scalar.bits % BITS_PER_BYTE != 0:
			return []

		start = self._offset_expression(struct, placement)
		if start is None:
			return [f"\t\t# {placement.path}: this backend cannot resolve"
			        " where the reserved bytes are."]

		width = scalar.bits // BITS_PER_BYTE
		pad   = pad_alignment(placement)
		if pad is not None and placement.offset_bits is None:
			count = f"align_up(({start}), {pad}, self._len) - ({start})"
		elif placement.array_count is not None:
			count = str(placement.array_count * width)
		elif data_sized(placement):
			length = self._length_expression(struct, placement)
			if length is None:
				return [f"\t\t# {placement.path}: this backend cannot resolve"
				        " how many reserved bytes there are."]
			count = length
		elif pad is not None:
			# A pad at a known offset: all of it, which may be none. Its
			# element is a byte, and `width` asked one (26.1139).
			count = str(placement.size_bits // BITS_PER_BYTE)
		else:
			count = str(width)

		want = 0 if policy == "must_be_zero" else 0xFF
		return [
			"\t\tself._check()",
			f"\t\tat, n = self._at + ({start}), ({count})",
			f"\t\tif any(b != {want} for b in self._msg.buffer[at:at + n]):",
			f"\t\t\traise ConstraintError("
			f"\"{placement.path} is reserved [{policy}]\")",
		]

	def _array_check(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType | None, name: str,
			run: str | None = None) -> list[str]:
		if scalar is None:
			return []

		# A run of an `error`-defaulting enum, every element against its
		# members: no backend read them (26.1013).
		enum = self.enums.get(placement.type_name or "")
		# A fixed run has no count to ask.
		held_by = (str(placement.array_count)
		           if placement.array_count is not None
		           else f"self.{name}_count")
		if enum is not None and enum.width is None \
				and enum.effective_default is ast.EnumDefault.ERROR:
			# The run is its bytes, and a signed enum's are signed (26.1845).
			each = (f"memoryview(self.{name}).cast('b')"
			        if scalar.bits == BITS_PER_BYTE and scalar.signed else
			        f"self.{name}" if scalar.bits == BITS_PER_BYTE else
			        f"(self.{name}(_i) for _i in range({held_by}))")
			return [
				f"\t\tfor _v in {each}:",
				f"\t\t\tif not known_enum({py_name(enum.name)}, int(_v)):",
				f"\t\t\t\traise ConstraintError(",
				f"\t\t\t\t\tf\"{placement.path} holds {{int(_v)}}, not a"
				f" {enum.name}\")",
			]

		# Every nibble of a packed-decimal run, C's `_bcd_run_check` (26.1379).
		if traverse.is_bcd_run(placement):
			if traverse.bit_run(placement):
				# One digit an element: its value is the nibble (26.1837).
				return [
					f"\t\tif any(self.{name}(_i) > 9 for _i in range({held_by})):",
					f"\t\t\traise ConstraintError(\"{placement.path} holds a"
					" nibble above nine\")",
				]
			width = scalar.bits // BITS_PER_BYTE
			size  = (str(placement.array_count * width)
			         if placement.array_count is not None else
			         f"len(self.{name})" if width == 1 else
			         f"self.{name}_count * {width}")
			return [
				f"\t\t_run = self._at + {self._offset_expression(struct, placement)}",
				f"\t\tif not all(bcd_valid(_v, 2) for _v in"
				f" self._msg.buffer[_run:_run + {size}]):",
				f"\t\t\traise ConstraintError(\"{placement.path} holds a"
				" nibble above nine\")",
			]

		if placement.kind == "reserved":
			# Whatever its element: `reserved u16 [code_count & 1]`, PE's
			# unwind padding, went unchecked here and C, Rust and the
			# walker refuse it nonzero (26.1653). The check counts bytes.
			return [*self._pad_bounds_check(struct, placement),
			        *self._reserved_check(struct, placement)]

		# utf16's code unit is two bytes, so a `u16` run is validated over a
		# byte slice of the message rather than the parsed values (0044). A
		# plain `u16` run carries no encoding and emits nothing.
		if scalar.bits != BITS_PER_BYTE:
			return self._utf16_check(struct, placement, scalar, run)

		# A message-sized run returned nothing here, which dropped the
		# ENCODING check with the terminator one -- `ascii_valid(self.text)`
		# reads the bytes the accessor hands back and wants no count at
		# all. So `u8 text[n] [encoding = ascii]` accepted any bytes while
		# `u8 text[3] [encoding = ascii]` refused the same ones correctly,
		# in this backend and in Rust, C++ getting it wrong a third way.
		# The literal-length sibling is what made it visible: same
		# attribute, same bytes, opposite answers.

		from situc.wellformed import _encoding_source

		count = placement.array_count
		where = run or f"self.{name}"
		# A placed run has no `_len` of its own (26.1842).
		holds = f"self.{name}_len" if run is None else f"nul_len({run}, {count})"
		lines: list[str] = []

		for attr in placement.attrs:
			if attr.name == "encoding":
				named = getattr(attr.value, "name", None)
				if named in ("ascii", "utf8"):
					lines.extend([
						f"\t\tif not {named}_valid({where}):",
						f"\t\t\traise ConstraintError("
						f"\"{placement.path} is not {named}\")",
					])
				# `[encoding = from(f)]` over the same run. Asked of
				# `_encoding_source` rather than of `named`, which is
				# "from" here -- `ast.Call` carries a name of its own, so a
				# `named is None` test reads a declared encoding as none.
				elif _encoding_source(attr) is not None:
					lines.extend(self._declared_encoding_check(
						struct, placement, attr, where))
			# Only where the count is declared. C and Rust skip a
			# message-sized run too, and which answer is right is an open
			# question rather than this backend's to settle -- project.md.
			if attr.name == "nul_terminated" and count is not None:
				lines.extend([
					f"\t\tif {holds} >= {count}:",
					f"\t\t\traise ConstraintError("
					f"\"{placement.path} has no terminator\")",
				])
		return lines

	def _utf16_check(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType, run: str | None = None) -> list[str]:
		"""`[encoding = utf16le|be]` over a `u16` run's bytes.

		The same message slice and length arithmetic `_reserved_check` uses:
		the byte length is the code unit count times two -- a literal for a
		fixed run, the shared length expression for a message-sized one
		(0044) -- read wherever the run starts.
		"""
		encoding = next((attr for attr in placement.attrs
		                 if attr.name == "encoding"), None)
		if encoding is None:
			return []
		named = getattr(encoding.value, "name", None)
		if named not in ("utf16le", "utf16be"):
			return []
		if run is not None:
			return [f"\t\tif not {named}_valid({run}):",
			        "\t\t\traise ConstraintError(",
			        f"\t\t\t\t\"{placement.path} is not {named}\")"]
		start = self._offset_expression(struct, placement)
		if start is None:
			return []

		width = scalar.bits // BITS_PER_BYTE
		if placement.array_count is not None:
			count = str(placement.array_count * width)
		elif data_sized(placement):
			length = self._length_expression(struct, placement)
			if length is None:
				return []
			count = length
		else:
			return []
		return [
			"\t\tself._check()",
			f"\t\tat, n = self._at + ({start}), ({count})",
			f"\t\tif not {named}_valid(self._msg.buffer[at:at + n]):",
			"\t\t\traise ConstraintError(",
			f"\t\t\t\t\"{placement.path} is not {named}\")",
		]

	# -- gates ---------------------------------------------------------

	def _gates(self, struct: ResolvedStruct) -> list[str]:
		# `[allow_unverified_read]` waives the gate, so there is none to
		# emit: the interior went out on the ordinary view where the region
		# is declared. This backend emitted one anyway for a long while, so
		# a schema that gave the guarantee up in C still had it here -- and
		# the gate's docstring told the reader the interior was reachable
		# only through a verified open, which the schema says it is not. The
		# capability map is the arbiter and it says `TransformTime` (14.3).
		regions = [entry.placement for entry in struct.entries
		           if entry.placement.kind == "sealed"
		           and not entry.placement.unverified_ok
		           # The element type's of a run, or the nested struct's.
		           and not traverse.gated_by_its_own_type(entry.placement)]
		lines: list[str] = []
		for region in regions:
			lines.extend(self._gate(struct, region))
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
		name = py_name(local_name(struct, region))
		return ["",
		        f"\tdef {name}_range(self) -> tuple[int, int]:",
		        f'\t\t"""Where {region.path} lies: its offset and length."""',
		        "\t\tself._check()",
		        f"\t\tat = {base}",
		        f"\t\tn = {length}",
		        "\t\tif self._len - at < n:",
		        f'\t\t\traise BoundsError("{region.path}: its region does '
		        'not fit")',
		        "\t\treturn at, n"]

	def _interior(self, struct: ResolvedStruct, region: Placement
			) -> tuple[list[Resolved], list[str], list[str]]:
		"""A sealed region's members: those with an accessor, the paths of
		those that deliberately have none, and the paths of those this
		backend cannot place.

		Asked once, because the gate below and the waived spelling above it
		differ only in *where* the interior hangs. Which members are
		reachable is the same question whichever way it is reached, and two
		copies of this filter would eventually be two answers to it.
		"""
		sealed = [entry.placement for entry in struct.entries
		          if entry.placement.sealed_by == region.name
		          and entry.placement.kind == "field"
		          and "[]" not in entry.placement.path]
		# Not `offset_bits is not None`: a scalar behind a variable-length
		# member *inside* the region has an offset the message decides, and
		# dropping it left the member unreachable in three backends while C
		# read it through the gate. The offset expression is the same one the
		# outer accessors use, read through the gate's view.
		inside = [entry for entry in struct.entries
		          if entry.placement.sealed_by == region.name
		          and entry.placement.kind == "field"
		          # Not a field of an element of a run: the element type has
		          # its own accessors, as Rust and C++ leave it. Taken here it
		          # read element zero's field at the frame's offset 0, the
		          # struct's own first byte (26.1467).
		          and "[]" not in entry.placement.path
		          and entry.placement.scalar is not None
		          # No filter on what *kind* of run it is. Admitting only
		          # `indexed_elements` let a run of values through and kept a
		          # run of bytes out, so `dtls.record.sealed.fragment` -- the
		          # entire encrypted payload -- got no accessor and no note in
		          # this backend while the other three answered it (26.188).
		          and (entry.placement.offset_bits is not None
		               or self._offset_expression(struct, entry.placement)
		               is not None)]
		secret = [placement.path for placement in sealed
		          if any(attr.name == "secret" for attr in placement.attrs)
		          and _is_run(placement)]
		# And the ones with no offset to read from, which this used to drop
		# in silence (26.570). `test_the_backends_refuse_the_same_members`
		# compares which members each backend declines and reads a NOTE to
		# know one was declined, so a member dropped without a word counts as
		# emitted -- C++ and Rust wrote the note, this backend and C did not,
		# and the test called the schema four different things.
		held      = {entry.placement.path for entry in inside}
		unplaced  = [placement.path for placement in sealed
		             if placement.path not in held
		             and placement.path not in secret]
		# A `[secret]` run is answered once, by `secret` below. It reaches
		# `inside` now that a byte run does, and the loop over `inside` writes
		# the same note -- so without this the member would decline twice.
		return ([entry for entry in inside
		         if entry.placement.path not in secret], secret, unplaced)

	def _waived_interior(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""`[allow_unverified_read]`: the interior on the ordinary view.

		The members keep the spelling they would have anywhere else -- a
		property, and `set_x(msg, value)` where a tag covers them -- because
		nothing but the gate was ever special about them. What the waiver
		removes is the type a caller had to hold first.

		Written where the region is declared rather than left to the
		capability map: 14.3 asks that the escape hatch be loud, and a reader
		meets the region before they meet anything that reports on it.
		"""
		name = py_name(local_name(struct, region))
		inside, secret, unplaced = self._interior(struct, region)

		lines = [
			"",
			f"\t# {region.path} is [allow_unverified_read]. The stage gate of",
			"\t# section 14.3 is waived here, so the interior hangs off the",
			f"\t# ordinary view below and there is no open_{name}() standing in",
			"\t# front of it.",
			"\t#",
			"\t# Every accessor under this line reads bytes nobody has",
			"\t# authenticated. That is what the attribute asks for, and it is",
			"\t# spelled this loudly on purpose: take the attribute off and the",
			"\t# interior goes back behind the gate, out of reach until the tag",
			"\t# verifies.",
			*self._inside(struct, region),
		]
		for entry in inside:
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
			lines.extend(self._explained(struct, entry))
		for path in secret:
			lines.extend(["",
			              f"\t# {path} is [secret]: no accessor is generated",
			              "\t# for it at all (section 14.6)."])
		# And the same note the gate writes, for the same reason: a waived
		# interior hangs off the ordinary view and is otherwise the same
		# members, so a member dropped in silence here is the same fault
		# in the same backend (26.570).
		for path in unplaced:
			lines.extend(["",
			              f"\t# {path}: this backend cannot resolve where it",
			              "\t# sits, so it has no accessor here."])
		return lines

	def _gated_arm(self, struct: ResolvedStruct, region: Placement,
			placement: Placement, variant: Placement | None,
			arm: Arm | None) -> list[str]:
		"""One arm member inside a sealed region, through the gate.

		Named as C, C++ and Rust name it -- the path below the region,
		`v_a` -- where the gate's last-component name `a` dropped the
		variant. And asked the plain arm's two questions: is this the arm
		present, and is it in the frame. It asked neither, so it read
		where the arm sits whatever the discriminant said (26.760). A
		scalar at a constant offset only; C's copy carries why.
		"""
		name   = py_name(placement.path[len(region.path) + 1:]
		                 .replace(".", "_"))
		scalar = placement.scalar
		inside = [held.name for held in struct.layout.placements
		          if held.path.startswith(region.path + ".")
		          and "." not in held.path[len(region.path) + 1:]
		          and held.scalar is not None and held.array_count is None
		          and held.sized_by is None and held.radix is None
		          and held.varint is None]
		declined = ["", f"\t\t# {placement.path}: an arm of this shape has no",
		            "\t\t# gated accessor in this backend."]
		if scalar is None or _is_run(placement) \
				or placement.delimiters or placement.offset_bits is None \
				or placement.type_name in self.resolved.structs \
				or (variant is not None and placement.since):
			return declined
		if variant is not None and arm is not None:
			try:
				held = over_fields(inside, variant.discriminant or "",
				                   lambda one: f"self.{py_name(one)}")
			except UnknownName:
				# Chosen by a field outside the region, read as the gate
				# reads any: C and Rust did (26.1834).
				held = self._disc(struct, variant, "self").replace(
					"self.", "self._view.")
			if arm.value is None:
				matched = matched_values(variant)
				if not matched:
					return declined
				test = " or ".join(f"({held}) == {one.value}"
				                   for one in matched)
			else:
				test = f"({held}) != {arm.value}"
			what   = (f"present when the discriminant selects\n\t\t\t"
			          f"`{arm_label(arm)}`")
			absent = "that arm is not the one present"
		else:
			# A member present from a VERSION, with no arm (26.764). The
			# version field is the enclosing view's own, outside the
			# region and plaintext.
			if not placement.version_field:
				return declined
			test   = (self._version(struct, placement, "self._view")
			          + f" < {placement.since}")
			what   = f"present from version {placement.since}"
			absent = "not present in this version"
		width = (placement.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE
		start = placement.offset_bytes
		load  = self._load(placement, scalar, None).replace("self.",
		                                                     "self._view.")
		return [
			"", "\t\t@property",
			f"\t\tdef {name}(self) -> {self._hint(placement)}:",
			f'\t\t\t"""{placement.path}, {what}. Raises VersionError'
			' otherwise."""',
			f"\t\t\tif {test}:",
			f'\t\t\t\traise VersionError("{placement.path}: {absent}")',
			f"\t\t\tif self._view._len < {start} + {width}:",
			f'\t\t\t\traise BoundsError("{placement.path}: outside the frame")',
			f"\t\t\treturn {load}",
		]

	def _gate(self, struct: ResolvedStruct, region: Placement) -> list[str]:
		name   = py_name(local_name(struct, region))
		holder = f"_{name}_gate"
		inside, secret, unplaced = self._interior(struct, region)

		lines = [
			"",
			f"\tclass {holder}(Gate):",
			f'\t\t"""{region.path}: reachable only through a verified open.',
			"",
			"\t\tThe refusal is a run-time one. It is not the C++ guarantee,",
			"\t\twhere forging a gate does not compile -- Python has no access",
			"\t\tcontrol, and `object.__new__` will make one of these whatever",
			'\t\tthis class says. Section 14.3, as far as Python reaches."""',
			"",
			# `Gate._view` is typed as the base `View`, so an interior member
			# whose length is a field of the enclosing struct -- read through
			# this view, because it is plaintext at the same offsets (13.3) --
			# is an attribute the checker cannot see. A bare annotation
			# narrows it and adds no attribute at run time, which is what
			# keeps `--strict` clean without a cast or an ignore.
			f'\t\t_view: "{py_name(struct.name)}"',
		]

		for entry in inside:
			placement = entry.placement
			scalar    = placement.scalar
			assert scalar is not None
			# The path below the region, as C, C++ and Rust name it: the last
			# component alone is the same name for a member of the region
			# and a different one for anything deeper -- `p.len` came out
			# as `len` where the other three say `p_len` (26.761).
			field_name = py_name(placement.path[len(region.path) + 1:]
			                     .replace(".", "_"))

			if any(attr.name == "secret" for attr in placement.attrs):
				lines.extend(["",
				              f"\t\t# {field_name} is [secret]: no accessor is",
				              "\t\t# generated for it at all (section 14.6)."])
				continue
			if not_the_gates_to_read(struct, placement):
				lines.extend(["", f"\t\t# {placement.path}: read by the view of"
				              " what holds it: an", "\t\t# arm that may not be"
				              " there, a struct the message", "\t\t# places,"
				              " digits or a scan (26.763, 26.1830, 26.1840)."])
				continue

			through = self._offset_expression(struct, placement)
			at = (None if placement.offset_bits is not None
			      else through)

			# Everything read inside the gate is read through its view,
			# including the field that says how long a run is: it is
			# plaintext at the same offsets, which is what makes reading it
			# here not a reference to transform output (13.3).
			def through_gate(text: str) -> str:
				return text.replace("self.", "self._view.")

			# A run of bytes. The bytes *are* the values, so it is a slice --
			# the same answer `_opaque` gives outside a gate, and the same one
			# C, C++ and Rust give inside one. Before this the member reached
			# neither branch and was emitted as nothing at all, which is the
			# one shape a reader cannot ask about.
			if _is_run(placement) and scalar.bits == BITS_PER_BYTE \
					and not indexed_elements(placement):
				# A fixed run's length is its count. `_length_expression`
				# answers for a run the data sizes and has nothing for this
				# one, so a gated `u8 x[2]` was declined -- "this backend
				# cannot resolve its length" -- where C, C++ and Rust read
				# it (26.752).
				length = (str(placement.array_count)
				          if placement.array_count is not None
				          else self._length_expression(struct, placement))
				start  = through if through is not None else "0"
				if length is None:
					lines.extend(["",
					              f"\t\t# {placement.path}: this backend cannot"
					              " resolve its length."])
					continue
				lines.extend([
					"", "\t\t@property",
					f"\t\tdef {field_name}(self) -> memoryview:",
					f'\t\t\t"""{placement.path}: the region\'s bytes, through'
					' the gate."""',
					f"\t\t\tstart = ({through_gate(start)})",
					f"\t\t\tspan  = min(({through_gate(length)}),",
					"\t\t\t\tmax(0, self._view._len - start))",
					"\t\t\tat = self._view._at + start",
					"\t\t\treturn self._view._msg.buffer[at:at + span]",
				])
				# The content length the plain view gives a terminated run,
				# which the open's check reads (26.1465).
				if any(attr.name == "nul_terminated" for attr in placement.attrs):
					lines.extend([
						"", "\t\t@property",
						f"\t\tdef {field_name}_len(self) -> int:",
						f'\t\t\t"""{placement.path}: to the first zero byte."""',
						f"\t\t\treturn nul_len(self.{field_name},"
						f" {through_gate(length)})",
					])
				continue

			# A run of values wider than a byte, inside the gate. It has no
			# slice for the reason it has none outside one -- the bytes are
			# not the values -- so it is the count and the indexed getter,
			# read through the gate's own view.
			if placement.array_count is not None or placement.sized_by is not None:
				width  = scalar.bits // BITS_PER_BYTE
				length = (str(placement.array_count * width)
				          if placement.array_count is not None
				          else self._length_expression(struct, placement))
				start  = through if through is not None else "0"
				if length is None:
					lines.extend(["",
					              f"\t\t# {placement.path}: this backend cannot"
					              " resolve its length."])
					continue

				load = self._load(placement, scalar,
				                  f"({start}) + index * {width}")
				lines.extend([
					"", "\t\t@property",
					f"\t\tdef {field_name}_count(self) -> int:",
					f"\t\t\treturn min(({through_gate(length)}),",
					f"\t\t\t\tmax(0, self._view._len - ({through_gate(start)})))"
					f" // {width}",
					"", f"\t\tdef {field_name}(self, index: int) -> "
					f"{'float' if _is_float(scalar) else 'int'}:",
					f"\t\t\tif not 0 <= index < self.{field_name}_count:",
					f'\t\t\t\traise IndexError(f"{placement.path}[{{index}}]")',
					f"\t\t\treturn {through_gate(load)}",
				])
				continue

			found = arm_of(struct, placement)
			if found is not None:
				lines.extend(self._gated_arm(struct, region, placement,
				                             *found))
				continue
			if placement.since:
				lines.extend(self._gated_arm(struct, region, placement,
				                             None, None))
				continue

			# Held to the frame as the plain getter is: a member behind a
			# run the message sizes can begin inside the last bytes, and a
			# slice of one byte read as a `u16` was a number no other
			# reader gives -- C, C++ and Rust answer 0 there (26.1689).
			fits = self._fits(struct, placement,
			                  max(1, scalar.bits // BITS_PER_BYTE))
			lines.extend([
				"", "\t\t@property",
				f"\t\tdef {field_name}(self) -> {self._hint(placement)}:",
				*([] if fits is None else [
					f"\t\t\tif not ({through_gate(fits)}):",
					"\t\t\t\treturn 0",
				]),
				f"\t\t\treturn {self._load(placement, scalar, at).replace('self.', 'self._view.')}",
			])

		for path in secret:
			lines.extend(["",
			              f"\t\t# {path} is [secret]: no accessor is generated",
			              "\t\t# for it at all (section 14.6)."])

		# A member this backend cannot place, with the reason, because a
		# member dropped in silence is indistinguishable from one the
		# schema does not have (26.570).
		for path in unplaced:
			lines.extend(["",
			              f"\t\t# {path}: this backend cannot resolve where it",
			              "\t\t# sits, so it has no accessor here."])

		whole = self._inside(struct, region)
		lines.extend(whole)
		checks = self._gate_check(struct, region, inside)
		if checks:
			lines.extend(checks)
		elif not inside and not secret and not unplaced and not whole:
			lines.append("\t\tpass")

		lines.extend([
			"",
			f"\tdef open_{name}(self, verified: bool) -> \"{py_name(struct.name)}"
			f".{holder}\":",
		])
		if not checks:
			lines.extend([
				f'\t\t"""Hand out the sealed interior, and only if `verified`."""',
				f"\t\treturn open_gate(type(self).{holder}, self, verified)"
				f"  # type: ignore[return-value]",
			])
			return lines
		lines.extend([
			f'\t\t"""Hand out the sealed interior, and only if `verified`, and',
			"\t\tonly if it keeps the constraints it declares (26.1465).\"\"\"",
			f"\t\tgate = open_gate(type(self).{holder}, self, verified)",
			"\t\tgate._check()  # type: ignore[attr-defined]",
			"\t\treturn gate  # type: ignore[return-value]",
		])
		return lines

	def _inside(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""The interior as the struct `situc.interior` declared for it, as a
		method of the gate, or of the view where the gate is waived."""
		held = self.resolved.insides.get(region.path)
		base = self._offset_expression(struct, region)
		if held is None or base is None:
			return []
		length = (f"{region.size_bits // 8}"
		          if region.is_fixed_size and region.size_bits
		          else self._region_length(struct, region)) \
			or "max(self._len - at, 0)"
		if region.path in self.resolved.opened:
			base, length = "0", "self._len"
		called = (f"{py_name(local_name(struct, region))}_inside"
		          if region.unverified_ok else "inside")
		lines = [
			f"\tdef {called}(self) -> {py_name(held)}:",
			f'\t\t"""All of {region.path} as one struct, whose own',
			"\t\taccessors read nested structs, runs of them, variants and",
			'\t\tdelimited members (26.1524)."""',
			f"\t\tat = {base}",
			f"\t\tn = {length}",
			"\t\tif self._len - at < n:",
			f'\t\t\traise BoundsError("{region.path}: its region does not'
			' fit")',
			f"\t\treturn {py_name(held)}(self._msg, self._at + at, n)",
		]
		return ["", *(lines if region.unverified_ok else (
			"\t" + line.replace("self._", "self._view._")
			.replace("self.", "self._view.").replace("_view._view.", "_view.")
			for line in lines))]

	def _gate_check(self, struct: ResolvedStruct, region: Placement,
			inside: list[Resolved]) -> list[str]:
		"""The interior's own constraints, asked through the gate (26.1465).

		`validate` holds the plain view and must not read behind the gate
		(26.564), so these were asked by nobody. C's `<region>_check` is
		the model: the same checks a waived region's members get, written
		against this gate's properties, each id numbered after `validate`'s.
		"""
		taken  = len([member for member, _ in self._check_groups(struct)
		              if member])
		# A `reserved` has no accessor to be among those, and is held to its
		# policy all the same: three languages refused what this opened
		# (26.1834).
		reach  = {entry.placement.path for entry in [*inside, *struct.entries]
		          if entry in inside or entry.placement.kind == "reserved"
		          and entry.placement.sealed_by == region.name}
		prefix = "self." + py_name(local_name(struct, region)) + "_"
		self._opening = region.path
		try:
			groups = [
				(member, group) for member, group in self._check_groups(struct)
				if member and any(
					entry.placement.path in reach
					and c_name(local_name(struct, entry.placement)) == member
					and traverse.region_of(struct, entry.placement) is not None
					for entry in struct.entries)]
		finally:
			self._opening = None
		held = self.resolved.insides.get(region.path)
		if not groups and held is None:
			return []
		lines = ["", "\t\t# The ids of the checks below, after `validate`'s (0051)."]
		body: list[str] = []
		silent = {c_name(local_name(struct, entry.placement))
		          for entry in struct.entries
		          if entry.placement.kind == "reserved"}
		for member, group in groups:
			# Written for the plain view, and with no property of the gate's
			# to go through.
			if member in silent:
				group = [line.replace("self.", "self._view.") for line in group]
			lines.append(f"\t\tCHECK_{member.upper()} = {taken}")
			taken += 1
			for line in _name_the_member(group, f"self.CHECK_{member.upper()}"):
				body.append("\t" + line.replace(prefix, "self."))
		lines.extend([
			"",
			"\t\tdef _check(self) -> None:",
			'\t\t\t"""What the interior declares, once the tag has verified."""',
			*body,
			*(["\t\t\tself.inside().validate()"] if held is not None
			  else [] if body else ["\t\t\tpass"]),
		])
		return lines


#: Which reserved policy `validate` must check (26.658). One function in
#: `traverse` because this had four copies, each spelling the policy names
#: as literals where the frozensets hold them -- identical when they were
#: replaced, and waiting on a new stated policy to diverge silently.
_reserved_policy = traverse.reserved_constraint

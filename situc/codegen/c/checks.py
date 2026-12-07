"""Generate tests that hold the emitted code to what the map claims.

`situc map` is the product: it says a field sits at offset 4, occupies two
bytes, can be written without moving anything, and goes stale when a tag
covers it. Nothing checked that the generated C agreed. A capability map that
the accessors quietly contradict is worse than no map, because it is believed.

So this is the same discipline `gen-codec-tests` applies to a codec signature,
turned on the compiler's own output. The compiler cannot verify an
implementation it never sees; it *can* generate the tests that would falsify
one, and its own backend is no more trustworthy than anybody else's algorithm.

Everything here derives from the schema alone. A user runs `situc gen-checks`
and gets a suite, with no vectors to write and nothing to keep in step by hand
-- which is what makes it get run.

The conformance checks work from the outside. Rather than asserting that an
accessor was emitted a particular way, they poke bytes in the buffer and watch
which ones the accessor notices: a field claiming offset 4 and size 2 must see
every one of those bytes change and no other. That catches an offset the
backend got wrong, a mask that is too wide, and a stride that drifted, without
knowing anything about how the accessor is written.
"""

from __future__ import annotations

from situc.codegen import (class_run, INSTANCE_CEILING, PROBE_BYTES, argued_sides,
	arguments, buffer_size, digit_pattern, passes_unknown, placed_bytes,
	no_baseline_stands, refuse_parameters, zero_is_no_message, required_pattern, required_run,
	reserved_policy, selected_arms)
from situc import __version__
from situc.codegen.c import selfcheck

import re

from dataclasses import dataclass, field

from situc import ast
from situc.capability import Axis
from situc.codegen.c import frame
from situc.codegen.c.names import c_name, ident, macro
from situc.layout import BITS_PER_BYTE, Placement
from situc.names import render_delimiter
from situc.propagate import Resolved
from situc.relation import Refused, conversation_key, key_layout
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (Obligation, covered_run, data_sized,
	declared_value_bounds,
	enclosing_arm, selected_arm, has_computable_extent, indexed_elements,
	inside_a_nested_member, inside_an_unresolved_arm, invalidating_members,
	is_varint_run, local_name, measured_from_a_moving_base, obligations,
	recursion_is_not_in_the_minimum, selected_by_a_peek,
	own_members, reserved_constraint)

WORD_WIDTHS = (8, 16, 32, 64)


def _declined(struct: ResolvedStruct) -> str:
	"""Why a struct that takes an argument gets no checks, in the file.

	The whole struct rather than the members in front of the parameter: the
	tail goes on the accessors whose arithmetic reaches the argument and not
	on the rest (26.397), so a partial suite would be checking the half
	whose signature happens not to have moved, which is the passing check
	that inspected the wrong thing.
	"""
	named = ", ".join(f"`{held.name}`" for held in arguments(struct))
	return (f"takes {named}, an argument the caller supplies and these "
	        "checks have none to pass (decision 0050)")


@dataclass
class Suite:
	"""The checks emitted, and the ones deliberately not."""

	lines: list[str]      = field(default_factory=list)
	names: list[str]      = field(default_factory=list)
	skipped: list[str]    = field(default_factory=list)
	#: Headers beyond the schema's own, added by a check family that needs
	#: one. A relation's predicate lives in `<basename>_relate.h`, which the
	#: view-level suite has no reason to include and must not include when
	#: the schema declares no relation -- the file is not emitted then.
	includes: list[str]   = field(default_factory=list)
	#: Every `situ_` name the headers this suite compiles against declare
	#: (26.575). Carried here rather than threaded through three
	#: signatures: a check family deep in the tree is where the question
	#: arises, and `Suite` is already in scope everywhere one is written.
	#: Empty means "do not ask", which is what every caller but `generate`
	#: wants in a unit test.
	declared: frozenset[str] = frozenset()

	def add(self, name: str, body: list[str], doc: list[str]) -> None:
		self.lines.extend(["", *doc,
		                   f"static void {name}(void **state)", "{",
		                   "\t(void)state;", *body, "}"])
		self.names.append(name)

	def skip(self, subject: str, why: str) -> None:
		self.skipped.append(f"{subject}: {why}")


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> str:
	from situc.codegen.c.declared import declared as _declared

	suite = Suite(declared=_declared(schema, resolved, basename))

	# A struct that takes an argument is skipped and says so, rather than
	# the whole schema being declined as it was until now. The corpus is
	# meant to carry every construct so that gates can fail on it, and a
	# whole-file refusal turns a `parameter` in `edges.situ` into four red
	# sweeps rather than a gap being filled (26.402). The other three check
	# families ask the same question where they name a struct.
	declined = []

	for name in sorted(resolved.structs):
		struct = resolved.structs[name]
		if arguments(struct):
			declined.append(name)
			suite.skip(f"struct {name}", _declined(struct))
		elif struct.layout.register is not None:
			_register_checks(suite, struct, prefix)
		else:
			_struct_checks(suite, schema, resolved, struct, prefix)

	_relation_checks(suite, schema, resolved, basename, prefix)
	_converse_checks(suite, schema, resolved, basename, prefix)
	_frame_checks(suite, resolved, basename, prefix)

	if declined and not suite.names:
		# Nothing survived the skip. `_render` would emit the empty group
		# with its `test_nothing_to_check` placeholder, which is honest for
		# a schema that genuinely has nothing checkable and a lie here: the
		# suite would compile, run, report a pass, and hold the backend to
		# nothing at all -- the shape `example/protobuf` cost `gen-fuzz`.
		#
		# A schema whose every struct takes an argument and one that had
		# nothing checkable anyway are not told apart here, and both refuse.
		# The refusal is the shared one rather than a second spelling: same
		# message, and `situc gen-checks` declining a schema carrying a
		# parameter is still true of the cell that is left.
		refuse_parameters(schema)

	return _render(suite, basename)


def _render(suite: Suite, basename: str) -> str:
	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * Every check here is derived from the schema, and every one of them",
		" * holds the generated accessors to what the capability map claims. A",
		" * map the accessors contradict is worse than no map, because it is",
		" * believed.",
		" */",
		"",
		*selfcheck.INCLUDES,
		"",
		*selfcheck.PRELUDE,
		"",
		f'#include "{basename}.h"',
	]

	lines.extend(f'#include "{header}"' for header in suite.includes)

	if suite.skipped:
		lines.extend(["", "/* Not checked here, and why:"])
		lines.extend(f" *   {note}" for note in suite.skipped)
		lines.append(" */")

	lines.extend(suite.lines)

	if not suite.names:
		lines.extend([
			"",
			"/* Nothing in this schema has a checkable accessor yet. A C array",
			" * may not be empty, so this one says the group is empty on",
			" * purpose rather than by accident. */",
			"static void test_nothing_to_check(void **state)",
			"{",
			"\t(void)state;",
			"}",
		])
		suite.names.append("test_nothing_to_check")

	lines.extend(["", "int main(void)", "{", "\tconst struct situ_check_case checks[] = {"])
	lines.extend(f"\t\tsitu_check_case({name})," for name in suite.names)
	lines.extend(["\t};", "",
	              "\treturn situ_check_run(checks, sizeof checks / sizeof checks[0], \"checks\");", "}"])

	return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Relations
# ---------------------------------------------------------------------------


def _relation_checks(suite: Suite, schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, prefix: str) -> None:
	"""A relation's predicate, executed rather than merely compiled.

	Two zeroed messages satisfy every equality a relation can state, and a
	message of `0xff` beside a zeroed one satisfies none of them. That gives a
	positive and a negative case without reading an offset or naming a
	member's type, which is what lets this cover a nested path and a bit-packed
	enum on the same terms as a plain integer.

	**Both cases or neither.** A predicate that answers `SITU_OK` to everything
	passes the positive alone, and one that answers `SITU_ERR_CONSTRAINT` to
	everything passes the negative alone; only the pair says the predicate
	discriminates. That is the same reasoning as invariant 35, applied to the
	one construct that had generated code nothing ever ran.
	"""
	emitted = False

	for relation in schema.relations():
		name = relation.name
		key  = conversation_key(relation)

		if not key:
			suite.skip(f"relation {name}", "states no equality, so a pair of "
			           "zeroed messages is not known to satisfy it")
			continue
		if len(key) != len(relation.body):
			suite.skip(f"relation {name}", "carries a constraint that is not "
			           "an equality, which zeroed messages need not satisfy")
			continue

		params = []
		for param in relation.params:
			struct = resolved.structs.get(param.type_name)
			extent = None
			if (struct is not None and struct.layout.is_byte_sized
					and struct.layout.is_fixed_size):
				extent = buffer_size(struct.layout)
			params.append((param.name, struct, extent))

		# Before the extent question below, so the note names the construct
		# that was declined rather than a consequence of it: a parameter
		# that sizes a member makes the extent dynamic too, and "no fixed
		# buffer" would be true and would send a reader to the wrong record.
		#
		# `argued_sides` rather than a spelling of our own: rung 3 refuses
		# to emit the predicate on the same answer, so a check asking a
		# different question could name a predicate that is not there.
		taking = sorted({held for _, held in argued_sides(relation, resolved)})
		if taking:
			verb = "takes" if len(taking) == 1 else "take"
			suite.skip(f"relation {name}", f"names {', '.join(taking)}, which "
			           f"{verb} an argument these checks have none to pass "
			           "(decision 0050)")
			continue

		if any(extent is None for _, _, extent in params):
			suite.skip(f"relation {name}", "names a message whose extent is "
			           "decided by the data, so a fixed buffer cannot stand in")
			continue

		def case(fill: int, expect: str) -> list[str]:
			decls: list[str] = []
			stmts: list[str] = []
			fills = (fill, 0x00)

			for (label, struct, extent), byte in zip(params, fills):
				assert struct is not None
				decls.extend([
					f"\tuint8_t {label}_buf[{extent}u];",
					f"\tsitu_msg_t {label}_msg;",
					f"\tsitu_view_t {label}_view;",
				])
				view = ident(prefix, struct.name, "view")
				stmts.extend([
					f"\tmemset({label}_buf, 0x{byte:02x}, sizeof {label}_buf);",
					f"\tsitu_msg_init(&{label}_msg, {label}_buf, "
					f"(uint32_t)sizeof {label}_buf);",
					f"\tsitu_check_eq({view}(&{label}_msg, 0, &{label}_view), "
					"SITU_OK);",
				])

			args = ", ".join(f"{label}_view" for label, _, _ in params)
			stmts.append(f"\tsitu_check_eq({ident(prefix, 'rel', name)}"
			             f"({args}), {expect});")
			return [*decls, "", *stmts]

		spelled = ", ".join(f"{left} == {right}" for left, right in key)

		suite.add(
			f"check_relation_{c_name(name)}_holds_when_the_key_matches",
			case(0x00, "SITU_OK"),
			[f"/* {name} says {spelled}. Two zeroed messages agree on every",
			 " * one of those, so the predicate must accept the pair. */"])

		suite.add(
			f"check_relation_{c_name(name)}_refuses_a_mismatched_key",
			case(0xff, "SITU_ERR_CONSTRAINT"),
			[f"/* The same relation, with the first message filled with 0xff:",
			 " * every equality above now compares a nonzero value against a",
			 " * zero one, so the predicate must refuse the pair. Without this",
			 " * case a predicate that accepts everything would still pass. */"])

		emitted = True

	if emitted:
		suite.includes.append(f"{basename}_relate.h")


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------


def _message_preamble(params: list[tuple[str, ResolvedStruct, int]],
		prefix: str) -> tuple[list[str], list[str]]:
	"""Declarations and statements for one zeroed message per parameter."""
	decls: list[str] = []
	stmts: list[str] = []

	for label, struct, extent in params:
		decls.extend([
			f"\tuint8_t {label}_buf[{extent}u];",
			f"\tsitu_msg_t {label}_msg;",
			f"\tsitu_view_t {label}_view;",
		])
		view = ident(prefix, struct.name, "view")
		stmts.extend([
			f"\tmemset({label}_buf, 0, sizeof {label}_buf);",
			f"\tsitu_msg_init(&{label}_msg, {label}_buf, "
			f"(uint32_t)sizeof {label}_buf);",
			f"\tsitu_check_eq({view}(&{label}_msg, 0, &{label}_view), SITU_OK);",
		])

	return decls, stmts


def _converse_checks(suite: Suite, schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, prefix: str) -> None:
	"""Rung 5's table, asked the two questions it exists to answer.

	A reply is matched to the request it answers, and a reply nobody asked for
	is refused. Those discriminate in opposite directions: a table that
	answered `SITU_OK` to anything would match a reply it never recorded, and
	one that never matched would fail to find the request it just wrote down.

	Zeroed messages carry the same key on both sides, which is what makes the
	positive case free of any knowledge of which members the key is built
	from -- the same reason the relation checks use them.
	"""
	emitted = False

	for relation in schema.relations():
		name = relation.name

		# Mirror what the backend itself refuses, so a check can never name a
		# table that was not emitted. Asking the same function is what keeps
		# the two from drifting apart.
		try:
			key_layout(relation, resolved)
		except Refused:
			suite.skip(f"conversation {name}", "carries no key a table can be "
			           "built on, which is what the backend refuses too")
			continue

		params = []
		for param in relation.params:
			struct = resolved.structs.get(param.type_name)
			extent = None
			if (struct is not None and struct.layout.is_byte_sized
					and struct.layout.is_fixed_size):
				extent = buffer_size(struct.layout)
			params.append((param.name, struct, extent))

		# Above the extent question for the reason the relation one is, and
		# asked of rung 5 the same way the relation one asks rung 3.
		taking = sorted({held for _, held in argued_sides(relation, resolved)})
		if taking:
			verb = "takes" if len(taking) == 1 else "take"
			suite.skip(f"conversation {name}", f"names {', '.join(taking)}, "
			           f"which {verb} an argument these checks have none to "
			           "pass (decision 0050)")
			continue

		if any(extent is None for _, _, extent in params):
			suite.skip(f"conversation {name}", "names a message whose extent "
			           "is decided by the data, so a fixed buffer cannot "
			           "stand in")
			continue

		usable = [(label, struct, extent) for label, struct, extent in params
		          if struct is not None and extent is not None]
		table  = ident(prefix, "conv", name)
		asked, answered = (label for label, _, _ in usable)

		decls, stmts = _message_preamble(usable, prefix)
		table_decls = [
			f"\t{table}_slot_t slots[2u];",
			f"\t{table}_t table;",
			"\tuint32_t id = 0u;",
		]
		init = [f"\t{table}_init(&table, slots, 2u);"]

		suite.add(
			f"check_conv_{c_name(name)}_matches_a_reply_to_its_request",
			[*decls, *table_decls, "", *stmts, "", *init,
			 f"\tsitu_check_eq({table}_record(&table, {asked}_view, 7u),",
			 "\t                 SITU_OK);",
			 f"\tsitu_check_eq({table}_match(&table, {answered}_view, &id),",
			 "\t                 SITU_OK);",
			 "\tsitu_check_eq(id, 7u);"],
			[f"/* {name}: a request recorded under its key, and the reply that",
			 " * answers it handed back the caller's own handle for it. The",
			 " * handle is arbitrary and that is the point -- the table stores",
			 " * what the caller gave it rather than anything of its own. */"])

		suite.add(
			f"check_conv_{c_name(name)}_forgets_once_matched",
			[*decls, *table_decls, "", *stmts, "", *init,
			 f"\tsitu_check_eq({table}_record(&table, {asked}_view, 7u),",
			 "\t                 SITU_OK);",
			 f"\tsitu_check_eq({table}_match(&table, {answered}_view, &id),",
			 "\t                 SITU_OK);",
			 f"\tsitu_check_ne({table}_match(&table, {answered}_view, &id),",
			 "\t                     SITU_OK);"],
			[f"/* A second copy of the same reply is not a second exchange.",
			 " * Without this, a table that recorded and never removed would",
			 " * pass the check above and fill up in service. */"])

		suite.add(
			f"check_conv_{c_name(name)}_refuses_a_reply_nobody_asked_for",
			[*decls, *table_decls, "", *stmts, "", *init,
			 f"\tsitu_check_ne({table}_match(&table, {answered}_view, &id),",
			 "\t                     SITU_OK);"],
			[f"/* Nothing was recorded, so nothing can match. A table that",
			 " * answered SITU_OK here would satisfy the first check by",
			 " * accident rather than by remembering anything. */"])

		emitted = True

	if emitted:
		suite.includes.append(f"{basename}_converse.h")


# ---------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------


def _frame_checks(suite: Suite, resolved: ResolvedSchema, basename: str,
		prefix: str) -> None:
	"""Rung 4's reader, fed the way a stream actually arrives.

	The permission this rung buys is holding bytes between calls, so the
	property worth checking is that where the bytes are cut does not change
	what comes out. Pushing one byte at a time cuts the stream at every
	boundary there is, which is the strongest version of that for the cost of
	a loop.

	The pair discriminates for the same reason as the relation one. A reader
	that announced a message on every push would satisfy "two messages arrive"
	and fail on a stream a byte short; one that never announced anything would
	pass the short case and fail the whole one.
	"""
	emitted = False

	for struct in frame.framed_structs(resolved):
		name   = struct.name
		layout = struct.layout

		if arguments(struct):
			# Rung 4 takes the argument on `reader_init`, so the reader
			# exists and this check still has nothing to hand it -- and a
			# stream framed under the wrong argument is a wrong cut rather
			# than a failed one, which is the case worth not guessing at.
			suite.skip(f"framing {name}", _declined(struct))
			continue

		if not (layout.is_byte_sized and layout.is_fixed_size):
			suite.skip(f"framing {name}", "has no fixed extent, so a stream of "
			           "whole messages cannot be built out of zeroes")
			continue

		extent = buffer_size(layout)
		if extent is None or extent < 2:
			suite.skip(f"framing {name}", "is under two bytes, so there is no "
			           "partial message C can declare a buffer for")
			continue

		reader = ident(prefix, name, "reader")
		whole  = extent * 2

		suite.add(
			f"check_{c_name(name)}_reader_reassembles_across_every_boundary",
			[
				f"\tuint8_t stream[{whole}u];",
				f"\tuint8_t back[{whole}u];",
				f"\t{reader}_t reader;",
				"\tsitu_msg_t msg;",
				"\tsitu_view_t view;",
				"\tuint32_t seen = 0u;",
				"\tuint32_t i;",
				"",
				"\tmemset(stream, 0, sizeof stream);",
				f"\t{reader}_init(&reader, back, (uint32_t)sizeof back);",
				"",
				"\tfor (i = 0u; i < (uint32_t)sizeof stream; i++) {",
				f"\t\tsitu_check_eq({reader}_push(&reader, &stream[i], 1u),",
				"\t\t                 SITU_OK);",
				"\t\t/* Bounded by the answer, not by the reader. A reader that",
				"\t\t * announced a message on every call would spin here for",
				"\t\t * ever, and a test that hangs is worse than one that",
				"\t\t * fails: the third message is impossible, so seeing it is",
				"\t\t * the failure. */",
				f"\t\twhile (seen <= 2u",
				f"\t\t       && {reader}_next(&reader, &msg, &view) == SITU_OK) {{",
				"\t\t\tseen++;",
				f"\t\t\t{reader}_advance(&reader);",
				"\t\t}",
				"\t}",
				"",
				"\tsitu_check_eq(seen, 2u);",
			],
			[f"/* Two whole {name} messages pushed one byte at a time, which",
			 " * cuts the stream at every boundary it has. Exactly two must",
			 " * come out: where the bytes were split is not allowed to change",
			 " * what the reader reassembles. */"])

		suite.add(
			f"check_{c_name(name)}_reader_yields_nothing_from_a_partial_message",
			[
				f"\tuint8_t stream[{extent - 1}u];",
				f"\tuint8_t back[{extent}u];",
				f"\t{reader}_t reader;",
				"\tsitu_msg_t msg;",
				"\tsitu_view_t view;",
				"",
				"\tmemset(stream, 0, sizeof stream);",
				f"\t{reader}_init(&reader, back, (uint32_t)sizeof back);",
				f"\tsitu_check_eq({reader}_push(&reader, stream,",
				"\t                 (uint32_t)sizeof stream), SITU_OK);",
				f"\tsitu_check_eq({reader}_next(&reader, &msg, &view),",
				"\t                 SITU_ERR_TRUNCATED);",
			],
			[f"/* One byte short of a whole {name}. A reader that handed this",
			 " * out would be handing out a message that has not arrived, and",
			 " * without this case a reader announcing one on every push would",
			 " * still satisfy the check above. */"])

		emitted = True

	if emitted:
		suite.includes.append(f"{basename}_frame.h")


# ---------------------------------------------------------------------------
# Buffer-target structs
# ---------------------------------------------------------------------------


def _struct_checks(suite: Suite, schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, prefix: str) -> None:
	layout = struct.layout

	if not layout.is_byte_sized:
		suite.skip(struct.name, "not a whole number of bytes, so it has no accessors")
		return

	extent = buffer_size(layout)
	if extent is None:
		_instance_checks(suite, resolved, struct, prefix)
		_prefix_checks(suite, resolved, struct, prefix)
		if struct.layout.size_bytes:
			_validate_checks(suite, schema, resolved, struct, prefix,
			                 struct.layout.size_bytes)
		return

	_view_checks(suite, struct, prefix, extent)

	for entry in struct.entries:
		_field_checks(suite, resolved, struct, entry, prefix, extent)

	_validate_checks(suite, schema, resolved, struct, prefix, extent)
	_coverage_checks(suite, schema, resolved, struct, prefix, extent)
	_gate_checks(suite, struct, prefix, extent)


def _prefix_checks(suite: Suite, resolved: ResolvedSchema,
		struct: ResolvedStruct, prefix: str) -> None:
	"""What a struct with no worst case holds within its least extent
	(26.1293).

	Such a struct was checked only through a synthesised instance, and
	where none can be built -- a zero byte is no number in `cbor`'s
	heads -- not at all: in `cbor` C ran 15 checks to C++'s 64. The
	least extent is a buffer every message of the struct fills, so the
	short buffer below it, and each plain scalar at a fixed offset inside
	it, are asked as a fixed struct's are, over a view of exactly that
	many bytes. C++, Rust and Python have asked it this way all along."""
	least = struct.layout.size_bytes
	if least == 0:
		return
	_view_checks(suite, struct, prefix, least)
	for entry in struct.entries:
		placement = entry.placement
		local     = placement.path[len(struct.name) + 1:]
		if "." in local or placement.kind != "field":
			continue
		if placement.offset_bits is None:
			continue
		if placement.scalar is None:
			# A nested struct inside the least extent: where the parent
			# puts it, as a fixed struct's is checked (26.1296).
			inner = resolved.structs.get(placement.type_name or "")
			if (inner is not None
					and (inner.layout.is_fixed_size
					     or has_computable_extent(resolved.structs, inner))
					and placement.array_count is None
					and placement.sized_by is None
					and not data_sized(placement)
					and placement.sealed_by is None
					and (placement.offset_bits + placement.size_bits
					     + BITS_PER_BYTE - 1) // BITS_PER_BYTE <= least):
				_nested_placement_check(suite, resolved, struct, entry,
				                        prefix, least)
			continue
		if not placement.is_fixed_size or placement.size_bits == 0:
			continue
		if (placement.varint is not None or placement.radix is not None
				or placement.since is not None or placement.delimiters
				or placement.array_count is not None
				or placement.sized_by is not None or data_sized(placement)
				or placement.marker is not None
				or (placement.sealed_by is not None
				    and not placement.unverified_ok)):
			continue
		last = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
		if last >= least:
			continue
		_extent_check(suite, struct, entry, prefix, least)
		_round_trip_check(suite, resolved, struct, entry, prefix, least)
		_encoding_check(suite, struct, entry, prefix, least)


#: What each dynamic member is given when an instance is synthesised. Two, so
#: that a stride exists to be wrong about, and small enough that the whole
#: instance stays a comfortable buffer.
INSTANCE_COUNT = 2

#: Bytes left over for a trailing `remaining` member, so it has somewhere to be.
INSTANCE_TAIL = 8

#: Floor for an instance whose tail cannot be sized, so a run walking it has
#: room for more than the one element nobody is claiming it has.
MIN_INSTANCE = 32


def _element_bytes(resolved: ResolvedSchema, placement: Placement) -> int | None:
	"""How many bytes one element of an array member takes."""
	# A TEXT NUMBER's elements are its digits, a byte each, whatever the
	# value's type: `decimal u32 count[n]` is `n` bytes, not `4 * n`, and
	# the instance placed `rest` six bytes too far (26.1078's
	# `edges.counted_digits`, the first counted text number in the corpus).
	if placement.radix is not None:
		return 1
	if placement.scalar is not None:
		if placement.scalar.bits % BITS_PER_BYTE:
			return None
		return placement.scalar.bits // BITS_PER_BYTE
	nested = resolved.structs.get(placement.type_name or "")
	if nested is None or not nested.layout.is_fixed_size:
		return None
	return int(nested.layout.size_bytes)


#: Content bytes given to each delimited member of a synthesised instance.
#: Non-zero so that a member's content is distinguishable from the zero fill,
#: and small enough that several fit a comfortable buffer.
INSTANCE_CONTENT = 3


def _member_bytes(resolved: ResolvedSchema, placement: Placement,
		chosen: dict[str, int]) -> int | None:
	"""The size this member takes in the synthesised instance.

	`None` means the walk cannot continue: something here has no size this code
	knows how to pin down, and guessing would put every later member on an
	offset the check would then assert with confidence.
	"""
	if placement.delimiters:
		if placement.type_name in resolved.structs:
			# A run of records, synthesised empty: the terminator stands where
			# the first element would. Building a populated one would mean
			# synthesising the element's own delimiters recursively, and the
			# empty run is worth pinning in its own right -- "the terminator
			# is at position zero, so there are no elements" is the first
			# thing a walk gets wrong.
			#
			# Not for `before`: its terminator is the next member's first
			# bytes, which this instance does not choose (26.930).
			if not placement.delimiter_consumed:
				return None
			return len(placement.delimiter)

		# Chosen rather than derived: a delimited member is as long as the
		# instance decides to make it, and the instance writes the delimiter
		# where it says. Deriving it from `size_bits` gives the empty-content
		# case, and the check then asserts an offset the accessor -- scanning
		# a buffer with no delimiter anywhere in it -- has no reason to agree
		# with.
		return INSTANCE_CONTENT + len(placement.delimiter)

	if placement.sized_by == "remaining":
		# A tail of RECORDS holds whole ones, and a record longer than the
		# tail is none at all: pcap's `record packets[remaining]` was given
		# eight bytes for a sixteen-byte record, and the check then asserted
		# a first element the buffer could not hold. Not pinned, so the
		# buffer is sized from the layout instead.
		inner = resolved.structs.get(placement.type_name or "")
		if inner is not None and inner.layout.size_bytes > INSTANCE_TAIL:
			return None
		return INSTANCE_TAIL
	if placement.sized_by is not None:
		each = _element_bytes(resolved, placement)
		return None if each is None else each * chosen[placement.sized_by]
	if placement.repeat_while is not None:
		# How many elements a `while` run has is decided by the bytes, and
		# this instance is zeroed -- so whether the run ends at the first
		# element is a question about the predicate, which this does not
		# evaluate. Falling through below answered "one element", which is the
		# `array_count` lie by another route: the members after it were then
		# placed at an offset the run walks straight past.
		return None
	if placement.array_count is not None:
		each = _element_bytes(resolved, placement)
		return None if each is None else each * placement.array_count
	if placement.size_bits is None or placement.size_bits % BITS_PER_BYTE:
		return None
	return placement.size_bits // BITS_PER_BYTE


def _instance_checks(suite: Suite, resolved: ResolvedSchema,
		struct: ResolvedStruct, prefix: str) -> None:
	"""One concrete instance of a struct that has no worst case.

	An unbounded struct got no checks at all, because no buffer can be sized for
	the general case. But nothing forces the general case: pick a length for
	every member that has one, and the layout that follows is arithmetic. That
	is what a user does by hand, and it is the only thing that holds the offset
	functions to account -- they are the whole reason the struct is unbounded,
	and mutation testing found them checked by nothing.

	The offsets asserted here are computed by walking the members and adding up
	their chosen sizes. The accessors compute theirs by summing length fields at
	run time. Two different routes to the same number, which is what makes
	disagreement mean something.
	"""
	if zero_is_no_message(resolved, struct):
		suite.skip(struct.name, "a zero byte is no number here, so a zeroed"
		           " instance holds no message")
		return

	# Not a member placed by `at`: it is where the message says rather than
	# after the member before it, so this frame's walk has no offset for it.
	# ZIP's directory, after a run of unknown length, was asserted to start
	# where the end record stops -- 22 in a zeroed archive -- and the call
	# made to check it did not compile (26.1180). ELF's tables never reached
	# here: its header is fixed, and a fixed struct gets other checks.
	members = [placement for placement in own_members(struct)
	           if placement.located is None]
	# A member sized by *arithmetic* is driven too, and this counted only the
	# bare references: `u8 value[length - 1]` has a `size_expr` and no
	# `sized_by`, so `length` was left at zero and the span check came out as
	# "bytes 2..1" -- an empty range whose loop never ran and whose assertion
	# therefore failed. `example/ble`'s AD structure is the shape (26.36).
	named = {placement.sized_by for placement in members
	         if placement.sized_by and placement.sized_by != "remaining"}
	for placement in members:
		if placement.size_expr is not None:
			# `size_expr` is the rendered source, not a tree: the identifiers
			# in it are the fields it reads.
			#
			# Not the run inside a `sum`: it is a table, and it has no setter
			# to choose a length with (26.896).
			source = re.sub(r"\bsum\(\s*\w+\s*\)", "", placement.size_expr)
			named |= {word for word in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*",
			                                      source)
			          if resolved.find(f"{struct.name}.{word}") is not None}
	drivers = sorted(named)

	chosen  = {path: INSTANCE_COUNT for path in drivers}
	setters = []
	for path in drivers:
		target = resolved.find(f"{struct.name}.{path}")
		if target is None or target.placement.scalar is None:
			suite.skip(struct.name, f"`{path}` sizes a member but has no setter")
			return
		setters.append(f"\t{ident(prefix, struct.name, c_name(path), 'set')}"
		               f"(&msg, view, {INSTANCE_COUNT});")

	# Walk the members, giving each the size the chosen values imply.
	offsets: list[tuple[Placement, int]] = []
	at = 0
	unpinned: str | None = None
	for placement in members:
		size = _member_bytes(resolved, placement, chosen)
		if size is None:
			# Stop asserting here rather than abandoning the struct. Where
			# *this* member starts is still known and still worth pinning; it
			# is everything after it that is not, so the walk records the
			# member and stops.
			offsets.append((placement, at))
			unpinned = placement.path
			break
		offsets.append((placement, at))
		at += size

	if unpinned is not None:
		# The buffer still has to hold something the accessors can walk. The
		# minimum is what the layout guarantees, doubled so a run has room for
		# more than the one element it is not being asserted to have.
		at = max(at * 2, struct.layout.size_bytes * 2, MIN_INSTANCE)

	total = at
	body  = [
		f"\tuint8_t buf[{total}u];",
		"\tsitu_msg_t msg;",
		# Zeroed rather than left to the acquisition: a view is written only
		# when `situ_view_at` succeeds, and a compiler that cannot prove the
		# assertion below holds is right to say so.
		"\tsitu_view_t view = {0};",
		"",
		"\tmemset(buf, 0, sizeof buf);",
	]

	delimited = [(placement, offset) for placement, offset in offsets
	             if placement.delimiters]
	if delimited:
		body.extend([
			"",
			f"\t/* Put each delimiter {INSTANCE_CONTENT} bytes into its member, so",
			"\t * the scan has something to find. Without this every delimited",
			"\t * member runs to the end of the buffer and the offsets below",
			"\t * are arithmetic about a frame that does not exist. */",
		])
		for placement, offset in delimited:
			assert placement.delimiters
			# A byte array's delimiter ends its content; a run's terminator
			# stands where an element would start. Putting a run's terminator
			# after three bytes of zeros made the walk try to parse those
			# zeros as an element.
			at = offset if placement.type_name in resolved.structs \
				else offset + INSTANCE_CONTENT
			for index, byte in enumerate(placement.delimiter):
				body.append(f"\tbuf[{at + index}u] = 0x{byte:02X}u;")

	body.extend([
		"",
		"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
		f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
		f"(&msg, 0, {total}u, &view), SITU_OK);",
	])

	if setters:
		body.extend([
			"",
			f"\t/* Give every variable member {INSTANCE_COUNT} elements. Each of",
			"\t * these bumps the generation, so the view is taken again after. */",
			*setters,
			"",
			f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
			f"(&msg, 0, {total}u, &view), SITU_OK);",
		])

	asserted = 0
	for placement, offset in offsets:
		lines = _instance_assertions(struct, placement, prefix, offset, chosen)
		if lines:
			body.extend(["", *lines])
			asserted += 1

	if not asserted:
		suite.skip(struct.name, "unbounded, and no member exposes where it starts")
		return

	suite.add(
		f"check_{c_name(struct.name)}_places_its_members_in_one_instance",
		body,
		[f"/* {struct.name} has no worst case, so no buffer fits every instance.",
		 " * This is one instance: every variable member given"
		 f" {INSTANCE_COUNT} elements,",
		 " * and each member asked where it starts.",
		 " *",
		 " * The expected offsets are added up from the chosen sizes; the",
		 " * accessors sum length fields at run time. Two routes to the same",
		 " * number, so a disagreement is a real one."
		 + ("" if unpinned is not None else " */"),
		 *([] if unpinned is None else [
			 " *",
			 f" * Assertions stop at `{unpinned}`: how far it reaches is",
			 " * decided by the bytes rather than by a length this can",
			 " * choose, so where the members after it start is not a",
			 " * number to assert. */"]),
		 ])


def _instance_assertions(struct: ResolvedStruct, placement: Placement,
		prefix: str, offset: int, chosen: dict[str, int]) -> list[str]:
	"""Ask one member where it starts, however it is willing to say."""
	if placement.kind != "field":
		return []
	# A varint has a value and a length, and no view to ask: this called a
	# `_view` nothing emits, for `document`'s `segment` in `example/matroska`,
	# the first struct with no worst case to hold one past a run.
	if placement.varint is not None:
		return []

	local = c_name(placement.path[len(struct.name) + 1:])
	name  = placement.path
	lines = [f"\t/* {name} starts at {offset}. */"]

	# Before the counted case. This reached the delimiter branch below only
	# because the solver claimed `array_count = 1` for a delimited member --
	# so the condition passed for the wrong reason and the right thing
	# happened by accident. Removing that lie exposed it, and only the
	# compile step noticed: pytest was green and the generated C was not.
	#
	# Then exactly the same thing for a `while` run, which carried the same
	# false count for the same reason, and fell through to the nested-struct
	# branch the moment it stopped. A run has `_count` and `_at`; it has no
	# `_view`, because there is no one instance to take a view of.
	if placement.delimiters or placement.sized_by is not None \
			or placement.repeat_while is not None \
			or placement.array_count is not None:
		# A delimited byte run has a pointer and a length like any other; only
		# a run of *records* has a count and an indexed accessor. The element
		# type is what separates them, not the delimiter.
		# A run of wider values has an indexed getter and no pointer, so it
		# has no answer to where it starts, and what follows it is asked.
		# A FIXED count too: `u32 fanout[255]` in git's pack index asked a
		# `_ptr` nothing emits, the first fixed run of wider values in a
		# struct with a variable member, which is the only kind this check
		# visits (26.987).
		if placement.scalar is not None \
				and (placement.element_bits or BITS_PER_BYTE) != BITS_PER_BYTE:
			return []
		if placement.scalar is not None:
			ptr = ident(prefix, struct.name, local, "ptr")
			lines.append(f"\tsitu_check_eq((uint32_t)({ptr}(view) - view.base),"
			             f" {offset}u);")
			if placement.sized_by and placement.sized_by != "remaining":
				length = ident(prefix, struct.name, local, "len")
				lines.append(f"\tsitu_check_eq({length}(view),"
				             f" {chosen[placement.sized_by]}u);")
			return lines

		at    = ident(prefix, struct.name, local, "at")
		first = f"first_{local}"

		if placement.delimiters:
			# The instance is the empty run. Asking for element 0 must fail,
			# and the count must be zero -- which is the answer a walk that
			# looked for its terminator anywhere rather than only where an
			# element would start does not give.
			count = ident(prefix, struct.name, local, "count")
			lines.extend([
				f"\tsitu_view_t {first};",
				f"\tsitu_check_eq({count}(view), 0u);",
				f"\tsitu_check_eq({at}(view, 0u, &{first}), SITU_ERR_BOUNDS);",
			])
			return lines

		if placement.repeat_while is not None:
			# How many there are depends on the bytes, and this instance is
			# zeroed -- so whether there is even *one* depends on what the
			# condition makes of a zeroed element. Every `while` run in the
			# tree yielded one until `example/netlink`, whose condition is
			# `nla_len >= 4`: a zeroed attribute declares a length of zero,
			# which is not an attribute, and the run is empty.
			#
			# So the assertion is that the count and the element accessor
			# agree, and that where there is an element it is where the map
			# says. Asking only the second question asserted that a zeroed
			# buffer produces an element, which is a property of the schema
			# rather than of the accessors.
			count = ident(prefix, struct.name, local, "count")
			lines.extend([
				f"\tsitu_view_t {first};",
				f"\tif ({count}(view) > 0u) {{",
				f"\t\tsitu_check_eq({at}(view, 0u, &{first}), SITU_OK);",
				f"\t\tsitu_check_eq((uint32_t)({first}.base - view.base),"
				f" {offset}u);",
				"\t} else {",
				f"\t\tsitu_check_eq({at}(view, 0u, &{first}),"
				" SITU_ERR_BOUNDS);",
				"\t}",
			])
			return lines

		# A run of VARINTS has `_count` and an `_at` that yields a value,
		# and no view of an element to ask where it starts -- so the
		# assertions below, written for records, do not compile against
		# it. This branch first caught `uvar v[remaining]`, when C declined
		# its accessors and the harness went on calling them (26.733); the
		# run is walked now (26.742) and the reason to skip is the shape of
		# the accessor rather than its absence.
		if is_varint_run(placement):
			lines.append(
				f"\t/* {placement.path}: a run of varints, whose `_at`"
				" yields values")
			lines.append(
				"\t * rather than views, so there is no element view to"
				" ask where")
			lines.append("\t * it starts. */")
			return lines

		lines.extend([
			f"\tsitu_view_t {first};",
			f"\tsitu_check_eq({at}(view, 0u, &{first}), SITU_OK);",
			f"\tsitu_check_eq((uint32_t)({first}.base - view.base), {offset}u);",
		])
		if placement.sized_by and placement.sized_by != "remaining":
			count = ident(prefix, struct.name, local, "count")
			lines.append(f"\tsitu_check_eq({count}(view),"
			             f" {chosen[placement.sized_by]}u);")
		return lines

	# A run of records counted by arithmetic, `T x[n / 200]`: neither
	# `sized_by` nor `array_count`, so it reached the nested-struct branch
	# below and asked a `_view` a run does not have -- 26.188's shape,
	# met by `unbounded_nest` the day it entered `edges`. What the count
	# comes to over a zeroed instance is the expression's business, so
	# it is asked the way a `while` run is.
	if placement.scalar is None and data_sized(placement):
		at    = ident(prefix, struct.name, local, "at")
		count = ident(prefix, struct.name, local, "count")
		first = f"first_{local}"
		lines.extend([
			f"\tsitu_view_t {first};",
			f"\tif ({count}(view) > 0u) {{",
			f"\t\tsitu_check_eq({at}(view, 0u, &{first}), SITU_OK);",
			f"\t\tsitu_check_eq((uint32_t)({first}.base - view.base),"
			f" {offset}u);",
			"\t} else {",
			f"\t\tsitu_check_eq({at}(view, 0u, &{first}),"
			" SITU_ERR_BOUNDS);",
			"\t}",
		])
		return lines

	if placement.scalar is None and placement.type_name:
		inner = f"inner_{local}"
		view  = ident(prefix, struct.name, local, "view")
		lines.extend([
			f"\tsitu_view_t {inner};",
			f"\tsitu_check_eq({view}(view, &{inner}), SITU_OK);",
			f"\tsitu_check_eq((uint32_t)({inner}.base - view.base), {offset}u);",
		])
		return lines

	return []


#: The largest instance these checks will build on the stack.
#:
#: The worst case is the right size in principle and not in practice: a cpio
#: entry declares its file size in eight hex digits, so its worst case is four
#: gigabytes, and `uint8_t buf[4294971507u]` is neither a stack frame nor a
#: `uint32_t`. The checks assert *offsets* over a zeroed instance, where every
#: data-decided length reads zero -- so the worst case was never what they
#: needed, only what they asked for.
def _acquire(struct: ResolvedStruct, prefix: str, extent: int,
		length: str | None = None) -> list[str]:
	"""The preamble every check shares: a buffer, a message, a view."""
	name = struct.name
	call = (f"{ident(prefix, name, 'view')}(&msg, 0, &view)"
	        if struct.layout.is_fixed_size
	        else f"{ident(prefix, name, 'view')}(&msg, 0, {length or extent}u, &view)")

	return [
		f"\tuint8_t buf[{extent}u];",
		"\tsitu_msg_t msg;",
		"\tsitu_view_t view;",
		"",
		"\tmemset(buf, 0, sizeof buf);",
		"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
		f"\tsitu_check_eq({call}, SITU_OK);",
	]


def _view_checks(suite: Suite, struct: ResolvedStruct, prefix: str,
		extent: int) -> None:
	"""A view that does not fit must be refused, not truncated."""
	name   = struct.name
	layout = struct.layout
	least  = layout.size_bytes

	# A one-byte struct is asked too (26.1292): C cannot declare a
	# zero-length array, but the message can be shorter than its buffer,
	# as C++'s check has always made it. Only a struct of no bytes has no
	# shorter message.
	if least == 0:
		suite.skip(name, "is no bytes, so there is no shorter message")
		return

	call = (f"{ident(prefix, name, 'view')}(&msg, 0, &view)"
	        if layout.is_fixed_size
	        else f"{ident(prefix, name, 'view')}(&msg, 0, {least - 1}u, &view)")

	suite.add(
		f"check_{c_name(name)}_refuses_a_short_buffer",
		[
			f"\tuint8_t buf[{max(least - 1, 1)}u];",
			"\tsitu_msg_t msg;",
			"\tsitu_view_t view;",
			"",
			"\tmemset(buf, 0, sizeof buf);",
			f"\tsitu_msg_init(&msg, buf, {least - 1}u);",
			f"\tsitu_check_eq({call}, SITU_ERR_BOUNDS);",
		],
		[f"/* A buffer one byte short of {name} must be refused rather than",
		 " * truncated: a view is the one bounds check, and everything after it",
		 " * trusts it. */"])


def _delimited_checks(suite: Suite, struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""The scan finds a planted delimiter, and reports its absence.

	Both, because a `_len` that returned the whole buffer would pass the
	second on its own -- and that is what an unterminated member does, so the
	two answers have to be told apart by something.
	"""
	placement = entry.placement
	delim     = placement.delimiter
	if delim is None or placement.offset_bits != 0:
		return
	if placement.scalar is None:
		return		# a run of records; its walk is checked by the instance

	local   = c_name(placement.path[len(struct.name) + 1:])
	length  = ident(prefix, struct.name, local, "len")
	done    = ident(prefix, struct.name, local, "terminated")
	content = 3
	room    = min(extent, content + len(delim) + 4)

	planted = [f"\tbuf[{i}u] = 0x{0x41 + i:02X}u;" for i in range(content)]
	planted += [f"\tbuf[{content + i}u] = 0x{byte:02X}u;"
	            for i, byte in enumerate(delim)]

	suite.add(
		f"check_{c_name(struct.name)}_{local}_stops_at_its_delimiter",
		[
			f"\tuint8_t buf[{room}u];",
			"\tsitu_msg_t msg;",
			"\tsitu_view_t view = {0};",
			"",
			"\tmemset(buf, 0x2E, sizeof buf);",
			*planted,
			"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
			f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
			f"(&msg, 0, {room}u, &view), SITU_OK);",
			"",
			f"\tsitu_check_eq({length}(view), {content}u);",
			f"\tsitu_check_true({done}(view));",
		],
		[f"/* {placement.path} runs to its delimiter and stops there. Its",
		 "\t * `size_bits` is the delimiter's own width, so a check written",
		 "\t * against that would assert the one number that is not the",
		 "\t * member's length. */"])

	suite.add(
		f"check_{c_name(struct.name)}_{local}_reports_a_missing_delimiter",
		[
			f"\tuint8_t buf[{room}u];",
			"\tsitu_msg_t msg;",
			"\tsitu_view_t view = {0};",
			"",
			"\tmemset(buf, 0x2E, sizeof buf);",
			"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
			f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
			f"(&msg, 0, {room}u, &view), SITU_OK);",
			"",
			f"\tsitu_check_false({done}(view));",
		],
		["/* And says so when it is not there, rather than reporting an empty",
		 "\t * member: a frame that stops early is not a frame with a short",
		 "\t * field in it. */"])


def _versioned_checks(suite: Suite, resolved: ResolvedSchema,
		struct: ResolvedStruct, entry: Resolved, prefix: str,
		extent: int) -> None:
	"""A member arrives at its version, and is refused before it.

	Both halves. A getter that always returned the bytes would pass the first
	and silently hand back whatever follows for an older message, which is the
	failure `[since]` exists to prevent -- so testing only that it works at
	the right version would test the half that was never in doubt.
	"""
	placement = entry.placement
	version   = placement.version_field
	since     = placement.since
	if version is None or since is None or placement.scalar is None:
		return

	local  = c_name(placement.path[len(struct.name) + 1:])
	getter = ident(prefix, struct.name, local, "get")
	setter = ident(prefix, struct.name, c_name(version), "set")

	# The accessor's own type, not the backing scalar's width. An enum
	# member's out-parameter is `situ_dialect_t *`, and `uint8_t *` is a
	# different pointer type -- the third generator to make this mistake, all
	# three of them reading `scalar.bits` where the header reads the type
	# name. Nothing had ever put an enum behind a `[since]`.
	ctype = (ident(prefix, placement.type_name or "") + "_t"
	         if placement.type_name in resolved.layout.env.enums
	         else _ctype(placement.scalar))

	def body(at_version: int, expected: str) -> list[str]:
		return [
			*_acquire(struct, prefix, extent),
			f"\t{ctype} value = 0;",
			"",
			f"\t{setter}(view, {at_version});",
			f"\tsitu_check_eq({getter}(view, &value), {expected});",
		]

	suite.add(
		f"check_{c_name(struct.name)}_{local}_is_readable_from_version_{since}",
		body(since, "SITU_OK"),
		[f"/* {placement.path} arrives in version {since}. */"])

	suite.add(
		f"check_{c_name(struct.name)}_{local}_is_refused_before_version_{since}",
		body(since - 1, "SITU_ERR_VERSION"),
		[f"/* And is not there before it. A getter that returned the bytes",
		 "\t * anyway would hand back whatever follows -- another member's,",
		 "\t * or another message's. */"])

	writer = ident(prefix, struct.name, local, "set")
	suite.add(
		f"check_{c_name(struct.name)}_{local}_is_unwritable_before_version_{since}",
		[
			*_acquire(struct, prefix, extent),
			"",
			f"\t{setter}(view, {since - 1});",
			f"\tsitu_check_eq({writer}(view, ({ctype})1), SITU_ERR_VERSION);",
		],
		["/* And cannot be written there either. The getter refused this from",
		 "\t * the start and the setter did not, which is the asymmetry worth",
		 "\t * naming: reading the wrong bytes is a wrong answer, and writing",
		 "\t * them is somebody else's data. */"])


def _text_number_checks(suite: Suite, struct: ResolvedStruct, entry: Resolved,
		prefix: str) -> None:
	"""A number written as digits parses, and one written badly does not.

	The claim `repr = TextConverted` makes is that the conversion is real and
	that it can fail. Both halves need holding to: a getter that returned the
	right number for good digits and zero for `12x` would satisfy the first
	and quietly break the second, which is the failure the axis exists to warn
	about.
	"""
	placement = entry.placement
	if placement.offset_bits != 0 or not placement.delimiters:
		suite.skip(placement.path,
		           "a text number behind another member has no fixed offset to "
		           "write digits at")
		return

	local  = c_name(placement.path[len(struct.name) + 1:])
	getter = ident(prefix, struct.name, local, "get")
	ctype  = _ctype(placement.scalar)
	delim  = placement.delimiter
	digits = "42"
	extent = len(digits) + len(delim) + 4

	def frame(content: str) -> list[str]:
		body = [f"\tmemset(buf, 0, sizeof buf);"]
		for index, char in enumerate(content):
			body.append(f"\tbuf[{index}u] = 0x{ord(char):02X}u;")
		for index, byte in enumerate(delim):
			body.append(f"\tbuf[{len(content) + index}u] = 0x{byte:02X}u;")
		return body

	suite.add(
		f"check_{c_name(struct.name)}_{local}_reads_its_digits",
		[
			f"\tuint8_t buf[{extent}u];",
			"\tsitu_msg_t msg;",
			"\tsitu_view_t view = {0};",
			f"\t{ctype} value = 0;",
			"",
			*frame(digits),
			"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
			f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
			f"(&msg, 0, {extent}u, &view), SITU_OK);",
			"",
			f"\tsitu_check_eq({getter}(view, &value), SITU_OK);",
			# The digits in the member's own base: `42` in hex is 66, and
			# the check compared it with 42, so every hex text number's
			# suite failed against a correct getter.
			f"\tsitu_check_eq(value, {int(digits, placement.radix or 10)}u);",
		],
		[f"/* {placement.path} is written as digits. The map calls it",
		 "\t * TextConverted, which is a claim that the conversion happens --",
		 "\t * a getter handing back the first byte would pass no test that",
		 "\t * did not look at the number. */"])

	suite.add(
		f"check_{c_name(struct.name)}_{local}_refuses_what_is_not_a_number",
		[
			f"\tuint8_t buf[{extent}u];",
			"\tsitu_msg_t msg;",
			"\tsitu_view_t view = {0};",
			f"\t{ctype} value = 0;",
			"",
			*frame("4x"),
			"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
			f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
			f"(&msg, 0, {extent}u, &view), SITU_OK);",
			"",
			f"\tsitu_check_eq({getter}(view, &value), SITU_ERR_CONSTRAINT);",
			f"\tsitu_check_eq({ident(prefix, struct.name, 'validate')}(view),"
			" SITU_ERR_CONSTRAINT);",
		],
		["/* The other half of TextConverted: the conversion can fail, and a",
		 "\t * getter that returned zero for `4x` would be handing back a",
		 "\t * number nobody wrote. */"])

	# Each spelling rule the member states (26.1166), held both ways: a
	# vector the rule refuses and one it admits. A rule the generated code
	# dropped would pass every check above, which writes one spelling. A
	# spelling is the message's property and `validate` holds it, as it
	# always held `[minimal]`; the getter reads the value whatever the
	# spelling, so only `validate` is asked to refuse.
	radix = placement.radix or 10
	spelled: list[tuple[str, str, int | None, str]] = []
	if placement.radix_rules & 1:
		spelled.append(("refuses_a_leading_zero", "042", None,
		                "`leading_zeros = refused`: 042 is not a spelling"))
		spelled.append(("reads_a_lone_zero", "0", 0,
		                "and a lone 0 is the number's only spelling"))
	if radix == 16 and placement.radix_rules & 2:
		spelled.append(("refuses_an_upper_case_digit", "2A", None,
		                "lower-case digits only"))
		spelled.append(("reads_a_lower_case_digit", "2a", 0x2A,
		                "lower-case digits only"))
	if radix == 16 and placement.radix_rules & 4:
		spelled.append(("refuses_a_lower_case_digit", "2a", None,
		                "upper-case digits only"))
		spelled.append(("reads_an_upper_case_digit", "2A", 0x2A,
		                "upper-case digits only"))
	if placement.radix_signs & 1:
		spelled.append(("reads_a_plus_sign", "+42", int("42", radix),
		                "`[plus_sign]` admits a leading +"))
	elif placement.radix_rules or placement.radix_minimal:
		spelled.append(("refuses_a_plus_sign", "+42", None,
		                "a + only where `[plus_sign]` admits one"))
	for name, content, want, why in spelled:
		if len(content) + len(delim) > extent:
			continue
		verdict = (["\tsitu_check_eq({getter}(view, &value), SITU_OK);",
		            f"\tsitu_check_eq(value, {want}u);"]
		           if want is not None else
		           ["\t(void)value;",
		            f"\tsitu_check_eq({ident(prefix, struct.name, 'validate')}"
		            "(view), SITU_ERR_CONSTRAINT);"])
		suite.add(
			f"check_{c_name(struct.name)}_{local}_{name}",
			[
				f"\tuint8_t buf[{extent}u];",
				"\tsitu_msg_t msg;",
				"\tsitu_view_t view = {0};",
				f"\t{ctype} value = 0;",
				"",
				*frame(content),
				"\tsitu_msg_init(&msg, buf, (uint32_t)sizeof buf);",
				f"\tsitu_check_eq({ident(prefix, struct.name, 'view')}"
				f"(&msg, 0, {extent}u, &view), SITU_OK);",
				"",
				*[line.replace("{getter}", getter) for line in verdict],
			],
			[f"/* {placement.path}: {why} (26.1166). */"])


def _field_checks(suite: Suite, resolved: ResolvedSchema, struct: ResolvedStruct,
		entry: Resolved, prefix: str, extent: int) -> None:
	placement = entry.placement
	local     = placement.path[len(struct.name) + 1:]

	if placement.kind in ("element", "reserved"):
		return
	if "." in local and placement.sealed_by is None:
		return		# emitted under the nested struct's own section

	if placement.varint is not None:
		suite.skip(placement.path, "a varint has no fixed extent to check")
		return

	if placement.radix is not None:
		_text_number_checks(suite, struct, entry, prefix)
		return		# no fixed extent, and its getter returns an error rather
				# than a value -- the checks below assume both

	if placement.since is not None:
		_versioned_checks(suite, resolved, struct, entry, prefix, extent)
		return		# same: its getter takes an out-parameter, because there
				# is no value to return when the field is not there

	if placement.delimiters:
		_delimited_checks(suite, struct, entry, prefix, extent)
		return		# it has no `_get` and no fixed extent: the checks below
				# read `size_bits`, which for one of these is the
				# delimiter's own width and not the member's

	# `data_sized` as well, which is the same question with a spelling
	# missing: `u8 d[(n + 1) * 4]` has no scalar accessor either, and this
	# checked it as one -- against a getter the C backend emitted only because
	# it had the same gap in the same place.
	if placement.array_count is not None or placement.sized_by is not None \
			or data_sized(placement):
		_array_checks(suite, resolved, struct, entry, prefix, extent)
		return		# no scalar accessor; the elements are what there is to check
	if placement.scalar is None:
		# Only where a sub-view was emitted. A nested struct whose own extent
		# is unknowable has none, and a check calling one is a check that does
		# not compile -- the generated suite failing to build is the same
		# class of wrong as the header failing to.
		if placement.offset_bits is not None:
			_nested_placement_check(suite, resolved, struct, entry, prefix, extent)
		return		# its interior is checked under its own struct's section
	if placement.offset_bits is None:
		return		# a dynamic offset has no fixed extent to name here, and
				# the structs that have one are unbounded, so no buffer can
				# be sized for them either -- recorded as a skip, not checked
	if placement.kind != "field":
		return		# a marker has no plain getter; its own accessors are shaped
				# by the byte order it carries
	if placement.sealed_by is not None and not placement.unverified_ok:
		return		# reached through the gate; checked by _gate_checks

	_extent_check(suite, struct, entry, prefix, extent)
	_round_trip_check(suite, resolved, struct, entry, prefix, extent)
	_encoding_check(suite, struct, entry, prefix, extent)


def _outside(first: int, last: int) -> str:
	"""`i` is inside the claimed range, written so no comparison is vacuous.

	`i >= 0u` is always true and `-Wtype-limits` says so, which would make
	generated code that a user compiles with the project's own flags fail to
	build.
	"""
	if first == 0:
		return f"i <= {last}u"
	if first == last:
		return f"i == {first}u"
	return f"i >= {first}u && i <= {last}u"


def _getter(struct: ResolvedStruct, placement: Placement, prefix: str,
		view: str = "view") -> str:
	local = c_name(placement.path[len(struct.name) + 1:])
	return f"{ident(prefix, struct.name, local, 'get')}({view})"


def _extent_check(suite: Suite, struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""The map's offset and size claim, checked from outside the accessor.

	Every byte the field claims must be one the getter notices, and no other
	byte may be. That falsifies a wrong offset, a mask that reaches too far and
	a stride that drifted, without assuming anything about how the accessor was
	written.
	"""
	placement = entry.placement
	assert placement.offset_bits is not None, "checked by the caller"

	# A member whose extent the data decides has no byte span to claim:
	# `size_bits` is its *minimum*, which for `u8 value[length - 1]` is zero
	# and makes the range `2..1`. The loop over it never ran, so the check
	# asserted that a getter noticed a change in none of the bytes, and
	# failed for a schema that was right (26.36).
	#
	# What the map says about such a member is a rule rather than a range,
	# which is `_round_trip_check`'s business and the differential drivers'.
	if not placement.is_fixed_size or placement.size_bits == 0:
		return

	first = placement.offset_bits // BITS_PER_BYTE
	last  = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE

	if last >= extent:
		return

	suite.add(
		f"check_{c_name(placement.path)}_occupies_its_claimed_bytes",
		[
			*_acquire(struct, prefix, extent),
			"",
			f"\tconst uint64_t before = (uint64_t){_getter(struct, placement, prefix)};",
			"\tuint32_t i;",
			"\tint noticed = 0;",
			"",
			f"\t/* The map claims bytes {first}..{last}. Each of them must reach",
			"\t * the value, and nothing else may. */",
			f"\tfor (i = {first}u; i <= {last}u; i++) {{",
			"\t\tbuf[i] = (uint8_t)~buf[i];",
			f"\t\tif ((uint64_t){_getter(struct, placement, prefix)} != before) {{",
			"\t\t\tnoticed = 1;",
			"\t\t}",
			"\t\tbuf[i] = (uint8_t)~buf[i];",
			"\t}",
			"\tsitu_check_true(noticed);",
			"",
			"\tfor (i = 0; i < (uint32_t)sizeof buf; i++) {",
			f"\t\tif ({_outside(first, last)}) {{",
			"\t\t\tcontinue;",
			"\t\t}",
			"\t\tbuf[i] = (uint8_t)~buf[i];",
			f"\t\tsitu_check_eq((uint64_t){_getter(struct, placement, prefix)},"
			" before);",
			"\t\tbuf[i] = (uint8_t)~buf[i];",
			"\t}",
		],
		[f"/* {placement.path}: the map claims"
		 f" {entry.vector.get(Axis.OFFSET).render()}"
		 f" {entry.vector.get(Axis.SIZE).render()}.",
		 " *",
		 " * Checked from outside: poke every byte in the buffer and the getter",
		 " * must notice exactly the ones the map named. */"])


def _round_trip_check(suite: Suite, resolved: ResolvedSchema,
		struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""Boundary values, and the claim that writing one moves nothing else.

	`mutate = InPlaceFixed` is a promise that a write touches this field's bytes
	and no others. Nothing checked it, and it is the promise the whole language
	is built to make.
	"""
	placement = entry.placement
	scalar    = placement.scalar
	assert scalar is not None

	if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
		return
	if placement.covered_by or placement.marker is not None:
		return		# a covered write takes the message; checked separately

	# A field that decides where a later member starts is checked too
	# (26.1291). Writing it moves them, so its setter takes the message and
	# bumps the generation (12.3); `example/ble`'s `num` did not compile
	# against the plain call and was declined here (26.36). `taken` below
	# passes the message since 26.306, and the decline outlived its reason:
	# 18 corpus drivers went unchecked in C while C++ and Python checked them.
	if placement.kind != "field" or placement.type_name != scalar.name:
		return		# enum-typed setters take the enum, not an integer

	assert placement.offset_bits is not None, "checked by the caller"
	local  = c_name(placement.path[len(struct.name) + 1:])
	setter = ident(prefix, struct.name, local, "set")
	first  = placement.offset_bits // BITS_PER_BYTE
	last   = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE

	if last >= extent:
		return

	# A field with a constraint is round-tripped at the ends of its domain
	# (26.1294). It was declined from the first version, because `must_eq
	# = 1` means 0 and 255 are not values it can take -- true, and a reason
	# to write other values rather than none: C++, Rust and Python write
	# one, and C's suite never asked whether a constrained field's setter
	# lands on its bytes.
	low, high = declared_value_bounds(placement, resolved.layout.env)
	values = (_boundary_values(scalar) if low is None and high is None
	          else _domain_values(scalar, low, high))
	# A driver's setter takes the message and bumps its generation (12.3),
	# so its signature is not the plain one. This site did not ask, and it
	# only mattered once the emitter stopped under-counting drivers: with
	# `sized_by` alone, `link.units` -- sized by arithmetic -- had the plain
	# setter and this compiled (26.306).
	taken = ("&msg, view"
	         if local in invalidating_members(resolved.structs)[struct.name]
	         else "view")
	body: list[str] = [*_acquire(struct, prefix, extent), ""]
	body.extend([
		"\tuint8_t witness[sizeof buf];",
		"\tuint32_t i;",
		"",
		"\tmemset(buf, 0xA5, sizeof buf);",
	])

	for value in values:
		body.extend([
			"\tmemcpy(witness, buf, sizeof buf);",
			f"\t{setter}({taken}, {value});",
			f"\tsitu_check_eq((uint64_t){_getter(struct, placement, prefix)}, "
			f"(uint64_t)({value}));",
			"",
			"\t/* InPlaceFixed: this field's bytes, and nothing else. */",
			"\tfor (i = 0; i < (uint32_t)sizeof buf; i++) {",
			f"\t\tif ({_outside(first, last)}) {{",
			"\t\t\tcontinue;",
			"\t\t}",
			"\t\tsitu_check_eq(buf[i], witness[i]);",
			"\t}",
			"",
		])

	suite.add(
		f"check_{c_name(placement.path)}_round_trips_in_place",
		body[:-1],
		[f"/* {placement.path}: the map claims mutate="
		 f"{entry.vector.get(Axis.MUTATE).render()}.",
		 " *",
		 " * Every boundary value the type admits must survive a write and a",
		 " * read, and the write must leave every other byte alone. */"])


def _nested_placement_check(suite: Suite, resolved: ResolvedSchema,
		struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""Where a nested struct sits inside its parent.

	Its interior is checked thoroughly, but under its own struct's section --
	against a buffer where it starts at zero. That says nothing about where the
	parent puts it, and mutation testing found the hole: moving every nested
	member one byte late passed the whole generated suite, because each nested
	field still agreed with every other nested field.
	"""
	placement = entry.placement

	if placement.kind != "field":
		return		# a region names bytes its members already own, and has no
				# view of its own to locate
	if placement.offset_bits is None or placement.array_count is not None:
		return
	if placement.sized_by is not None or placement.type_name is None:
		return
	# The third spelling of a counted run, `T x[n / 200]`: neither of the
	# two above, so it was taken for one nested struct and handed a `_view`
	# it does not have (26.188's shape, met again by `unbounded_nest`).
	if data_sized(placement):
		return
	# A run is not a nested struct, however few elements it has. It carried a
	# false `array_count = 1` and was excluded above for the wrong reason; the
	# right one is that a run has `_at`, and `_instance_assertions` is where
	# runs are checked.
	if placement.repeat_while is not None or placement.delimiters:
		return
	if placement.offset_bits % BITS_PER_BYTE != 0:
		return
	if placement.sealed_by is not None:
		return		# reached through the gate, which has its own checks

	# Only where a sub-view exists to call. A nested struct whose extent
	# cannot be measured from its own bytes gets none, and this check had its
	# own idea of when that was -- which is to say it had none.
	nested = resolved.structs.get(placement.type_name or "")
	if nested is not None and not nested.layout.is_fixed_size \
			and not has_computable_extent(resolved.structs, nested):
		suite.skip(placement.path,
		           "its type cannot be measured from its own bytes, so there "
		           "is no sub-view accessor to check")
		return

	local  = c_name(placement.path[len(struct.name) + 1:])
	getter = ident(prefix, struct.name, local, "view")
	offset = placement.offset_bits // BITS_PER_BYTE

	suite.add(
		f"check_{c_name(placement.path)}_starts_where_the_map_says",
		[
			*_acquire(struct, prefix, extent),
			"",
			"\tsitu_view_t inner;",
			"",
			f"\tsitu_check_eq({getter}(view, &inner), SITU_OK);",
			"",
			"\t/* The map's offset, measured from the parent rather than",
			"\t * recomputed from it. */",
			f"\tsitu_check_eq((uint32_t)(inner.base - view.base), {offset}u);",
		],
		[f"/* {placement.path}: the map claims"
		 f" {entry.vector.get(Axis.OFFSET).render()}.",
		 " *",
		 " * Its fields are checked under its own struct, where it begins at",
		 " * zero. Only this says where the parent actually puts it. */"])


def _array_checks(suite: Suite, resolved: ResolvedSchema,
		struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""Element addressing: the stride, and the bound.

	Arrays had no generated check at all. That is the gap mutation testing found
	last: a stride one byte too wide made every element after the first read the
	wrong bytes, and the whole suite -- generated and hand-written alike -- still
	passed. Nothing else here indexes anything, so nothing else could notice.

	Both checks work from outside the accessor. The stride is read as the
	distance between two element bases, not recomputed from the map, so an
	accessor and a check cannot agree by construction.
	"""
	placement = entry.placement
	local     = c_name(placement.path[len(struct.name) + 1:])
	count     = placement.array_count

	# Behind the gate of 14.3, which the scalar branch has always skipped here
	# and this did not: every accessor for a sealed member takes the gate, so a
	# check calling one with a plain view does not compile. It only arose once
	# an array inside a sealed region *had* accessors -- before that the gap
	# was in the emitter and this could not reach it.
	if placement.sealed_by is not None and not placement.unverified_ok:
		return

	if count is None:
		# The same array with its count in the message. It has a stride to
		# drift just as the constant-count one does, and reaching it means
		# writing the driver first -- which is why this returned instead, and
		# why the shape that broke in four backends at once had no check here
		# either.
		_run_element_check(suite, struct, entry, prefix, extent)
		return
	if count < 2:
		return		# too short for a stride to exist

	scalar = placement.scalar
	if scalar is not None:
		if scalar.bits == BITS_PER_BYTE:
			return	# a byte array is handed out as a pointer, not indexed
		if placement.offset_bits is None:
			# The check writes its pattern at the offset the map implies, and
			# a member the message places has no such offset to imply one.
			# `_element_encoding_check` asserted this was "checked by the
			# caller" and the caller checked `sealed_by`, the count and the
			# element width -- never this. A fixed-count array of wide
			# scalars behind a variable-length member reached it and
			# `gen-checks` died on the assertion (26.262).
			suite.skip(placement.path, "is placed by the message, so there "
			           "is no static offset to write a stride pattern at")
			return
		_element_encoding_check(suite, struct, entry, prefix, extent, count)
		return

	nested = resolve_element_struct(placement)
	if nested is None:
		return

	# The stride is `SIZE_FIXED`, and that macro is emitted only for a struct
	# that has one -- `_size_constants` withholds it from a variable-length
	# element deliberately, because "pretending otherwise would hand a caller
	# a number that is wrong for every message but the shortest". An array of
	# such elements reached here and named the macro anyway, so `gen-checks`
	# emitted a suite that did not compile.
	#
	# The scalar branch above already guards its own version of this. This is
	# the same question one type along, and the shape 26.262 records: an
	# assertion about what the caller checked, where the caller checked
	# something else.
	element = resolved.structs.get(nested)
	if element is None or not element.layout.is_fixed_size:
		suite.skip(placement.path, f"has elements of `{nested}`, whose size "
		           "the data decides, so there is no stride to measure")
		return

	at = ident(prefix, struct.name, local, "at")
	suite.add(
		f"check_{c_name(placement.path)}_elements_are_one_stride_apart",
		[
			*_acquire(struct, prefix, extent),
			"",
			"\tsitu_view_t first;",
			"\tsitu_view_t second;",
			"",
			f"\tsitu_check_eq({at}(view, 0u, &first), SITU_OK);",
			f"\tsitu_check_eq({at}(view, 1u, &second), SITU_OK);",
			"",
			"\t/* The distance between consecutive elements is the element size,",
			"\t * measured rather than recomputed. */",
			"\tsitu_check_eq((uint32_t)(second.base - first.base),",
			f"\t                 {macro(prefix, nested, 'SIZE_FIXED')});",
			"",
			f"\t/* And the array ends where it says it does. */",
			f"\tsitu_check_ne({at}(view, {count}u, &second), SITU_OK);",
		],
		[f"/* {placement.path}: {count} elements, and the spacing between them.",
		 " *",
		 " * A stride that drifted puts every element after the first on the",
		 " * wrong bytes while each one still reads and writes consistently, so",
		 " * only the spacing itself falsifies it. */"])


def _element_encoding_check(suite: Suite, struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int, count: int) -> None:
	"""An element past the first, at the bytes its index puts it on.

	Elements wider than a byte are reached by index rather than by pointer, and
	the stride in that accessor was checked by nothing: widening it made every
	element after the zeroth read the wrong bytes while still round-tripping
	against itself. Writing the pattern at the offset the map implies and
	demanding the value back falsifies it.
	"""
	placement = entry.placement
	scalar    = placement.scalar
	assert scalar is not None
	assert placement.offset_bits is not None, "checked by the caller"

	if placement.offset_bits % BITS_PER_BYTE or scalar.bits % BITS_PER_BYTE:
		return
	if placement.endian is ast.Endian.NATIVE:
		return

	index  = count - 1		# the last one: the furthest a drifting stride moves
	stride = scalar.bits // BITS_PER_BYTE
	at     = placement.offset_bits // BITS_PER_BYTE + index * stride
	raw    = _probe_pattern(scalar.bits)
	placed = placed_bytes(at * BITS_PER_BYTE, scalar.bits, raw,
	                       placement.endian, placement.bit_order, False)
	if placed is None or at + stride > extent:
		return

	local  = c_name(placement.path[len(struct.name) + 1:])
	getter = f"{ident(prefix, struct.name, local, 'get')}(view, {index}u)"
	if scalar.signed:
		want, got = (f"(int64_t){_c_signed(_signed_value(raw, scalar.bits))}",
		             f"(int64_t){getter}")
	else:
		want, got = f"(uint64_t){raw:#x}u", f"(uint64_t){getter}"

	body = [*_acquire(struct, prefix, extent), ""]
	body.append(f"\t/* element {index} of {count} sits {index} strides"
	            f" ({index * stride} bytes) past the first. */")
	body.extend(f"\tbuf[{byte}u] = {placed[byte]:#04x}u;" for byte in sorted(placed))
	body.extend(["", f"\tsitu_check_eq({got}, {want});"])

	suite.add(
		f"check_{c_name(placement.path)}_element_lands_on_its_stride",
		body,
		[f"/* {placement.path}[{index}]: the bytes its index puts it on.",
		 " *",
		 " * A stride that drifted leaves element zero right and every other",
		 " * element quietly wrong, so only a later one can tell. */"])


def _run_element_check(suite: Suite, struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""An element of a run the *message* counts, at the bytes its index puts it.

	The constant-count check above writes a pattern and demands the value; this
	one writes the count as well, because there is no element to reach until
	the driver says there is. That extra step is the whole reason this shape
	had no check: `_array_checks` returned on a count it could not read from
	the schema, and the accessor it would have exercised was a scalar getter in
	C and a span of raw bytes in the other three.

	Only where the count can be written from here: a plain scalar driver at a
	byte-aligned constant offset. A varint or a text number decides its own
	width, and a check that guessed it would be asserting the guess.
	"""
	placement = entry.placement
	scalar    = placement.scalar

	if scalar is None or not indexed_elements(placement):
		# A byte run is a pointer and a length, not an index -- but the
		# length still clamps to what the frame holds, which was the last
		# thing here with no check. `u8 data[n]` with an over-large `n`
		# handed back a pointer at the frame base beside a length the message
		# chose, so a reader ran kilobytes past a short frame; the accessor
		# clamps, and `validate` reports. Nothing exercised either, and
		# dropping the clamp (poisoning its `remaining` bound) left the whole
		# suite green.
		_run_length_clamp_check(suite, struct, entry, prefix, extent)
		return
	if placement.offset_bits is None or placement.offset_bits % BITS_PER_BYTE:
		return
	if placement.endian is ast.Endian.NATIVE:
		return

	driver = _writable_driver(struct, placement)
	if driver is None:
		return

	index  = 1		# the first element a drifting stride can move
	stride = scalar.bits // BITS_PER_BYTE
	at     = placement.offset_bits // BITS_PER_BYTE + index * stride
	raw    = _probe_pattern(scalar.bits)
	placed = placed_bytes(at * BITS_PER_BYTE, scalar.bits, raw,
	                       placement.endian, placement.bit_order, False)
	if placed is None or at + stride > extent:
		return

	# Two elements is all this needs, and asking for more of them than the
	# frame holds would have the accessor answer zero -- correctly, and about
	# a different question.
	counted = placed_bytes(driver.offset_bits or 0, driver.scalar.bits
	                        if driver.scalar else 8, index + 1,
	                        driver.endian, driver.bit_order, False)
	if counted is None:
		return

	local  = c_name(placement.path[len(struct.name) + 1:])
	getter = f"{ident(prefix, struct.name, local, 'get')}(view, {index}u)"
	if scalar.signed:
		want, got = (f"(int64_t){_c_signed(_signed_value(raw, scalar.bits))}",
		             f"(int64_t){getter}")
	else:
		want, got = f"(uint64_t){raw:#x}u", f"(uint64_t){getter}"

	body = [*_acquire(struct, prefix, extent), ""]
	body.append(f"\t/* {driver.path} says how many, and this asks for the"
	            f" last of them. */")
	body.extend(f"\tbuf[{byte}u] = {counted[byte]:#04x}u;"
	            for byte in sorted(counted))
	body.append("")
	body.append(f"\t/* element {index} sits one stride ({stride} bytes) past"
	            " the first. */")
	body.extend(f"\tbuf[{byte}u] = {placed[byte]:#04x}u;" for byte in sorted(placed))
	body.extend([
		"",
		f"\tsitu_check_eq((uint64_t){ident(prefix, struct.name, local, 'count')}"
		f"(view), (uint64_t){index + 1}u);",
		f"\tsitu_check_eq({got}, {want});",
	])

	suite.add(
		f"check_{c_name(placement.path)}_element_lands_on_its_stride",
		body,
		[f"/* {placement.path}[{index}]: the bytes its index puts it on, for a",
		 " * count the message carries rather than the schema.",
		 " *",
		 " * The count is written first, because there is no element to reach",
		 " * until the driver says there is -- and asking for the count back is",
		 " * half the check: a stride that drifted moves the elements, and a",
		 " * count that forgot the element width invents them. */"])


def _run_length_clamp_check(suite: Suite, struct: ResolvedStruct,
		entry: Resolved, prefix: str, extent: int) -> None:
	"""A byte run's `_len` must clamp to the frame, not to the field's claim.

	Only where the count can be written from here -- a plain scalar driver at
	a byte-aligned constant offset, the same restriction the element check
	has. The driver is set to a value larger than the frame could hold, and
	the length is required to come back no larger than what remains after the
	run's start. That is what a dropped clamp fails: without it `_len` returns
	the field's full claim.
	"""
	placement = entry.placement
	if placement.sealed_by is not None and not placement.unverified_ok:
		return
	if placement.offset_bits is None or placement.offset_bits % BITS_PER_BYTE:
		return

	# Only a byte run has a `_len` at all. A counted run of *struct* elements
	# reaches here too -- `indexed_elements` is false for both -- and it has a
	# `_span`, not a `_len`, so a check naming `_len` did not compile. Its
	# offsets are a record-run's, held by the element-stride check instead.
	scalar = placement.scalar
	if scalar is None or scalar.bits != BITS_PER_BYTE:
		return

	driver = _writable_driver(struct, placement)
	if driver is None or driver.scalar is None:
		return

	start = placement.offset_bits // BITS_PER_BYTE
	# The largest value the driver can hold, so the claim always exceeds the
	# frame whatever its width.
	claim = (1 << driver.scalar.bits) - 1
	counted = placed_bytes(driver.offset_bits or 0, driver.scalar.bits, claim,
	                        driver.endian, driver.bit_order, False)
	if counted is None:
		return

	local = c_name(placement.path[len(struct.name) + 1:])
	length = ident(prefix, struct.name, local, "len")

	body = [*_acquire(struct, prefix, extent), ""]
	body.append(f"	/* {driver.path} claims the largest count it can hold,"
	            " which the frame cannot satisfy. */")
	body.extend(f"	buf[{byte}u] = {counted[byte]:#04x}u;"
	            for byte in sorted(counted))
	body.extend([
		"",
		"	/* The length is what the frame holds from the run's start, not",
		"	 * what the field claimed. A dropped clamp returns the claim. */",
		f"	situ_check_true({length}(view) <= (uint32_t)(sizeof buf - {start}u));",
	])

	suite.add(
		f"check_{c_name(placement.path)}_length_is_clamped_to_the_frame",
		body,
		[f"/* {placement.path}: the message's own length, held to the frame.",
		 " *",
		 " * A length a message chooses is not one the frame is known to",
		 " * contain, so the accessor clamps it; the clamp is what keeps a",
		 " * reader who skipped validation from running past the buffer. */"])


def _writable_driver(struct: ResolvedStruct, placement: Placement) -> Placement | None:
	"""The field that says how many elements, where a check can write it.

	A plain scalar at a byte-aligned constant offset and nothing else: a varint
	is as wide as its own bytes say, and a text number is digits, so writing
	either from here means reimplementing an encoder inside a check.
	"""
	if placement.sized_by is None:
		return None		# arithmetic over fields, or `remaining`

	for candidate in own_members(struct):
		if candidate.path != f"{struct.name}.{placement.sized_by}":
			continue
		if candidate.scalar is None or candidate.varint is not None:
			return None
		if candidate.radix is not None or candidate.scalar.is_bcd:
			return None
		if candidate.scalar.is_bit_packed or candidate.offset_bits is None:
			return None
		if candidate.offset_bits % BITS_PER_BYTE:
			return None
		return candidate
	return None


def resolve_element_struct(placement: Placement) -> str | None:
	"""The struct name an array's elements have, or None if they are not one."""
	name = placement.type_name
	return name if name and placement.scalar is None else None


def _bcd_probe(digits: int) -> tuple[int, int]:
	"""A BCD probe: (the bytes to write, the number they spell).

	The generic pattern will not do here. Half its nibbles are above nine, and
	a nibble above nine is not a digit -- what a decoder does with one is not
	something a conformance check should be asserting.
	"""
	sequence = [(i % 9) + 1 for i in range(digits)]

	raw   = 0
	value = 0
	for digit in sequence:
		raw   = (raw << 4) | digit
		value = value * 10 + digit
	return raw, value


def _probe_pattern(bits: int) -> int:
	"""A raw bit pattern that differs from its own byte- and bit-reversal."""
	if bits >= BITS_PER_BYTE and bits % BITS_PER_BYTE == 0:
		value = 0
		for byte in PROBE_BYTES[: bits // BITS_PER_BYTE]:
			value = (value << BITS_PER_BYTE) | byte
		return value
	if bits == 1:
		return 1
	return (1 << bits) - 2		# 0b1...10: top bit set, and not a palindrome


def _signed_value(raw: int, bits: int) -> int:
	"""`raw` read as two's complement, which is what the getter must return."""
	return raw - (1 << bits) if raw >= 1 << (bits - 1) else raw


def _c_signed(value: int) -> str:
	"""A C literal for a signed value, including the one C cannot spell.

	There is no negative integer literal for the 64-bit two's-complement
	minimum: `-9223372036854775808` is unary minus applied to a magnitude
	that does not fit a signed type, so a conforming compiler calls the
	constant "so large that it is unsigned" and `-Werror` stops the build.
	`-N - 1` is exact and portable. Found by `std/image.situ`, whose variant
	arm carries the tree's first `i64` (26.79).
	"""
	if value == -(1 << 63):
		return "(-9223372036854775807 - 1)"
	return str(value)


def _encoding_check(suite: Suite, struct: ResolvedStruct, entry: Resolved,
		prefix: str, extent: int) -> None:
	"""A concrete byte pattern, against the value the map says it encodes.

	Without this every generated check is symmetric: `_extent_check` asks which
	bytes a field reaches and `_round_trip_check` asks whether the setter and
	the getter agree with each other. Swap the byte order in both and both still
	pass, and byte order is the single thing situ exists to pin down. Mutation
	testing found exactly that -- a generator emitting little-endian loads for
	big-endian fields passed the entire generated suite.

	So: write the bytes, and demand the number.
	"""
	placement = entry.placement
	scalar    = placement.scalar
	assert scalar is not None
	assert placement.offset_bits is not None, "checked by the caller"

	if placement.marker is not None:
		return		# byte order chosen at runtime; no one fixed pattern
	if placement.covered_by:
		return		# reached through the coverage machinery, not a plain read
	if placement.offset_bits + placement.size_bits > extent * BITS_PER_BYTE:
		return

	bits = scalar.bits
	if scalar.is_bcd:
		raw, decoded = _bcd_probe(scalar.digits)
	else:
		raw, decoded = _probe_pattern(bits), None
	placed = placed_bytes(placement.offset_bits, bits, raw,
	                       placement.endian, placement.bit_order,
	                       scalar.is_bit_packed)
	if placed is None:
		suite.skip(placement.path,
		           "native byte order has no fixed encoding to check")
		return

	if scalar.signed:
		want = f"(int64_t){_signed_value(raw, bits)}"
		got  = f"(int64_t){_getter(struct, placement, prefix)}"
	elif decoded is not None:
		want = f"(uint64_t){decoded}u"		# BCD: the digits, not the nibbles
		got  = f"(uint64_t){_getter(struct, placement, prefix)}"
	else:
		want = f"(uint64_t){raw:#x}u"
		got  = f"(uint64_t){_getter(struct, placement, prefix)}"

	order = "bit-packed" if scalar.is_bit_packed else "byte-aligned"
	body  = [*_acquire(struct, prefix, extent), ""]
	body.append(f"\t/* {order}, {bits}-bit, "
	            f"{(placement.endian.value if placement.endian else 'declared')}"
	            f" order at bit {placement.offset_bits}. */")
	for at in sorted(placed):
		body.append(f"\tbuf[{at}u] = {placed[at]:#04x}u;")
	body.append("")
	body.append(f"\tsitu_check_eq({got}, {want});")

	suite.add(
		f"check_{c_name(placement.path)}_decodes_a_known_encoding",
		body,
		[f"/* {placement.path}: these bytes, and therefore this value.",
		 " *",
		 " * The expected bytes are computed from the map's offset and declared",
		 " * order, not from the accessor, so a getter that reads the right",
		 " * bytes in the wrong order fails here and nowhere else. */"])


def _boundary_values(scalar: object) -> list[str]:
	bits   = getattr(scalar, "bits", 8)
	signed = getattr(scalar, "signed", False)
	ctype  = _ctype(scalar)

	# A BCD field's range is decimal, not binary: `bcd2` holds 0 to 99, and
	# writing 255 to it stores digits that are not 255. The setter would
	# encode it, the getter would decode something else, and the round trip
	# would fail for a reason that is the check's fault rather than the code's.
	if getattr(scalar, "is_bcd", False):
		return [f"({ctype})0", f"({ctype}){scalar.decimal_max}u"]	# type: ignore[attr-defined]

	if signed:
		high = (1 << (bits - 1)) - 1
		low  = -(1 << (bits - 1))
		return [f"({ctype})0", f"({ctype}){high}",
		        f"({ctype})({_c_signed(low)})"]

	return [f"({ctype})0", f"({ctype})0x{(1 << bits) - 1:X}u"]


def _domain_values(scalar: object, low: int | None,
		high: int | None) -> list[str]:
	"""The ends of a constrained field's domain, as C literals (26.1294):
	the declared bounds where they are stated, the type's where not."""
	bits   = getattr(scalar, "bits", 8)
	signed = getattr(scalar, "signed", False)
	ctype  = _ctype(scalar)
	if getattr(scalar, "is_bcd", False):
		floor, ceiling = 0, scalar.decimal_max		# type: ignore[attr-defined]
	elif signed:
		floor, ceiling = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
	else:
		floor, ceiling = 0, (1 << bits) - 1
	ends = sorted({floor if low is None else max(low, floor),
	               ceiling if high is None else min(high, ceiling)})
	return [f"({ctype})({_c_signed(value)})" if value < 0
	        else f"({ctype}){value}{'' if signed else 'u'}" for value in ends]


def _ctype(scalar: object) -> str:
	bits   = getattr(scalar, "bits", 8)
	signed = getattr(scalar, "signed", False)
	width  = next((w for w in WORD_WIDTHS if bits <= w), 64)
	return f"{'int' if signed else 'uint'}{width}_t"


def _break_to(placement: Placement, wrong: int) -> list[str] | None:
	"""Statements setting this member's bits to `wrong`, leaving the rest.

	Read-modify-write rather than a store, because a member narrower than a
	byte shares one with its neighbours: storing would break theirs too, and
	the refusal that followed would be true of the wrong field.

	`placed_bytes` puts the value where this member's own byte order and bit
	order say it goes, so this is the one place that has to know either --
	which is why the three checks that break a field all come through here
	rather than each spelling the arithmetic.

	`None` where the member's bits cannot be placed at all.
	"""
	if placement.offset_bits is None or not placement.size_bits:
		return None

	packed = bool(placement.scalar and placement.scalar.is_bit_packed)
	placed = placed_bytes(placement.offset_bits, placement.size_bits, wrong,
	                       placement.endian, placement.bit_order, packed)
	mask = placed_bytes(placement.offset_bits, placement.size_bits,
	                     (1 << placement.size_bits) - 1,
	                     placement.endian, placement.bit_order, packed)
	if placed is None or mask is None:
		return None

	return [f"\tbuf[{at}u] = (uint8_t)((buf[{at}u] & "
	        f"(uint8_t)~{mask[at]:#04x}u) | {placed[at]:#04x}u);"
	        for at in sorted(mask)]


def _break_reaches(placement: Placement, extent: int) -> bool:
	"""Whether every byte `_break_to` would write is inside the frame."""
	if placement.offset_bits is None or not placement.size_bits:
		return False
	last = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	return last < extent


def _baseline(resolved: ResolvedSchema, struct: ResolvedStruct,
		extent: int, inside: str | None = None) -> list[str] | None:
	"""Statements making the buffer satisfy every constraint the struct has.

	Without this a constraint check can only show that a wrong value is
	refused, which for `must_be_one` is vacuous -- a zeroed buffer already
	breaks it, so the check would pass against a validator that did nothing.
	Establishing that the *right* value is accepted first is what gives the
	refusal meaning.

	`inside` is the arm the check about to be built lives in, and the arms
	are the reason this takes an argument at all. A member of an arm is in
	the message only when the discriminant selects that arm, so satisfying
	every arm's constraints at once writes several mutually exclusive
	layouts over each other: Modbus has ten exception arms sharing one byte,
	and the baseline set that byte ten times. Only the selected arm's
	members belong here; the rest are not in this message.

	`None` when some constraint cannot be satisfied from here, because a
	baseline that is not actually valid would make every check built on it
	assert the wrong thing.
	"""
	writes: list[str] = []
	carried = selected_arms(resolved, struct, inside)
	if no_baseline_stands(resolved, struct, carried):
		return None

	for entry in struct.entries:
		placement = entry.placement
		if placement.offset_bits is None or not placement.size_bits:
			continue
		# A TEXT NUMBER's bytes are digits, and a zeroed buffer holds none:
		# `hex u32 ino[8]` reads eight NULs, which is not a number in any
		# radix, so `validate` refuses a fixture nothing had broken yet.
		# `cpio_header` is thirteen of these around one pinned magic, and
		# the control this baseline exists to support could not hold for it.
		digits = digit_pattern(resolved, struct, placement)
		if digits is not None:
			if placement.offset_bits % BITS_PER_BYTE:
				return None
			at = placement.offset_bits // BITS_PER_BYTE
			if at + len(digits) > extent:
				return None
			writes.extend(f"\tbuf[{at + i}u] = {byte:#04x}u;"
			              for i, byte in enumerate(digits))
			continue

		# A pinned byte RUN, before the array skip below, because all three
		# spellings of one are arrays and the skip took every one of them.
		# That left the baseline claiming a validity it did not have:
		# `edges.sig` is `u8 sig[4] [must_eq = "WOZ2"]`, so the buffer this
		# builds failed `validate` before any check had broken anything --
		# and every check built on it asserted `SITU_OK` about a buffer that
		# was already refused.
		run = required_run(placement) or class_run(placement)
		if run is not None:
			if placement.offset_bits % BITS_PER_BYTE:
				return None
			at = placement.offset_bits // BITS_PER_BYTE
			if at + len(run) > extent:
				return None
			writes.extend(f"\tbuf[{at + i}u] = {byte:#04x}u;"
			              for i, byte in enumerate(run))
			continue

		if placement.array_count is not None or placement.sized_by is not None:
			continue
		if "[]" in placement.path:
			continue		# an array element; see _reserved_checks

		# Not this message's arm, so not this message's constraint.
		held = enclosing_arm(struct, placement)
		if held is not None and held[1].member not in carried:
			continue

		value = required_pattern(resolved, struct, placement)
		if value in (None, 0):
			continue		# nothing to write: the buffer starts zeroed
		assert value is not None

		placed = placed_bytes(placement.offset_bits, placement.size_bits, value,
		                       placement.endian, placement.bit_order,
		                       bool(placement.scalar and placement.scalar.is_bit_packed))
		if placed is None:
			return None
		if max(placed) >= extent:
			return None

		writes.extend(f"\tbuf[{at}u] |= {placed[at]:#04x}u;"
		              for at in sorted(placed) if placed[at])

	return writes


def _validate_checks(suite: Suite, schema: ast.Schema,
		resolved: ResolvedSchema, struct: ResolvedStruct,
		prefix: str, extent: int) -> None:
	"""Each declared constraint must actually refuse a buffer that breaks it.

	The wrong value is computed here rather than read back through a getter: a
	nested field has no accessor in the enclosing struct, and a check that
	needed one would silently skip exactly the fields most worth checking.
	"""
	from situc.expr import evaluate

	env = resolved.layout.env

	if _baseline(resolved, struct, extent) is not None:
		_reserved_checks(suite, resolved, struct, prefix, extent)
		_enum_checks(suite, schema, resolved, struct, prefix, extent)

	validate = ident(prefix, struct.name, "validate")

	for entry in struct.entries:
		placement = entry.placement
		must_eq   = next((attr for attr in placement.attrs
		                  if attr.name == "must_eq"), None)

		# A pin reaches this loop two ways: `[must_eq = ...]` written on the
		# member, and `pinned_runs` carried by a byte run whose value the
		# schema states -- an enum over runs, or `[must_eq = "BM"]`, which
		# the solver folds into the same field. A reserved run is the third
		# and belongs to `_reserved_checks`, which names it a preamble.
		pinned = bool(required_run(placement, every=True))
		if must_eq is None and not (pinned and placement.kind != "reserved"):
			continue
		if must_eq is not None and must_eq.value is None:
			continue

		if placement.offset_bits is None \
				or measured_from_a_moving_base(placement):
			suite.skip(placement.path,
			           "its pinned value sits at an offset the message chooses,"
			           " so this cannot write one buffer that breaks it")
			continue

		if not _break_reaches(placement, extent):
			suite.skip(placement.path,
			           "its pinned value lies outside the frame this check"
			           " builds")
			continue

		if selected_by_a_peek(struct, placement):
			suite.skip(placement.path,
			           "breaking it selects another arm, which is no refusal")
			continue

		if recursion_is_not_in_the_minimum(resolved.structs, struct):
			suite.skip(placement.path,
			           "the minimum leaves out a member that closes a cycle")
			continue

		# A `must_eq` inside a variant arm is a constraint on bytes that are
		# only in the message when the discriminant selects that arm -- the
		# same thing the reserved and enum checks below had to learn.
		prelude = _prelude(resolved, struct, placement, extent)
		if prelude is None:
			suite.skip(placement.path,
			           "the arm holding it cannot be selected from here")
			continue

		# A run pinned to BYTES is broken by the byte the pin does not admit,
		# not by a number: `"BM"` has no integer to add one to, and a schema
		# that pins several alternatives needs a value outside every one.
		if pinned:
			body = _pinned_run_body(struct, placement, prefix, extent, prelude)
			if body is None:
				suite.skip(placement.path,
				           "its pinned run does not start on a byte, or the"
				           " schema admits every first byte")
				continue
			shown = _pins_shown(placement)
			suite.add(
				f"check_{c_name(placement.path)}_must_eq_is_enforced",
				body,
				[f"/* {placement.path} is pinned to {shown}, which is",
				 " * malleability control rather than pedantry (section 8.8):",
				 " * a value the schema does not admit has to be refused on",
				 " * parse. */"])
			continue

		assert must_eq is not None and must_eq.value is not None
		try:
			demanded = evaluate(must_eq.value, env)
		except Exception:	# noqa: BLE001 - a constraint we cannot fold is one we cannot break
			suite.skip(placement.path, "its `must_eq` is not a compile-time value")
			continue

		# Any width, and the width is why this goes through `_break_to`: it
		# used to write one byte and skip every member that was not exactly
		# one byte wide, silently -- so `bmp.signature`, `sqlite.magic` and
		# `image_header.format_version` were all pinned and none was tested.
		# Adding one wraps inside the member's own width, so the result
		# differs from the demanded value for every width above zero.
		wrong  = (demanded + 1) & ((1 << placement.size_bits) - 1)
		broken = _break_to(placement, wrong)
		if broken is None:
			suite.skip(placement.path,
			           "its bits are not ones this can place a value into")
			continue

		suite.add(
			f"check_{c_name(placement.path)}_must_eq_is_enforced",
			[
				*_acquire(struct, prefix, extent),
				"",
				*(prelude + [""] if prelude else []),
				# The control, which this check did not have: without it a
				# refusal below proves nothing, because a fixture the schema
				# already refuses refuses this too.
				f"\tsitu_check_eq({validate}(view), SITU_OK);",
				"",
				f"\t/* The schema demands {demanded}; anything else must be refused. */",
				*broken,
				f"\tsitu_check_eq({validate}(view),",
				"\t                 SITU_ERR_CONSTRAINT);",
			],
			[f"/* {placement.path} declares `must_eq`, which is malleability",
			 " * control rather than pedantry (section 8.8): a value the schema",
			 " * does not admit has to be refused on parse. */"])


def _enum_checks(suite: Suite, schema: ast.Schema,
		resolved: ResolvedSchema, struct: ResolvedStruct,
		prefix: str, extent: int) -> None:
	"""An enum field admits its members and, with `default = error`, nothing else.

	Section 8.7 says so and every backend emitted it as a comment until three of
	them were compared. This is what keeps it true.
	"""
	validate = ident(prefix, struct.name, "validate")

	for entry in struct.entries:
		placement = entry.placement
		values    = resolved.layout.env.enums.get(placement.type_name or "")

		if not values or "[]" in placement.path:
			continue
		if placement.offset_bits is None \
				or measured_from_a_moving_base(placement):
			suite.skip(placement.path,
			           "it sits at an offset the message chooses, so this"
			           " cannot write one buffer that breaks it")
			continue
		if not _break_reaches(placement, extent):
			suite.skip(placement.path,
			           "it lies outside the frame this check builds")
			continue

		decl = next((held for held in resolved.layout.env.enums
		             if held == placement.type_name), None)
		if decl is None:
			continue

		# `default = pass` says an unknown value is accepted, which is exactly
		# what section 8.7 offers it for -- IANA keeps assigning numbers, and
		# a receiver refusing tomorrow's would refuse tomorrow's traffic. This
		# emitted the rejection check regardless of the policy, so a schema
		# that used the escape hatch failed a test asserting it had not.
		if passes_unknown(schema, placement.type_name):
			continue

		# A value no member names. Walking up from zero finds one unless the
		# enum covers its whole width, in which case there is nothing to
		# reject -- and that is a fact about the schema worth stating rather
		# than a check to drop in silence.
		#
		# The range is the MEMBER's width, not a byte. It was 256 whatever
		# the field held, beside a gate that skipped anything wider than a
		# byte, so `ethernet.ethertype`, `mqtt.packet.kind` and twenty-one
		# others declared their members and had nobody check that a value
		# outside them was refused.
		taken   = set(values.values())
		unknown = next((v for v in range(1 << placement.size_bits)
		                if v not in taken), None)
		if unknown is None:
			suite.skip(placement.path,
			           f"`{placement.type_name}` names every value its"
			           f" {placement.size_bits} bits can hold, so there is"
			           " none to reject")
			continue

		# An enum inside a variant arm is read only when the discriminant
		# selects that arm. Ten Modbus exception arms share one byte and each
		# had a check that wrote an unknown value there while the discriminant
		# still named a different arm -- so the byte was somebody else's, and
		# `validate` was right to accept it.
		prelude = _prelude(resolved, struct, placement, extent)
		if prelude is None:
			suite.skip(placement.path,
			           "the arm holding it cannot be selected from here")
			continue

		broken = _break_to(placement, unknown)
		if broken is None:
			suite.skip(placement.path,
			           "its bits are not ones this can place a value into")
			continue

		suite.add(
			f"check_{c_name(placement.path)}_rejects_a_value_no_member_names",
			[
				*_acquire(struct, prefix, extent),
				"",
				*prelude,
				f"\tsitu_check_eq({validate}(view), SITU_OK);",
				"",
				f"\t/* {unknown} names no member of `{placement.type_name}`. */",
				*broken,
				f"\tsitu_check_eq({validate}(view), SITU_ERR_CONSTRAINT);",
			],
			[f"/* {placement.path} is a `{placement.type_name}`, which rejects",
			 " * unknown values (section 8.7). A field declared to admit a"
			 f" handful",
			 " * of values that takes all 256 is not the field the schema"
			 " described. */"])


def _select_arm(struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str] | None:
	"""Statements putting the discriminant where this member exists.

	Empty where the member is not inside a variant arm at all -- which is
	every member of every struct in this repository until an ICMP message
	grew one. None where the arm cannot be selected from here, so the caller
	drops the check rather than asserting about bytes nobody selected.
	"""
	found = selected_arm(struct, placement)
	if found is None:
		return []

	variant, arm = found
	if arm.value is None:
		return None			# the default arm: no value selects it

	held = next((entry.placement for entry in struct.entries
	             if entry.placement.name == variant.discriminant), None)
	if held is None or held.offset_bits is None or held.scalar is None:
		return None

	placed = placed_bytes(held.offset_bits, held.size_bits, arm.value,
	                       held.endian, held.bit_order,
	                       held.scalar.is_bit_packed)
	if placed is None or max(placed) >= extent:
		return None

	mask = placed_bytes(held.offset_bits, held.size_bits,
	                     (1 << held.size_bits) - 1, held.endian, held.bit_order,
	                     held.scalar.is_bit_packed)
	if mask is None:
		return None

	# Clear the discriminant's bits and write the value, rather than OR the
	# value in. The baseline has already been here -- an enum discriminant
	# with `default = error` gets its lowest member written, to make the
	# buffer valid -- and OR-ing `0x02` over that `0x01` selects arm three.
	return [f"\t/* Select the arm this member is in: "
	        f"{variant.discriminant} = {arm.value}. */",
	        *(f"\tbuf[{at}u] = {placed[at]:#04x}u;" if mask[at] == 0xFF
	          else f"\tbuf[{at}u] = (uint8_t)((buf[{at}u] & "
	               f"(uint8_t)~{mask[at]:#04x}u) | {placed[at]:#04x}u);"
	          for at in sorted(mask))]


def _prelude(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int) -> list[str] | None:
	"""The buffer as a check on this member needs it before breaking it.

	Two things, and they used to be asked in three places and answered in
	one: every constraint that applies to *this* message satisfied, and the
	arm this member lives in selected. A member inside an arm needs both --
	the baseline that satisfies its siblings, and the discriminant that puts
	them in the message at all -- and the enum checks had neither, so ten
	Modbus checks asserted that `validate` would refuse a byte belonging to
	an arm nobody had selected.

	`None` where the arm cannot be selected from here, so the caller drops
	the check rather than asserting about bytes nobody selected.
	"""
	select = _select_arm(struct, placement, extent)
	if select is None:
		return None

	found  = enclosing_arm(struct, placement)
	inside = found[1].member if found is not None else None
	base   = _baseline(resolved, struct, extent, inside)
	if base is None:
		return None

	reach = _reach_version(struct, extent)
	if reach is None:
		return None

	lines: list[str] = []
	if base:
		lines += ["\t/* Every constraint satisfied, so a refusal below is",
		          "\t * about the field this check breaks and nothing else. */",
		          *base, ""]
	lines += reach
	lines += select
	return lines


def _reach_version(struct: ResolvedStruct, extent: int) -> list[str] | None:
	"""Put the version field where every versioned member is present.

	The same job `_select_arm` does for an arm, and it was missing for the
	same reason: a member behind `[since = 3]` is not in a message whose
	version byte is zero, so a check that poked its bytes and asserted
	`validate` would refuse them was asserting about a field the message does
	not carry. `validate` accepted it, correctly.

	The highest version in the struct rather than this member's own, so the
	baseline above -- which satisfies every versioned member's constraints --
	describes a message that actually exists.
	"""
	versioned = [held.placement.since for held in struct.entries
	             if held.placement.since is not None]
	if not versioned:
		return []

	name = next((held.placement.version_field for held in struct.entries
	             if held.placement.version_field is not None), None)
	held = next((held.placement for held in struct.entries
	             if held.placement.name == name), None)
	if held is None or held.offset_bits is None or held.scalar is None:
		return None

	placed = placed_bytes(held.offset_bits, held.size_bits, max(versioned),
	                       held.endian, held.bit_order, held.scalar.is_bit_packed)
	if placed is None or max(placed) >= extent:
		return None

	return [f"\t/* Version {max(versioned)}, so every versioned member is here. */",
	        *(f"\tbuf[{at}u] = {placed[at]:#04x}u;" for at in sorted(placed)),
	        ""]


def _pinned_run_body(struct: ResolvedStruct, placement: Placement,
		prefix: str, extent: int,
		prelude: list[str]) -> list[str] | None:
	"""`preamble u8[2] = "\\x0d\\x0a"`: the bytes are the constraint.

	Broken BY CONSTRUCTION rather than by writing all-ones and hoping it
	differs: the first byte is set to a value no alternative begins with, so
	the poke is wrong for every pin the schema admits and stays wrong for
	one nobody has written yet. The all-ones poke was right for `\\r\\n`
	and would have been vacuous for a preamble pinned to 0xffff.

	`None` where the run does not start on a byte, or where the schema has
	taken all 256 first bytes -- neither is reachable from anything here,
	and a check that cannot break its subject is worse than none.
	"""
	runs = required_run(placement, every=True)
	if not runs or placement.offset_bits is None \
			or measured_from_a_moving_base(placement):
		return None
	if placement.offset_bits % BITS_PER_BYTE:
		return None

	at = placement.offset_bits // BITS_PER_BYTE
	if at >= extent:
		return None

	taken = {run[0] for run in runs if run}
	wrong = next((one for one in range(256) if one not in taken), None)
	if wrong is None:
		return None

	shown    = _pins_shown(placement)
	validate = ident(prefix, struct.name, "validate")

	body = [*_acquire(struct, prefix, extent), "", *prelude]
	body.append(f"\tsitu_check_eq({validate}(view), SITU_OK);")
	body.append("")
	body.append(f"\t/* {placement.path} is pinned to {shown}; the byte below")
	body.append("\t * begins none of them. */")
	body.append(f"\tbuf[{at}u] = {wrong:#04x}u;")
	body.append(f"\tsitu_check_eq({validate}(view), SITU_ERR_CONSTRAINT);")

	return body


def _pinned_run_check(struct: ResolvedStruct, placement: Placement,
		prefix: str, extent: int,
		prelude: list[str]) -> tuple[str, list[str], list[str]] | None:
	"""The preamble form: a reserved run, named for the pin it enforces."""
	body = _pinned_run_body(struct, placement, prefix, extent, prelude)
	if body is None:
		return None

	shown = _pins_shown(placement)
	return (
		f"check_{c_name(placement.path)}_preamble_is_enforced",
		body,
		[f"/* {placement.path} is a preamble pinned to {shown} (0052).",
		 " *",
		 " * Fixed bytes no accessor reaches, so the only thing that can",
		 " * check them is `validate`. A receiver that ignores them lets a",
		 " * sender vary bytes the format states, which is section 8.8's",
		 " * argument for reserved bits and holds the same way here. */"],
	)


def _pins_shown(placement: Placement) -> str:
	"""The pinned bytes as a reader of the generated file would write them."""
	runs = required_run(placement, every=True)
	return " or ".join(render_delimiter(run).strip("`") for run in runs)


def _reserved_checks(suite: Suite, resolved: ResolvedSchema, struct: ResolvedStruct,
		prefix: str, extent: int) -> None:
	"""Reserved bits are a constraint, and section 8.8 says why.

	They are malleability control: a receiver that ignores them lets a sender
	vary bytes the format says are fixed, which is a signature-bypass primitive
	in anything authenticated. Nothing generated checked them, and `must_be_one`
	in particular had a validator that had never run against a valid buffer.
	"""
	validate = ident(prefix, struct.name, "validate")

	for entry in struct.entries:
		placement = entry.placement
		policy    = reserved_policy(placement)

		if policy is None or placement.offset_bits is None \
				or measured_from_a_moving_base(placement) \
				or not placement.size_bits:
			continue

		# A field inside an array element is not validated by the enclosing
		# struct, deliberately: walking every element on every parse is a cost
		# the caller should choose, so `validate` on the element type is where
		# that check lives. Demanding it here would fail a design decision
		# rather than a bug.
		if "[]" in placement.path:
			continue
		if placement.offset_bits + placement.size_bits > extent * BITS_PER_BYTE:
			continue

		# A member inside a variant arm is only in the message when the
		# discriminant selects that arm, so the poke below has to select it
		# first. Without this the check flipped bytes belonging to whichever
		# arm a zeroed discriminant picks and asserted that `validate` would
		# refuse them -- an assertion about the wrong bytes, which passed only
		# as long as no schema had a reserved field inside an arm.
		# An arm this build cannot NAME is not an arm it can select, and
		# `enclosing_arm` reports both as "no arm" -- so `_prelude`
		# returned an empty list rather than None and the check went out
		# unguarded. For `case 1: reserved u8 [must_be_zero];` the layout
		# calls the arm's member `s.body.arm` and the placement
		# `s.body.<reserved0>`, so no arm ever matches: this poked the
		# field in a message whose zeroed discriminant selects the other
		# arm and asserted a refusal that correctly never came (26.839).
		if inside_an_unresolved_arm(struct, placement):
			suite.skip(placement.path,
			           "it is inside a variant arm this build cannot name, "
			           "so no message can be built that carries it")
			continue

		prelude = _prelude(resolved, struct, placement, extent)
		if prelude is None:
			continue

		# A `preamble` is a reserved run pinned to BYTES (0052), and it has
		# no bit policy at all -- `reserved_policy` returns its default,
		# `must_be_zero`, which is a policy the schema does not declare. The
		# check below then named and commented one, and broke the run by
		# writing all-ones: right for `\r\n` by luck, and vacuous for a
		# preamble pinned to 0xffff. What it enforces is the pin.
		if placement.pinned_runs:
			pinned = _pinned_run_check(struct, placement, prefix, extent,
			                           prelude)
			if pinned is not None:
				suite.add(*pinned)
			continue

		# Break exactly this field: the bits it owns, flipped away from what the
		# policy demands. Everything else stays at the baseline, so a refusal
		# can only be about this one.
		wrong  = 0 if policy == "must_be_one" else (1 << placement.size_bits) - 1
		broken = _break_to(placement, wrong)
		if broken is None:
			continue

		body = [*_acquire(struct, prefix, extent), "", *prelude]
		body.append(f"\tsitu_check_eq({validate}(view), SITU_OK);")
		body.append("")
		body.append(f"\t/* {placement.path} declares {policy}. */")
		body.extend(broken)
		body.append(f"\tsitu_check_eq({validate}(view), SITU_ERR_CONSTRAINT);")

		suite.add(
			f"check_{c_name(placement.path)}_{policy}_is_enforced",
			body,
			[f"/* {placement.path} is reserved [{policy}].",
			 " *",
			 " * Section 8.8: reserved bits are malleability control, not",
			 " * pedantry. A receiver that ignores them lets a sender vary bytes",
			 " * the format calls fixed, which is a bypass primitive in anything",
			 " * authenticated. */"])


def _coverage_checks(suite: Suite, schema: ast.Schema,
		resolved: ResolvedSchema, struct: ResolvedStruct,
		prefix: str, extent: int) -> None:
	"""`auth = Covered(o)` is a claim that writing marks `o` stale.

	One check per obligation, not one per struct. The old version took the
	first covered field and the first tag and paired them, which is right only
	while a struct carries exactly one obligation -- with a tag and an
	invariant side by side it wrote through a field the invariant covers and
	then asserted the *tag* had gone dirty.
	"""
	held = obligations(schema, struct)
	if not held:
		return

	for one in held:
		if one.kind == "tag":
			# `local`, not `name`: a tag a NESTED member carries is reached
			# through its path, so `signed_whole`'s inner obligation is
			# `situ_signed_whole_piece_part_sig_covered`. The leaf is the
			# MACRO's spelling and this named a function with it (26.464).
			#
			# And only where the header declares the helper (26.575): a tag
			# behind a member whose extent the emitter cannot measure gets
			# no `_covered`, and this suite is compiled.
			helper = ident(prefix, struct.name, c_name(one.local), "covered")
			if suite.declared and helper not in suite.declared:
				suite.skip(f"{struct.name}.{one.local}",
				           "no _covered: this build declares none")
				continue
			_span_check(suite, resolved, struct, prefix, extent, one.local)

	_dirty_mask_check(suite, struct, held, prefix, extent)

	for one in held:
		# A field this obligation covers, with a setter to write it through.
		# An array or a nested struct is reached by pointer and marks nothing
		# by itself, so there is no call here to make.
		entry = next((entry for entry in struct.entries
		              if one.label in entry.placement.covered_by
		              and entry.placement.scalar is not None
		              and entry.placement.kind == "field"
		              # Not a `parameter`, and not a nested member's
		              # interior at a dynamic offset: neither has a setter
		              # on this struct, for the reasons 26.818 gives. This
		              # is the SIXTH place that enumerates a covered write
		              # -- four backends, the differ, and here -- and it
		              # was found by the corpus gaining `blocked_arg`,
		              # which is what that construct is for (26.821).
		              and not entry.placement.parameter
		              and not inside_a_nested_member(
		                  struct, resolved.structs, entry.placement)
		              and entry.placement.array_count is None
		              and entry.placement.sized_by is None
		              and entry.placement.sealed_by is None
		              and entry.vector.get(Axis.MUTATE).base == "InPlaceFixed"),
		             None)
		if entry is None:
			continue

		local  = c_name(entry.placement.path[len(struct.name) + 1:])
		setter = ident(prefix, struct.name, local, "set")
		ctype  = _ctype(entry.placement.scalar)
		# As above: the accessor is named by the path and the bit by the
		# leaf, and the two differ exactly when a nested member holds the
		# obligation.
		name  = c_name(one.local)
		stale = _stale_test(struct, one, prefix)
		why   = _why_stale(one)

		# EVERY obligation the write marks, not just the one this case is
		# named for. `signed_whole.piece.a` sits inside the inner
		# authenticated region and the outer one, so its setter marks two
		# bits -- and a case that discharged one and then asserted the
		# message was transmittable asserted something false. It could
		# not say so: the file did not compile, for the unrelated reason
		# 26.464 fixes, so this was written and never once run (26.466).
		#
		# In `obligations()` order, which is layout order, which puts a
		# nested struct's tag before the enclosing struct's trailing one.
		# That is the order these must be discharged in -- the outer tag
		# covers the bytes the inner one occupies, so finalizing outward
		# first would seal a tag that is about to change. Stated because
		# it is a property of the layout rather than of this loop.
		marks = [other for other in held
		         if other.label in entry.placement.covered_by]

		suite.add(
			f"check_{c_name(struct.name)}_covered_write_marks_{name}",
			[
				*_acquire(struct, prefix, extent),
				"",
				"\tsitu_check_eq(situ_msg_transmittable(&msg), SITU_OK);",
				"",
				f"\t{setter}(&msg, view, ({ctype})1);",
				"",
				f"\tsitu_check_true({stale});",
				"\tsitu_check_eq(situ_msg_transmittable(&msg), SITU_ERR_TAG);",
				"",
				*([] if len(marks) == 1 else
				  [f"\t/* The write marks {len(marks)} obligations, innermost",
				   "\t * first; the message is transmittable once all of them",
				   "\t * are discharged and not before. */"]),
				*[f"\t{_discharge(struct, other, prefix)}" for other in marks],
				f"\tsitu_check_false({stale});",
				"\tsitu_check_eq(situ_msg_transmittable(&msg), SITU_OK);",
			],
			[f"/* {entry.placement.path} is Covered({one.label}).",
			 f"\t * {why} */"])


def _stale_test(struct: ResolvedStruct, one: Obligation,
		prefix: str) -> str:
	"""Whether this obligation is outstanding, in its own vocabulary."""
	verb = "is_dirty" if one.kind == "tag" else "is_stale"
	return f"{ident(prefix, struct.name, c_name(one.local), verb)}(&msg)"


def _discharge(struct: ResolvedStruct, one: Obligation, prefix: str) -> str:
	"""The call that clears it.

	A recompute takes the view as well: it WRITES bytes, where finalize
	only reads them and stores a tag it was handed.
	"""
	if one.kind == "tag":
		return f"{ident(prefix, struct.name, c_name(one.local), 'finalize')}(&msg);"
	return (f"{ident(prefix, struct.name, c_name(one.local), 'recompute')}"
	        "(&msg, view);")


def _why_stale(one: Obligation) -> str:
	if one.kind == "tag":
		return ("Section 14.2 says a write to it leaves the tag stale and "
		        "the\n\t * message refuses to be transmittable until "
		        "finalize puts it right.")
	return ("Section 16.1 says a write to it leaves the derived field "
	        "stale\n\t * and the message refuses to be transmittable "
	        "until recompute puts it right.")


def _dirty_mask_check(suite: Suite, struct: ResolvedStruct,
		held: list[Obligation], prefix: str, extent: int) -> None:
	"""`DIRTY_MASK` names every obligation this struct carries, and only those.

	It is a constant for callers rather than something generated code consumes,
	the way `SIZE_FIXED` is -- a message may hold several structs, and
	`situ_msg_transmittable` answers for all of them at once, so asking about
	one struct's obligations means masking. Nothing tested that the mask
	covered the right bits, and a deliberate off-by-one in it went unnoticed.

	Tags *and* invariants, because they share the dirty word. A mask over the
	tags alone would leave a struct able to be stale in a way its own mask
	cannot express.
	"""
	if not held:
		return

	mask = macro(prefix, struct.name, "DIRTY_MASK")
	# `local`, as the emitter names it: a nested obligation's bit is
	# `SITU_TWIN_SIGS_LEFT_SIG_DIRTY`, and the leaf names nothing.
	bits = [macro(prefix, struct.name, c_name(one.local), one.suffix)
	        for one in held]

	body = [*_acquire(struct, prefix, extent), ""]
	body.append(f"\t/* Every one of this struct's {len(held)} obligation(s)"
	            " is in the mask. */")
	for bit in bits:
		body.append(f"\tsitu_check_eq({mask} & {bit}, {bit});")
	body.extend([
		"",
		"\t/* And nothing else is: marking them all makes the message exactly",
		"\t * as dirty as the mask says it can be. */",
	])
	for bit in bits:
		body.append(f"\tsitu_msg_mark_dirty(&msg, {bit});")
	body.append(f"\tsitu_check_eq(msg.dirty, {mask});")

	kinds = ", ".join(sorted({one.kind for one in held}))
	suite.add(
		f"check_{c_name(struct.name)}_dirty_mask_names_every_obligation",
		body,
		[f"/* {struct.name} carries {len(held)} obligation(s) ({kinds}), and",
		 "\t * DIRTY_MASK is how a caller asks about them together. A message may",
		 "\t * hold several structs, so `situ_msg_transmittable` is too broad a",
		 "\t * question. */"])


def _span_check(suite: Suite, resolved: ResolvedSchema, struct: ResolvedStruct,
		prefix: str, extent: int, tag: str) -> None:
	"""What the tag's algorithm actually runs over.

	The span is not recomputed here. A region's extent is its interior put
	through a codec's expansion, and reconstructing that would duplicate the
	solver -- which is exactly why the emitter takes the region's end from where
	the next member starts instead.

	But it can be bounded from the outside without the solver, and that is
	enough: every member the map says is covered has to be inside the span. A
	span that collapsed, or that started past the first covered byte, fails
	that whatever the expansion turns out to be. Mutation testing found a region
	ending at its own start with nothing generated to notice.
	"""
	# Only what *this* tag covers. A struct may carry several, each over its
	# own region, and asking one of them to span another's bytes is a demand
	# the schema never made.
	# `offset_bits is not None` is not the whole question: a member of a nested
	# struct behind a variable-length one carries a *frame-relative* offset,
	# measured from that struct rather than from the message. Reading it as an
	# absolute one had this check demanding that a tag cover bytes 0..3 of a
	# frame whose covered region starts at 1.
	known = [entry.placement for entry in struct.entries
	         if tag in entry.placement.covered_by
	         and entry.placement.offset_bits is not None
	         and not measured_from_a_moving_base(entry.placement)
	         and entry.placement.size_bits
	         and entry.placement.kind != "authenticated"]
	if not known:
		return

	first = min(placement.offset_bits or 0 for placement in known)
	last  = max((placement.offset_bits or 0) + placement.size_bits
	            for placement in known)
	if first % BITS_PER_BYTE or last % BITS_PER_BYTE:
		return

	# And only where the accessor it calls was emitted. A coverage with no
	# single byte range gets none, so this check called a function nothing
	# defines and the generated suite did not compile -- the fifth site of
	# one defect, and the one no backend comparison reaches, because the
	# check generator is not a backend (26.367).
	held = next((entry.placement for entry in struct.entries
	             if entry.placement.name == tag), None)
	if held is None or covered_run(struct, held) is None:
		return

	begins = first // BITS_PER_BYTE
	ends   = last // BITS_PER_BYTE

	# On an instance that satisfies the schema, not on a zeroed buffer. The
	# span reaches to the end of what the region holds, and where that is a
	# length the data decides, a zeroed instance decides a nonsense one: an
	# IPv4 header with `ihl = 0` breaks `[min = 5]` and puts the end of the
	# options twenty bytes before their start. A check has to ask about a
	# message the schema admits.
	baseline = _baseline(resolved, struct, extent) or []

	suite.add(
		f"check_{c_name(struct.name)}_{c_name(tag)}_covers_what_it_claims",
		[
			*_acquire(struct, prefix, extent),
			"",
			*baseline,
			"",
			"\tuint32_t offset = 0;",
			"\tuint32_t len    = 0;",
			"",
			f"\tsitu_check_eq({ident(prefix, struct.name, c_name(tag), 'covered')}"
			"(view, &offset, &len), SITU_OK);",
			"",
			f"\t/* The map says bytes {begins}..{ends} are covered. The span may",
			"\t * reach further -- a codec's expansion is its own business -- but",
			"\t * it may not leave any of them out. */",
			f"\tsitu_check_true(offset <= {begins}u);",
			f"\tsitu_check_true(offset + len >= {ends}u);",
			"",
			"\t/* And it has to stay inside the message it is computed over. */",
			"\tsitu_check_true(offset + len <= view.limit);",
		],
		[f"/* {struct.name}.{tag} covers {ends - begins} bytes of named members.",
		 " *",
		 " * Bounded rather than recomputed: the extent of a coded region is its",
		 " * interior through the codec's expansion, and duplicating that here",
		 " * would just be a second solver to get wrong. */"])


def _gate_checks(suite: Suite, struct: ResolvedStruct, prefix: str,
		extent: int) -> None:
	"""The stage gate of 14.3, on the half that can be tested at run time."""
	for entry in struct.entries:
		placement = entry.placement
		if placement.kind != "sealed" or placement.unverified_ok:
			continue

		local = c_name(placement.path[len(struct.name) + 1:])
		gate  = ident(prefix, struct.name, local, "t")

		suite.add(
			f"check_{c_name(placement.path)}_refuses_before_verification",
			[
				*_acquire(struct, prefix, extent),
				f"\t{gate} gate;",
				"",
				"\tmemset(&gate, 0, sizeof gate);",
				f"\tsitu_check_eq({ident(prefix, struct.name, local, 'open')}"
				"(view, 0, &gate), SITU_ERR_TAG);",
				"\tsitu_check_null(gate.view.base);",
				"",
				f"\tsitu_check_eq({ident(prefix, struct.name, local, 'open')}"
				"(view, 1, &gate), SITU_OK);",
				"\tsitu_check_non_null(gate.view.base);",
			],
			[f"/* {placement.path} is VerifyGated. The half of 14.3 that a running",
			 " * test can reach: no view into the interior before the tag",
			 " * verifies. That reaching it does not *compile* is the other half,",
			 " * and no test that runs can show it. */"])


# ---------------------------------------------------------------------------
# The MMIO target
# ---------------------------------------------------------------------------


def _register_checks(suite: Suite, struct: ResolvedStruct, prefix: str) -> None:
	"""Exercise a register against memory standing in for the bus.

	A user cannot issue a bus transaction in CI, and the arithmetic is what
	goes wrong anyway: which bits a field occupies, what a builder composes,
	what a `w1c` clear writes. Pointing the accessors at an array checks all of
	that. What it cannot check is the bus itself, which is the part no test
	could reach.
	"""
	info = struct.layout.register
	assert info is not None

	if info.access_width not in WORD_WIDTHS:
		suite.skip(struct.name, "access width is not a width C can name")
		return

	block = ((info.address or 0) + info.access_width // BITS_PER_BYTE)
	word  = f"uint{info.access_width}_t"
	name  = struct.name

	fields = [entry for entry in struct.entries
	          if entry.placement.kind == "field"
	          and entry.placement.access_mode is not None]

	for entry in fields:
		placement = entry.placement
		mode      = placement.access_mode
		assert mode is not None
		if not mode.readable or not mode.writable or not mode.is_assignment:
			continue

		local = c_name(placement.path[len(name) + 1:])
		mask  = (1 << placement.size_bits) - 1
		shift = placement.offset_bits or 0

		suite.add(
			f"check_{c_name(placement.path)}_composes_and_decodes",
			[
				f"\t{word} word = 0;",
				"",
				f"\tword = {ident(prefix, name, local, 'with')}(word, "
				f"({word})0x{mask:X}u);",
				f"\tsitu_check_eq(word, ({word})(0x{mask:X}u << {shift}u));",
				f"\tsitu_check_eq({ident(prefix, name, local, 'get')}(word), "
				f"({word})0x{mask:X}u);",
				"",
				"\t/* And it must leave every other bit of the word alone. */",
				f"\tword = ({word})~({word})0;",
				f"\tword = {ident(prefix, name, local, 'with')}(word, ({word})0);",
				f"\tsitu_check_eq(word, "
				f"({word})~(({word})0x{mask:X}u << {shift}u));",
			],
			[f"/* {placement.path}: the builder places the field and the getter",
			 " * takes it back out, and neither touches a neighbouring bit. */"])

	_register_bit_operations(suite, struct, prefix, block, word)


def _register_block(block: int, info: ast.RegisterInfo) -> list[str]:
	"""`block`, the base the register's accessors add its address to,
	over memory that reads all ones (26.1275).

	A register at 0x40001004 -- every microcontroller's, imported from an
	SVD -- declared `uint8_t block[1073745926u]`, a gigabyte on the stack.
	Past the check ceiling the word gets a buffer of its own and the base
	sits its address below it, as a caller on the device passes 0 and the
	accessor adds the address: the API's own model, made for the test."""
	if block <= INSTANCE_CEILING:
		return [f"\tuint8_t block_[{block}u];",
		        "\tuint8_t *block = block_;",
		        "",
		        "\tmemset(block_, 0xFF, sizeof block_);"]
	wide = info.access_width // BITS_PER_BYTE
	return [f"\tstatic _Alignas({wide}) uint8_t word_[{wide}u];",
	        f"\tuint8_t *block = (uint8_t *)((uintptr_t)word_ - "
	        f"(uintptr_t)0x{info.address or 0:X}u);",
	        "",
	        "\tmemset(word_, 0xFF, sizeof word_);"]


def _register_bit_operations(suite: Suite, struct: ResolvedStruct, prefix: str,
		block: int, word: str) -> None:
	"""An action -- a `w1c` clear and its kin, a trigger -- writes its own
	bit and leaves every other field alone as far as the bus allows
	(26.1270). From a register reading all ones, so a field the action
	should keep is one it could lose, the word that reaches the bus is the
	one `register_action` derives -- the same derivation the four backends
	emit, held here to the bits a reader of the datasheet expects."""
	from situc.codegen import register_action

	info = struct.layout.register
	assert info is not None
	name = struct.name
	full = (1 << info.access_width) - 1

	for entry in struct.entries:
		placement = entry.placement
		mode      = placement.access_mode
		if mode is None or placement.kind != "field":
			continue

		local = c_name(placement.path[len(name) + 1:])
		read  = ident(prefix, name, "read")

		if placement.on_write is not ast.SideEffect.NONE and mode.writable:
			verb, ones = "trigger", True
		elif mode.writable and not mode.is_assignment:
			verb = "clear" if mode in (ast.AccessMode.W1C,
			                           ast.AccessMode.W0C) else "set"
			ones = mode in (ast.AccessMode.W1C, ast.AccessMode.W1S)
		else:
			continue
		held   = register_action.action(struct, placement.name, ones)
		expect = ((full & held.keep) | held.ones) if held.read else held.ones
		suite.add(
			f"check_{c_name(placement.path)}_{verb}_leaves_the_others",
			[*_register_block(block, info),
			 f"\t{ident(prefix, name, local, verb)}(block);",
			 f"\tsitu_check_eq({read}(block), ({word})0x{expect:X}u);",
			],
			[f"/* {placement.path}: the {verb} writes its own bit, and every",
			 " * other field at the value that leaves it alone -- carried",
			 " * back from a read where reading is free. */"])

	# `update_x` (26.1271), held to the same derivation (26.1277).
	for check in register_action.register_checks(struct):
		if check.kind == "validate":
			check_validate = ident(prefix, name, "validate")
			suite.add(
				f"check_{c_name(name)}_validate_holds_the_reserved_bits",
				[f"\tsitu_check_eq({check_validate}(({word})0x{check.expected:X}u), "
				 "SITU_OK);",
				 *(f"\tsitu_check_eq({check_validate}(({word})0x{one:X}u), "
				   "SITU_ERR_CONSTRAINT);" for one in check.refused)],
				[f"/* {name}: a word with the reserved bits at their policy",
				 " * validates, and one with a reserved bit flipped does not. */"])
			continue
		if check.kind != "update":
			continue
		local = c_name(check.path[len(name) + 1:])
		suite.add(
			f"check_{c_name(check.path)}_update_leaves_the_others",
			[*_register_block(block, info),
			 f"\t{ident(prefix, name, local, 'update')}(block, ({word})0);",
			 f"\tsitu_check_eq({ident(prefix, name, 'read')}(block), "
			 f"({word})0x{check.expected:X}u);",
			],
			[f"/* {check.path}: the update assigns its own bits, and writes",
			 " * every other field at the value that leaves it alone -- a",
			 " * pending write-one-to-clear flag is not written back. */"])

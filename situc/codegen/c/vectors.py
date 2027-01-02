"""Generate golden-vector tests from a schema plus hex vectors.

"The only reliable way to know a layout change broke the wire format"
(project.md section 20.3). A capability map catches a change to what the
compiler *believes*; a golden vector catches a change to what it *emits*, and
those are different failures.

Vector file format, deliberately small enough to write by hand:

    # comments run to end of line
    Header  basic  01 02 E8 05 DC DE AD BE EF
        version = 1
        length  = 1500
        seq     = 0xDEADBEEF

A case is a struct name, a case name, and the bytes. Indented lines that follow
are expectations: a field path relative to the struct, and the value its getter
must return. A case with no expectations still asserts that the bytes are the
right length, that a view can be taken, that validation accepts them, and that
reading and writing every field back leaves the buffer byte-identical.

An expectation takes the form its field admits, which is decided here against
the layout rather than guessed from how the value is spelled:

    mac    = 00:1A:2B:3C:4D:5E    a byte run, compared as bytes
    a.s    = 42                   a nested struct's field, through its own view
    r[1].s = 42                   a field of an element of a run, counted from 0

A case may say instead that the bytes are no message, and why (26.2090):

    Header  other_version  02 02 E8 05 DC DE AD BE EF
        refused constraint

Both were written as though every field were a scalar. The first is why ARP --
twenty of its twenty-eight bytes addresses -- could state almost nothing about
itself; the second emitted C naming a getter that does not exist, since a
nested struct's accessors belong to its type (26.35).
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field

from situc import ast, traverse
from situc.codegen import (byte_run, refuse_only_arguments, refuse_parameters,
                           unfixed_byte_run)
from situc.codegen.c.names import c_name, ident, macro
from situc.diagnostics import Source, Span, error
from situc.traverse import invalidating_members
from situc.layout import Placement
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import Member, classify, data_sized
from situc.versions import HELD
from situc.types import ScalarKind
from situc import __version__
from situc.codegen.c import selfcheck

#: The value runs to the end of the line rather than being one token: a byte
#: run is written as bytes, and `00 1A 2B 3C 4D 5E` is six of them. Which of
#: the two a value is depends on the field it names, not on how it is spelled,
#: so the decision is made against the layout in `_expectation_lines`.
EXPECTATION = re.compile(
	r"\A\s*([A-Za-z_][A-Za-z0-9_.]*(?:\[\d+\][A-Za-z0-9_.]*)*)"
	r"\s*=\s*(\S.*?)\s*\Z")

#: A step of a path that names one element of a run, `records[3]`.
ELEMENT = re.compile(r"\A(.*)\[(\d+)\]\Z")


#: A case's bytes are refused, and by which of REFUSALS where it says.
REFUSED = re.compile(r"\A\s*refused(?:\s+([^\s=].*?))?\s*\Z")

#: Why a reader refuses a message, as every backend names it.
REFUSALS = ("bounds", "constraint", "version", "depth", "checksum")


@dataclass
class Case:
	struct: str
	name: str
	data: bytes
	expectations: list[tuple[str, str]] = field(default_factory=list)
	line: int = 0
	#: None for a message; otherwise one of REFUSALS, or "" for any of them.
	refused: str | None = None


def parse_vectors(source: Source) -> list[Case]:
	"""Read a vector file, reporting problems the way the compiler does."""
	cases: list[Case] = []

	# The message itself, where its description was asked for.
	if any(one < " " and one not in "\t\r\n\f" for one in source.text[:4096]):
		raise error("this is no vector file, which is text", Span(
			source, 0, 1), label = "bytes",
			notes = ["a line of one is `<struct> <case-name> <hex bytes>`",
			         "what a message's own bytes say under a schema: "
			         "`situ-edit SCHEMA FILE`"])

	for number, raw in enumerate(source.text.splitlines(), start=1):
		line = raw.split("//")[0].split("#")[0].rstrip()
		if not line.strip():
			continue

		if line[0].isspace():
			if not cases:
				raise _error(source, number, raw,
				             "expectation before any vector",
				             "an indented line belongs to the case above it")
			said = REFUSED.match(line)
			if said is not None:
				cases[-1].refused = _refusal(source, number, raw, said[1] or "")
			else:
				cases[-1].expectations.append(
					_expectation(source, number, raw))
			if cases[-1].refused is not None and cases[-1].expectations:
				raise _error(source, number, raw,
				             "a refused message says nothing of its fields",
				             "the case above is `refused`, or this is")
			continue

		cases.append(_case(source, number, line))

	return cases


def _case(source: Source, number: int, line: str) -> Case:
	parts = line.split()
	if len(parts) < 3:
		raise _error(source, number, line, "malformed vector",
		             "expected `<struct> <case-name> <hex bytes>`")

	struct, name = parts[0], parts[1]
	digits = "".join(parts[2:])

	if len(digits) % 2 != 0:
		raise _error(source, number, line, "hex vector has an odd number of digits",
		             "every byte needs two digits")

	try:
		data = bytes.fromhex(digits)
	except ValueError as exc:
		raise _error(source, number, line, f"malformed hex: {exc}",
		             "expected pairs of hex digits, optionally spaced") from exc

	return Case(struct=struct, name=name, data=data, line=number)


def _refusal(source: Source, number: int, raw: str, reason: str) -> str:
	if reason and reason not in REFUSALS:
		raise _error(source, number, raw, f"no reader refuses by `{reason}`",
		             "expected " + ", ".join(REFUSALS) + ", or nothing")
	return reason


def asked(cases: list[Case]) -> tuple[list[Case], list[str]]:
	"""The cases a generated suite asks, and what its preamble says of the
	others: a stored sum is for the caller who has the whole message to
	compare, `validate` leaves it alone, and `situc verify` asks it."""
	held = [case for case in cases if case.refused != "checksum"]
	if cases and not held:
		raise ValueError("every vector is one its checksum refuses, which "
		                 "`situc verify` asks and no generated suite")
	return held, [] if len(held) == len(cases) else [
		f"{len(cases) - len(held)} vector(s) only a checksum refuses are not"
		" asked here:",
		"`situc verify` asks them."]


def _expectation(source: Source, number: int, raw: str) -> tuple[str, str]:
	match = EXPECTATION.match(raw)
	if match is None:
		raise _error(source, number, raw, "malformed expectation",
		             "expected `field = value`")
	return match.group(1), match.group(2)


def _error(source: Source, number: int, line: str, message: str, label: str):  # type: ignore[no-untyped-def]
	starts = source.line_starts()
	begin  = starts[number - 1] if number <= len(starts) else 0
	return error(message, Span(source, begin, begin + len(line)), label=label)


def _symbol(case: Case) -> str:
	"""The C identifier for one case: the struct AND the case name.

	A case name is unique within its struct and nothing made it unique
	across them, so `modbus`'s `read_holding` -- an MBAP header, a request
	and a response, which is exactly how that schema splits a frame --
	emitted `test_read_holding` three times and the file would not compile.
	The struct is what separates them, and it is already in the comment
	above every case.
	"""
	# `c_name`: in a namespace the struct is `zz::packet` (26.1558).
	return f"{c_name(case.struct)}_{case.name}"


def generate(schema: ast.Schema, resolved: ResolvedSchema, cases: list[Case],
		basename: str, prefix: str = "situ") -> str:
	# Uniqueness of the emitted identifier, asserted rather than assumed.
	# `_symbol` makes the struct part of it, which is what fixed the
	# collision that found this; two cases naming one struct AND one case
	# still collide, and a duplicate line in a vectors file is a mistake
	# rather than a second case. A redefinition in generated C is a
	# compiler error a long way from the file somebody edited.
	# THE FIFTH GENERATOR IN THIS FAMILY, AND THE ONE THAT WAS MISSING.
	# `refuse_parameters` exists for the generators that emit a SECOND
	# artifact over a schema and build calls of their own; `c/fuzz.py`,
	# `c/tamper.py` and `c/checks.py` call it and this did not, so a
	# vectors file over a struct with a `parameter` produced C that cannot
	# be compiled:
	#
	#     situ_check_eq(situ_s_validate(view), SITU_OK);
	#     situ_s_blk_set(&msg, view, situ_s_blk_get(view));
	#
	#     error: too few arguments to function 'situ_s_validate'
	#
	# `validate` takes the argument tail, and `_get`/`_set` are accessors
	# the backend deliberately does not emit for a parameter -- it occupies
	# no bytes, so they would read the member after it. Refused rather than
	# taught to pass one, which is this family's whole bargain: the cost is
	# `situc gen-tests` declining a schema, and the alternative was a
	# generated suite nobody could build.
	#
	# First, so that a vectors file is not validated against a schema this
	# cannot serve -- the refusal is about the schema, not the vectors.
	refuse_parameters(schema, {case.struct for case in cases})
	refuse_only_arguments(schema, resolved)

	seen: dict[str, Case] = {}
	for case in cases:
		symbol = _symbol(case)
		if symbol in seen:
			raise ValueError(
				f"vector `{case.struct} {case.name}` is declared twice")
		seen[symbol] = case

	for case in cases:
		_check(resolved, case)
	cases, left = asked(cases)

	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ and its vectors -- do not edit.",
		" *",
		" * A capability map catches a change to what the compiler believes. These",
		" * catch a change to what it emits, which is a different failure.",
		*([" *", *(f" * {one}" for one in left)] if left else []),
		" */",
		"",
		*selfcheck.INCLUDES,
		"",
		*selfcheck.PRELUDE,
		"",
		f'#include "{basename}.h"',
		"",
	]

	for case in cases:
		lines.extend(_case_body(resolved, case, prefix))

	lines.extend(_main(cases))
	return "\n".join(lines) + "\n"


def _check(resolved: ResolvedSchema, case: Case) -> None:
	struct = resolved.find_struct(case.struct)
	if struct is None:
		raise ValueError(f"vector `{case.name}` names unknown struct `{case.struct}`")

	if not struct.layout.is_byte_sized:
		raise ValueError(f"`{case.struct}` is not a whole number of bytes")

	# A located member is placed where the *data* says, measured from the
	# start of the message (9.8), so a struct that has one is fixed-size in
	# its own frame and open-ended in the message a vector actually is. This
	# asked the frame and refused a whole BMP file -- 78 bytes for a struct
	# whose two headers are 54 -- for a schema that describes it exactly.
	placed = any(entry.placement.located is not None
	             for entry in struct.entries)

	expected = struct.layout.size_bytes
	# A message cut short is one of those a reader has to refuse.
	if case.refused is not None and len(case.data) <= expected:
		return
	if struct.layout.is_fixed_size and not placed:
		if len(case.data) != expected:
			raise ValueError(
				f"vector `{case.name}` is {len(case.data)} bytes, but "
				f"`{case.struct}` is {expected}")
	elif len(case.data) < expected:
		# A variable struct has a minimum rather than a size, and the vector
		# is a message: the caller supplies the length, which is what the
		# acquiring call takes. Requiring an exact match here refused a vector
		# for every real protocol in the tree -- an HCI advertising report,
		# an HTTP head, anything with a length field (26.36).
		raise ValueError(
			f"vector `{case.name}` is {len(case.data)} bytes, which is short "
			f"of `{case.struct}`'s minimum of {expected}")

	for path, value in case.expectations:
		if written(resolved, f"{case.struct}.{path}") is None:
			raise ValueError(
				f"vector `{case.name}` names unknown field `{case.struct}.{path}`")

		count = _byte_run(resolved, case.struct, path)
		if count is None:
			continue

		# A byte run compares as bytes, so a value that is not bytes, or is
		# the wrong number of them, is caught here rather than as C that does
		# not compile or -- worse -- compiles and compares a prefix.
		try:
			data = _hex(value)
		except ValueError as exc:
			raise ValueError(
				f"vector `{case.name}`: `{path}` is {count} bytes, so its "
				f"expectation is bytes and `{value}` is not ({exc})") from exc

		if len(data) != count:
			raise ValueError(
				f"vector `{case.name}`: `{path}` is {count} bytes and its "
				f"expectation is {len(data)}")


def _case_body(resolved: ResolvedSchema, case: Case, prefix: str) -> list[str]:
	struct = resolved.find_struct(case.struct)
	assert struct is not None

	# A fixed struct sizes the buffer from its own macro; a variable one is
	# a message whose length the caller supplies, and the vector is that
	# length. The acquiring call differs the same way.
	#
	# ...and the two questions are not the same question. A struct with a
	# `located` member has a fixed *frame* and a message that reaches past it
	# to wherever the data puts that member (9.8), so the acquire takes no
	# length and the buffer is still the vector's. Sizing both from the frame
	# declared `buf[54]` and initialised it from 78 bytes of BMP.
	fixed  = struct.layout.is_fixed_size
	placed = any(entry.placement.located is not None
	             for entry in struct.entries)
	size   = (macro(prefix, case.struct, "SIZE_FIXED")
	          if fixed and not placed else str(len(case.data)) + "u")
	bytes_ = ", ".join(f"0x{byte:02X}" for byte in case.data)
	acquire = (f"{ident(prefix, case.struct, 'view')}(&msg, 0, &view)" if fixed
	           else f"{ident(prefix, case.struct, 'view')}(&msg, 0, {size},"
	                " &view)")

	if case.refused is not None:
		want = ("situ_check_ne(said, SITU_OK)" if not case.refused else
		        f"situ_check_eq(said, SITU_ERR_{case.refused.upper()})")
		return [
			f"/* {case.struct} / {case.name}: no message */",
			f"static void test_{_symbol(case)}(void **state)",
			"{",
			f"\tuint8_t     buf[] = {{ {bytes_} }};",
			"\tsitu_msg_t  msg;",
			"\tsitu_view_t view;",
			"\tsitu_err_t  said;",
			"",
			"\t(void)state;",
			f"\tsitu_msg_init(&msg, buf, {len(case.data)}u);",
			f"\tsaid = {acquire};",
			"\tif (said == SITU_OK) {",
			f"\t\tsaid = {ident(prefix, case.struct, 'validate')}(view);",
			"\t}",
			f"\t{want};",
			"}",
			"",
		]

	lines = [
		f"/* {case.struct} / {case.name} */",
		f"static const uint8_t vector_{_symbol(case)}[{size}] = {{",
		f"\t{bytes_},",
		"};",
		"",
		f"static void test_{_symbol(case)}(void **state)",
		"{",
		f"\tuint8_t     buf[{size}];",
		"\tsitu_msg_t  msg;",
		"\tsitu_view_t view;",
		"",
		"\t(void)state;",
		f"\tmemcpy(buf, vector_{_symbol(case)}, sizeof(buf));",
		f"\tsitu_msg_init(&msg, buf, {size});",
		f"\tsitu_check_eq({acquire}, SITU_OK);",
		f"\tsitu_check_eq({ident(prefix, case.struct, 'validate')}(view), SITU_OK);",
		"",
	]

	for path, value in case.expectations:
		lines.extend(_expectation_lines(resolved, case, path, value, prefix))

	if case.expectations:
		lines.append("")

	lines.extend(_round_trip(resolved, struct, case, prefix))
	lines.extend(["}", ""])
	return lines


def _byte_run(resolved: ResolvedSchema, struct: str, path: str) -> int | None:
	"""How many bytes a member is, where it is a run of them.

	`None` for anything a getter returns a value for, which is what the
	scalar form of an expectation is written against.
	"""
	found = written(resolved, f"{struct}.{path}")
	if found is None:
		return None
	# `opaque m[5]` is read as its bytes are (26.2082).
	placement = traverse.opaque_as_bytes(found.placement)
	scalar    = placement.scalar
	if scalar is None or scalar.bits != 8 or placement.array_count is None:
		return None
	return placement.array_count


def _named_value(resolved: ResolvedSchema, path: str) -> Resolved | None:
	"""A `let` of the message or of a struct it holds, `one.total`."""
	holder, _, name = path.rpartition(".")
	if "." in holder:
		held = written(resolved, holder)
		if held is None:
			return None
		holder = held.placement.type_name or ""
	return resolved.lets.get(f"{holder}.{name}")


def element_step(step: str) -> tuple[str, int | None]:
	"""A step of a vector path, and which element of it where it says."""
	found = ELEMENT.match(step)
	return (step, None) if found is None else (found[1], int(found[2]))


def getter_of_element(resolved: ResolvedSchema, struct: str,
		step: str) -> str:
	"""The member an element's value is asked of: the run, or `<run>_at`
	where its elements have no one width, a run of varints."""
	name = element_step(step)[0]
	run  = written(resolved, f"{struct}.{name}")
	return (f"{name}_at" if step != name and run is not None
	        and run.placement.varint is not None else name)


def _in_an_element(resolved: ResolvedSchema, path: str) -> Resolved | None:
	"""What a path through an element of a run names: the element itself, or
	what the rest of the path names in its struct (26.1993).

	None in a run of an arm inside a sealed or coded region, whose elements
	no reader hands out by number (26.2064)."""
	run, _, rest = path.partition("[")
	rest  = rest.partition("]")[2]
	found = written(resolved, run)
	if found is None or not _is_a_run(found.placement):
		return None
	struct = resolved.find_struct(found.placement.path.partition(".")[0])
	if struct is not None \
			and traverse.arm_of(struct, found.placement) is not None \
			and traverse.own_variant_of(struct, found.placement) is None:
		return None
	placement = found.placement
	if placement.type_name in resolved.structs:
		if rest:
			return written(resolved, f"{placement.type_name}{rest}")
	elif rest or not _by_number(resolved, found):
		return None
	return dataclasses.replace(found, placement=dataclasses.replace(
		placement, array_count=None, delimiters=(), sized_by=None,
		size_expr=None, repeat_while=None))


def _is_a_run(placement: Placement) -> bool:
	return (placement.array_count is not None or data_sized(placement)
	        or bool(placement.delimiters) or placement.repeat_while is not None)


def _by_number(resolved: ResolvedSchema, run: Resolved) -> bool:
	"""Whether every reader hands out a value of this run by its number: one
	of numbers of two bytes or more, or of varints (26.1998). A run of bytes
	is stated whole."""
	placement = run.placement
	if placement.varint is not None:
		return placement.located is None and placement.since is None
	return (placement.scalar is not None
	        and placement.scalar.bits > 8 and placement.scalar.bits % 8 == 0
	        and placement.scalar.kind in (ScalarKind.UINT, ScalarKind.SINT)
	        and placement.radix is None
	        and placement.located is None and placement.since is None
	        and placement.type_name not in resolved.layout.env.enums)


def written(resolved: ResolvedSchema, path: str) -> Resolved | None:
	"""What a path in a vector names, as the schema has it.

	A `[since]` run, struct, varint or number in text stands in a variant
	its author did not write (26.1792), so `one.x` was no field of a message
	whose `one` a later version brought: it is that arm's, and `one` itself
	is the member it was written as (26.1893). A named value is one too,
	read by its getter as a number of the message is (26.1988).
	"""
	if "[" in path:
		return _in_an_element(resolved, path)
	found = resolved.find(path)
	head, _, rest = path.partition(".")
	struct = resolved.find_struct(head)
	if struct is None:
		return None
	if found is None:
		named = _named_value(resolved, path)
		if named is not None:
			return named
		name, _, inner = rest.partition(".")
		return resolved.find(f"{head}.{name}.{HELD}{name}>.{inner}") \
			or _past_a_cycle(resolved, path)
	if found.placement.kind != "variant":
		return found
	carried = resolved.find(f"{path}.{HELD}{rest}>")
	return found if carried is None else dataclasses.replace(
		carried, placement=traverse.as_a_member(struct, carried.placement))


def _past_a_cycle(resolved: ResolvedSchema, path: str) -> Resolved | None:
	"""What a path names through a struct that holds itself further in: its
	members are under its own name only, `cell.next.value` being
	`cell.value` (26.2030)."""
	parts = path.split(".")
	for cut in range(len(parts) - 1, 1, -1):
		found = resolved.find(".".join(parts[:cut]))
		if found is not None:
			inner = found.placement.type_name
			return written(resolved, ".".join([inner, *parts[cut:]])) \
				if inner in resolved.structs else None
	return None


def _nested_of(resolved: ResolvedSchema, struct: str,
		path: str) -> tuple[str, str, str] | None:
	"""A member of a nested struct, as (member, its type, the inner path).

	`None` where the path names one of this struct's own members. A nested
	struct's fields are reached through its own accessors on a sub-view, so
	`reference.seconds` is not `situ_ntp_packet_reference_seconds_get` -- that
	function does not exist, and writing the expectation produced C that named
	it anyway. NTP is thirty-two of its forty-eight bytes timestamps, so the
	member most worth stating was the one that could not be.
	"""
	if "." not in path:
		return None

	head, rest = path.split(".", 1)
	found = written(resolved, f"{struct}.{head}")
	if found is not None and found.placement.kind == "variant" \
			and "." in rest:
		# A variant's arm, `authenticator.sha1.key_id`: the arm is the
		# nested struct, reached through its own view as any member's is,
		# and no vector could name a field past a discriminant before.
		arm, rest = rest.split(".", 1)
		head = f"{head}.{arm}"
		found = written(resolved, f"{struct}.{head}")
	if found is None or found.placement.scalar is not None:
		return None
	inner = found.placement.type_name or ""
	if resolved.find_struct(inner) is None:
		return None
	return head, inner, rest


def an_arm(resolved: ResolvedSchema, struct: str, path: str) -> bool:
	"""Whether a vector path names a variant's arm, whose getter refuses the
	arm that is not there and so is fallible in C, C++ and Rust: gzip's
	`header_crc.crc16` was the first vector to name a scalar one (26.1183).
	A `[since]` member's getter refuses an older message and is the same
	(26.1893), behind a run as well, whose elements' members are no entries
	of this struct (26.2080)."""
	path   = element_step(path)[0]
	member = resolved.find(f"{struct}.{path}")
	stated = written(resolved, f"{struct}.{path}")
	if stated is not None and stated.placement.since is not None:
		return True
	if member is not None and (
			member.placement.since is not None or stated is not member):
		return True
	if "." not in path:
		return False
	parent = written(resolved, f"{struct}.{path.rsplit('.', 1)[0]}")
	return parent is not None and parent.placement.kind == "variant"


def is_placed(resolved: ResolvedSchema, struct: str, step: str) -> bool:
	"""Whether a step of a vector path is a struct placed by `at`: read
	through its `_view`, which is handed the message (26.1789)."""
	found = written(resolved, f"{struct}.{step}")
	return found is not None and found.placement.located is not None


def placed_leaf(resolved: ResolvedSchema, struct: str, path: str) -> bool:
	"""Whether what a vector names is itself placed by `at`: its bytes are
	handed the message in every language but Python, and its number is
	`<name>_value` in all of them (26.1850)."""
	found = written(resolved, f"{struct}.{path}")
	return found is not None and found.placement.located is not None


def vector_steps(resolved: ResolvedSchema, struct: str,
		path: str) -> list[str]:
	"""A vector path as the accessor steps that reach it: each member, and
	a variant's arm as ONE step, `authenticator.sha1`, since an arm is read
	through the struct's `<variant>_<arm>` accessor rather than through
	the variant (26.1125's vectors were the first to name one)."""
	parts = path.split(".")
	steps: list[str] = []
	at = 0
	while at < len(parts):
		step = parts[at]
		found = written(resolved, f"{struct}.{step}")
		# Whenever an arm follows, the arm's own field included: a SCALAR
		# arm is the last step, `header_crc.crc16`, and is read through
		# `header_crc_crc16` as a struct arm is through its view; left out,
		# gzip's FHCRC asked for a `header_crc` nothing defines (26.1183).
		if (found is not None and found.placement.kind == "variant"
				and at + 1 < len(parts)):
			step = f"{step}.{parts[at + 1]}"
			found = written(resolved, f"{struct}.{step}")
			at += 1
		steps.append(step)
		inner = found.placement.type_name if found is not None else None
		if inner and resolved.find_struct(inner) is not None:
			struct = inner
		at += 1
	return steps


def _expectation_lines(resolved: ResolvedSchema, case: Case, path: str,
		value: str, prefix: str, held: str = "view") -> list[str]:
	"""One expectation, in the form the field it names admits.

	A scalar compares as a number; a byte run compares as bytes. The second
	was not expressible at all, so a format that is mostly addresses -- ARP is
	twenty of its twenty-eight bytes -- could state almost nothing about
	itself, and the one marker in `example/bmp` had to be checked by hand
	beside the generated suite (26.35).
	"""
	nested = _nested_of(resolved, case.struct, path)
	if nested is not None:
		member, inner, rest = nested
		# A struct taking arguments: each of its accessors takes them as a
		# trailing parameter, and the view the suite holds carries none, so
		# HTTP/2's padded payloads did not compile (26.1183). Declined, as
		# the run with no fixed count is.
		taker = resolved.find_struct(inner)
		if taker is not None and traverse.arguments(taker):
			return [f"\t/* `{path}` is not asked: `{inner}` takes arguments,",
			        "\t * and the view held here carries none. */"]
		member, index = element_step(member)
		reach = (ident(prefix, case.struct, member, "view") if index is None
		         else ident(prefix, case.struct, member, "at"))
		which = "" if index is None else f"{index}u, "
		# A name per level. Each level was `sub`, so two levels down --
		# `packet.transmit.fraction` -- the inner declaration shadowed the
		# outer and `transmit_view(sub, &sub)` read the uninitialised one:
		# the suite crashed rather than compared (found adding NTP's
		# datagram vectors, the first to name a field two structs deep).
		sub = "sub" if held == "view" else f"{held}_in"
		# One placed by `at` is found from the start of the message (26.1789).
		message = "&msg, " if is_placed(resolved, case.struct, member) else ""
		return [
			"\t{",
			f"\t\tsitu_view_t {sub};",
			"",
			f"\t\tsitu_check_eq({reach}({message}{held}, {which}&{sub}),"
			" SITU_OK);",
			*[f"\t{line}" for line in
			  _expectation_lines(resolved, Case(inner, case.name, b""),
			                     rest, value, prefix, sub)],
			"\t}",
		]

	name, index = element_step(path)
	which = "" if index is None else f"{index}u, "
	asked = getter_of_element(resolved, case.struct, path)
	if index is not None and asked == name \
			and not an_arm(resolved, case.struct, path):
		return [f"\tsitu_check_eq({ident(prefix, case.struct, name, 'get')}"
		        f"({held}, {index}u), {c_number(value)});"]
	local = c_name(name)
	count = _byte_run(resolved, case.struct, path)

	run = written(resolved, f"{case.struct}.{path}")
	if run is not None and run.placement.located is not None:
		return _placed_lines(resolved, case, path, value, prefix, held)
	if count is None and run is not None and run.placement.radix is None \
			and (run.placement.delimiters or run.placement.sized_by
			     or run.placement.size_expr):
		# A run with no fixed count is no number: gzip's file name, a run to
		# its zero, was called as a getter nothing declares (26.1183). A run
		# of BYTES is bytes, as in the other three targets (26.1311): its
		# length from `_len`, then its bytes from `_ptr`.
		data = byte_run(resolved, case, path, value, nested=True)
		if data is None or not unfixed_byte_run(resolved, case.struct, path):
			return []
		if an_arm(resolved, case.struct, path):
			return _refusable_run(prefix, case, local, held, data)
		lines = ["\t{",
		         f"\t\tsitu_check_eq({ident(prefix, case.struct, local, 'len')}"
		         f"({held}), {len(data)});"]
		if data:
			lines.extend([
				f"\t\tstatic const uint8_t want[] = {{"
				f" {', '.join(f'0x{byte:02X}' for byte in data)} }};",
				"",
				f"\t\tsitu_check_bytes({ident(prefix, case.struct, local, 'ptr')}"
				f"({held}), want, sizeof(want));",
			])
		lines.append("\t}")
		return lines
	if count is None:
		# A text number's getter is fallible -- the digits may not be digits --
		# so it takes an out-parameter and returns a code, and calling it as a
		# plain getter does not compile. No vector had ever named one: the two
		# schemas with text numbers, `http` and `smtp`, have no `.vectors`
		# file, and `example/cpio` is thirteen of them in a row.
		found = written(resolved, f"{case.struct}.{path}")
		# A varint's is the same shape: the bytes may end mid-value or hold
		# a padded encoding a `minimal` type refuses. No vector asserted one
		# until example/websocket's `length` (26.1181).
		if found is not None and (found.placement.varint is not None
		                          or (an_arm(resolved, case.struct, path)
		                              and found.placement.scalar is not None
		                              and found.placement.radix is None)):
			# An enum's is the enum's own type, an arm's and a `[since]`
			# member's alike (26.1893).
			kind = (("int64_t" if found.placement.varint_signed
			         else "uint64_t") if found.placement.varint is not None
			        else _held_type(prefix, found.placement))
			return [
				"\t{",
				f"\t\t{kind} got = 0;",
				"",
				f"\t\tsitu_check_eq("
				+ ident(prefix, case.struct,
				        *((local, "get") if asked == name else (name, "at")))
				+ f"({held}, {which}&got), SITU_OK);",
				f"\t\tsitu_check_eq(got, {c_number(value)});",
				"\t}",
			]
		if found is not None and found.placement.radix is not None:
			scalar = found.placement.scalar
			assert scalar is not None
			return [
				"\t{",
				f"\t\t{_ctype(scalar)} got = 0;",
				"",
				f"\t\tsitu_check_eq({ident(prefix, case.struct, local, 'get')}"
				f"({held}, &got), SITU_OK);",
				f"\t\tsitu_check_eq(got, {c_number(value)});",
				"\t}",
			]
		return [f"\tsitu_check_eq({ident(prefix, case.struct, local, 'get')}"
		        f"({held}), {c_number(value)});"]

	data = _hex(value)
	if an_arm(resolved, case.struct, path):
		return _refusable_run(prefix, case, local, held, data)
	return [
		"\t{",
		f"\t\tstatic const uint8_t want[] = {{"
		f" {', '.join(f'0x{byte:02X}' for byte in data)} }};",
		"",
		f"\t\tsitu_check_bytes({ident(prefix, case.struct, local, 'ptr')}"
		f"({held}), want, sizeof(want));",
		"\t}",
	]


def _refusable_run(prefix: str, case: Case, local: str, held: str,
		data: bytes) -> list[str]:
	"""A run of bytes a message may not have: an arm's, or a later version's.
	Its `_ptr` answers with a code, and the bytes and their count through
	parameters."""
	lines = ["\t{",
	         "\t\tconst uint8_t *got = NULL;",
	         "\t\tuint32_t       len = 0u;",
	         "",
	         f"\t\tsitu_check_eq({ident(prefix, case.struct, local, 'ptr')}"
	         f"({held}, &got, &len), SITU_OK);",
	         f"\t\tsitu_check_eq(len, {len(data)}u);"]
	if data:
		lines[1:1] = [f"\t\tstatic const uint8_t want[] = {{"
		              f" {', '.join(f'0x{byte:02X}' for byte in data)} }};"]
		lines.append("\t\tsitu_check_bytes(got, want, sizeof(want));")
	return [*lines, "\t}"]


def _placed_lines(resolved: ResolvedSchema, case: Case, path: str,
		value: str, prefix: str, held: str) -> list[str]:
	"""An expectation of a member placed by `at`: its bytes through its
	`_view`, its number through its `_value`, each handed the message."""
	local = c_name(path)
	data  = byte_run(resolved, case, path, value, nested=True)
	if data is not None:
		return [
			"\t{",
			"\t\tsitu_view_t placed;",
			*([f"\t\tstatic const uint8_t want[] = {{"
			   f" {', '.join(f'0x{byte:02X}' for byte in data)} }};"]
			  if data else []),
			"",
			f"\t\tsitu_check_eq({ident(prefix, case.struct, local, 'view')}"
			f"(&msg, {held}, &placed), SITU_OK);",
			f"\t\tsitu_check_eq(placed.limit, {len(data)});",
			*(["\t\tsitu_check_bytes(placed.base, want, sizeof(want));"]
			  if data else []),
			"\t}",
		]
	found = written(resolved, f"{case.struct}.{path}")
	if found is None or not traverse.located_value(found.placement):
		return []
	return [
		"\t{",
		f"\t\t{_ctype(found.placement.scalar)} got = 0;",
		"",
		f"\t\tsitu_check_eq({ident(prefix, case.struct, local, 'value')}"
		f"(&msg, {held}, &got), SITU_OK);",
		f"\t\tsitu_check_eq(got, {c_number(value)});",
		"\t}",
	]


def c_number(value: str) -> str:
	"""A number of an expectation as C and C++ take it. A decimal past
	INT64_MAX is a constant too large for its type without a `u`, and the
	least `i64` is the minus of one (26.2082)."""
	try:
		number = int(value)
	except ValueError:
		return value		# hex, or an enum's constant
	if number >= 1 << 63:
		return f"{number}u"
	return "(-9223372036854775807 - 1)" if number == -(1 << 63) else value


def _ctype(scalar: object) -> str:
	"""The C type a scalar's accessor hands back."""
	bits   = getattr(scalar, "bits", 32)
	signed = getattr(scalar, "signed", False)
	for width in (8, 16, 32, 64):
		if bits <= width:
			return f"{'int' if signed else 'uint'}{width}_t"
	return "uint64_t"


def _hex(value: str) -> bytes:
	"""The bytes of an expectation, spaced or colon-separated or neither."""
	digits = value.replace(":", "").replace("-", "").replace(" ", "")
	if digits.lower().startswith("0x"):
		digits = digits[2:]
	return bytes.fromhex(digits)


def _round_trip(resolved: ResolvedSchema, struct: ResolvedStruct, case: Case,
		prefix: str) -> list[str]:
	"""Read every settable field, write it back, require the bytes unchanged.

	Reserved regions are excluded: they carry no information and no accessor
	restores them, which is the whole point of them being reserved.
	"""
	# A field whose value decides where a later member starts writes through
	# a setter that takes the message and bumps its generation (12.3), so its
	# signature is not the plain one. `le_advertising_report.num` is the case:
	# the round trip called the two-argument form and the suite did not
	# compile (26.36).
	#
	# The decision layer's answer, and this was the FIFTH private copy of
	# the same narrow rule -- `sized_by` alone, which holds a path and holds
	# nothing for `u8 data[len - 8]`. It agreed with the emitter only while
	# the emitter was wrong in the same way (26.306).
	drivers = invalidating_members(resolved.structs)[struct.name]

	writes = []
	for entry in struct.entries:
		placement = entry.placement
		if placement.kind != "field" or placement.scalar is None:
			continue
		if placement.array_count is not None:
			continue
		# ...and a run the *message* sizes is not a scalar either, however
		# much `array_count is None` makes it look like one. It has a pointer
		# and a length, not a getter and a setter. `traverse.data_sized` is
		# the question, and this is the fourth place that was asking a
		# narrower one.
		if data_sized(placement):
			continue
		# ...and neither is a run the DELIMITER sizes, which `data_sized`
		# does not answer for: its extent comes from a scan rather than from
		# an expression over the data, so the narrower question says no and
		# the member has `_ptr`, `_len` and `_span` where this loop wants a
		# getter and a setter. `example/smtp` is the case -- `command.verb`
		# runs `until " "` -- and it was invisible because no schema with a
		# delimited member had committed vectors until one did.
		#
		# Asked through `classify` rather than by testing for a delimiter
		# here, which would have been the FIFTH private copy of a question
		# this module already answers once.
		if classify(struct, placement, resolved.structs) is Member.DELIMITED:
			continue

		local = placement.path[len(struct.name) + 1 :]
		if "." in local:
			continue
		# A located member is reached through a view, not a getter: it is
		# `u8 pixels[...] at file.pixel_offset`, and it has no plain accessor
		# pair to round-trip. The same shape as the driver below -- an
		# accessor whose signature is not the one this loop assumes.
		if placement.located is not None:
			continue
		# A covered field's setter takes the message too, and marking a tag
		# stale in the middle of a round trip is not what this asserts.
		if placement.covered_by:
			continue

		named  = c_name(local)
		getter = ident(prefix, struct.name, named, "get")
		setter = ident(prefix, struct.name, named, "set")
		taken  = "&msg, view" if local in drivers else "view"
		if placement.since is not None:
			# Its getter refuses an older message, which has nothing to
			# write back: called for a value, it did not compile (26.1790).
			writes.extend([
				"\t{", f"\t\t{_held_type(prefix, placement)} held;",
				f"\t\tif ({getter}(view, &held) == SITU_OK) {{",
				f"\t\t\tsitu_check_eq({setter}({taken}, held), SITU_OK);",
				"\t\t}", "\t}"])
			continue
		writes.append(f"\t{setter}({taken}, {getter}(view));")

	if not writes:
		return ["\t/* No settable scalar fields to round-trip. */"]

	return [
		"\t/* Every value written back through its own setter must reproduce the",
		"\t * bytes it came from. This is what catches a layout change. */",
		*writes,
		f"\tsitu_check_bytes(buf, vector_{_symbol(case)}, sizeof(buf));",
	]


def _held_type(prefix: str, placement: Placement) -> str:
	"""The C type a scalar's getter hands out."""
	scalar = placement.scalar
	assert scalar is not None
	if placement.type_name not in (None, scalar.name):
		return ident(prefix, placement.type_name or "", "t")
	if scalar.kind is ScalarKind.FLOAT:
		return {16: "uint16_t", 32: "float", 64: "double"}[scalar.bits]
	width = next(one for one in (8, 16, 32, 64) if scalar.bits <= one)
	return f"{'int' if scalar.signed else 'uint'}{width}_t"


def _main(cases: list[Case]) -> list[str]:
	lines = ["int main(void)", "{", "\tconst struct situ_check_case tests[] = {"]
	for case in cases:
		lines.append(f"\t\tsitu_check_case(test_{_symbol(case)}),")
	lines.extend([
		"\t};",
		"",
		"\treturn situ_check_run(tests, sizeof tests / sizeof tests[0], \"tests\");",
		"}",
	])
	return lines

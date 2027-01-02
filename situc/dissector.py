"""`situc gen-dissector` -- a Wireshark dissector, in Lua.

Section 20.3 puts it plainly: debugging an encrypted protocol without a
dissector is painful, and the payoff is large. The argument for generating one
is the argument for generating anything else here -- a hand-written dissector
is a third description of the layout, after the schema and the accessors, and
the one nobody updates. This one is rendered from the same placements the
accessors come from.

Lua rather than C, because a Lua dissector is a file a user drops in a plugins
directory. A C one has to be compiled against the Wireshark headers of whatever
version they happen to be running, which is a build problem in exchange for
speed nobody debugging a protocol needs.

What it emits, per struct:

  * a `ProtoField` for every member, with the bitmask where the member is
    bit-packed and the value string where its type is an enum
  * a dissector function that walks the members in order and adds each to the
    tree, in a subtree of its own where the member is a nested struct
  * for a variable-length member, an offset computed at run time from the field
    that sizes it -- the same arithmetic the C offset functions do

Byte order is per field, which Lua supports directly: `add` reads big endian
and `add_le` little. A `native` field has no fixed answer here, because the
capture and the machine reading it are different machines; those are added as
bytes with a note rather than guessed at.
"""

from __future__ import annotations

import contextlib
import dataclasses
from collections.abc import Mapping
from typing import Callable, Iterator, cast

from situc import tally as tallies, traverse
from situc import __version__

import re

from situc import ast, element as elements, exact
from situc.expr import Interval, let_interval
from situc.layout import BITS_PER_BYTE, Placement, ValueRule
from situc.timespec import TimeSpec
from situc.types import ScalarKind
from situc.tlv_read import TypedRead, typed_reads
from situc.relation import conversation_key
from situc.names import (
	UnknownName, asked_as_truths, compared, counts_a_truth, expand_calls, is_truth,
	low_bits, lua_spelling, over_fields, parsed,
	EACH_TOKEN, render_delimiter, elements_named, with_elements, with_index,
	with_sums,
	translate_operators,
)
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.unparse import expr_to_source
from situc.traverse import (
	summed_width,
	arm_members, byte_span, container_bits, data_sized, element_bytes,
	ends_in_the_frame,
	extent_parts, fixed_span_bits, is_counted_run, is_recursive, local_name,
	nest_of,
	nests_one_struct, occupies_fixed_bytes, own_members, pinned_bytes,
	RunOrdering, run_ordering, span_bits,
	version_steps, versioned_tail,
)
from situc.traverse import messages as messages_of
from situc.versions import described

#: Widths Wireshark has a `ProtoField.uintN` for. Unlike C it has a 24-bit one,
#: so a three-byte scalar is read whole here and bit-assembled there.
FIELD_WIDTHS = (8, 16, 24, 32, 64)

def _proto_name(basename: str, struct: str) -> str:
	"""What Wireshark knows a struct's `Proto` by, and finds its dissector by."""
	return re.sub(r"\W", "_", f"situ_{basename}_{struct}").lower()


#: Lua refuses a function with more than 200 locals, and a chunk is a function.
LUA_LOCALS = 200


def _within_lua_locals(text: str) -> str:
	"""A dissector with more top-level names than a Lua chunk may hold.

	Each struct's extent function and proto is a local, so a large schema met
	"too many local variables" when Wireshark loaded it, and nothing before
	that said so: `edges` reached 201 (26.899). Past the limit they go in a
	table of the chunk's own, which `_ENV` makes the scope of every name, and
	every other dissector stays byte-identical.
	"""
	lines = text.split("\n")
	if sum(line.startswith("local ") for line in lines) < LUA_LOCALS:
		return text
	out: list[str] = []
	for line in lines:
		if not line.startswith("local "):
			out.append(line)
		elif " = " in line or line.startswith("local function "):
			out.append(line[len("local "):])
	first = next(at for at, line in enumerate(out)
	             if not line.startswith("--"))
	out.insert(first, "local _ENV = setmetatable({}, { __index = _G })")
	return "\n".join(out)


#: A nested struct's dissector where a body names it.
_NESTED = re.compile(r'Dissector\.get\("([^"]+)"\)(?::call)?')


def _called_directly(text: str) -> str:
	"""The file with each nested struct's dissector a function it calls,
	kept in one table of the chunk's: `situ_into.box(tvb(at, size):tvb(),
	pinfo, subtree)` (26.1761).

	Through `Dissector.get(...):call`, each element of a run was a protocol
	layer of the packet's to Wireshark, which takes 500 of them
	(`gui.max_tree_depth`) and fails an assertion at the next: the rest of
	the message was a Lua error. A TLS record listing 700 cipher suites met
	it, and any longer run of records did. `Proto.dissector` hands back a
	`Dissector` and not the function, so the function is kept here; the
	`Proto` is still what the tree shows."""
	called = {_lua(name): name for name in _NESTED.findall(text)}
	if not called:
		return text
	text = _NESTED.sub(lambda found: f"situ_into.{_lua(found[1])}", text)
	for name in called:
		head  = f"function {name}.dissector("
		start = text.index("\n" + head) + 1
		end   = text.index("\nend\n", start) + len("\nend\n")
		text  = (text[:start] + f"function situ_into.{name}("
		         + text[start + len(head):end]
		         + f"{name}.dissector = situ_into.{name}\n" + text[end:])
	# After the file's own heading, before anything that calls one.
	first = text.index("\n\n") + 1
	return (text[:first] + "\n-- A nested struct's dissector, called as the"
	        " function it is: through\n-- Wireshark each would be a layer of"
	        " the packet, which holds 500.\nlocal situ_into = {}\n"
	        + text[first:])


def _without_unread(resolved: ResolvedSchema, text: str) -> str:
	"""The file less the measures of what runs to the frame's end that
	nothing in it asks for: such a struct has an extent (26.1762), which a
	run of them or a member holding one reads, and most are a message's
	last member, whose measure would be dead Lua and one more of the
	chunk's locals. Asked again until none goes, one having read another."""
	names = [_extent_name(struct) for struct in resolved.structs.values()
	         if ends_in_the_frame(resolved.structs, struct)]
	names += [_span_name(struct, entry.placement)
	          for struct in resolved.structs.values()
	          for entry in struct.entries
	          if entry.placement.sized_by == "remaining"]
	while True:
		unread = [name for name in names
		          if len(re.findall(rf"\b{name}\b", text)) == 1]
		if not unread:
			return text
		for name in unread:
			text = re.sub(rf"\n(?:--[^\n]*\n)+local function {name}\(.*?\nend\n",
			              "", text, count=1, flags=re.DOTALL)
			names.remove(name)


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> str:
	"""The whole schema as a dissector.

	Written again without the message's bookkeeping (26.1050) where that
	came out unread: a member placed by `at` asks for it, and is declined
	in ELF and GPT for other reasons (26.1612).

	Written from the schema as its author declared it: a `[since]` member of
	any shape is shown as the same member without one, behind the version
	(26.1792).
	"""
	global _UNROOTED
	schema, resolved = described(schema, resolved)
	_hidden.clear()
	_hidden.update(LUA_GLOBALS & {_lua(name) for name in resolved.structs})
	text = _generate(schema, resolved, basename)
	while hides := _hides(text, resolved):
		_hidden.update(hides)
		text = _generate(schema, resolved, basename)
	if _ROOTED and not _ROOT_READ.search(text):
		_UNROOTED = True
		try:
			text = _generate(schema, resolved, basename)
		finally:
			_UNROOTED = False
	return text


def _still_named() -> str:
	"""The schema's name for each protocol spelled otherwise, where the file
	ends: what is written behind it may name one, as a script that adds it to
	`wtap.USER0` does, and nothing of the file's own is left to confuse it
	with (26.2051)."""
	named = sorted(name for name in _hidden if name not in LUA_KEYWORDS)
	return "" if not named else "\n" + "".join(
		f"local {name} = {name}_\n" for name in named)


#: Structs whose own name a dissector's body, or the file, gives to something
#: else, found in what was written: each is spelled with an underscore.
_hidden: set[str] = set()


def _hides(text: str, resolved: ResolvedSchema) -> set[str]:
	"""The structs whose proto a name of the file's own hides (26.2051).

	A struct `arm` with a variant declared `local arm = ...` in its own body,
	and the next row was added to a number. Which names a body declares
	depends on its members, so they are read from it and not listed.
	"""
	protos   = {_lua(name) for name in resolved.structs}
	names    = r"(\w+(?: *, *\w+)*)"
	declared = re.findall(
		rf"\blocal +(?!function\b){names}|\bfor +{names} *(?:=|in\b)|"
		rf"\bfunction *[\w.:]* *\({names}\)",
		re.sub(r"--.*", "", text))
	seen: dict[str, int] = {}
	for found in declared:
		for one in re.findall(r"\w+", " ".join(found)):
			seen[one] = seen.get(one, 0) + 1
	# Its own declaration, ahead of the others where one reads it there.
	own = re.findall(r"^local (\w+)(?: = Proto\(.*)?$", text, re.MULTILINE)
	return {name for name in protos
	        if seen.get(name, 0) > own.count(name)} - _hidden


#: A read of the message `situ_root` records, other than its recording.
_ROOT_READ = re.compile(r"= situ_root\.message\b|situ_root\.base \+|"
                        r"- situ_root\.base\b")

#: Set while `generate` writes a file again with no reader of the message.
_UNROOTED = False


def _generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> str:
	"""The whole schema as a dissector, `generate`'s first draft.

	There is no `prefix` here, unlike the C backends: Lua names come from the
	struct names, and Wireshark abbrevs are already namespaced by the protocol
	they hang off.
	"""
	# A `[stream]` parameter reaches a dissector as a preference, which is
	# the shape 0050 names for it: a preference is per-dissector and not
	# per-packet, which is exactly the shape of a per-stream fact.
	#
	# A per-message one cannot reach a dissector at all -- nothing in a
	# capture carries it and no preference varies packet to packet -- so it
	# is refused. `wellformed.check_parameters` already refuses one that
	# MOVES a member; this refuses one that would be read at all, because
	# what would be emitted is `situ_uint(tvb, 0, 1, false)`: a parameter
	# occupies nothing, so it sits at the offset of the member after it and
	# the read measures that member's own first byte.

	_CONSTS.clear()
	_CONSTS.update(resolved.layout.env.consts)
	_ENUMS.clear()
	_ENUMS.update(resolved.layout.env.enums)
	_CLOSED.clear()
	for decl in schema.enums():
		named = [resolved.layout.env.enums.get(decl.name, {}).get(one.name)
		         for one in decl.members]
		if decl.effective_default is ast.EnumDefault.ERROR \
				and named and all(isinstance(one, int) for one in named):
			_CLOSED[decl.name] = tuple(sorted({cast(int, one)
			                                   for one in named}))
	_RAISED.clear()
	_TOKENS.clear()
	_TOKENS.update({one.name: one for one in schema.token_sets()})
	_BYTE_ENUMS.clear()
	_JOINS.clear()
	_JOINS.update({struct.name: {joined.run.path: joined for joined in
	                             traverse.join_of(schema, resolved.structs,
	                                              struct)}
	               for struct in resolved.structs.values()})
	_BYTE_ENUMS.update(resolved.layout.env.byte_enums)
	_RESOLVED.clear()
	_RESOLVED.append(resolved)
	_ANSWERED.clear()
	_STRUCTS.clear()
	_STRUCTS.update(resolved.structs)
	_BY_INDEX.clear()
	_TALLY_WALKS.clear()
	_BY_INDEX.update({
		entry.placement.path: traverse.passes_empty(resolved.structs,
		                                            entry.placement)
		for struct in resolved.structs.values() for entry in struct.entries
		if traverse.hands_its_index(entry.placement)})
	_MARKERS.clear()
	_MARKERS.update({decl.name: decl for decl in schema.markers()})
	_CODECS.clear()
	_CODECS.update({decl.name: decl for decl in schema.codecs()})
	_LETS.clear()
	_LETS.update({decl.name: list(decl.lets) for decl in schema.structs()
	              if decl.lets})
	_ORDERABLE.clear()
	_ORDERABLE.update({decl.name: traverse.let_ranges(
		                   resolved.structs[decl.name], decl)
	                   for decl in schema.structs()
	                   if decl.lets and decl.name in resolved.structs})

	lines = _preamble(basename)

	# Which tags this dissector can check, decided once, because the
	# helpers below are emitted only where one is (26.1031).
	_CHECKED.clear()
	for struct in resolved.structs.values():
		held = _checkable(struct)
		if held:
			_CHECKED[struct.name] = held
	lines.extend(_check_helpers())
	# A checksum over the message ahead of it sums from the MESSAGE's first
	# byte, and a nested dissector sees a sub-tvb (26.1050).
	global _ROOTED
	# And a member counted from a struct it is carried in (26.1601), which
	# hands down where it starts in the message, or from the message
	# itself (26.1612): it is read there, which a sub-tvb cannot say.
	_ROOTED = any(one.tag.tag_before for held in _CHECKED.values()
	              for one in held) \
		or any(re.search(rf"\boffset\(\s*{re.escape(name)}\s*\)",
		                 expr_to_source(when.expr))
		       for name, held in _MESSAGES.items() for when in held) \
		or not _UNROOTED and any(entry.placement.located is not None
		       and (not entry.placement.located_from_self
		            or _is_carried(resolved, struct))
		       or entry.placement.index_table is not None
		       and entry.placement.index_table.base == "message"
		       for struct in resolved.structs.values()
		       for entry in struct.entries)
	if _ROOTED:
		lines.extend(ROOT_HELPER + WITHIN_HELPER)

	# Only where something scans. A helper nobody calls is dead Lua in a file
	# a user is expected to read before trusting it.
	if any(entry.placement.delimiters
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(SCAN_HELPER)
	if any(entry.placement.delimiters
	       and entry.placement.type_name in resolved.structs
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(STANDS_HELPER)

	# Same rule as the scan above: a helper nobody calls is dead Lua in a
	# file a user is expected to read before trusting it.
	if any(entry.placement.trimmed
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(TRIM_HELPER)

	lines.extend(READ_HELPER)
	if any(entry.placement.skip
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(SKIP_HELPER)
	if any(entry.placement.kind == "tlv"
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(FIXED_NUMBER_HELPER)
	_KNOWN.clear()
	_KNOWN.update({
		entry.placement.path: {
			held.known.tag: held for held in typed_reads(
				entry.placement, schema, resolved.structs,
				next((one for one in schema.varints()
				      if one.name == entry.placement.tlv_tag_varint), None))}
		for struct in resolved.structs.values() for entry in struct.entries
		if entry.placement.kind == "tlv"})
	_BOUNDS.clear()
	_BOUNDS.update({
		name: (min(traverse.known_cycle(resolved.structs, name)), bound[0])
		for name in resolved.structs
		if (bound := traverse.known_bound(schema, resolved.structs, name))})
	lines.extend(_varint_functions(schema, resolved))
	if any(_shows_value(entry.placement)
	       for struct in resolved.structs.values()
	       for entry in struct.entries) \
			or any(held.element == "varint"
			       for reads in _KNOWN.values() for held in reads.values()) \
			or any(_let_value(resolved.structs[name], let) is not None
			       and _let_bits(let)[0] == 64
			       for name, lets in _LETS.items()
			       if name in resolved.structs for let in lets):
		lines.extend(U64_HELPER)
	# And 64-bit arithmetic, where the finished script calls it: a size over a
	# narrow let does too, and a list of who might went without (26.1427).
	let64_at = len(lines)
	# After the varints, which an extent reads: an answer cached before them
	# would be one that could not read a varint.
	_TERMS.clear()
	_MEASURING.clear()
	_DEPTHS.clear()
	_DEPTHS.update({name: traverse.depth_limit(schema, name)
	                for name in resolved.structs
	                if is_recursive(resolved.structs, name)})
	_message_setup(schema, resolved)
	lines.extend(_conversation_setup(schema, resolved))

	# Same rule: only where a member states what time it holds.
	if any(_time_of(entry.placement) is not None
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(TIME_HELPER)
	# Same rule: only where a number is written as digits.
	if any(entry.placement.radix is not None and not entry.placement.is_bytes
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(DIGITS_HELPER)
	if any(entry.placement.radix_padded
	       for struct in resolved.structs.values()
	       for entry in struct.entries):
		lines.extend(PADDED_HELPER)

	values = _value_strings(schema, resolved)
	if values:
		lines.extend(values)

	roots = [name for name in sorted(resolved.structs)
	         if resolved.structs[name].layout.register is None]

	# Forward-declared where a schema takes an argument, and only there.
	#
	# A `[stream]` parameter is read as `<proto>.prefs.<name>`, and an
	# extent function is emitted BEFORE the `Proto` it names -- so the read
	# would be an index of a nil global, at the first packet. A Lua local
	# declared here is the upvalue those functions close over, and the
	# assignment below fills it before anything calls one.
	#
	# Conditional so that every dissector without a parameter stays
	# byte-identical, which is a cheaper proof than re-reading forty of
	# them.
	takes_arguments = bool(traverse.parameters(schema))
	if takes_arguments:
		lines.extend(["",
		              "-- Declared before the extent functions below, which",
		              "-- read an argument off a protocol's preferences.",
		              *(f"local {_lua(name)}" for name in roots),
		              *_argument_tables(resolved, roots)])

	lines.extend(_extent_functions(resolved))

	for name in roots:
		lines.extend(_proto(resolved, resolved.structs[name], basename,
		                    declared=takes_arguments))

	skipped = [name for name in sorted(resolved.structs)
	           if resolved.structs[name].layout.register is not None]
	if skipped:
		lines.extend(["",
		              "-- Not dissected: " + ", ".join(skipped) + ".",
		              "-- A register is a bus transaction, not something that "
		              "appears on a wire."])

	lines.extend(_registration(resolved, roots))
	if any(_OUT64_CALL.search(line) for line in lines[let64_at:]):
		lines[let64_at:let64_at] = OUT64_HELPER
	if any(_LET64_CALL.search(line) for line in lines[let64_at:]):
		lines[let64_at:let64_at] = LET64_HELPER
	if any("situ_whole(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = WHOLE_HELPER
	if any("situ_bcd(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = BCD_HELPER
	if any("situ_digits_refused(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = DIGITS_CHECK_HELPER
	if any("situ_each(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = EACH_HELPER
	if any("situ_decimal(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = DECIMAL_HELPER
	if any("situ_float(" in line for line in lines):
		lines[let64_at:let64_at] = FLOAT_HELPER
	if any("situ_item_values(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = ITEM_HELPER
	if any("situ_deep." in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = [
			"", "-- How many messages of one kind a `known` value is inside of.",
			"local situ_deep = {}"]
	if any("situ_text(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = TEXT_HELPER
	if any("situ_bytes" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = BYTES_HELPER
	if any("situ_number(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = NUMBER_HELPER
	if any("situ_encoded(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = ENCODING_HELPER
	if any("situ_window(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = WINDOW_HELPER
	if any("situ_by_index." in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = BY_INDEX_HELPER
	if any("situ_element(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = ELEMENT_HELPER
	if any("situ_signed(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = SIGNED_HELPER
	if any("situ_wide_div(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = WIDE_DIV_HELPER
	if any("situ_swide(" in line for line in lines[let64_at:]):
		lines[let64_at:let64_at] = SWIDE_HELPER
	text = _called_directly("\n".join(lines).rstrip() + "\n")
	# Every nested call says it is nested, so the outermost entry alone
	# records the message (26.1050). Only where something sums it.
	if _ROOTED:
		text = re.sub(r'(\bsitu_into\.\w+|\btyped)\(tvb\(',
		              r'situ_root.call(\1, tvb(', text)
		if "situ_root.within(" not in text:
			text = text.replace("\n".join(WITHIN_HELPER) + "\n", "") \
				.replace("\t\tsitu_root.deep = {}\n", "") \
				.replace(", deep = {} }", " }")
	return _within_lua_locals(_without_unread(resolved, text) + _still_named())


#: The bytes an arm's run of records is walked in (26.1763). An empty one is
#: no tvb Wireshark makes, and only its length is asked for.
WINDOW_HELPER = [
	"",
	"-- `n` bytes from `at`, or those the frame holds of them, as a tvb of",
	"-- their own: what an arm's records are walked in (26.1763).",
	"local function situ_window(tvb, at, n)",
	"\tlocal held = math.min(n, tvb:len() - at)",
	"\tif held <= 0 then",
	"\t\treturn { len = function() return 0 end }",
	"\tend",
	"\treturn tvb(at, held):tvb()",
	"end",
]


#: A varint's width in an extent where a checksum is checked, a width of
#: none counted as a run cut short: what follows the number cannot be placed,
#: so no span holding it is summed (26.1699). Only where it is called.
WHOLE_HELPER = [
	"",
	"-- A varint's width in an extent; none is a span cut short (26.1699).",
	"local function situ_whole(width)",
	"\tif width == 0 then situ_check.short = situ_check.short + 1 end",
	"\treturn width",
	"end",
]


READ_HELPER = [
	"-- One field's bytes as a number, or zero where they are not all there.",
	"--",
	"-- Wireshark raises on a range past the end of the capture, and an extent",
	"-- function reads a length field of a record that a truncated packet may",
	"-- not carry -- so the walk over a short frame died in the dissector",
	"-- rather than showing what it had. Zero is what the C accessors answer",
	"-- for a member the frame does not reach (26.51).",
	"local function situ_uint(tvb, at, width, little)",
	"\tif at < 0 or at + width > tvb:len() then",
	"\t\treturn 0",
	"\tend",
	"\tif little then",
	"\t\treturn tvb(at, width):le_uint()",
	"\tend",
	"\treturn tvb(at, width):uint()",
	"end",
	"",
	"-- Two words of a wide unsigned field: an exact integer below 2^63, and",
	"-- past it a float -- inexact, and past any frame, which is all a length",
	"-- or an offset needs. Lua 5.3's integers wrap there instead, so a 64-bit",
	"-- size past 2^63 read negative and `max(size, 16) - 16` came out 0",
	"-- (26.1180); in Lua 5.2 both branches are the same float.",
	"local function situ_wide(high, low)",
	"\tif high >= 2147483648 then",
	"\t\treturn high * 4294967296.0 + low",
	"\tend",
	"\treturn high * 4294967296 + low",
	"end",
	"",
	"-- `sum(run)`: the elements the frame holds, added (26.896), and the",
	"-- most 32 bits hold where they come to more, as every reader has it.",
	"local function situ_sum(tvb, at, count, width, little)",
	"\tlocal total = 0",
	"\tfor i = 0, count - 1 do",
	"\t\tif at + (i + 1) * width > tvb:len() then",
	"\t\t\tbreak",
	"\t\tend",
	"\t\ttotal = total + situ_uint(tvb, at + i * width, width, little)",
	"\t\tif total >= 4294967295 then",
	"\t\t\treturn 4294967295",
	"\t\tend",
	"\tend",
	"\treturn total",
	"end",
	"",
]


DIGITS_HELPER = [
	"-- A number written as digits (situ section 8.6.2), never negative.",
	"--",
	"-- `tonumber` reads what LUA calls a number and situ has its own rule,",
	"-- and the gap is wider than it looks. It was met first as a leading",
	"-- minus -- four bytes of \"-26\" gave a length of -26 here and an offset",
	"-- of -48, an error out of Wireshark rather than a short field -- and",
	"-- the clamp below was written for that one symptom. It also skips",
	"-- LEADING AND TRAILING SPACE, so `\"  12\"` read as 12 where every other",
	"-- reader answers 0: `situ_parse_uint` refuses at the first byte that is",
	"-- not a digit and the value accessor keeps the zero it started with.",
	"-- A differential draw found it, five readings to one.",
	"--",
	"-- So the digits are checked here rather than left to `tonumber`, which",
	"-- is the fix the minus should have had: one special case per symptom is",
	"-- a list that only ever grows by being bitten.",
	"--",
	"-- A named helper rather than `math.max`, because the builtin expansion",
	"-- rewrites `max` wherever it finds one -- including in what this",
	"-- returns, which came out as `math.math.max` (invariant 53).",
	"--",
	"-- Bounded like `situ_uint`, and for the same reason: an extent function",
	"-- reads a length field of a record a truncated packet may not carry, and",
	"-- slicing the tvb for the digits raised out of Wireshark before anything",
	"-- could ask how long the field was.",
	"--",
	"-- `plus` is `[plus_sign]` (situ 26.1166): a leading `+` the schema",
	"-- admits, skipped as the compiled readers skip it.",
	"local function situ_digits(tvb, at, width, base, plus)",
	"\tif at < 0 or at + width > tvb:len() then",
	"\t\treturn 0",
	"\tend",
	"\tlocal text = tvb(at, width):string()",
	"\tif plus and #text > 1 and text:sub(1, 1) == \"+\" then",
	"\t\ttext = text:sub(2)",
	"\tend",
	"\tif #text == 0 then",
	"\t\treturn 0",
	"\tend",
	"\tfor i = 1, #text do",
	"\t\tif tonumber(text:sub(i, i), base) == nil then",
	"\t\t\treturn 0",
	"\t\tend",
	"\tend",
	"\tlocal value = tonumber(text, base) or 0",
	"\tif value < 0 then",
	"\t\treturn 0",
	"\tend",
	"\treturn value",
	"end",
	"",
]


#: Whether a text number's bytes are one `validate` refuses (26.1732): the
#: walker's `digits_of`, `spelled` and `parse_digits` -- or
#: `parse_scaled_digits` -- over the same bytes, in the same order.
DIGITS_CHECK_HELPER = [
	"-- Why `validate` refuses a text number's bytes, or nil (situ 26.1732):",
	"-- \"digits_minimal\" where its `[minimal]` spelling is not the one, and",
	"-- \"digits\" where they do not parse in the radix or pass the ceiling,",
	"-- asked in that order as every reader asks them. `spelling` is the",
	"-- packer's row, the radix with the rules above its low byte, or nil;",
	"-- `top` the ceiling and `low` the least value's magnitude, as digits",
	"-- in the radix, so a number of any width compares exactly. The digits",
	"-- the frame does not hold, or none at all, are refused at the first",
	"-- question asked.",
	"local function situ_digits_over(digits, limit)",
	"\tif #digits ~= #limit then",
	"\t\treturn #digits > #limit",
	"\tend",
	"\tfor i = 1, #digits do",
	"\t\tlocal a, b = digits:byte(i), limit:byte(i)",
	"\t\tif a ~= b then",
	"\t\t\treturn a > b",
	"\t\tend",
	"\tend",
	"\treturn false",
	"end",
	"",
	"local function situ_digits_refused(tvb, at, width, spelling, base, signed,",
	"\t\tscaled, padded, top, low)",
	"\tlocal first = spelling and \"digits_minimal\" or \"digits\"",
	"\tif at < 0 or at + width > tvb:len() then",
	"\t\treturn first",
	"\tend",
	"\tlocal text = width > 0 and tvb(at, width):raw() or \"\"",
	"\tif padded then",
	"\t\tlocal stop = #text",
	"\t\tfor i = 1, #text do",
	"\t\t\tlocal byte = text:byte(i)",
	"\t\t\tif byte == 0 or byte == 32 then",
	"\t\t\t\tstop = i - 1",
	"\t\t\t\tbreak",
	"\t\t\tend",
	"\t\tend",
	"\t\tlocal rest = true",
	"\t\tfor i = stop + 1, #text do",
	"\t\t\tlocal byte = text:byte(i)",
	"\t\t\tif byte ~= 0 and byte ~= 32 then",
	"\t\t\t\trest = false",
	"\t\t\tend",
	"\t\tend",
	"\t\tif not rest then",
	"\t\t\ttext = \"\"",
	"\t\telseif stop == 0 then",
	"\t\t\ttext = \"0\"",
	"\t\telse",
	"\t\t\ttext = text:sub(1, stop)",
	"\t\tend",
	"\tend",
	"\tif #text == 0 then",
	"\t\treturn first",
	"\tend",
	"\tif spelling then",
	"\t\tlocal radix = spelling % 256",
	"\t\tlocal rules = math.floor(spelling / 256)",
	"\t\tlocal said = text",
	"\t\tif said:sub(1, 1) == \"-\" or (rules ~= 0 and said:sub(1, 1) == \"+\") then",
	"\t\t\tsaid = said:sub(2)",
	"\t\tend",
	"\t\tif rules == 0 then",
	"\t\t\trules = 3",
	"\t\tend",
	"\t\tif #said == 0 then",
	"\t\t\treturn \"digits_minimal\"",
	"\t\tend",
	"\t\tif rules % 2 == 1 and #said > 1 and said:byte(1) == 48 then",
	"\t\t\tlocal next = tonumber(said:sub(2, 2), 36)",
	"\t\t\tif next ~= nil and next < radix then",
	"\t\t\t\treturn \"digits_minimal\"",
	"\t\t\tend",
	"\t\tend",
	"\t\tif radix > 10 and math.floor(rules / 2) % 2 == 1",
	"\t\t\t\tand said:find(\"[A-F]\") then",
	"\t\t\treturn \"digits_minimal\"",
	"\t\tend",
	"\t\tif radix > 10 and math.floor(rules / 4) % 2 == 1",
	"\t\t\t\tand said:find(\"[a-f]\") then",
	"\t\t\treturn \"digits_minimal\"",
	"\t\tend",
	"\tend",
	"\tlocal negative = text:sub(1, 1) == \"-\" and (signed or scaled)",
	"\tif negative then",
	"\t\ttext = text:sub(2)",
	"\tend",
	"\tlocal magnitude = {}",
	"\tif scaled then",
	"\t\tlocal i = 1",
	"\t\twhile i <= #text and text:find(\"^%d\", i) do",
	"\t\t\tmagnitude[#magnitude + 1] = text:sub(i, i)",
	"\t\t\ti = i + 1",
	"\t\tend",
	"\t\tif i == 1 then",
	"\t\t\treturn \"digits\"",
	"\t\tend",
	"\t\tlocal fraction = 0",
	"\t\tif text:sub(i, i) == \".\" then",
	"\t\t\ti = i + 1",
	"\t\t\tlocal from = i",
	"\t\t\twhile i <= #text and text:find(\"^%d\", i) do",
	"\t\t\t\tmagnitude[#magnitude + 1] = text:sub(i, i)",
	"\t\t\t\tfraction = fraction + 1",
	"\t\t\t\ti = i + 1",
	"\t\t\tend",
	"\t\t\tif i == from then",
	"\t\t\t\treturn \"digits\"",
	"\t\t\tend",
	"\t\tend",
	"\t\tlocal exponent = 0",
	"\t\tlocal marker = text:sub(i, i)",
	"\t\tif marker == \"e\" or marker == \"E\" then",
	"\t\t\ti = i + 1",
	"\t\t\tlocal down = text:sub(i, i) == \"-\"",
	"\t\t\tif down or text:sub(i, i) == \"+\" then",
	"\t\t\t\ti = i + 1",
	"\t\t\tend",
	"\t\t\tlocal from = i",
	"\t\t\twhile i <= #text and text:find(\"^%d\", i) do",
	"\t\t\t\tif exponent > 1000000000 then",
	"\t\t\t\t\treturn \"digits\"",
	"\t\t\t\tend",
	"\t\t\t\texponent = exponent * 10 + text:byte(i) - 48",
	"\t\t\t\ti = i + 1",
	"\t\t\tend",
	"\t\t\tif i == from then",
	"\t\t\t\treturn \"digits\"",
	"\t\t\tend",
	"\t\t\tif down then",
	"\t\t\t\texponent = -exponent",
	"\t\t\tend",
	"\t\tend",
	"\t\tif i <= #text or exponent - fraction < -2147483648",
	"\t\t\t\tor exponent - fraction > 2147483647 then",
	"\t\t\treturn \"digits\"",
	"\t\tend",
	"\telse",
	"\t\tif negative and #text == 0 then",
	"\t\t\treturn \"digits\"",
	"\t\tend",
	"\t\tfor i = 1, #text do",
	"\t\t\tlocal digit = tonumber(text:sub(i, i), 16)",
	"\t\t\tif digit == nil or digit >= base then",
	"\t\t\t\treturn \"digits\"",
	"\t\t\tend",
	"\t\t\tmagnitude[#magnitude + 1] = (\"0123456789abcdef\"):sub(digit + 1,",
	"\t\t\t                                                     digit + 1)",
	"\t\tend",
	"\tend",
	"\tlocal digits = (table.concat(magnitude)):gsub(\"^0+\", \"\")",
	"\tif negative and digits == \"\" and not scaled then",
	"\t\treturn \"digits\"",
	"\tend",
	"\tif negative and digits ~= \"\" then",
	"\t\tif not signed or situ_digits_over(digits, low) then",
	"\t\t\treturn \"digits\"",
	"\t\tend",
	"\telseif situ_digits_over(digits, top) then",
	"\t\treturn \"digits\"",
	"\tend",
	"\treturn nil",
	"end",
	"",
]


#: Whether a run's bytes are in the encoding its `[encoding]` names
#: (26.1733), by the packer's code: 0 ascii, 1 utf8, 2 utf16le, 3 utf16be.
#: What the walker asks of Python's strict decoder, which refuses what each
#: runtime validator refuses: an overlong form, a surrogate or a code past
#: U+10FFFF in UTF-8, an odd byte count or a lone surrogate in UTF-16.
ENCODING_HELPER = [
	"-- Whether the bytes from `first` to `stop` are in the encoding `code`",
	"-- names, as every reader asks it (situ 26.1733): 0 ascii, 1 utf8,",
	"-- 2 utf16le and 3 utf16be.",
	"local function situ_encoded(tvb, first, stop, code)",
	"\tif stop > tvb:len() then",
	"\t\tstop = tvb:len()",
	"\tend",
	"\tlocal text = stop > first and tvb(first, stop - first):raw() or \"\"",
	"\tlocal n = #text",
	"\tlocal i = 1",
	"\tif code == 0 then",
	"\t\twhile i <= n do",
	"\t\t\tif text:byte(i) > 127 then",
	"\t\t\t\treturn false",
	"\t\t\tend",
	"\t\t\ti = i + 1",
	"\t\tend",
	"\telseif code == 1 then",
	"\t\twhile i <= n do",
	"\t\t\tlocal c = text:byte(i)",
	"\t\t\tlocal need, low, high = 0, 128, 191",
	"\t\t\tif c < 128 then",
	"\t\t\t\tneed = 0",
	"\t\t\telseif c >= 194 and c <= 223 then",
	"\t\t\t\tneed = 1",
	"\t\t\telseif c == 224 then",
	"\t\t\t\tneed, low = 2, 160",
	"\t\t\telseif c == 237 then",
	"\t\t\t\tneed, high = 2, 159",
	"\t\t\telseif c >= 225 and c <= 239 then",
	"\t\t\t\tneed = 2",
	"\t\t\telseif c == 240 then",
	"\t\t\t\tneed, low = 3, 144",
	"\t\t\telseif c >= 241 and c <= 243 then",
	"\t\t\t\tneed = 3",
	"\t\t\telseif c == 244 then",
	"\t\t\t\tneed, high = 3, 143",
	"\t\t\telse",
	"\t\t\t\treturn false",
	"\t\t\tend",
	"\t\t\tif i + need > n then",
	"\t\t\t\treturn false",
	"\t\t\tend",
	"\t\t\tfor k = 1, need do",
	"\t\t\t\tlocal b = text:byte(i + k)",
	"\t\t\t\tif b < (k == 1 and low or 128)",
	"\t\t\t\t\t\tor b > (k == 1 and high or 191) then",
	"\t\t\t\t\treturn false",
	"\t\t\t\tend",
	"\t\t\tend",
	"\t\t\ti = i + need + 1",
	"\t\tend",
	"\telseif code == 2 or code == 3 then",
	"\t\tif n % 2 == 1 then",
	"\t\t\treturn false",
	"\t\tend",
	"\t\tlocal pending = false",
	"\t\twhile i < n do",
	"\t\t\tlocal a, b = text:byte(i), text:byte(i + 1)",
	"\t\t\tlocal unit = code == 2 and a + b * 256 or a * 256 + b",
	"\t\t\tif pending then",
	"\t\t\t\tif unit < 56320 or unit > 57343 then",
	"\t\t\t\t\treturn false",
	"\t\t\t\tend",
	"\t\t\t\tpending = false",
	"\t\t\telseif unit >= 55296 and unit <= 56319 then",
	"\t\t\t\tpending = true",
	"\t\t\telseif unit >= 56320 and unit <= 57343 then",
	"\t\t\t\treturn false",
	"\t\t\tend",
	"\t\t\ti = i + 2",
	"\t\tend",
	"\t\treturn not pending",
	"\tend",
	"\treturn true",
	"end",
	"",
]


PADDED_HELPER = [
	"-- `[padded]` (situ 26.948): the digits stop at the first NUL or space,",
	"-- and every byte after them to the end of the width must be one too --",
	"-- ustar's `0000644` and a NUL. All padding is zero, as tar reads it, and",
	"-- a malformed padding is 0 as well, the value every other reader keeps.",
	"local function situ_digits_padded(tvb, at, width, base)",
	"\tif at < 0 or at + width > tvb:len() then",
	"\t\treturn 0",
	"\tend",
	"\tlocal stop = width",
	"\tfor i = 0, width - 1 do",
	"\t\tlocal byte = tvb(at + i, 1):uint()",
	"\t\tif stop == width and (byte == 0 or byte == 32) then",
	"\t\t\tstop = i",
	"\t\telseif stop < width and byte ~= 0 and byte ~= 32 then",
	"\t\t\treturn 0",
	"\t\tend",
	"\tend",
	"\treturn situ_digits(tvb, at, stop, base)",
	"end",
	"",
	"-- What such a field shows: its digits, without the padding after them,",
	"-- and `?` for any byte that is no digit -- the message's own bytes",
	"-- would otherwise reach the label as they are, control bytes included.",
	"local function situ_padded_text(tvb, at, width)",
	"\tlocal text = tvb(at, width):string()",
	"\treturn ((text:match(\"^[^\\0 ]*\")):gsub(\"[^%x]\", \"?\"))",
	"end",
	"",
]


TRIM_HELPER = [
	"-- What `[trim]` removes from a member's VALUE (situ section 8.6.2).",
	"--",
	"-- The member's SPAN is unchanged: those bytes are still its own and the",
	"-- next member starts where it ends, whatever this returns. Only what a",
	"-- caller reads back moves, which is what every generated accessor's",
	"-- `_ptr` and `_len` already do -- and what this dissector did not do at",
	"-- all, so a header value was shown with the space still on it while",
	"-- four backends and the walker showed it without.",
	"local function situ_trim(tvb, at, len, set)",
	"\tlocal function is_ws(k)",
	"\t\tlocal byte = tvb(at + k, 1):uint()",
	"\t\tfor i = 1, #set do",
	"\t\t\tif byte == set[i] then return true end",
	"\t\tend",
	"\t\treturn false",
	"\tend",
	"",
	"\tlocal first = 0",
	"\tlocal last  = len",
	"\twhile first < last and is_ws(first) do first = first + 1 end",
	"\twhile last > first and is_ws(last - 1) do last = last - 1 end",
	"\treturn at + first, last - first",
	"end",
	"",
]


SCAN_HELPER = [
	"-- Where a delimited member stops (situ section 8.6.1).",
	"--",
	"-- Three answers, because the caller needs three and this used to give",
	"-- one: the content length, whether a delimiter was actually FOUND, and",
	"-- WHICH alternative matched. A caller with only the first advanced past",
	"-- a delimiter whenever the buffer had room for one, so a member that",
	"-- ran to its cap with nothing in it put every later member a byte late.",
	"--",
	"-- `quote` and `escape` are the same rules `situ_walk_scan` applies and",
	"-- this had neither. JSON's strings carry `[escape = \"\\\\\"]`, so a",
	"-- `\\\\\" inside one is content -- and without that rule this framed",
	"-- `say \\\\\"hi\\\\\"` as five bytes where every other reader frames",
	"-- eleven, then placed everything after it on the wrong offset.",
	"--",
	"-- The alternatives are a LIST and the longest match at a position wins,",
	"-- which is the tie-break the walker makes and for its reason: `\"\\r\"`",
	"-- and `\"\\r\\n\"` can both match in one place, and taking the shorter",
	"-- leaves the newline as the next member's first byte. Scanning only the",
	"-- first alternative ran an HTTP header line ending in a bare newline",
	"-- straight through to the next CRLF.",
	"local function situ_scan(tvb, at, delims, limit, quote, escape)",
	"\tlocal quoted = false",
	"\tlocal i = 0",
	"",
	"\twhile at + i < limit do",
	"\t\tlocal byte = tvb(at + i, 1):uint()",
	"",
	"\t\tif escape and byte == escape then",
	"\t\t\ti = i + 2\t-- the next byte is content, whatever it is",
	"\t\telseif quote and byte == quote then",
	"\t\t\tquoted = not quoted",
	"\t\t\ti = i + 1",
	"\t\telse",
	"\t\t\tlocal best = 0",
	"\t\t\tif not quoted then",
	"\t\t\t\tfor d = 1, #delims do",
	"\t\t\t\t\tlocal one = delims[d]",
	"\t\t\t\t\tlocal n = #one",
	"\t\t\t\t\tif n > best and at + i + n <= limit then",
	"\t\t\t\t\t\tlocal match = true",
	"\t\t\t\t\t\tfor j = 1, n do",
	"\t\t\t\t\t\t\tif tvb(at + i + j - 1, 1):uint() ~= one[j] then",
	"\t\t\t\t\t\t\t\tmatch = false",
	"\t\t\t\t\t\t\t\tbreak",
	"\t\t\t\t\t\t\tend",
	"\t\t\t\t\t\tend",
	"\t\t\t\t\t\tif match then best = n end",
	"\t\t\t\t\tend",
	"\t\t\t\tend",
	"\t\t\tend",
	"\t\t\tif best > 0 then",
	"\t\t\t\treturn i, true, best",
	"\t\t\tend",
	"\t\t\ti = i + 1",
	"\t\tend",
	"\tend",
	"\treturn limit - at, false, 0",
	"end",
	"",
	"-- How many bytes a delimited member occupies: its content, and the",
	"-- delimiter too where it was found and the member owns it. An extent",
	"-- adds this where the row above shows `situ_scan`'s first answer.",
	"local function situ_footprint(consumed, n, found, took)",
	"\tif found and consumed then",
	"\t\treturn n + took",
	"\tend",
	"\treturn n",
	"end",
	"",
]


SKIP_HELPER = [
	"-- How many bytes of a member's lead stand at `at`: the run of bytes",
	"-- from `set` a `skip` member owns in front of its value (26.938).",
	"local function situ_skip(tvb, at, set)",
	"\tlocal n = 0",
	"\twhile at + n < tvb:len() do",
	"\t\tlocal byte = tvb(at + n, 1):uint()",
	"\t\tlocal hit = false",
	"\t\tfor i = 1, #set do",
	"\t\t\tif set[i] == byte then hit = true; break end",
	"\t\tend",
	"\t\tif not hit then break end",
	"\t\tn = n + 1",
	"\tend",
	"\treturn n",
	"end",
	"",
]


#: Packed decimal as the number its digits state (26.1428), as the walkers'
#: and the runtimes' `bcd_decode` read it: a nibble over nine is taken as it
#: stands, since `validate` is what refuses one. Arithmetic, for Lua 5.2.
BCD_HELPER = [
	"",
	"-- Packed decimal: the number its digits state.",
	"local function situ_bcd(v, digits)",
	"\tlocal n = 0",
	"\tfor i = digits - 1, 0, -1 do",
	"\t\tn = n * 10 + math.floor(v / 16 ^ i) % 16",
	"\tend",
	"\treturn n",
	"end",
]


#: What a run's bytes are held to, each asked from `first` up to `stop`,
#: which the caller knows to be in the frame (26.1838).
EACH_HELPER = [
	"",
	"-- Whether every element from `first` to `stop` is one `known` names",
	"-- (situ 26.1838): `width` bytes each, in the run's own byte order.",
	"local function situ_each(tvb, first, stop, width, little, signed, known)",
	"\tlocal whole = ({256, 65536, 16777216, 4294967296})[(width - 1) % 4 + 1]",
	"\tlocal at = first",
	"\twhile at + width <= stop do",
	"\t\tlocal value",
	"\t\tif width > 4 then",
	"\t\t\tlocal rest = width - 4",
	"\t\t\tlocal low = situ_uint(tvb, little and at or at + rest, 4, little)",
	"\t\t\tlocal high = situ_uint(tvb, little and at + 4 or at, rest, little)",
	"\t\t\tif signed and high >= whole / 2 then high = high - whole end",
	"\t\t\tvalue = high < 0 and high * 4294967296 + low or situ_wide(high, low)",
	"\t\telse",
	"\t\t\tvalue = situ_uint(tvb, at, width, little)",
	"\t\t\tif signed and value >= whole / 2 then value = value - whole end",
	"\t\tend",
	"\t\tif not known[value] then",
	"\t\t\treturn false",
	"\t\tend",
	"\t\tat = at + width",
	"\tend",
	"\treturn true",
	"end",
]

DECIMAL_HELPER = [
	"",
	"-- Whether every byte from `first` to `stop` is two decimal digits, as",
	"-- packed decimal's are (situ 26.1838).",
	"local function situ_decimal(tvb, first, stop)",
	"\tfor at = first, stop - 1 do",
	"\t\tlocal byte = tvb(at, 1):uint()",
	"\t\tif byte >= 160 or byte % 16 > 9 then",
	"\t\t\treturn false",
	"\t\tend",
	"\tend",
	"\treturn true",
	"end",
]

FLOAT_HELPER = [
	"",
	"-- A float's own value, or zero where the frame ends in it, as",
	"-- `situ_uint` answers its bits (situ 26.1843).",
	"local function situ_float(tvb, at, width, little)",
	"\tif at < 0 or at + width > tvb:len() then",
	"\t\treturn 0",
	"\tend",
	"\tif little then",
	"\t\treturn tvb(at, width):le_float()",
	"\tend",
	"\treturn tvb(at, width):float()",
	"end",
]

TEXT_HELPER = [
	"",
	"-- The bytes from `first` to `stop`, as far as the frame has them, as a",
	"-- string (situ 26.1838).",
	"local function situ_text(tvb, first, stop)",
	"\tif stop > tvb:len() then",
	"\t\tstop = tvb:len()",
	"\tend",
	"\treturn stop > first and tvb(first, stop - first):raw() or \"\"",
	"end",
]

#: A float throughout, so a number past 2^63 is large and not negative, and
#: every bound compared with it is below 2^53.
NUMBER_HELPER = [
	"",
	"-- The number these digits spell, which `situ_digits_refused` has taken",
	"-- already (situ 26.1838): signed, and up to its padding.",
	"local function situ_number(tvb, at, width, base)",
	"\tlocal text = tvb(at, width):raw()",
	"\tlocal value = 0.0",
	"\tfor i = 1, #text do",
	"\t\tlocal digit = tonumber(text:sub(i, i), base)",
	"\t\tif digit ~= nil then",
	"\t\t\tvalue = value * base + digit",
	"\t\telseif i > 1 then",
	"\t\t\tbreak",
	"\t\tend",
	"\tend",
	"\treturn text:sub(1, 1) == \"-\" and -value or value",
	"end",
]


#: A `number` (26.1983), whose type says how many of its bits may differ
#: from its sign's and whose radix which end comes first.
BYTES_HELPER = [
	"",
	"-- One integer in as many bytes as there are (situ 26.1983), as two words",
	"-- of its 64 bits; nil where the frame lacks them or `bits` do not hold",
	"-- it. No bytes are 0.",
	"local function situ_bytes_words(tvb, at, width, little, signed, bits)",
	"\tif at < 0 or width < 0 or at + width > tvb:len() then return nil end",
	"\tif width == 0 then return 0, 0 end",
	"\tlocal raw = tvb(at, width):raw()",
	"\tif little then raw = raw:reverse() end",
	"\tlocal fill = signed and raw:byte(1) >= 128 and 255 or 0",
	"\tfor i = 1, #raw - 8 do",
	"\t\tif raw:byte(i) ~= fill then return nil end",
	"\tend",
	"\traw = string.rep(string.char(fill), 8 - #raw) .. raw:sub(-8)",
	"\tlocal words = {0, 0}",
	"\tfor i = 1, 8 do",
	"\t\tlocal k = i > 4 and 2 or 1",
	"\t\twords[k] = words[k] * 256 + raw:byte(i)",
	"\tend",
	"\tlocal high, low = words[1], words[2]",
	"\tif fill > 0 then high, low = 4294967295 - high, 4294967295 - low end",
	"\tif signed then bits = bits - 1 end",
	"\tif high >= 2 ^ math.max(0, bits - 32) or bits <= 32",
	"\t                and (high > 0 or low >= 2 ^ bits) then",
	"\t\treturn nil",
	"\tend",
	"\treturn words[1], words[2]",
	"end",
	"",
	"-- Its value, 0 where `validate` refuses it: exact as Lua's integers are.",
	"local function situ_bytes(tvb, at, width, little, signed, bits)",
	"\tlocal high, low = situ_bytes_words(tvb, at, width, little, signed, bits)",
	"\tif high == nil then return 0 end",
	"\tif high >= 2147483648 then",
	"\t\tif signed then return (high - 4294967296) * 4294967296 + low end",
	"\t\treturn high * 4294967296.0 + low",
	"\tend",
	"\treturn high * 4294967296 + low",
	"end",
	"",
	"-- The same as Wireshark's 64-bit number, `of` it: UInt64 or Int64.",
	"local function situ_bytes64(of, tvb, at, width, little, signed, bits)",
	"\tlocal high, low = situ_bytes_words(tvb, at, width, little, signed, bits)",
	"\treturn of(low or 0, high or 0)",
	"end",
	"",
	"-- Why `validate` refuses it, or nil: \"digits_minimal\" for a byte its",
	"-- value does not need where `minimal`, \"digits\" past its type.",
	"local function situ_bytes_refused(tvb, at, width, little, signed, bits, minimal)",
	"\tif at < 0 or width < 0 or at + width > tvb:len() then",
	"\t\treturn minimal and \"digits_minimal\" or \"digits\"",
	"\tend",
	"\tlocal function top(i)",
	"\t\tlocal from = little and width - 1 - i or i",
	"\t\treturn i < width and tvb(at + from, 1):uint() or 0",
	"\tend",
	"\tif minimal and signed and (width == 0 or width > 1",
	"\t                and (top(0) * 256 + top(1) < 128",
	"\t                     or top(0) * 256 + top(1) >= 65408))",
	"\t                or minimal and not signed and width > 0 and top(0) == 0 then",
	"\t\treturn \"digits_minimal\"",
	"\tend",
	"\tif situ_bytes_words(tvb, at, width, little, signed, bits) == nil then",
	"\t\treturn \"digits\"",
	"\tend",
	"end",
]


#: A signed field of up to four bytes, from its unsigned read (26.1490).
SIGNED_HELPER = [
	"",
	"-- A field of `whole` values, read unsigned, as the signed one it is.",
	"local function situ_signed(value, whole)",
	"\tif value >= whole / 2 then return value - whole end",
	"\treturn value",
	"end",
]


#: One element of a run in what sizes or places a member (26.1895).
ELEMENT_HELPER = [
	"",
	"-- One element of a run by its index: 0 where the run or the frame has",
	"-- none.",
	"local function situ_element(tvb, at, index, count, stride, first,"
	" width, little)",
	"\tif index < 0 or index >= count"
	" or at + (index + 1) * stride > tvb:len() then",
	"\t\treturn 0",
	"\tend",
	"\treturn situ_uint(tvb, at + index * stride + first, width, little)",
	"end",
]


#: A signed field of five to eight bytes, from its two reads (26.1429).
SWIDE_HELPER = [
	"",
	"-- A signed field wider than `uint` reads: its top part sign-extended.",
	"local function situ_swide(high, low, half, whole)",
	"\tif high >= half then high = high - whole end",
	"\treturn high * 4294967296 + low",
	"end",
]


#: Long division, sixteen bits at a time: each step stays below 2^48, exact
#: as an integer and as Lua 5.2's float.
WIDE_DIV_HELPER = [
	"",
	"-- A wide unsigned field, in its two words, by a divisor of at most 2^32:",
	"-- quotient and remainder. As one number it is inexact past 2^63.",
	"local function situ_wide_div(high, low, by)",
	"\tlocal quotient, rest = 0, 0",
	"\tfor _, part in ipairs({ math.floor(high / 65536), high % 65536,",
	"\t                       math.floor(low / 65536), low % 65536 }) do",
	"\t\trest = rest * 65536 + part",
	"\t\tquotient = quotient * 65536 + math.floor(rest / by)",
	"\t\trest = rest % by",
	"\tend",
	"\treturn quotient, rest",
	"end",
]


#: What each element of a run is handed where its own index decides it
#: (26.1897). In the arguments' own table, under a name no parameter can
#: have, so that `handing` puts back a holder's as it does the values.
BY_INDEX_HELPER = [
	"",
	"-- What a run hands its first element, and its next at each `next`: `of`",
	"-- answers by an element's index.",
	"local situ_by_index = {}",
	"function situ_by_index.first(of)",
	"\tlocal values = of(0)",
	"\tvalues[\"situ:each\"] = {0, of}",
	"\treturn values",
	"end",
	"function situ_by_index.next(args)",
	"\tlocal held = rawget(args, \"situ:each\")",
	"\theld[1] = held[1] + 1",
	"\tfor k, v in pairs(held[2](held[1])) do args[k] = v end",
	"end",
]


#: The runs whose elements are each handed what their index decides, by
#: path, with whether one of no bytes is passed: a run is written without
#: its arguments, inside the call that hands them.
_BY_INDEX: dict[str, bool] = {}

#: The runs whose count is a walk until their sum reaches a number, by path,
#: each with the function that walks it (26.1979).
_TALLY_WALKS: dict[str, str] = {}


def _next_index(placement: Placement, tabs: str) -> list[str]:
	"""The statement that hands the next element its own values."""
	if placement.path not in _BY_INDEX:
		return []
	return [f"{tabs}situ_by_index.next({_lua(placement.type_name or '')}_arg)"]


def _in_frame(placement: Placement) -> str:
	"""Whether the frame may hold an element at `at`: at its end too, where
	an element of no bytes is one."""
	return f"at {'<=' if _BY_INDEX.get(placement.path) else '<'} tvb:len()"


def _shown_element(placement: Placement, call: str) -> str:
	"""`call`, which shows an element, where it has bytes to show."""
	return (f"if size > 0 then {call} end" if _BY_INDEX.get(placement.path)
	        else call)


def _as_number(placement: Placement, read: str) -> str:
	"""`read`, the field's bits, as the number the field holds: its digits,
	for packed decimal (26.1396 in the backends, 26.1428 here)."""
	if placement.scalar is None or not placement.scalar.is_bcd:
		return read
	# Its digits, which the type names, and not its bits over four: `bcd1
	# weekday [bits = 3]` is one digit in three bits, and was read as none,
	# so the RTC's weekday was 0 to a rule and to its `[min = 1]` (26.1701).
	return f"situ_bcd({read}, {placement.scalar.digits})"


#: A name LET64_HELPER defines, as the finished script would call it.
_LET64_CALL = re.compile(r"\bsitu_(?:zero64|w64|div64|mod64|shl64|shr64|b64"
                         r"|carry64|shlout64|mulout64)\b")

#: A name OUT64_HELPER defines.
_OUT64_CALL = re.compile(r"\bsitu_(?:carry64|shlout64|mulout64)\b")

#: A named value's arithmetic in Wireshark's `UInt64`, which every
#: Wireshark's Lua has and which computes modulo 2^64 as the backends do
#: (26.1112). The guards are `traverse.LetSpelling`'s: `/` and `%` by zero
#: are 0, a shift by 64 or more is 0, a comparison is 1 or 0. A field read
#: arrives as a Lua number exact below 2^53 and is widened to its 64-bit
#: two's complement in two words, each exact as a float.
LET64_HELPER = [
	"",
	"-- A named value's arithmetic, modulo 2^64 as every reader computes it.",
	"local situ_zero64 = UInt64(0, 0)",
	"local function situ_w64(v)",
	"\tlocal low = v % 4294967296",
	"\tlocal high = ((v - low) / 4294967296) % 4294967296",
	"\treturn UInt64(low, high)",
	"end",
	"local function situ_div64(a, b)",
	"\tif b == situ_zero64 then return situ_zero64 end",
	"\treturn a / b",
	"end",
	"local function situ_mod64(a, b)",
	"\tif b == situ_zero64 then return situ_zero64 end",
	"\treturn a % b",
	"end",
	"local function situ_shl64(a, b)",
	"\tif b >= UInt64(64, 0) then return situ_zero64 end",
	"\treturn a:lshift(b:tonumber())",
	"end",
	"local function situ_shr64(a, b)",
	"\tif b >= UInt64(64, 0) then return situ_zero64 end",
	"\treturn a:rshift(b:tonumber())",
	"end",
	"local function situ_b64(held)",
	"\tif held then return UInt64(1, 0) end",
	"\treturn situ_zero64",
	"end",
]

#: Whether an unsigned sum, shift or product reaches 2^64, where a rule
#: compares what may pass 64 bits (26.1646). After LET64_HELPER, whose
#: `situ_zero64` it reads.
OUT64_HELPER = [
	"-- Whether an unsigned sum, shift or product reaches 2^64.",
	"local function situ_carry64(a, b)",
	"\treturn a + b < a",
	"end",
	"local function situ_shlout64(a, b)",
	"\tif b >= UInt64(64, 0) or b == situ_zero64 then return false end",
	"\treturn a:rshift(64 - b:tonumber()) ~= situ_zero64",
	"end",
	"local function situ_mulout64(a, b)",
	"\tif a == situ_zero64 then return false end",
	"\treturn (a * b) / a ~= b",
	"end",
]


TIME_HELPER = [
	"-- What time a field holds (26.1165), beside its number: an instant as",
	"-- the date it names on its epoch's scale, a duration in seconds. The",
	"-- number is the field's own; this only says what it means.",
	"local function situ_time(item, range, little, signed, num, den, shift, scale, digits)",
	"\tlocal v",
	"\tif range:len() > 4 then",
	"\t\tlocal wide = little and (signed and range:le_int64() or range:le_uint64())",
	"\t\t                    or (signed and range:int64() or range:uint64())",
	"\t\tv = wide:tonumber()",
	"\telse",
	"\t\tv = little and (signed and range:le_int() or range:le_uint())",
	"\t\t           or (signed and range:int() or range:uint())",
	"\tend",
	"\tlocal secs = v * num / den",
	"\tif shift == nil then",
	"\t\titem:append_text((\" (%.\" .. digits .. \"f s%s)\"):format(secs, scale))",
	"\t\treturn item",
	"\tend",
	"\tlocal t = secs + shift",
	"\tlocal whole = math.floor(t)",
	"\tlocal ok, date = pcall(os.date, \"!%Y-%m-%d %H:%M:%S\", whole)",
	"\tif not ok or date == nil then return item end",
	"\tlocal frac = \"\"",
	"\tif digits > 0 then",
	"\t\tfrac = (\"%.\" .. digits .. \"f\"):format(t - whole):sub(2)",
	"\tend",
	"\titem:append_text(\" (\" .. date .. frac .. \" \" .. scale .. \")\")",
	"\treturn item",
	"end",
	"",
]

#: Seconds from 1970-01-01 to each named epoch, on that epoch's own scale,
#: and the scale's name as the dissector shows it.
_EPOCH_SHIFT: dict[str, tuple[int, str]] = {
	"unix": (0, "UTC"), "ntp": (-2208988800, "UTC"),
	"gps": (315964800, "GPS"), "tai": (-378691200, "TAI"),
}


def _time_of(placement: Placement) -> "TimeSpec | None":
	"""The time a whole-byte binary number states, where the dissector can
	show it: a unit fixed in the schema, counted in seconds."""
	from situc.expr import Env
	from situc.timespec import spec_of
	scalar = placement.scalar
	if scalar is None or scalar.is_bit_packed or scalar.is_fixed_point \
			or scalar.bits % BITS_PER_BYTE or scalar.bits > 64 \
			or placement.radix is not None or placement.kind != "field" \
			or placement.array_count is not None:
		return None
	try:
		spec = spec_of(placement.attrs, Env(consts=dict(_CONSTS)))
	except Exception:
		return None
	if spec is None or spec.scale or spec.calendar:
		return None
	return spec


def _timed(placement: Placement, added: str, at: str, width: str,
		little: str) -> str:
	"""`added`, the call adding the member's row, with what time it holds
	appended to the row (26.1165) where the member states one."""
	from datetime import datetime, timezone
	from math import ceil, log10
	spec = _time_of(placement)
	if spec is None:
		return added
	digits = (0 if spec.denominator <= spec.numerator
	          else min(9, ceil(log10(spec.denominator / spec.numerator))))
	signed = "true" if placement.scalar is not None \
		and placement.scalar.signed else "false"
	if spec.kind == "duration":
		shift, scale = "nil", '""'
	elif spec.epoch == "caller":
		shift, scale = "nil", '" on the caller\'s clock"'
	elif spec.epoch in _EPOCH_SHIFT:
		value, name = _EPOCH_SHIFT[spec.epoch]
		shift, scale = str(value), f'"{name}"'
	else:
		when = datetime.strptime(spec.epoch or "", "%Y-%m-%dT%H:%M:%SZ")
		shift = str(int(when.replace(tzinfo=timezone.utc).timestamp()))
		scale = '"UTC"'
	return (f"situ_time({added}, tvb({at}, {width}), {little}, {signed}, "
	        f"{spec.numerator}, {spec.denominator}, {shift}, {scale}, "
	        f"{digits})")


U64_HELPER = [
	"-- A varint's value as Wireshark's 64-bit number, which a `uint64` field",
	"-- requires: a Lua number is refused. Split into its two words, each",
	"-- exact whatever the value, as a multiple of 2^32 is exact as a float.",
	"local function situ_u64(v)",
	"\tlocal low = v % 4294967296",
	"\tlocal high = (v - low) / 4294967296",
	"\tif high < 0 then high = high + 4294967296 end",
	"\treturn UInt64(low, high)",
	"end",
	"",
	"-- A signed varint's value, from the zigzag form its read hands on: half",
	"-- of it, complemented where it is odd, worked in the two words so it",
	"-- stays exact, and Wireshark's signed 64-bit number of them.",
	"local function situ_s64(z)",
	"\tlocal low = z % 4294967296",
	"\tlocal high = (z - low) / 4294967296",
	"\tif high < 0 then high = high + 4294967296 end",
	"\tlocal odd = low % 2",
	"\tlow = (low - odd) / 2 + (high % 2) * 2147483648",
	"\thigh = (high - high % 2) / 2",
	"\tif odd == 1 then",
	"\t\tlow, high = 4294967295 - low, 4294967295 - high",
	"\tend",
	"\treturn Int64(low, high)",
	"end",
	"",
]


FIXED_NUMBER_HELPER = [
	"-- A tag or a length a tlv region states in whole bytes: its width, and",
	"-- its value, or 0 where the frame does not hold it.",
	"local function situ_fixed_number(tvb, at, width, little)",
	"\tif at + width > tvb:len() then return 0, 0, 0 end",
	"\tlocal v = situ_uint(tvb, at, width, little)",
	"\treturn width, v, v",
	"end",
	"",
]


ITEM_HELPER = [
	"",
	"-- The value of a `known` item as text (situ 26.1958): one element, or as",
	"-- many as it holds, the first eight of them said. `one` gives an",
	"-- element's text and its width, 0 where the bytes are none, and a value",
	"-- that is not whole elements has no text. `run` is nil for a value that",
	"-- is one number in however many bytes it has, none of them for 0.",
	"local function situ_item_values(tvb, at, size, run, one)",
	"\tif run == nil then return (one(tvb, at, size)) end",
	"\tlocal stop, said = at + size, {}",
	"\twhile at < stop do",
	"\t\tlocal text, width = one(tvb, at, stop - at)",
	"\t\tif width == 0 or at + width > stop then return nil end",
	"\t\tat = at + width",
	"\t\tif not run and at < stop then return nil end",
	"\t\tif #said == 8 then said[9] = \"...\" break end",
	"\t\tsaid[#said + 1] = text",
	"\tend",
	"\tif #said == 0 then return nil end",
	"\treturn table.concat(said, \", \")",
	"end",
]


STANDS_HELPER = [
	"-- The longest of a run's terminators standing at `at`, or 0 (26.930).",
	"--",
	"-- Asked only where an element would start: inside one, the same bytes",
	"-- are that element's own. Each alternative needs its own room, so an",
	"-- element in the frame's last bytes, shorter than a terminator, is",
	"-- still the run's.",
	"local function situ_stands(tvb, at, delims)",
	"\tlocal best = 0",
	"\tfor d = 1, #delims do",
	"\t\tlocal one = delims[d]",
	"\t\tlocal n = #one",
	"\t\tif n > best and at + n <= tvb:len() then",
	"\t\t\tlocal match = true",
	"\t\t\tfor j = 1, n do",
	"\t\t\t\tif tvb(at + j - 1, 1):uint() ~= one[j] then",
	"\t\t\t\t\tmatch = false",
	"\t\t\t\t\tbreak",
	"\t\t\t\tend",
	"\t\t\tend",
	"\t\t\tif match then best = n end",
	"\t\tend",
	"\tend",
	"\treturn best",
	"end",
	"",
]


#: Where a varint's VALUE stops growing here: 2^48, a length no frame holds.
#: Saturating rather than wrapping keeps a lying varint from reading as a
#: negative length, which `tvb:len() >= at + n` would let through.
VARINT_SATURATION = 2 ** 48

#: 2^64, which a varint of the four 64-bit-checked forms may not reach.
VARINT_CEILING = "18446744073709551616.0"


def _varint_name(decl: ast.VarintDecl) -> str:
	return f"situ_varint_{_lua(decl.name)}"


def _varint_function(decl: ast.VarintDecl) -> list[str]:
	"""One varint type read in Lua: its width at `at`, and its value.

	`walk.decode_varint` in Lua, one form per declaration, so the walk a
	capture gets is the walker's to the byte. 0 where the frame ends inside
	the number or the bytes are no number in this form -- the walker's
	`Refused`, which the caller answers by showing nothing more.

	Arithmetic rather than bit operators, which decision 0021 does not let
	this file assume. Three answers: the width; the value saturated at
	`VARINT_SATURATION`, for a length; and the value itself, which in Lua
	5.4 is exact modulo 2^64, for a tag whose low bits are read. Saturated
	alone, an eight-byte protobuf tag read wire type 0 where its bits say
	4, and an item was found where the walker stops (26.937). The four
	forms that refuse a number past 2^64 check that on a float beside it.
	"""
	enc  = decl.encoding
	most = decl.max_bytes
	sat  = str(VARINT_SATURATION)
	done = f"(v < 0 or v > {sat}) and {sat} or v, v"
	body: list[str] = []

	def byte(at: str) -> str:
		return f"tvb({at}, 1):uint()"

	if enc is ast.VarintEncoding.QUIC:
		body = [
			"\tlocal size = ({1, 2, 4, 8})[math.floor(b0 / 64) + 1]",
			"\tif size > room then return 0, 0, 0 end",
			"\tlocal v = b0 % 64",
			"\tfor i = 1, size - 1 do",
			f"\t\tv = v * 256 + {byte('at + i')}",
			"\tend",
			f"\treturn size, {done}",
		]
	elif enc in ast.MARKED:
		form   = ast.MARKED[enc]
		widths = ", ".join(str(one) for one in form.widths)
		loop   = "for i = 1, w do" if form.big else "for i = w, 1, -1 do"
		body = [
			f"\tlocal lead = b0 % {form.mask + 1}",
			f"\tif lead < {form.direct} then return 1, lead, lead end",
			f"\tlocal w = ({{{widths}}})[lead - {form.first} + 1]",
			"\tif w == nil or w + 1 > room then return 0, 0, 0 end",
			"\tlocal v = 0",
			f"\t{loop}",
			f"\t\tv = v * 256 + {byte('at + i')}",
			"\tend",
			f"\treturn w + 1, {done}",
		]
	elif enc in (ast.VarintEncoding.EBML, ast.VarintEncoding.EBML_ID):
		# The first set bit says the width: `9 - bit_length(b0)`. Spelled as
		# a chain over constants, so no float enters a width.
		chain = []
		for size in range(1, 9):
			top = 1 << (8 - size)
			chain.append(f"\t{'if' if size == 1 else 'elseif'} b0 >= {top}"
			             f" then size, keep = {size}, {top}")
		keep = "b0" if enc is ast.VarintEncoding.EBML_ID else "b0 % keep"
		body = [
			"\tlocal size, keep",
			*chain,
			"\telse return 0, 0, 0 end",
			"\tif size > room then return 0, 0, 0 end",
			f"\tlocal v = {keep}",
			"\tfor i = 1, size - 1 do",
			f"\t\tv = v * 256 + {byte('at + i')}",
			"\tend",
			f"\treturn size, {done}",
		]
	elif enc is ast.VarintEncoding.UTF8:
		chain = []
		for size, low in ((7, 0xFE), (6, 0xFC), (5, 0xF8), (4, 0xF0),
		                  (3, 0xE0), (2, 0xC0)):
			chain.append(f"\t{'if' if size == 7 else 'elseif'} b0 >= {low}"
			             f" then size = {size}")
		body = [
			"\tif b0 < 128 then return 1, b0, b0 end",
			"\tif b0 == 255 then return 0, 0, 0 end",
			"\tlocal size",
			*chain,
			"\telse return 0, 0, 0 end",
			"\tif size > room then return 0, 0, 0 end",
			"\tlocal v = b0 % ({32, 16, 8, 4, 2, 1})[size - 1]",
			"\tfor i = 1, size - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			"\t\tif b < 128 or b >= 192 then return 0, 0, 0 end",
			"\t\tv = v * 64 + b % 64",
			"\tend",
			f"\treturn size, {done}",
		]
	elif enc in (ast.VarintEncoding.HPACK, ast.VarintEncoding.BERTAG):
		prefix = 5 if enc is ast.VarintEncoding.BERTAG else decl.prefix
		assert prefix is not None
		mask = (1 << prefix) - 1
		grow = (["v = v * 128 + b % 128", "f = f * 128 + b % 128"]
		        if enc is ast.VarintEncoding.BERTAG else
		        ["v = v + (b % 128) * scale", "f = f + (b % 128) * fscale"])
		add  = ("" if enc is ast.VarintEncoding.BERTAG
		        else f"v = v + {mask}; f = f + {mask}; ")
		body = [
			f"\tif b0 % {mask + 1} ~= {mask} then"
			f" return 1, b0 % {mask + 1}, b0 % {mask + 1} end",
			"\tlocal v, scale, f, fscale = 0, 1, 0.0, 1.0",
			"\tfor i = 1, room - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			*(f"\t\t{line}" for line in grow),
			"\t\tscale, fscale = scale * 128, fscale * 128",
			"\t\tif b < 128 then",
			f"\t\t\t{add}if f >= {VARINT_CEILING} then return 0, 0, 0 end",
			f"\t\t\treturn i + 1, {done}",
			"\t\tend",
			f"\t\tif f >= {VARINT_CEILING} then return 0, 0, 0 end",
			"\tend",
			"\treturn 0, 0, 0",
		]
	elif enc is ast.VarintEncoding.LEBPREFIX:
		prefix = decl.prefix
		assert prefix is not None
		body = [
			f"\tlocal v, scale = b0 % {1 << prefix}, {1 << prefix}",
			f"\tlocal f, fscale = v * 1.0, {1 << prefix}.0",
			"\tif b0 < 128 then return 1, v, v end",
			"\tfor i = 1, room - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			"\t\tv, f = v + (b % 128) * scale, f + (b % 128) * fscale",
			"\t\tscale, fscale = scale * 128, fscale * 128",
			f"\t\tif f >= {VARINT_CEILING} then return 0, 0, 0 end",
			f"\t\tif b < 128 then return i + 1, {done} end",
			"\tend",
			"\treturn 0, 0, 0",
		]
	elif enc is ast.VarintEncoding.SLEB128:
		# The zigzag form, as every read of a signed varint hands it on.
		body = [
			"\tlocal v, scale = 0, 1",
			"\tfor i = 0, room - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			"\t\tlocal g = b % 128",
			"\t\tif i == 9 and g ~= 0 and g ~= 127 then return 0, 0, 0 end",
			"\t\tv = v + g * scale",
			"\t\tscale = scale * 128",
			"\t\tif b < 128 then",
			"\t\t\tif g >= 64 then v = v - scale end",
			"\t\t\tif v >= 0 then v = v * 2 else v = -v * 2 - 1 end",
			f"\t\t\treturn i + 1, {done}",
			"\t\tend",
			"\tend",
			"\treturn 0, 0, 0",
		]
	elif enc is ast.VarintEncoding.LACING:
		body = [
			"\tlocal v = 0",
			"\tfor i = 0, room - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			"\t\tv = v + b",
			f"\t\tif v > {(1 << decl.max_bits) - 1} then return 0, 0, 0 end",
			"\t\tif b ~= 255 then return i + 1, v, v end",
			"\tend",
			"\treturn 0, 0, 0",
		]
	elif enc is ast.VarintEncoding.BIJECTIVE128:
		body = [
			"\tlocal v, f = 0, 0.0",
			"\tfor i = 0, room - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			"\t\tif i > 0 then",
			"\t\t\tv, f = (v + 1) * 128 + b % 128, (f + 1) * 128 + b % 128",
			"\t\telse",
			"\t\t\tv, f = b % 128, (b % 128) * 1.0",
			"\t\tend",
			f"\t\tif f >= {VARINT_CEILING} then return 0, 0, 0 end",
			f"\t\tif b < 128 then return i + 1, {done} end",
			"\tend",
			"\treturn 0, 0, 0",
		]
	else:
		big   = enc is ast.VarintEncoding.BE128
		whole = big and decl.terminal_bits == 8
		body = [
			"\tlocal v, scale = 0, 1",
			"\tfor i = 0, room - 1 do",
			f"\t\tlocal b = {byte('at + i')}",
			*([f"\t\tif i + 1 == {most} then v = v * 256 + b;"
			   f" return i + 1, {done} end"]
			  if whole else []),
			("\t\tv = v * 128 + b % 128" if big else
			 "\t\tv = v + (b % 128) * scale"),
			*([] if big else ["\t\tscale = scale * 128"]),
			f"\t\tif b < 128 then return i + 1, {done} end",
			"\tend",
			"\treturn 0, 0, 0",
		]

	return [
		"",
		f"-- `{decl.name}`, a `{enc.value}` varint: how many bytes it occupies"
		" at `at`,",
		"-- the number they spell held to a length, and that number itself.",
		"-- 0 where the frame ends inside it or the bytes are no number here.",
		f"local function {_varint_name(decl)}(tvb, at)",
		f"\tlocal room = math.min(tvb:len() - at, {most})",
		"\tif room < 1 then return 0, 0, 0 end",
		f"\tlocal b0 = {byte('at')}",
		*body,
		"end",
	]


def _varint_functions(schema: ast.Schema,
		resolved: ResolvedSchema) -> list[str]:
	"""Every varint type a member reads, as Lua."""
	named = {name
	         for struct in resolved.structs.values()
	         for entry in struct.entries
	         for name in (entry.placement.varint,
	                      entry.placement.tlv_tag_varint,
	                      *(rule.length_type for rule in
	                        (entry.placement.tlv_grammar.rules
	                         if entry.placement.tlv_grammar else ())),
	                      (entry.placement.tlv_grammar.length_type
	                       if entry.placement.tlv_grammar else None))}
	named |= {held.varint.name for reads in _KNOWN.values()
	          for held in reads.values() if held.varint is not None}
	_VARINTS.clear()
	lines: list[str] = []
	for decl in schema.varints():
		_VARINTS[decl.name] = decl
		if decl.name in named:
			lines.extend(_varint_function(decl))
	return lines


def _shows_value(placement: Placement) -> bool:
	"""Whether a member is one varint, shown as its number."""
	return _one_varint(placement) is not None


def _signed_varint(placement: Placement) -> bool:
	"""Whether a varint's value is the zigzag form of a signed number:
	`sleb128`, which the read hands on that way, or `transform = zigzag`."""
	decl = _one_varint(placement)
	return decl is not None and (
		decl.transform is not None
		or decl.encoding is ast.VarintEncoding.SLEB128)


#: The Python runtime, whose `_len` functions say how long each form's one
#: spelling of a number is; loaded once, as `situ verify` loads it.
_RUNTIME: list[dict[str, object]] = []


def _least_widths(decl: ast.VarintDecl) -> tuple[int, list[int]] | None:
	"""Where a `minimal` varint's one spelling grows by a byte: its width at
	0, and each value from which it is a byte wider (26.1700).

	Asked of the runtime's own `_len`, which every reader holds a `minimal`
	number to (26.1572), at generation time, so the Lua compares the value
	with a few constants rather than restating fifteen encodings. None where
	that is not a step function of the value -- checked at each step and at
	values drawn between -- or where a step is past 2^63, which a Lua 5.4
	integer cannot be compared with exactly: it holds one from 2^63 on as
	negative, past every step.
	"""
	if decl.encoding is ast.VarintEncoding.LACING:
		return None			# one spelling to a number, and a step to each byte
	import random

	from situc.codegen.varint import varint_stem
	from situc.verify import runtime_source

	if not _RUNTIME:
		module: dict[str, object] = {"__name__": "situ_runtime_dissector"}
		exec(runtime_source(), module)			# noqa: S102
		_RUNTIME.append(module)
	found = _RUNTIME[0].get(f"{varint_stem(decl)}_len")
	if not callable(found):
		return None
	measure = cast("Callable[..., int]", found)
	extra: tuple[int, ...] = ()
	if decl.encoding is ast.VarintEncoding.BE128:
		extra = (decl.max_bytes, decl.terminal_bits)
	elif decl.encoding in ast.PREFIXED:
		extra = (decl.prefix or 0,)
	top = (1 << decl.max_bits) - 1

	def least(value: int) -> int:
		return measure(value, *extra)

	base = least(0)
	steps: list[int] = []
	for width in range(base + 1, least(top) + 1):
		low, high = 0, top
		while low < high:
			middle = (low + high) // 2
			if least(middle) >= width:
				high = middle
			else:
				low = middle + 1
		steps.append(low)

	def spelled(value: int) -> int:
		return base + sum(value >= step for step in steps)

	draws = random.Random(decl.max_bits)
	probes = [0, top, *steps, *(step - 1 for step in steps),
	          *(draws.randrange(top + 1) for _ in range(256))]
	if any(spelled(one) != least(one) for one in probes) \
			or any(step > 1 << 63 for step in steps):
		return None
	return base, steps


def _spelled_varints(struct: ResolvedStruct) \
		-> list[tuple[Placement, tuple[int, list[int]]]]:
	"""The struct's own `minimal` varint members this dissector holds to
	their one spelling (26.1700): one number each, not a run's or a
	region's, and not a signed one, whose read hands on its zigzag form."""
	held = []
	for placement in own_members(struct):
		decl = _one_varint(placement)
		if decl is None or not decl.minimal or _signed_varint(placement):
			continue
		widths = _least_widths(decl)
		if widths is not None:
			held.append((placement, widths))
	return held


def _spelling_check(struct: ResolvedStruct, placement: Placement,
		name: str) -> list[str]:
	"""The expert for a `minimal` number spelled longer than it needs: its
	width against the one the value's steps give (26.1700). A value Lua
	5.4 holds negative is past 2^63, and so past every step."""
	found = [widths for one, widths in _spelled_varints(struct)
	         if one.path == placement.path]
	if not found:
		return []
	base, steps = found[0]
	# A step two bytes wide at once, CompactSize's 0xFD, is said once.
	least = f"{base}" + "".join(
		f" + (({name}_v < 0 or {name}_v >= {step}) and {steps.count(step)}"
		" or 0)" for step in sorted(set(steps)))
	return [f"\tif {name}_w ~= {least} then",
	        f"\t\tsubtree:add_proto_expert_info({_lua(struct.name)}_e."
	        f"{name}_spelling)",
	        "\tend"]


#: Each enum that refuses a value it does not name, as the values it does
#: (26.1701): section 8.7's `default = error`, which an unstated default is
#: -- `EnumDecl.effective_default`, the packer's question too. An enum one
#: of whose members has no number is left out, as the packer declines it.
_CLOSED: dict[str, tuple[int, ...]] = {}

#: Each token set by name (0055); one that passes an unknown word is in it
#: too, for the encodings its words name (0058).
_TOKENS: dict[str, ast.TokensDecl] = {}

#: Every expert a body may raise for its values and its frame (26.1701),
#: tag -> (name, text, group and severity), written as the body is.
#: `_proto` writes the body first and declares the ones its text raises.
_PENDING: dict[str, tuple[str, str, str]] = {}

#: The experts each struct's body raises of those, by struct name.
_RAISED: dict[str, dict[str, tuple[str, str, str]]] = {}

#: A message that breaks a rule, as `refuse` is (0051).
_MALFORMED = "expert.group.MALFORMED, expert.severity.ERROR"

#: A message this build cannot read (26.1735): a discriminant no arm
#: takes is VERSION to the readers (26.89), not a broken rule, and
#: Wireshark's word for bytes a dissector does not know how to decode is
#: UNDECODED, at WARN.
_UNDECODED = "expert.group.UNDECODED, expert.severity.WARN"

#: The statement that says a member is cut short by the frame, for the
#: member whose body is being written; empty outside one (26.1702).
_CUT: list[str] = []


def _raise(struct: ResolvedStruct, local: str, kind: str, text: str,
		group: str = _MALFORMED, over: str | None = None) -> str:
	"""The statement adding the expert `<local>_<kind>` to the tree, named
	as a run's class and grammar are, its text kept for the declaration.
	`over` is the Lua range of the bytes it is about, where it is said of
	other bytes than the subtree's."""
	tag = f"{_lua(local)}_{kind}"
	_PENDING[tag] = (f"{local}_{kind}", text, group)
	expert = f"{_lua(struct.name)}_e.{tag}"
	if over is not None:
		return f"subtree:add_tvb_expert_info({expert}, {over})"
	return f"subtree:add_proto_expert_info({expert})"


def _field_bound(struct: ResolvedStruct, bound: "ast.Expr") -> str | None:
	"""A bound written over the struct's fields, `[max = n + 1]`, as Lua
	over the struct's own bytes, or None where this cannot read it."""
	return _over_fields(struct, expr_to_source(bound), "0", tree=bound)


def _held_here(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether the struct itself holds this member: one of its own, or an
	arm of a variant of its own."""
	if traverse.is_own_member(struct, placement):
		return True
	holder = placement.path.rpartition(".")[0]
	return any(one.path == holder and one.kind == "variant"
	           for one in own_members(struct))


def _exact_at(placement: Placement, start: str | None) -> str | None:
	"""The member as Wireshark's `UInt64`, where a Lua number may not hold
	it exactly: five to eight whole bytes, from `start` or from its own
	offset (26.1838)."""
	if start is not None:
		return _u64_at(placement, start, 0)
	if (placement.offset_bits or 0) % BITS_PER_BYTE:
		return None
	return _u64_at(placement, "0",
	               (placement.offset_bits or 0) // BITS_PER_BYTE)


def _exact_test(placement: Placement, name: str, held: int,
		exact: str | None) -> str | None:
	"""A bound past 2^53 against the member's `UInt64` (26.1838). A signed
	one's order is its bits' with the sign's turned over, on both sides."""
	if exact is None or placement.scalar is None or placement.scalar.is_bcd:
		return None
	turn = 1 << 63 if placement.scalar.signed else 0
	if not -turn <= held < (1 << 64) - turn:
		return None
	against = held + turn
	if turn and name != "must_eq":
		exact = f"({exact} + UInt64(0, 2147483648))"
	elif turn:
		against = held % (1 << 64)
	word = f"UInt64({against % (1 << 32)}, {against >> 32})"
	sign = {"must_eq": "~=", "min": "<", "max": ">"}[name]
	return f"{exact} {sign} {word}"


def _value_tests(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, value: str, wraps: bool = False,
		exact: str | None = None) -> list[tuple[str, str, str]]:
	"""What `validate` asks of a member's value, as `(kind, test, text)`,
	each test a Lua condition on `value` that holds where it is refused
	(26.1701).

	The packer's questions, asked as it asks them: `classify_check` says
	whether the member is held to its bounds or to a reserved pattern,
	`reserved_constraint` which pattern, a bound is the attribute folded
	in the layout's environment, and an enum is closed by its effective
	default. A bound the type already keeps (`bound_cannot_fail`) is not
	asked. One past 2^53, which a 5.2 number is a float at, is compared as
	`exact`, the member's `UInt64`, and left where there is none; one over
	the struct's fields is read out of them, for a member of its own or an
	arm's that is no text number (26.1838). `wraps` says
	`value` is a varint's, which Lua 5.4 holds negative past 2^63
	(26.1700).
	"""
	from situc.diagnostics import SituError
	from situc.expr import evaluate

	local = _local(struct, placement)
	check = traverse.classify_check(struct, placement, resolved.structs)
	bits  = placement.size_bits or 0
	if check is traverse.Check.RESERVED:
		policy = traverse.reserved_constraint(placement.attrs)
		if policy is None or placement.pad_to is not None or bits <= 0:
			return []
		if policy == "must_be_one":
			ones = f"{value} ~= {(1 << bits) - 1}"
			if bits > 52:
				told = _exact_test(placement, "must_eq", (1 << bits) - 1,
				                   exact)
				if told is None:
					return []
				ones = told
			return [("must_be_one", ones,
			         f"`{local}` is not all ones, as its"
			         " [must_be_one] says")]
		return [("must_be_zero", f"{value} ~= 0",
		         f"`{local}` is not zero, as reserved bits must be")]
	# A marker states one of its literals (26.964), the walker's membership
	# row for it.
	if check is traverse.Check.MARKER:
		decl = _MARKERS.get(placement.type_name or "")
		if decl is None:
			return []
		try:
			literals = sorted({one for order in ("little", "big")
			                   for one in traverse.marker_literals(
			                       decl, order, resolved.layout.env)})
		except (SituError, TypeError, ValueError):
			return []
		table = ", ".join(f"[{one}] = true" for one in literals)
		return [("enum_known", f"not ({{{table}}})[{value}]",
		         f"`{local}` states neither byte order")]
	if check not in (traverse.Check.CONSTRAINED,
	                 traverse.Check.TEXT_NUMBER) \
			and (check is not traverse.Check.DELIMITED
			     or placement.radix is None):
		return []
	real = traverse.is_float(placement)
	if real:
		# Its value and not its bits, which is what the four compare
		# (26.1843).
		told = _float_read(value)
		if told is None:
			return []
		value = told
	wide = not real and (bits > 52 or placement.varint is not None)
	found: list[tuple[str, str, str]] = []
	for attr in placement.attrs:
		if attr.name not in ("must_eq", "min", "max") or attr.value is None \
				or isinstance(attr.value, ast.StringLiteral):
			continue
		try:
			held = int(evaluate(attr.value, resolved.layout.env))
		except (SituError, TypeError, ValueError):
			bound = _field_bound(struct, attr.value) \
				if check is traverse.Check.CONSTRAINED and not wide \
				and _held_here(struct, placement) else None
			if bound is None:
				continue
			said = expr_to_source(attr.value)
			sign, what = {
				"must_eq": ("~=", f"is not {said}, as its [must_eq] says"),
				"min":     ("<", f"is below its [min] of {said}"),
				"max":     (">", f"is above its [max] of {said}"),
			}[attr.name]
			found.append((attr.name, f"{value} {sign} {bound}",
			              f"`{local}` {what}"))
			continue
		if traverse.bound_cannot_fail(placement, attr.name, held):
			continue
		if wide and abs(held) >= 1 << 53:
			told = _exact_test(placement, attr.name, held, exact)
			if told is not None:
				found.append((attr.name, told, f"`{local}` is " + {
					"must_eq": f"not {held}, as its [must_eq] says",
					"min":     f"below its [min] of {held}",
					"max":     f"above its [max] of {held}"}[attr.name]))
			continue
		if attr.name == "must_eq":
			found.append(("must_eq", f"{value} ~= {held}",
			              f"`{local}` is not {held}, as its [must_eq] says"))
		elif attr.name == "min":
			test = f"{value} < {held}"
			if wraps:
				test = f"({value} >= 0 and {test})"
			found.append(("min", test,
			              f"`{local}` is below its [min] of {held}"))
		else:
			test = f"{value} > {held}"
			if wraps:
				test = f"({value} < 0 or {test})"
			found.append(("max", test,
			              f"`{local}` is above its [max] of {held}"))
	closed = _CLOSED.get(placement.type_name or "")
	if closed is not None:
		table = ", ".join(f"[{one}] = true" for one in closed)
		found.append(("enum_known", f"not ({{{table}}})[{value}]",
		              f"`{local}` is no value `{placement.type_name}`"
		              " names"))
	return found


def _float_read(value: str) -> str | None:
	"""The read of a float's bits as a read of its value, or None where the
	bits were not read whole from one place."""
	number = r"situ_uint\(tvb, (.+), 4, (\w+)\)"
	whole  = re.fullmatch(number, value)
	if whole is not None and "situ_uint" not in whole.group(1):
		return f"situ_float(tvb, {whole.group(1)}, 4, {whole.group(2)})"
	halves = re.fullmatch(rf"situ_wide\({number}, {number}\)", value)
	if halves is None or halves.group(2) not in ("true", "false") \
			or any("situ_uint" in halves.group(at) for at in (1, 3)):
		return None
	# The high word first: the first one in the message, or the second.
	return (f"situ_float(tvb, {halves.group(1 if halves.group(2) == 'false' else 3)},"
	        f" 8, {halves.group(2)})")


def _value_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, value: str | None, held: str = "",
		wraps: bool = False, exact: str | None = None) -> list[str]:
	"""MALFORMED expert info where the member's value is one `validate`
	refuses (26.1701), under `held`, the Lua condition that its bytes are
	in the frame where that is not already known.

	The value is shown as it stands; this says why it is refused, as a
	run's class and grammar do (26.1485). `value` None is a read this file
	cannot make, and nothing is checked."""
	if value is None:
		return []
	tests = _value_tests(resolved, struct, placement, value, wraps, exact)
	# Packed decimal's digits, asked of the bits: `situ_bcd` takes a nibble
	# over nine as it stands, so `4f` was 55 and passed for one (26.1768).
	# Not an arm's, which no reader asks. Past 52 bits, of the two words the
	# exact read holds (26.1838).
	scalar = placement.scalar
	if scalar is not None and scalar.is_bcd and exact is not None \
			and (placement.size_bits or 0) > 52 \
			and traverse.is_own_member(struct, placement):
		tests = [("digits", f"tostring({exact}:tohex()):find(\"[a-f]\")",
		          f"`{_local(struct, placement)}` holds a nibble over nine,"
		          " which is no decimal digit"), *tests]
	elif scalar is not None and scalar.is_bcd \
			and traverse.is_own_member(struct, placement) \
			and (placement.size_bits or 0) <= 52 \
			and value.startswith("situ_bcd("):
		bits  = value[len("situ_bcd("):value.rindex(",")]
		tests = [("digits", f"string.format(\"%x\", {bits}):find(\"[a-f]\")",
		          f"`{_local(struct, placement)}` holds a nibble over nine,"
		          " which is no decimal digit"), *tests]
	if not tests:
		return []
	local = _local(struct, placement)
	# Named as the field is, without the brackets of a reserved member's
	# own name, which a reader of the Lua takes for a comparison.
	lines = [f"\t-- {struct.name}.{local}: what `validate` holds it to"
	         " (26.1701)"]
	inner = "\t\t" if held else "\t"
	if held:
		lines.append(f"\tif {held} then")
	for kind, test, text in tests:
		lines.extend([f"{inner}if {test} then",
		              f"{inner}\t{_raise(struct, local, kind, text)}",
		              f"{inner}end"])
	if held:
		lines.append("\tend")
	return lines


def _beyond(struct: ResolvedStruct, end: int) -> str:
	"""The condition that a member ending at byte `end` is in the frame,
	or "" where the struct's least size already says so."""
	if end <= struct.layout.size_bytes:
		return ""
	return f"tvb:len() >= {end}"


def _straddling(placement: Placement) -> str | None:
	"""A bit field across bytes at a fixed offset, as its bits: the bytes
	it touches assembled in its bit order, as its row's mask is (26.375),
	then shifted and masked. flac's `u14 sync` is one (26.1701)."""
	off, width = placement.offset_bits, placement.size_bits
	scalar = placement.scalar
	if off is None or not width or scalar is None \
			or not scalar.is_bit_packed:
		return None
	first = off // BITS_PER_BYTE
	count = (off + width - 1) // BITS_PER_BYTE - first + 1
	if count > 4:
		return None
	if placement.bit_order is ast.BitOrder.LSB_FIRST:
		shift = off - first * BITS_PER_BYTE
		read  = f"situ_uint(tvb, {first}, {count}, true)"
	else:
		shift = (first + count) * BITS_PER_BYTE - off - width
		read  = f"situ_uint(tvb, {first}, {count}, false)"
	if shift:
		read = f"math.floor({read} / {1 << shift})"
	return f"({read} % {1 << width})"


def _known_values(name: str) -> str | None:
	"""The values the enum `name` admits as a Lua set, or None where it
	admits any."""
	closed = _CLOSED.get(name)
	if closed is None:
		return None
	return "{" + ", ".join(f"[{one}] = true" for one in closed) + "}"


def _lua_bytes(text: bytes) -> str:
	"""`text` as a Lua string literal, what is not plain ASCII escaped."""
	return '"' + "".join(
		chr(one) if 32 <= one < 127 and one not in b'"\\'
		else f"\\{one:03d}" for one in text) + '"'


def _word_check(struct: ResolvedStruct, placement: Placement,
		first: str, stop: str) -> list[str]:
	"""A token's bytes against its set's words, unless the set passes one
	it does not list (0055): `must_eq`, as the walker names it."""
	words = _TOKENS.get(placement.type_name or "")
	if words is None or words.effective_default is not ast.EnumDefault.ERROR:
		return []
	runs = _RESOLVED[0].layout.env.token_sets.get(words.name, {}).values()
	fold = words.case_insensitive
	table = ", ".join(f"[{_lua_bytes(one)}] = true" for one in
	                  sorted({run.lower() if fold else run for run in runs}))
	local = _local(struct, placement)
	said  = f"`{local}` is no word `{words.name}` lists"
	return [f"\tif not ({{{table}}})[situ_text(tvb, {first}, {stop})"
	        + (":lower()" if fold else "") + "] then",
	        f"\t\t{_raise(struct, local, 'must_eq', said)}",
	        "\tend"]


def _each_checks(struct: ResolvedStruct, placement: Placement,
		first: str, stop: str) -> list[str]:
	"""A run's bytes from `first` to `stop`, held in the frame, against
	what `validate` asks of a whole run besides its class, grammar,
	encoding and pinned bytes (26.1838): every element a value its enum
	names, two digits to each byte of packed decimal, a NUL within a
	`[nul_terminated]` capacity, and a sized token's word. The first two not
	of an arm's run, which the walkers do not ask."""
	local  = _local(struct, placement)
	own    = traverse.is_own_member(struct, placement)
	scalar = placement.scalar
	if placement.radix is not None or placement.delimiters:
		return []
	lines  = _word_check(struct, placement, first, stop) if own else []
	run    = own and (placement.array_count is not None
	                  or data_sized(placement))
	known  = _known_values(placement.type_name or "")
	if run and scalar is not None and known is not None \
			and scalar.bits % BITS_PER_BYTE == 0 \
			and traverse.pinned_runs(placement) is None:
		little = _little(placement)
		if little is not None and not _host_order(placement):
			said = (f"`{local}` holds a value `{placement.type_name}` does"
			        " not name")
			lines += [f"\tif not situ_each(tvb, {first}, {stop},"
			          f" {scalar.bits // BITS_PER_BYTE}, {little},"
			          f" {'true' if scalar.signed else 'false'},"
			          f" {known}) then",
			          f"\t\t{_raise(struct, local, 'enum_each', said)}",
			          "\tend"]
	if run and scalar is not None and scalar.is_bcd \
			and scalar.bits % BITS_PER_BYTE == 0:
		said = (f"`{local}` holds a nibble over nine, which is no decimal"
		        " digit")
		lines += [f"\tif not situ_decimal(tvb, {first}, {stop}) then",
		          f"\t\t{_raise(struct, local, 'digits', said)}",
		          "\tend"]
	# A capacity the schema states, wherever it is. The walkers cannot say
	# of one the data places, and C asks nothing there; C++ and Python do.
	if placement.array_count \
			and any(one.name == "nul_terminated" for one in placement.attrs):
		said = f"`{local}` holds no NUL in its {placement.array_count} bytes"
		lines += [f"\tif not situ_text(tvb, {first}, {stop})"
		          ":find(\"\\0\", 1, true) then",
		          f"\t\t{_raise(struct, local, 'nul_terminated', said)}",
		          "\tend"]
	if not lines:
		return []
	if stop == "tvb:len()":
		return [f"\t-- {struct.name}.{local}: what `validate` holds the run to"
		        " (26.1838)", *lines]
	return [f"\t-- {struct.name}.{local}: what `validate` holds the run to"
	        " (26.1838)",
	        f"\tif {stop} <= tvb:len() then",
	        *(f"\t{line}" for line in lines),
	        "\tend"]


def _pad_checks(struct: ResolvedStruct, placement: Placement) -> list[str]:
	"""A `pad_random(low, high)` that is the rest of the frame from `at`,
	against its bounds (0045, 26.1838)."""
	if placement.pad_bounds is None or placement.array_count is not None:
		return []
	local = _local(struct, placement)
	low, high = placement.pad_bounds
	least = _raise(struct, local, "pad_min",
	               f"`{local}` is shorter than its least, {low} bytes")
	most  = _raise(struct, local, "pad_max",
	               f"`{local}` is longer than its most, {high} bytes")
	return [f"\tif tvb:len() - at < {low} then", f"\t\t{least}",
	        f"\telseif tvb:len() - at > {high} then", f"\t\t{most}", "\tend"]


def _encoded_from(struct: ResolvedStruct, source: Placement) -> bool:
	"""Whether a member of the struct's own is in the encoding this one's
	word names, `[encoding = from(f)]` (0058)."""
	return any(_encoding_source_of(struct, held) == source.path
	           for held in own_members(struct))


def _encoding_source_of(struct: ResolvedStruct,
		placement: Placement) -> str | None:
	"""The path of the member that names this one's encoding, or None."""
	from situc.wellformed import _encoding_source
	said = next((one for one in placement.attrs if one.name == "encoding"),
	            None)
	name = _encoding_source(said) if said is not None else None
	return f"{struct.name}.{name}" if name else None


def _word_kept(struct: ResolvedStruct, placement: Placement,
		first: str, stop: str) -> list[str]:
	"""The word of a member another one's encoding is read from, kept for
	it."""
	if not _encoded_from(struct, placement):
		return []
	return [f"\tlocal {_lua(_local(struct, placement))}_said ="
	        f" situ_text(tvb, {first}, {stop})"]


def _run_checks(struct: ResolvedStruct, placement: Placement,
		length: str, at: str = "at") -> list[str]:
	"""A run of bytes from `at`, `length` long, against what `validate`
	holds it to (26.1701): the bytes a `[must_eq]` or a `preamble` states,
	one of them for each alternative `pinned_runs` gives, or zeros for a
	reserved run, unless its policy is `preserve` or `unknown`. A reserved
	run of ones is checked by no reader, and not here."""
	local = _local(struct, placement)
	run   = _lua(local)
	pinned = traverse.pinned_runs(placement)
	if pinned is not None:
		if not all(pinned) or len({len(one) for one in pinned}) != 1:
			return []
		width = len(pinned[0])
		same  = " or ".join(
			"(" + " and ".join(f"situ_uint(tvb, {at} + {n}, 1, false) =="
			                   f" {byte}" for n, byte in enumerate(one))
			+ ")" for one in pinned)
		said   = "the bytes" if len(pinned) == 1 else "any of the runs"
		raised = _raise(struct, local, "must_eq",
		                f"`{local}` is not {said} it is stated to hold")
		return [f"\t-- {struct.name}.{local}: {said} it is stated to hold"
		        " (26.1701)",
		        f"\tif tvb:len() >= {at} + {width} and not ({same}) then",
		        f"\t\t{raised}",
		        "\tend"]
	if placement.kind != "reserved" \
			or traverse.reserved_constraint(placement.attrs) != "must_be_zero":
		return []
	raised = _raise(struct, local, "must_be_zero",
	                f"`{local}` is not zero, as reserved bytes must be")
	return [f"\t-- {struct.name}.{local}: zeros, as reserved bytes must be"
	        " (26.1701)",
	        f"\tlocal {run}_zi = at",
	        f"\twhile {run}_zi < at + {length} and {run}_zi < tvb:len() do",
	        f"\t\tif situ_uint(tvb, {run}_zi, 1, false) ~= 0 then",
	        f"\t\t\t{raised}",
	        "\t\t\tbreak",
	        "\t\tend",
	        f"\t\t{run}_zi = {run}_zi + 1",
	        "\tend"]


def _value_at(placement: Placement, start: str | None) -> str | None:
	"""The member's value as `validate` compares it, read from `start`, or
	from its own offset where `start` is None; None where this cannot read
	it. A signed field of up to four bytes as the signed number it is, and
	a reserved one as its bits (26.1701)."""
	if start is not None:
		# Where the walk placed it: whole bytes from `start`.
		if not placement.size_bits or placement.size_bits % BITS_PER_BYTE:
			return None
		placement = dataclasses.replace(placement, offset_bits=0)
	bits = _read_bits(placement, start or "0")
	if bits is None and start is None:
		bits = _straddling(placement)
	if bits is None or placement.scalar is None:
		return None
	if placement.kind == "reserved":
		return bits
	scalar = placement.scalar
	if scalar.signed and placement.radix is None:
		if placement.size_bits > 32:
			# Only a whole-byte read sign-extends past four bytes.
			if placement.size_bits % BITS_PER_BYTE \
					or (placement.offset_bits or 0) % BITS_PER_BYTE:
				return None
			return bits
		return f"situ_signed({bits}, {1 << placement.size_bits})"
	return _as_number(placement, bits)


def _varint_value(placement: Placement) -> ast.VarintDecl | None:
	"""The varint type of a member whose VALUE this can hand a length.

	Not a signed one, whose zigzag form is not the number it means, and
	not one sharing a first byte with fields before it at an offset the
	walk decides: where the cursor stands then is the shared byte only
	if the fields before it say so, which this does not check.
	"""
	decl = _one_varint(placement)
	if decl is None or decl.transform is not None \
			or decl.encoding is ast.VarintEncoding.SLEB128:
		return None
	if decl.shared_bits and placement.offset_bits is None:
		return None
	return decl


#: The schema's varint types by name, for the member that reads one.
_VARINTS: dict[str, ast.VarintDecl] = {}


def _varint_run_count(struct: ResolvedStruct,
		placement: Placement, base: str, where: str) -> str | None:
	"""How many varints a counted run holds, as Lua over `base`, the run
	starting at `where`."""
	if placement.array_count is not None:
		return str(placement.array_count)
	source = placement.size_expr or placement.sized_by
	if source is None or source == "remaining":
		return None
	if placement.size_expr:
		return _number_over(struct, source, base, extra=_left_from(where),
		                    tree=placement.size_ast)
	return _over_fields(struct, source, base)


def _varint_run(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, seek: list[str]) -> list[str]:
	"""A run of varints, each as wide as its own bytes say (26.935).

	Counted, or to the end of the frame, as wasm's type indices and QUIC's
	HTTP/3 settings are. Each element is a row, and where the bytes are no
	number the dissector returns there, as it does for one varint.
	"""
	decl = _VARINTS.get(placement.varint or "")
	name = _lua(_local(struct, placement))
	if decl is None or placement.delimiters \
			or placement.repeat_while is not None:
		return _uncomputable(placement.path, "a run of varints this"
		                     " dissector does not walk")
	if placement.sized_by == "remaining":
		head = ["\twhile at < tvb:len() do"]
	else:
		count = _varint_run_count(struct, placement, "0", "at")
		if count is None:
			return _uncomputable(placement.path, "a run of varints whose"
			                     " count this dissector cannot read")
		head = [f"\tfor _ = 1, {count} do"]
	begun, one, _none = _counted_cap(resolved, struct, placement)
	return [
		f"\t-- {placement.path}: varints, each as wide as its own bytes say",
		*seek,
		*begun,
		*head,
		*one,
		f"\t\tlocal {name}_w = {_varint_name(decl)}(tvb, at)",
		f"\t\tif {name}_w == 0 then{_bump()} return at end",
		f"\t\tsubtree:add({field}, tvb(at, {name}_w))",
		f"\t\tat = at + {name}_w",
		"\tend",
	]


def _varint_run_span(struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""How far a counted run of varints reaches, as a Lua function."""
	decl = _VARINTS.get(placement.varint or "")
	if decl is None or placement.sized_by == "remaining" \
			or placement.delimiters or placement.repeat_while is not None:
		return []
	return [
		"",
		f"-- How far `{placement.path}` reaches from `at`:"
		f" `{placement.size_shown or placement.size_expr or placement.sized_by or placement.array_count}`",
		"-- varints, each as wide as its own bytes say.",
		f"local function {_span_name(struct, placement)}(tvb, at, count)",
		"	local start = at",
		"	for _ = 1, count do",
		f"		local w = ({_varint_name(decl)}(tvb, at))",
		"		if w == 0 then break end",
		"		at = at + w",
		"	end",
		"	return at - start",
		"end",
	]


def _bit_range(node: "ast.Expr", widths: dict[str, int]) -> tuple[int, int] | None:
	"""Which bits an unsigned expression can set: lowest, and one past the
	highest. None where that is not known from the expression alone."""
	if isinstance(node, ast.IntLiteral) and node.value >= 0:
		value = node.value
		return ((value & -value).bit_length() - 1 if value else 0,
		        value.bit_length())
	if isinstance(node, ast.NameRef) and node.name in widths:
		return 0, widths[node.name]
	if not isinstance(node, ast.Binary):
		return None
	left = _bit_range(node.left, widths)
	if left is None:
		return None
	if node.op in ("<<", ">>") and isinstance(node.right, ast.IntLiteral):
		shift = node.right.value if node.op == "<<" else -node.right.value
		return max(left[0] + shift, 0), max(left[1] + shift, 0)
	right = _bit_range(node.right, widths)
	if right is None:
		return None
	if node.op == "&":
		return max(left[0], right[0]), min(left[1], right[1])
	if node.op == "|":
		return min(left[0], right[0]), max(left[1], right[1])
	return None


def _lua_low(node: ast.Expr, size: int, names: dict[str, str],
		widths: dict[str, int] | None) -> str | None:
	"""A number with the low bits `node` has, below `size`, a power of two.

	Of a sum, a difference and a product those are its operands' own, each
	taken before they are joined: the whole of `m * 3 + 1` over a `u64` is
	past what Lua holds exactly, and its last three bits were zeros
	(26.2006). None where a product of two would be past it as well."""
	if isinstance(node, ast.IntLiteral):
		return str(node.value % size)
	if isinstance(node, ast.Binary) and node.op in ("+", "-", "*"):
		if node.op == "*" and size > 1 << 26:
			return None
		left  = _lua_low(node.left, size, names, widths)
		right = _lua_low(node.right, size, names, widths)
		if left is None or right is None:
			return None
		joined = f"({left} {node.op} {right})"
		return f"({joined} % {size})"
	if isinstance(node, ast.Unary) and node.op in ("-", "~"):
		inner = _lua_low(node.operand, size, names, widths)
		return None if inner is None else \
			f"(({0 if node.op == '-' else size - 1} - {inner}) % {size})"
	read = _lua_number(node, names, widths)
	if read is None:
		return None
	words = _wide_words(read)
	if words is not None:
		return _of_wide("%", *words, size)
	return f"({read} % {size})"


def _lua_expr(node: "ast.Expr | None", names: dict[str, str],
		widths: dict[str, int] | None = None) -> str | None:
	"""A schema expression over `names` as Lua arithmetic, or None.

	For the integer expressions a tlv region decodes its tag with, which
	read bits: `tag >> 4`, `tag & 0x0F`. Decision 0021 keeps bit operators
	out of this file, so a shift by a constant is a division or a product,
	and a mask of contiguous bits is a difference of remainders. Anything
	else -- a shift by a variable, a mask with holes, `|`, a call -- is
	None, and the caller declines as it would any length it cannot read.
	Every operation is parenthesised, so Lua's precedence never decides.

	`|` where the two sides cannot share a bit, which `widths` -- each
	name's width -- shows: it is then `+`. ID3's synchsafe size is four
	`u7`s shifted by sevens and or-ed, and was declined (26.940).
	"""
	widths = widths or {}
	if isinstance(node, ast.IntLiteral):
		return str(node.value)
	if isinstance(node, ast.CharLiteral):
		return str(node.code)
	if isinstance(node, ast.NameRef):
		return names.get(node.name)
	if isinstance(node, ast.Remaining):
		return names.get("remaining")
	# A member of a member, `super.log_block_size`, by its path.
	if isinstance(node, ast.Access):
		return names.get(expr_to_source(node))
	if isinstance(node, ast.Unary) and node.op == "-":
		inner = _lua_number(node.operand, names, widths)
		return None if inner is None else f"(-{inner})"
	if isinstance(node, ast.Call) and node.name == "situ_held":
		inner = _lua_number(node.args[0], names, widths)
		return None if inner is None else \
			lua_spelling(node.name, [inner, expr_to_source(node.args[1])])
	if isinstance(node, ast.Call) and node.name == ast.LOOKUP:
		inner = _lua_number(node.args[0], names, widths)
		return None if inner is None else lua_spelling(
			node.name, [inner, *map(expr_to_source, node.args[1:])])
	# `min` and `max` are Lua's own; pcapng's options are `max(... , 0)`
	# around a quotient, which is what sends them here (26.1435).
	if isinstance(node, ast.Call) and node.name in ("min", "max") \
			and len(node.args) == 2:
		args = [_lua_number(arg, names, widths) for arg in node.args]
		if any(arg is None for arg in args):
			return None
		return f"math.{node.name}({args[0]}, {args[1]})"
	# Around a shift or a mask, which the source's own spelling of it
	# (`_lua_source`) does not reach (26.1936).
	if isinstance(node, ast.Call) and node.name == "align_up" \
			and len(node.args) == 2:
		inner = _lua_number(node.args[0], names, widths)
		to    = _lua_number(node.args[1], names, widths)
		if inner is None or to is None or not to.isdigit() or int(to) < 1:
			return None
		return f"(math.floor(({inner} + {int(to) - 1}) / {to}) * {to})"
	if isinstance(node, ast.Unary) and node.op == "!":
		inner = _lua_truth(node.operand, names, widths)
		return None if inner is None else f"(not {inner})"
	if not isinstance(node, ast.Binary):
		return None
	# A comparison or a logical operator is Lua's boolean: a rule's
	# condition. Where a number is wanted it is 1 or 0 (`_lua_number`).
	if node.op in _LUA_COMPARE:
		left, right = (_lua_number(node.left, names, widths),
		               _lua_number(node.right, names, widths))
		if left is None or right is None:
			return None
		return f"({left} {_LUA_COMPARE[node.op]} {right})"
	if node.op in ("&&", "||"):
		left, right = (_lua_truth(node.left, names, widths),
		               _lua_truth(node.right, names, widths))
		if left is None or right is None:
			return None
		return f"({left} {'and' if node.op == '&&' else 'or'} {right})"
	left = _lua_number(node.left, names, widths)
	if left is None:
		return None
	right_literal = node.right.value \
		if isinstance(node.right, ast.IntLiteral) else None
	if node.op in ("&", "%"):
		kept = low_bits(node, lambda one: one.value
		               if isinstance(one, ast.IntLiteral) else None)
		if kept is not None and (kept[1] + 1) & kept[1] == 0 \
				and (isinstance(kept[0], ast.Unary)
				     or isinstance(kept[0], ast.Binary)
				     and kept[0].op in ("+", "-", "*")):
			said = _lua_low(kept[0], kept[1] + 1, names, widths)
			if said is not None:
				return f"({said} % {kept[1] + 1})"
	if node.op in (">>", "&", "%", "/"):
		words = _wide_words(left)
		if words is not None:
			divisor = right_literal
			if divisor is None:
				said = _lua_number(node.right, names, widths)
				divisor = int(said) if said is not None and said.isdigit() \
					else None
			exact = None if divisor is None \
				else _of_wide(node.op, *words, divisor)
			if exact is not None:
				return exact
		# `(w & mask) >> by` is `(w >> by) & (mask >> by)`, whose shift is
		# of the field as it was read.
		masked = node.left
		if node.op == ">>" and right_literal is not None \
				and isinstance(masked, ast.Binary) and masked.op == "&" \
				and isinstance(masked.right, ast.IntLiteral) \
				and _wide_words(_lua_number(masked.left, names, widths)):
			return _lua_expr(dataclasses.replace(
				masked, left=dataclasses.replace(node, left=masked.left),
				right=dataclasses.replace(
					masked.right, value=masked.right.value >> right_literal)),
				names, widths)
	if node.op in (">>", "<<"):
		if right_literal is None:
			# By a field: ext4's `8 << (10 + log_block_size)`. A power of
			# two is exact as a float to 2^1023, and 0 for an amount of 64
			# or more, as every reader shifts (26.1642): `2 ^ min(by, 64)`
			# put ext4's table past the frame where the others place it at 0.
			by = _lua_number(node.right, names, widths)
			if by is None or node.op == ">>":
				return None
			return (f"(function (l, b) if b < 0 or b >= 64 then return 0 end"
			        f" return l * 2 ^ b end)({left}, {by})")
		if not 0 <= right_literal < 48:
			return None
		scale = 1 << right_literal
		return (f"math.floor({left} / {scale})" if node.op == ">>"
		        else f"({left} * {scale})")
	if node.op == "&":
		if right_literal is None or right_literal < 0:
			return None
		low  = (right_literal & -right_literal).bit_length() - 1 \
			if right_literal else 0
		high = right_literal.bit_length()
		if right_literal != ((1 << high) - 1) ^ ((1 << low) - 1):
			return None		# holes in the mask: not two remainders
		top = f"({left} % {1 << high})"
		return top if low == 0 else f"({top} - ({left} % {1 << low}))"
	right = _lua_number(node.right, names, widths)
	if right is None:
		return None
	if node.op in ("+", "-", "*", "%"):
		return f"({left} {node.op} {right})"
	if node.op == "|":
		one, two = (_bit_range(node.left, widths),
		            _bit_range(node.right, widths))
		if one is not None and two is not None \
				and (one[1] <= two[0] or two[1] <= one[0]):
			return f"({left} + {right})"
		return None
	# Floored, which is the backends' truncation only where neither side
	# can be negative: both are unsigned bits, as `_bit_range` knows them.
	if node.op == "/" and _bit_range(node.left, widths) is not None \
			and _bit_range(node.right, widths) is not None:
		return f"math.floor({left} / {right})"
	# Anything else truncates as the backends' `/` does, rounding toward
	# zero either side: pcapng's `((captured_length + 3) / 4) * 4` has a
	# sum no bit range describes, and its packet's options -- and every
	# block's trailer after them -- went undissected (26.1435). Exact while
	# both are below 2^53, which a length here is; section 10 has already
	# refused a divisor that may be zero.
	# A divisor that is not a constant is 0 where it is zero, as the
	# readers' `situ_div0` answers: Lua's is infinite. ext4's group count
	# divides by `blocks_per_group`, handed to its descriptors (26.1626).
	if node.op == "/" and not isinstance(node.right, ast.IntLiteral):
		return (f"(function (l, r) if r == 0 then return 0 end"
		        f" local q = l / r if q < 0 then return math.ceil(q) end"
		        f" return math.floor(q) end)({left}, {right})")
	if node.op == "/":
		return (f"(function (q) if q < 0 then return math.ceil(q) end"
		        f" return math.floor(q) end)({left} / {right})")
	return None


#: A schema comparison as Lua spells it.
_LUA_COMPARE = {"==": "==", "!=": "~=", "<": "<", "<=": "<=", ">": ">",
                ">=": ">="}


def _lua_truth(node: "ast.Expr", names: dict[str, str],
		widths: dict[str, int] | None = None) -> str | None:
	"""`node` as a Lua condition: a number is true where it is not 0."""
	held = _lua_expr(node, names, widths)
	if held is None:
		return None
	if _is_truth(node):
		return held
	return f"({held} ~= 0)"


def _wide_words(read: str | None) -> tuple[str, str] | None:
	"""The two words of `situ_wide(high, low)`, where `read` is that call."""
	if read is None or not read.startswith("situ_wide("):
		return None
	depth, comma = 0, None
	for at, char in enumerate(read):
		if char == "(":
			depth += 1
		elif char == ")":
			depth -= 1
			if depth == 0 and at != len(read) - 1:
				return None		# more than the call
		elif char == "," and depth == 1:
			comma = at
	if comma is None:
		return None
	return read[len("situ_wide("):comma].strip(), read[comma + 1:-1].strip()


def _of_wide(op: str, high: str, low: str, by: int) -> str | None:
	"""A 64-bit unsigned field by a constant, exactly, from its two words.

	`situ_wide` is a float past 2^63, so 0xFFFFFFFFFFFFFFFF was 6 and not 5
	by `% 10`, and what `/ 2^k` left of a value past 2^53 was rounded up
	(26.1935). None where the words do not say it, for the caller to go on
	as with any number.
	"""
	if op == ">>":
		if not 0 < by < 64:
			return None
		if by >= 32:
			return high if by == 32 else \
				f"math.floor({high} / {1 << (by - 32)})"
		return f"(situ_wide_div({high}, {low}, {1 << by}))"
	if op == "&":
		if by <= 0:
			return None
		first = (by & -by).bit_length() - 1
		last  = by.bit_length()
		if last > 64 or by != ((1 << last) - 1) ^ ((1 << first) - 1):
			return None		# holes in the mask
		if first == 0:
			return (f"({low} % {1 << last})" if last <= 32 else None
			        if last == 64 else
			        f"(({high} % {1 << (last - 32)}) * 4294967296 + {low})")
		# Back in its place as a float, which holds a power of two times
		# this many bits exactly up to 53 of them.
		if last - first > 53:
			return None
		return (f"({_of_wide('>>', high, low, first)} % {1 << (last - first)}"
		        f" * 2.0 ^ {first})")
	if not 0 < by <= 1 << 32:
		return None
	if op == "%":
		return f"select(2, situ_wide_div({high}, {low}, {by}))"
	return f"(situ_wide_div({high}, {low}, {by}))"


def _lua_number(node: "ast.Expr", names: dict[str, str],
		widths: dict[str, int] | None = None) -> str | None:
	"""`node` as a Lua number: a truth is 1 or 0, as in C."""
	held = _lua_expr(node, names, widths)
	if held is None or not _is_truth(node):
		return held
	return f"({held} and 1 or 0)"


def _is_truth(node: "ast.Expr") -> bool:
	return isinstance(node, ast.Binary) and node.op in (*_LUA_COMPARE, "&&",
	                                                     "||") \
		or isinstance(node, ast.Unary) and node.op == "!"


def _tlv_number(type_name: str | None, placement: Placement,
		at: str) -> str | None:
	"""Reading a tag or a length a tlv region states, as `width, value`.

	A varint type through its own function, and a fixed unsigned scalar of
	whole bytes in the region's byte order. None where the order is the
	message's own (an `endian_marker`), which this does not follow.
	"""
	if type_name in _VARINTS:
		return f"{_varint_name(_VARINTS[type_name])}(tvb, {at})"
	bits = {"u8": 8, "u16": 16, "u24": 24, "u32": 32}.get(type_name or "")
	if bits is None or placement.marker is not None or _host_order(placement):
		return None
	little = "true" if placement.endian is ast.Endian.LITTLE else "false"
	width  = bits // BITS_PER_BYTE
	return (f"situ_fixed_number(tvb, {at}, {width}, {little})")


#: A tlv region's path -> how each `known` tag's value is read.
_KNOWN: dict[str, dict[int, TypedRead]] = {}

#: A struct that can hold itself as a `known` value -> the name its cycle is
#: counted under, and how deep it is followed (26.1957).
_BOUNDS: dict[str, tuple[str, int]] = {}


def _item_value(placement: Placement, held: TypedRead) -> str | None:
	"""A Lua function giving one element of a `known` value as text and its
	width, or None where this does not show it (26.1958)."""
	scalar = held.scalar
	little = placement.endian is ast.Endian.LITTLE
	unread = placement.marker is not None or _host_order(placement)

	def said(number: str) -> str:
		"""An enum's name before its number, as a field of it is shown."""
		if held.enum is None:
			return f"tostring({number})"
		return (f"({_lua(held.enum)}_values[{number}] or \"Unknown\")"
		        f" .. \" (\" .. {number} .. \")\"")

	if held.element == "varint" and held.varint is not None:
		read = (f"local w, _, v = {_varint_name(held.varint)}(tvb, at);"
		        " if w == 0 then return nil, 0 end;")
		if scalar is None:
			signed = held.varint.transform is not None \
				or held.varint.encoding is ast.VarintEncoding.SLEB128
			spelled = "situ_s64" if signed else "situ_u64"
			return (f"function(tvb, at) {read}"
			        f" return tostring({spelled}(v)), w end")
		# Cut to the type, as the four backends cut it: a protobuf `int32`
		# of -1 is ten bytes of ones.
		if scalar.bits == 64:
			if held.enum is not None:
				return None
			whole = "situ_u64(v)" if not scalar.signed else \
				"Int64(situ_u64(v):lower(), situ_u64(v):higher())"
			return (f"function(tvb, at) {read}"
			        f" return tostring({whole}), w end")
		cut = f" local n = v % {1 << scalar.bits};"
		if scalar.signed:
			cut += (f" if n >= {1 << (scalar.bits - 1)} then"
			        f" n = n - {1 << scalar.bits} end;")
		return f"function(tvb, at) {read}{cut} return {said('n')}, w end"

	if scalar is None or unread and held.width > 1:
		return None
	order = "le_" if little else ""
	if held.element == "scalar":
		at    = f"tvb(at, {held.width})"
		guard = f"if room < {held.width} then return nil, 0 end;"
		if scalar.is_bcd:
			return None
		if scalar.kind is ScalarKind.FLOAT:
			if held.width not in (4, 8):
				return None
			shape = "%.7g" if held.width == 4 else "%.15g"
			shown = f'string.format("{shape}", {at}:{order}float())'
		elif held.width <= 4:
			shown = said(f"{at}:{order}{'int' if scalar.signed else 'uint'}()")
		elif held.enum is None:
			shown = (f"tostring({at}:{order}"
			         f"{'int64' if scalar.signed else 'uint64'}())")
		else:
			return None
		return f"function(tvb, at, room) {guard} return {shown}, {held.width} end"
	if held.element == "number" and not scalar.signed and held.width <= 4:
		# The value as one integer in the bytes it has, none of them for 0.
		number = f"situ_uint(tvb, at, room, {'true' if little else 'false'})"
		return (f"function(tvb, at, room) if room > {held.width} then"
		        f" return nil, 0 end; local n = room > 0 and {number} or 0;"
		        f" return {said('n')}, room end")
	return None


def _item_reads(placement: Placement, table: str) -> list[str]:
	"""The table of `_item_value` functions a region's tags have, each with
	the wires it reads and whether the value is a run."""
	rows = []
	for tag, held in sorted(_KNOWN.get(placement.path, {}).items()):
		one = _item_value(placement, held)
		if one is not None:
			rows.append(f"\t\t[{tag}] = {{ "
			            + ("nil" if held.element == "number"
			               else "true" if held.run else "false") + ","
			            f" {_wires(held)}, {one} }},")
	return [f"\tlocal {table} = {{", *rows, "\t}"] if rows else []


def _item_structs(struct: ResolvedStruct, placement: Placement, local: str,
		key: str, which: str) -> list[str]:
	"""A `known` value dissected as the struct, or each of the structs, it
	is, under the item's row."""
	call  = "typed(tvb(from, wide):tvb(), pinfo, item)"
	inner = [f"\t\t\t\t{call}"]
	bound = _BOUNDS.get(struct.name)
	if bound is not None:
		# Wireshark's tree is 500 deep and what holds itself is as deep as
		# its bytes say, so the readers' own bound is this one's.
		cycle, most = bound
		deep = f"situ_deep.{_lua(cycle)}"
		name = _local(struct, placement)
		inner = [
			f"\t\t\t\tlocal deep = {deep} or 0",
			f"\t\t\t\tif deep >= {most} then",
			"\t\t\t\t\t" + _raise(struct, name, "too_deep",
			                     f"`{name}` is nested more than {most} deep"),
			"\t\t\t\t\tbreak",
			"\t\t\t\tend",
			f"\t\t\t\t{deep} = deep + 1",
			*inner,
			f"\t\t\t\t{deep} = deep",
		]
	return [
		f"\t\tlocal kind = {local}_typed[{key}]",
		f"\t\tif kind ~= nil and (kind[3] == nil or kind[3][{which}]) then",
		"\t\t\tlocal typed, wide = kind[1], kind[2] > 0 and kind[2] or size",
		"\t\t\tfor from = at - size, at - 1, math.max(wide, 1) do",
		# A last one cut short says so itself.
		"\t\t\t\twide = math.min(wide, at - from)",
		*inner,
		"\t\t\tend",
		"\t\tend",
	]


def _wires(held: TypedRead) -> str:
	"""The wires a value is of its type on, as a Lua set, or nil for any."""
	if held.wires is None:
		return "nil"
	return "{ " + ", ".join(f"[{one}] = true" for one in held.wires) + " }"


def _tlv(struct: ResolvedStruct, placement: Placement, field: str,
		seek: list[str]) -> list[str] | None:
	"""A tlv region's items, walked to the end of the frame (26.937).

	`walk._tlv_walk` in Lua: read an item's tag, decode the parts, take the
	rule the selector names, and the rule says how far the value reaches.
	Each item is a row. Where the walker stops -- a tag or a length the
	frame cuts, a value past the frame, a selector no rule answers -- so
	does this, and nothing of that item is shown. None where the grammar
	says something this file cannot render, and the caller declines.
	"""
	grammar = placement.tlv_grammar
	if grammar is None or not grammar.walkable:
		return None
	tag_type = placement.tlv_tag_varint or (
		f"u{placement.tlv_tag_bits}" if placement.tlv_tag_bits else None)
	tag = _tlv_number(tag_type, placement, "at")
	if tag is None:
		return None

	# An item the frame holds less of than it says, or whose number the
	# frame cuts, ends the region cut short (26.1702) -- its tag, a part
	# read on after it, its length or its value (26.1764).
	cut  = f" {_CUT[0]}" if _CUT else ""
	stop = f"{cut.strip()} at = start; break" if cut else "at = start; break"

	names = {"tag": "tag"}
	# How wide each name can be, so a division over them is known to be
	# unsigned: the tag is its type's width, and a part what its own
	# expression can set.
	widths = {"tag": placement.tlv_tag_bits or (
		_VARINTS[placement.tlv_tag_varint].max_bits
		if placement.tlv_tag_varint in _VARINTS else 64)}
	parts: list[str] = []
	for part in grammar.tag_decode:
		value = _lua_expr(part.value, names, widths)
		if value is None:
			return None
		names[part.name] = f"{_lua(part.name)}_part"
		reach = _bit_range(part.value, widths) if part.value else None
		if reach is not None:
			widths[part.name] = reach[1]
		parts.append(f"\t\tlocal {_lua(part.name)}_part = {value}")
	# Parts read on from after the tag (`tag_extend`, 26.1262), as the four
	# backends read them; a short frame stops the walk as a cut tag does.
	little = "true" if placement.endian is ast.Endian.LITTLE else "false"
	for name, cases in grammar.extend:
		local = f"{_lua(name)}_part"
		for index, (label, wide, bias) in enumerate(cases):
			parts += [
				f"\t\t{'if' if index == 0 else 'elseif'} {local} == {label} then",
				f"\t\t\tlocal ext_w, _, ext = situ_fixed_number(tvb, at,"
				f" {wide}, {little})",
				f"\t\t\tif ext_w == 0 then {stop} end",
				f"\t\t\t{local} = ext + {bias}",
				"\t\t\tat = at + ext_w",
			]
			widths[name] = max(widths.get(name, 0), 8 * wide + 1)
		if cases:
			parts.append("\t\tend")

	# What one item hands the next (`tag_running`), CoAP's option number: in
	# no byte, so a name looked for under the raw tag was another option's
	# or none (26.1958).
	running: list[str] = []
	local = _lua(placement.path.replace(".", "_"))
	decoded, sizes = dict(names), dict(widths)
	for part in grammar.tag_running:
		held  = f"{local}_{_lua(part.name)}"
		value = _lua_expr(part.value, {**decoded, "previous": held},
		                  {**sizes, "previous": 32})
		if value is None:
			return None
		running.append(held)
		names[part.name]  = f"{_lua(part.name)}_part"
		widths[part.name] = 32
		parts.append(f"\t\tlocal {_lua(part.name)}_part ="
		             f" math.max(0, math.min(4294967295, {value}))")

	def rule_lines(rule: "ValueRule | None") -> list[str] | None:
		if rule is None or rule.kind == "error":
			# An item no rule admits, which every reader refuses as a
			# constraint: the message breaks the grammar, where a variant's
			# unknown value is a message this cannot read (26.1735).
			return [*([_raise(struct, _local(struct, placement),
			                  "arm_selected",
			                  f"an item of `{_local(struct, placement)}` is"
			                  " of a kind no rule admits")] if cut else []),
			        "at = start", "break"]
		if rule.kind == "fixed":
			return [f"size = {rule.size or 0}"]
		if rule.kind == "computed":
			value = _lua_expr(rule.value, names, widths)
			if value is None:
				return None
			# Clamped at both ends, as the four backends clamp (14.2b).
			return [f"size = math.max(0, {value})"]
		if rule.kind == "self_delimiting":
			# A value that is a varint, read with the TAG's parameters as
			# the walker and C read it; one the frame cuts is no item.
			return [f"size = ({tag})",
			        f"if size == 0 then {stop} end"]
		if rule.kind == "prefixed":
			length = _tlv_number(rule.length_type, placement, "at")
			if length is None:
				return None
			return [f"local length_w, length = {length}",
			        f"if length_w == 0 then {stop} end",
			        "at = at + length_w",
			        "size = length"]
		return None

	if grammar.rules:
		selector = names.get(grammar.selector or "")
		if selector is None:
			return None
		chain: list[str] = []
		labelled = [rule for rule in grammar.rules if rule.label is not None]
		default  = next((rule for rule in grammar.rules if rule.label is None),
		                None)
		for index, rule in enumerate(labelled):
			body = rule_lines(rule)
			if body is None:
				return None
			chain.append(f"\t\t{'if' if index == 0 else 'elseif'}"
			             f" {selector} == {rule.label} then")
			chain.extend(f"\t\t\t{line}" for line in body)
		body = rule_lines(default)
		if body is None:
			return None
		if chain:
			chain.append("\t\telse")
			chain.extend(f"\t\t\t{line}" for line in body)
			chain.append("\t\tend")
		else:
			chain.extend(f"\t\t{line}" for line in body)
	else:
		body = rule_lines(ValueRule(None, "prefixed",
		                            length_type=grammar.length_type))
		if body is None:
			return None
		chain = [f"\t\t{line}" for line in body]

	# What a `known` tag is called, and a value of a struct type dissected
	# as that struct under the item's row: each item was its bytes alone,
	# so a region's `date` reached Wireshark as hex (26.1167). Keyed by
	# what a `known` key matches -- the part decision 0023 names, or the
	# raw tag.
	key    = names[grammar.identity or "tag"]
	known  = [one for one in grammar.known]
	reads  = _KNOWN.get(placement.path, {})
	typed  = [(one.tag, reads[one.tag]) for one in known
	          if one.tag in reads and reads[one.tag].element == "struct"]
	which  = names.get(grammar.selector or "", "0")
	tables = []
	if known:
		tables.append(f"\tlocal {local}_named = {{"
		              + ", ".join(f'[{one.tag}] = "{one.name}"'
		                          for one in known) + "}")
	if typed:
		# How wide one is, where the value is a run of them, and else 0.
		tables.append(f"\tlocal {local}_typed = {{"
		              + ", ".join(
			f'[{tag}] = {{ Dissector.get("{held.known.type_name}"),'
			f" {held.width if held.run and not held.fills else 0},"
			f" {_wires(held)} }}" for tag, held in typed) + "}")
	values = _item_reads(placement, f"{local}_value")
	tables += values
	shown = [f"\t\tsubtree:add({field}, tvb(start, at - start))"]
	if known:
		shown = [
			f"\t\tlocal item = subtree:add({field}, tvb(start, at - start))",
			f"\t\tlocal named = {local}_named[{key}]",
			"\t\tif named ~= nil then item:append_text(\" (\" .. named .. \")\") end",
			*([f"\t\tlocal value = {local}_value[{key}]",
			   f"\t\tif value ~= nil and (value[2] == nil or value[2][{which}])"
			   " then",
			   "\t\t\tlocal said = situ_item_values(tvb, at - size, size,"
			   " value[1], value[3])",
			   "\t\t\tif said ~= nil then item:append_text(\": \" .. said) end",
			   "\t\tend"] if values else []),
			*(_item_structs(struct, placement, local, key, which)
			  if typed else []),
		]

	return [
		f"\t-- {placement.path}: tag-length-value items, to the end of the"
		" frame", *seek,
		*tables,
		*[f"\tlocal {held} = 0" for held in running],
		*([f"\tlocal {local}_ended = false"] if grammar.end is not None
		  else []),
		"\twhile at < tvb:len() do",
		"\t\tlocal start = at",
		f"\t\tlocal tag_w, _, tag = {tag}",
		f"\t\tif tag_w == 0 then{cut} break end",
		# The tag `end` names closes the region and is its own last bytes;
		# what follows is read after it (26.1261).
		*([f"\t\tif tag == {grammar.end} then at = at + tag_w;"
		   f" {local}_ended = true; break end"]
		  if grammar.end is not None else []),
		"\t\tat = at + tag_w",
		*parts,
		"\t\tlocal size = 0",
		*chain,
		f"\t\tif size > tvb:len() - at then{cut} at = start; break end",
		"\t\tat = at + size",
		*[f"\t\t{held} = {names[part.name]}" for held, part
		  in zip(running, grammar.tag_running)],
		*shown,
		"\tend",
		# A walk stopping anywhere but the end tag reaches the frame's end,
		# as every reader's `_len` has it, so nothing after it is shown.
		*([f"\tif not {local}_ended then at = tvb:len() end"]
		  if grammar.end is not None else []),
	]


def _one_varint(placement: Placement) -> ast.VarintDecl | None:
	"""The varint type of a member that is ONE varint, not a run of them."""
	if placement.varint is None or placement.array_count is not None \
			or data_sized(placement) or placement.repeat_while is not None \
			or placement.delimiters:
		return None
	return _VARINTS.get(placement.varint)


#: (name, request struct, response struct, key pairs) per emittable relation.
#: Filled by `_conversation_setup` and read by `_conversation_calls`, which
#: runs once per struct and needs to know which relations touch it.
_CONVERSATIONS: list[tuple[str, str, str, list[tuple[str, str]]]] = []

#: struct name -> the `when`s it owns (0051). Filled by `_message_setup` and
#: read once per struct, the same shape as `_CONVERSATIONS` above and for the
#: same reason: `_proto` and `_dissector` take a resolved struct rather than
#: the schema, and a message is a fact about the schema.
_MESSAGES: dict[str, list[ast.When]] = {}


#: struct name -> its ordered runs, by placement path (26.989). Filled by
#: `_message_setup` beside `_MESSAGES`, for the same reason: a struct's
#: experts are declared in one place and raised in another.
_ORDERED: dict[str, dict[str, RunOrdering]] = {}

#: The schema whose rules `_rule_of` measures, set with them.
_RULED: "list[tuple[ast.Schema, ResolvedSchema]]" = []


def _rule_of(struct: ResolvedStruct, expr: "ast.Expr",
		same: "Mapping[str, object] | None" = None,
		rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None) -> "exact.Spans":
	schema, resolved = _RULED[0]
	return exact.rule_spans(schema, resolved, struct, expr, same, rule,
	                        outer_of)


def _plain(struct: ResolvedStruct, expr: "ast.Expr",
		same: "Mapping[str, object] | None" = None,
		rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None) -> bool:
	"""Whether Lua's own arithmetic answers this rule as the other readers
	do, over whole numbers (26.1490): its integers are 64 bits and signed,
	and its `/` is a float's."""
	if "/" in expr_to_source(expr, explicit=True):
		return False

	def whole(node: "ast.Expr") -> bool:
		spans = _rule_of(struct, node, same, rule, outer_of)
		return exact.INT64[0] <= spans.low and spans.high <= exact.INT64[1]

	def plain(node: "ast.Expr") -> bool:
		if isinstance(node, ast.Binary) and node.op in exact.LOGICAL:
			return plain(node.left) and plain(node.right)
		if isinstance(node, ast.Unary) and node.op == "!":
			return plain(node.operand)
		if isinstance(node, ast.Binary) and node.op in exact.COMPARISONS:
			sides = node.left, node.right
			# A read past 2^63 is a float no less than that (26.1180), and
			# Lua orders one against any integer as the numbers they are.
			return whole(node) or any(
				whole(one) and not isinstance(
					two, (ast.Binary, ast.Unary, ast.Call, ast.IntLiteral))
				for one, two in (sides, sides[::-1]))
		return whole(node)

	return plain(expr)


def _message_setup(schema: ast.Schema, resolved: ResolvedSchema) -> None:
	"""Sort the schema's `when`s under the struct each one reads.

	0051's construct is a predicate over ONE message, which `wellformed`
	holds it to -- a predicate over two structs is a relation and 0030 owns
	it -- so the owner is whichever struct its paths name and there is
	exactly one.

	The dissector is the consumer 0051 said gains most: Wireshark's expert
	info is a severity and a sentence attached to a packet, filterable, and
	`situc gen-dissector` emitted none.
	"""
	_RULED[:] = [(schema, resolved)]
	_MESSAGES.clear()
	_ORDERED.clear()
	_TALLIED.clear()
	_WIDE_WANTED.clear()
	for name, struct in resolved.structs.items():
		held = messages_of(schema, name)
		if held:
			_MESSAGES[name] = held
		ordered = {}
		for entry in struct.entries:
			order = run_ordering(resolved.structs, entry.placement)
			if isinstance(order, RunOrdering):
				ordered[entry.placement.path] = order
		if ordered:
			_ORDERED[name] = ordered


def _conversation_setup(schema: ast.Schema,
		resolved: ResolvedSchema) -> list[str]:
	"""A table and two helpers per relation, and the reason this is the
	dissector's biggest single win.

	After decoding fields, the most valuable thing a dissector does is
	conversation tracking -- "response to frame N", and the filter that
	follows one exchange out of a capture. For an encrypted protocol, where
	the payload is opaque anyway, correlation is most of the remaining value
	there is to add.

	**The key needs no declaration.** A relation's equality constraints are
	the key: `must response.hdr.msg == request.hdr.msg` says what identifies
	an exchange, and `situc.relation.conversation_key` reads it back out.
	Nothing in the schema had to be annotated for a dissector.
	"""
	_CONVERSATIONS.clear()
	lines: list[str] = []

	for decl in schema.relations():
		pairs = conversation_key(decl)
		name  = _lua(decl.name)
		request, response = (param.type_name for param in decl.params)

		if not pairs:
			lines += [f"-- relation {decl.name}: no conversation key. It states",
			          "-- rules about a pair without saying what identifies",
			          "-- one, so there is nothing to hash.", ""]
			continue

		reads = [(_key_read(resolved, request, first),
		          _key_read(resolved, response, second))
		         for first, second in pairs]
		if any(a is None or b is None for a, b in reads):
			lines += [f"-- relation {decl.name}: a key field has no constant",
			          "-- offset, so it cannot be read before the walk that",
			          "-- would find it. No conversation for this one.", ""]
			continue

		_CONVERSATIONS.append((name, request, response, pairs))
		joiner       = " .. \":\" .. "
		request_key  = joiner.join(a for a, _ in reads if a is not None)
		response_key = joiner.join(b for _, b in reads if b is not None)

		lines += [
			f"-- relation {decl.name}: {', '.join(f'{a} == {b}' for a, b in pairs)}",
			f"local situ_conv_{name} = {{}}",
			"",
			f"local function situ_conv_{name}_record(tvb, pinfo)",
			"\tif pinfo.visited then return end",
			f"\tlocal key = tostring({request_key})",
			f"\tsitu_conv_{name}[key] = pinfo.number",
			"end",
			"",
			f"local function situ_conv_{name}_lookup(tvb, pinfo, subtree, field)",
			f"\tlocal key = tostring({response_key})",
			f"\tlocal seen = situ_conv_{name}[key]",
			"\tif seen ~= nil and seen ~= pinfo.number then",
			"\t\tsubtree:add(field, seen):set_generated()",
			"\tend",
			"end",
			"",
		]

	if lines:
		lines = ["-- Conversation tracking, from the relations the schema",
		         "-- declares (26.95, decision 0030).",
		         ""] + lines

	return lines


def _conversation_fields(struct: ResolvedStruct) -> list[str]:
	"""The generated `framenum` field, on the proto that reports it.

	A ProtoField Wireshark never sees in a `Proto.fields` table is a field
	nobody can filter on, and filtering one exchange out of a capture is most
	of why this is worth generating.
	"""
	proto = _lua(struct.name)
	return [f"{proto}.fields.{name}_request = ProtoField.framenum("
	        f"\"situ.{name}.request\", \"request in frame\")"
	        for name, _, response, _ in _CONVERSATIONS
	        if response == struct.name]


def _preamble(basename: str) -> list[str]:
	return [
		f"-- Generated by situc {__version__} from {basename}.situ -- do not edit.",
		"--",
		"-- A Wireshark dissector. Drop this in your plugins directory",
		"-- (Help > About > Folders > Personal Lua Plugins) and reload with",
		"-- Ctrl-Shift-L.",
		"--",
		"-- Every offset here comes from the same layout the accessors are",
		"-- generated from, so the dissector cannot drift from the parser.",
		"",
	]


# ---------------------------------------------------------------------------
# Enums become value strings
# ---------------------------------------------------------------------------


def _value_strings(schema: ast.Schema, resolved: ResolvedSchema) -> list[str]:
	"""An enum is a Wireshark value string: Wireshark shows the name, not the number."""
	lines: list[str] = []

	for decl in schema.enums():
		values = resolved.layout.env.enums.get(decl.name)
		if not values:
			continue
		pairs = ", ".join(f"[{values[member.name]}] = \"{member.name}\""
		                  for member in decl.members)
		lines.append(f"local {_lua(decl.name)}_values = {{ {pairs} }}")

	if lines:
		lines.append("")
	return lines


# ---------------------------------------------------------------------------
# One struct becomes one Proto
# ---------------------------------------------------------------------------


def _proto(resolved: ResolvedSchema, struct: ResolvedStruct,
		basename: str, declared: bool = False) -> list[str]:
	proto = _lua(struct.name)
	# Under situ's own name and the schema's: Wireshark refuses a second
	# `Proto` of a name, and it already holds `coap`, `radiotap` and `frame`,
	# so those dissectors did not load. The schema's, because two schemas may
	# each have a `header` (26.900).
	scoped = _proto_name(basename, struct.name)
	lines = [
		f"-- struct {struct.name}",
		f"{'' if declared else 'local '}{proto} = "
		f"Proto(\"{scoped}\", \"{basename}.{struct.name} (situ)\")",
		"",
	]

	# A parameter is an argument the caller supplies, not bytes in the
	# packet: it gets no `ProtoField` and no row in the tree, and the
	# dissector body does not advance past it. It reaches the schema's
	# expressions through the preference emitted below (0050).
	members = [held for held in own_members(struct) if not held.parameter]

	# An arm's member is not an own member -- it lives under the variant's
	# path -- so it got no `ProtoField` and the arm's bytes were shown as
	# nothing at all. Which arm is present is a run-time question; which arms
	# exist is not, so all of them are declared and the dissector picks.
	shown: list[Placement] = []
	for placement in members:
		shown.append(placement)
		if placement.kind == "variant":
			shown.extend(member for _, member in arm_members(struct, placement)
			             if member is not None)

	fields  = [_field(resolved, struct, placement) for placement in shown]
	fields  = [line for line in fields if line]
	# A join's bytes, one row in a data source of their own (26.1620).
	fields += [f"{_lua(struct.name)}.fields.{_lua(_local(struct, joined.run))}"
	           f"_join = ProtoField.bytes(\"situ.{struct.name}."
	           f"{_local(struct, joined.run)}.join\", \""
	           f"{_local(struct, joined.run)}, joined\")"
	           for joined in _JOINS.get(struct.name, {}).values()]

	# The table always, even when nothing goes in it. A struct whose only
	# member is a nested one shows no field of its own -- and the body still
	# names `X.fields` for anything that arrives later, so declaring it
	# costs a line and its absence is a `nil` index at run time.
	#
	# `X.fields` and not a `local X_f` alias. The alias read better and was
	# one local per struct in the MAIN CHUNK, where Lua allows two hundred:
	# `edges` reached 203 the day a struct was added to it and `luac -p`
	# refused the file -- *too many local variables (limit is 200) in main
	# function* (26.518). Block-scoping the alias is not available, because
	# every dissect function closes over it as an upvalue.
	lines.append(f"{proto}.fields = {{}}")
	lines.extend(fields)
	lines.extend(_let_fields(struct))
	lines.extend(_check_fields(struct))
	# The body first, so that each expert it raises for a value or a cut
	# is declared above it (26.1701).
	_PENDING.clear()
	body = _dissector(resolved, struct, members)
	text = "\n".join(body)
	# Raised alone, or over the bytes it names (26.1735).
	_RAISED[struct.name] = {tag: said for tag, said in _PENDING.items()
	                        if f"{proto}_e.{tag})" in text
	                        or f"{proto}_e.{tag}, " in text}
	_PENDING.clear()
	lines.extend(_conversation_fields(struct))
	lines.extend(_experts(struct))
	lines.extend(_preferences(struct))
	lines.append("")

	lines.extend(body)
	lines.append("")
	return lines


def _field(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> str:
	"""One `ProtoField`, or "" for a member that gets a subtree instead."""
	name  = _local(struct, placement)
	# Under `situ.`: Wireshark holds `radiotap.vendor_namespace` as something
	# else and refuses a second field of that name and another type (26.900).
	owner  = re.sub(r"\W", "_", struct.name)
	abbrev = f"situ.{owner}.{name}"

	# An array or a run of structs is not a nested struct, which is the order
	# `traverse.Member` puts these two questions in and the order this did
	# not: a run of them was read as one nested struct, declared no field,
	# and the body then added the name anyway -- `subtree:add(nil, ...)`, a
	# Lua error at the first packet rather than a wrong display.
	# ...except one placed by `at`, whose body is a row of its bytes where
	# the message puts them: the body adds `<struct>.fields.<name>`, and no
	# field was declared, so the first packet that reached it was a Lua
	# error (26.968).
	if placement.type_name in resolved.structs \
			and placement.array_count is None and not data_sized(placement) \
			and placement.kind != "indexed" and placement.located is None:
		return ""			# a nested struct: its own Proto dissects it

	# -- what is shown as CHARACTERS, and where that stops -----------------
	#
	# The rule is the schema's own say-so and nothing softer: a member is
	# shown as text where the schema states that its bytes spell the value
	# in characters. Two constructs say that and no others do.
	#
	# It is worth stating as a rule because it was twice arrived at as a
	# special case -- once for `hex u32 ino[8]` and once for a token set --
	# and the second did not notice that the first had excluded delimited
	# members for a reason that had nothing to do with text.
	#
	# **A text number, however it is framed.** `decimal`, `hex` and
	# `scaled` all say the bytes are digits (8.6.2), so there is no capture
	# in which they are not. This branch also has to come before the array
	# one, which it looks exactly like from here: the bracket of
	# `hex u32 ino[8]` is a width in bytes and not a count, and reading it
	# as a count declared a field of eight `u32`s -- thirty-two bytes for an
	# eight-byte number, overlapping everything after it.
	#
	# `and not placement.delimiters` stood here until 26.340 and was a
	# leftover of that array fix rather than a claim about text: a DELIMITED
	# text number is digits by the same definition, and those came out as
	# hex. HTTP's status code showed as `323030` where an analyst wants
	# `200`. The body needed nothing -- `_delimited` already adds the
	# scanned span -- so the member was declared one type and drawn as
	# another.
	#
	# Measured over the corpus: 597 field declarations, of which 7 moved
	# from `bytes` to `string` and nothing else moved at all. The rule
	# swept exactly the members it names.
	if placement.is_bytes and placement.scalar is not None:
		wide = next(one for one in (8, 16, 24, 32, 64)
		            if one >= placement.scalar.bits)
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = ProtoField."
		        f"{'int' if placement.scalar.signed else 'uint'}{wide}"
		        f"(\"{abbrev}\", \"{name}\", base.DEC)")
	if placement.radix is not None:
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.string(\"{abbrev}\", \"{name}\")")

	# **A token set.** Its arms are keywords, so an analyst reading an SMTP
	# session wants `HELO` and not five byte values (0055). It has no scalar
	# either, and the body adds the member regardless -- the shape the
	# varint and region branch below was written for: no field declared,
	# `subtree:add(nil, ...)`, a Lua error at the first packet rather than a
	# wrong display.
	if placement.type_name in resolved.layout.env.token_sets:
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.string(\"{abbrev}\", \"{name}\")")

	# **And it stops there, which is the half worth writing down.** The
	# obvious next step is that a delimited byte run in a text protocol is
	# text too -- HTTP's header values and json's strings are, and they
	# come out as hex. `delimiters` does not license it: slip's `datagram`
	# is delimited and carries an IP packet. Measured over the corpus, 39
	# delimited byte runs and not one of them carries an `[encoding]`, so
	# there is nothing here to read yet. That is 26.330's question, and
	# this branch is not the place to guess at it.

	if data_sized(placement) or placement.array_count is not None \
			or placement.kind == "indexed":
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.bytes(\"{abbrev}\", \"{name}\")")

	# A varint and a `coded` or `sealed` region have no scalar, and the
	# dissector body adds both -- so returning "" here declared no field for
	# a member the body then indexed. `subtree:add(nil, ...)` is not a wrong
	# display, it is a Lua error at the first packet, and the three schemas
	# it hit could not be dissected at all (26.35).
	#
	# `bytes` rather than a number: a varint's bytes are not the value it
	# spells, and a region's are the transform's output. Showing them as an
	# integer would be a number nobody wrote.
	#
	# A varint's bytes are not its value, but the dissector READS the value
	# now, so an unsigned one is declared a number and shown as the one it
	# spells (26.941). A signed one stays bytes: its zigzag form is not the
	# number it means.
	if _shows_value(placement):
		kind = "int64" if _signed_varint(placement) else "uint64"
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.{kind}(\"{abbrev}\", \"{name}\", base.DEC)")
	#
	# A tlv region too, whose items are each a row of it (26.937).
	# And an `opaque` member, whose bytes are all the schema says of it: no
	# scalar, so it fell through to "" while the body added its row, and
	# openmlx4's `fs2` and `mfa` failed on their first packet (26.1441).
	if placement.varint is not None \
			or placement.kind in ("coded", "sealed", "tlv", "opaque") \
			or (placement.located is not None
			    and placement.type_name in resolved.structs):
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.bytes(\"{abbrev}\", \"{name}\")")

	# Host order: the bytes are what this dissector can honestly show, since
	# the capture does not say which machine wrote them.
	if _host_order(placement):
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.bytes(\"{abbrev}\", \"{name}\")")

	scalar = placement.scalar
	if scalar is None:
		return ""

	width = container_bits(placement, FIELD_WIDTHS)
	if width is None and _dynamic_width(placement) is not None:
		# Same reason as `_member_body`: a `u16` after a variable member is
		# still a `u16`. It was declared `ProtoField.bytes` and shown as two
		# hex bytes rather than the number it is.
		width = next((one for one in FIELD_WIDTHS
		              if placement.size_bits <= one), None)
	if width is None:
		return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
		        f"ProtoField.bytes(\"{abbrev}\", \"{name}\")")

	kind = ("int" if scalar.signed else "uint") + str(width)

	# Wireshark has no BCD display, but hex is the right one anyway: the
	# nibbles of a packed decimal field read as the digits they spell, so
	# 0x12345678 is the number a reader wants to see. Decimal would show the
	# integer the bytes happen to be, which is not a number anybody wrote.
	base = "base.HEX" if scalar.is_bcd else "base.DEC"
	args = [f"\"{abbrev}\"", f"\"{name}\"", base]

	enum = placement.type_name if placement.type_name in _enum_names(resolved) else None
	mask = _bitmask(placement, width)

	if enum is not None:
		args.append(f"{_lua(enum)}_values")
	elif mask is not None:
		args.append("nil")

	if mask is not None:
		args.append(f"{mask:#x}")

	return (f"{_lua(struct.name)}.fields.{_lua(name)} = "
	        f"ProtoField.{kind}({', '.join(args)})")


def _host_order_inside(struct: ResolvedStruct) -> bool:
	"""Whether any of this struct's own scalars is host order.

	Asked of a run's element type: if the length that drives the walk is one
	the capture cannot decide, the run cannot be walked, and saying *that* is
	different from saying the elements have no size (invariant 18).
	"""
	return any(_host_order(entry.placement) for entry in struct.entries)


def _unreadable(struct: ResolvedStruct, path: str | None) -> str:
	"""Why a field an expression names cannot be read here.

	Host order is a fact about the format; anything else is a limit of this
	backend. Telling a reader the second when the first is true sends them
	looking for a better dissector generator.
	"""
	held = next((entry.placement for entry in struct.entries
	             if entry.placement.name == path), None)
	if held is not None and _host_order(held):
		return (f"`{path}` is `endian native`, and the capture does not record"
		        " which machine wrote it")
	return "its discriminant is not one this dissector can read"


def _host_order(placement: Placement) -> bool:
	"""Whether this member's byte order is the *sending* machine's (8.3).

	The one thing a capture does not record. Everything else here is decided
	by the schema; `endian native` is decided by whichever machine wrote the
	bytes, and the machine reading the capture is a different one -- so there
	is no answer to guess at and the number would be wrong half the time.

	The module docstring has said "added as bytes with a note rather than
	guessed at" since this backend was written, and the code guessed: the
	order test was `is LITTLE`, so a native field was read big-endian in
	silence. A promise nobody checked, which is section 0's rule 6 again.
	"""
	if placement.endian is not ast.Endian.NATIVE:
		return False
	# A field lying entirely inside one byte has no byte order to not know.
	# `endian native` is a fact about a MULTI-byte number, and asking the
	# question of a `u8` answered yes: netlink's `ifa_family`, `ifa_prefixlen`,
	# `ifa_flags` and `ifa_scope` were all drawn as opaque bytes under "the
	# capture does not record which machine wrote these", when one byte reads
	# the same on every machine there has ever been. The offset matters as
	# well as the width, because a byte-wide field straddling two bytes does
	# draw from two.
	size, offset = placement.size_bits, placement.offset_bits
	if size is not None and offset is not None and size <= BITS_PER_BYTE \
			and offset % BITS_PER_BYTE + size <= BITS_PER_BYTE:
		return False
	return True


def _enum_names(resolved: ResolvedSchema) -> frozenset[str]:
	return frozenset(resolved.layout.env.enums)


def _bitmask(placement: Placement, width: int) -> int | None:
	"""Which bits of the container the field owns, or None if it owns all of them.

	Derived here from the offset and the declared bit order rather than taken
	from the emitter, for the same reason the conformance checks derive theirs:
	two descriptions that share a derivation agree even when both are wrong.
	"""
	if placement.size_bits == width and placement.offset_bits is not None \
			and placement.offset_bits % BITS_PER_BYTE == 0:
		return None

	if placement.offset_bits is None:
		# A member the data places. Only a bit field needs a mask, and one
		# cannot follow a dynamically sized member -- section 8.2's solver
		# refuses it, because a bit phase across a dynamic boundary is not
		# something it computes. So there is no mask to derive, rather than a
		# mask this cannot derive.
		return None
	first = placement.offset_bits // BITS_PER_BYTE
	skip  = placement.offset_bits - first * BITS_PER_BYTE
	# The bytes the field is added over, which is narrower than its type
	# where no type is that wide: flac's `u36 total_samples` at bit 108 is a
	# `uint64` added over five bytes, and Wireshark masks the forty-bit
	# value those hold. Shifting for sixty-four put the mask past it.
	span  = span_bits(placement) or width

	if placement.bit_order is ast.BitOrder.LSB_FIRST:
		shift = skip
	else:
		shift = span - skip - placement.size_bits

	return ((1 << placement.size_bits) - 1) << shift


# ---------------------------------------------------------------------------
# The dissector function
# ---------------------------------------------------------------------------


#: Emitted in place of a member whose extent this dissector cannot compute.
#: `_dissector` reads it and stops placing members that follow the cursor.
_LOST = "\t-- (the cursor stops here)"

#: A count this file cannot read, the rest of the frame shown in its place:
#: the cursor after it is the frame's end by default rather than by the
#: message, so nothing after it is said to be cut short (26.1702).
_RAW = "\t-- the rest of the frame is shown raw"


def _argument_tables(resolved: ResolvedSchema, roots: list[str]) -> list[str]:
	"""Where a struct's reads of its parameters go (0068).

	`<s>_arg.<name>` rather than `<s>.prefs.<name>`: the preference is
	the answer at the top of a capture, and a parent that hands the
	argument sets it here for the length of one call. Wireshark's
	`Dissector:call` takes no arguments, so a value travels this way or
	not at all -- set before the call and restored after it, by `handing`,
	which restores even when the call raises.
	"""
	taking = [name for name in roots
	          if traverse.arguments(resolved.structs[name])]
	if not taking:
		return []
	lines = ["",
	         "-- What a parent hands a child (0068): read through these, which",
	         "-- fall back to the child's own preferences.",
	         *(f"local {_lua(name)}_arg = setmetatable({{}}, {{__index ="
	           f" function(_, k) return {_lua(name)}.prefs[k] end}})"
	           for name in taking),
	         "",
	         "local function handing(args, values, f, ...)",
	         "\tlocal saved = {}",
	         "\tfor k, v in pairs(values) do",
	         "\t\tsaved[k] = rawget(args, k)",
	         "\t\targs[k] = v",
	         "\tend",
	         "\tlocal result = table.pack(pcall(f, ...))",
	         "\tfor k in pairs(values) do",
	         "\t\targs[k] = saved[k]",
	         "\tend",
	         "\tif not result[1] then",
	         "\t\terror(result[2], 0)",
	         "\tend",
	         "\treturn table.unpack(result, 2, result.n)",
	         "end"]
	return lines


def _source_tree(source: str) -> "ast.Expr | None":
	"""An argument's text parsed again, for what only the tree spells:
	`/` truncating, which PNG's interlaced passes hand each scanline as its
	stride, and every pass went unshown (26.1626). None where it does not
	parse, and the text alone is read, as before."""
	if not _UNSPELLABLE.search(source):
		return None
	return _parsed(source)


def _parsed(source: str) -> "ast.Expr | None":
	"""`source` parsed as an expression, or None where it does not parse."""
	from situc.diagnostics import Source, SituError
	from situc.parser import Parser
	try:
		return ast.with_elements(
			Parser(Source("<argument>", source)).parse_expr())
	except SituError:
		return None


def _handed(struct: ResolvedStruct, placement: Placement,
		base: str, remaining: str | None = None) -> str | None:
	"""What a member hands its child, as a Lua table over `base` (0068).

	None where an argument reads something this file cannot, and the
	caller then declines the member, as it does any length it cannot read.
	"""
	parts = []
	inner = {one.name: one for one in traverse.arguments(
		_STRUCTS[placement.type_name or ""])}
	# Each element's own (26.1897): a function of its index, which reads
	# what is left of the frame where the run starts, as one value is.
	each = traverse.hands_its_index(placement)
	left = "situ_left" if each and remaining is not None else remaining
	for name, source in placement.arguments:
		# `remaining` from the member's start, where the caller knows it
		# (26.993): elsewhere the argument declines as any unread name does.
		value = _number_over(struct, source, base,
		                     extra = (None if left is None
		                              else {"remaining": left}),
		                     tree = _source_tree(source))
		# Where this struct starts in the message, which a holder hands
		# down (26.1601): the sub-tvb's place in the one the outermost
		# dissector recorded, and `base` into it.
		if source.replace(" ", "") == f"offset({struct.name})" and _ROOTED:
			value = ("(tvb:offset() - situ_root.base)" if base == "0"
			         else f"(tvb:offset() - situ_root.base + {base})")
		if value is None:
			return None
		# Held as the backends hold it (`traverse.handed_range`, 26.904).
		bounds = traverse.handed_range(struct, inner[name], source)
		if bounds is not None:
			value = f"math.max({bounds[0]}, math.min({bounds[1]}, {value}))"
		parts.append(f"{_lua(name)} = {value}")
		# A `u64` handed whole beside the number (26.1644), which past
		# 2^63 is a float and not the value: `<name>:w64`, a key no
		# parameter can have, where a rule over a run reads it. False
		# where the source is not one `_wide_value` spells, so that a
		# holder further out cannot leave its own there.
		if bounds is None and name in _wide_wanted(placement.type_name or ""):
			tree = _parsed(source)
			wide = (None if tree is None else
			        _wide_value(struct, tree, base, {}))
			parts.append(f"[\"{_lua(name)}:w64\"] = "
			             f"{wide[0] if wide and wide[1] != 's' else 'false'}")
	values = "{" + ", ".join(parts) + "}"
	if not each:
		return values
	made = f"situ_by_index.first(function({EACH_TOKEN}) return {values} end)"
	return made if "situ_left" not in values else (
		f"(function(situ_left) return {made} end)({remaining})")


def _handing_call(struct: ResolvedStruct, placement: Placement, base: str,
		call: str, *args: str) -> str | None:
	"""`call(args...)` with this member's arguments handed to its type."""
	values = _handed(struct, placement, base)
	if values is None:
		return None
	table = f"{_lua(placement.type_name or '')}_arg"
	return f"handing({table}, {values}, {', '.join([call, *args])})"


def _handing_walk(struct: ResolvedStruct, placement: Placement,
		loop: list[str]) -> list[str] | None:
	"""`loop`, another walk of a run already dissected, from
	`<run>_first`, with what each element is handed handed again: a rule
	over a run measured its elements by their preferences (26.1897). As it
	stands where no element's size or value can ask."""
	element = _STRUCTS[placement.type_name or ""]
	table   = f"{_lua(element.name)}_arg"
	if not placement.arguments or element.layout.is_fixed_size \
			and not any(f"{table}." in line for line in loop):
		return loop
	values = _handed(struct, placement, "0",
	                 "math.max(0, tvb:len() -"
	                 f" {_lua(_local(struct, placement))}_first)")
	if values is None:
		return None
	*lines, end = loop
	return [f"\thanding({table}, {values}, function()",
	        *(f"\t{line}" for line in [*lines, *_next_index(placement, "\t\t"),
	                                   end]),
	        "\tend)"]


def _handing_run(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A run whose elements its parent hands arguments, dissected (0068).

	Every element gets the same values (rule 4) or, where its index decides
	them, its own at each step (`_next_index`), so the run's own lines
	are emitted as for any run and run inside one `handing` call: each
	element's extent and dissector read `<type>_arg` and find the parent's
	values there. `at` is the enclosing function's, so the closure moves
	it as the lines would have.
	"""
	values = _handed(struct, placement, "0", "math.max(0, tvb:len() - at)")
	if values is None:
		return _uncomputable(placement.path, "an argument it is handed"
		                     " reads what this dissector cannot")
	inner = _member_body(resolved, struct,
	                     dataclasses.replace(placement, arguments=()))
	lost  = _LOST in inner
	body  = [line for line in inner if line != _LOST]
	return [f"\thanding({_lua(placement.type_name or '')}_arg, {values},"
	        " function()",
	        *(f"\t{line}" if line else line for line in body),
	        "\tend)",
	        *([_LOST] if lost else [])]


def _uncomputable(path: str, why: str) -> list[str]:
	"""A member this dissector cannot step over, said once and acted on.

	Four branches declined a member by returning a comment and nothing else,
	which left `at` where it was -- and the walk carried on placing every
	member after it at a cursor that was now wrong, with full confidence.
	`test/schema/edges.situ`'s `beats.after` was shown at offset 0 on all
	eight probe packets, where the generated C walks the `while` run first
	(`situ_beats_pulse_span_from`) and reads it at 2; the walker agrees with
	C. A wrong line is worse than a missing one, and this is the file that
	says so about a located member three hundred lines up.
	"""
	return [f"\t-- {path}: {why}", _LOST]


@dataclasses.dataclass(frozen=True)
class Checked:
	"""A tag this dissector recomputes, and the span it computes it over."""

	tag: Placement
	codec: ast.CodecDecl
	first: str		# the path of the first member the tag covers
	last: str		# and of the last
	filler: int | None	# `[self_as]`: the tag's own bytes read as this


def _checkable(struct: ResolvedStruct) -> list[Checked]:
	"""The tags whose check this dissector can make (26.1031).

	`validate` leaves a checksum to "the caller with the whole message"
	(26.622), and a dissector is one: Wireshark's own dissectors mark a
	header checksum `[correct]` or `[incorrect, should be ...]`, and a
	generated one showed the bytes and nothing else. The arithmetic is the
	backends' -- `kernel_math`'s table and the loop each of them spells --
	so this is a fifth spelling and not a fifth derivation.

	Narrow on purpose, each exclusion a span this file cannot state
	exactly: a tag covering a pseudo-header, more than one region, a
	variant (ICMP's arms sit at the variant's offset, which is how a span
	of 8 bytes stood for 21 once, 26.579), or bits rather than bytes; a
	kernel other than a CRC of at most 32 bits -- what Lua 5.2's `bit32`
	holds -- or RFC 1071's sum.
	"""
	from situc.codegen.kernel_math import crc_width, number

	members = [held for held in own_members(struct) if not held.parameter]
	paths   = [held.path for held in members]
	found: list[Checked] = []
	for tag in members:
		if not (tag.kind in ("tag", "checksum") or tag.tag_covers):
			continue
		codec = _CODECS.get(tag.tag_codec or "")
		if codec is None or codec.kernel is None or tag.tag_prefix \
				or (len(tag.tag_covers) != 1 and not tag.tag_before) \
				or (tag.size_bits or 0) % BITS_PER_BYTE \
				or (tag.offset_bits or 0) % BITS_PER_BYTE:
			continue
		family = codec.kernel.family
		if family in (ast.KernelFamily.BYTE_SUM, ast.KernelFamily.FLETCHER):
			if number(codec, "width") != tag.size_bits:
				continue
		elif family is ast.KernelFamily.POLYNOMIAL:
			width = crc_width(codec)
			if codec.kernel.argument("field") is not None or width is None \
					or width > 32 or width != tag.size_bits:
				continue
		elif family is ast.KernelFamily.ONES_COMPLEMENT:
			if tag.size_bits != 16:
				continue
		else:
			continue
		# `covers(before)`: the packet from its first byte up to the tag
		# (26.1050), so there is no first or last member to mark.
		if tag.tag_before:
			found.append(Checked(tag, codec, "", "",
			                     traverse.self_as(tag.attrs)))
			continue
		# A variant of THIS struct is one of `members` and its arms are
		# not, so the span ends where the variant does -- the end of the
		# arm the packet selected, which `at` holds once the variant is
		# dissected. Excluded until PNG's chunk bodies (26.1468) found it
		# could be measured: the fault it stood against (26.579) was an
		# arm's member taken for the span's end.
		covered = [index for index, held in enumerate(members)
		           if set(held.regions) & set(tag.tag_covers)]
		if not covered or covered != list(range(covered[0],
		                                        covered[-1] + 1)):
			continue
		found.append(Checked(tag, codec, paths[covered[0]],
		                     paths[covered[-1]],
		                     traverse.self_as(tag.attrs)))
	return found


def _check_fields(struct: ResolvedStruct) -> list[str]:
	"""The status row each checked tag gets, beside its bytes."""
	proto = _lua(struct.name)
	return [f"{proto}.fields.{_lua(_local(struct, one.tag))}_status = "
	        f'ProtoField.string("situ.{struct.name}.'
	        f'{_local(struct, one.tag)}.status", '
	        f'"{_local(struct, one.tag)} status")'
	        for one in _CHECKED.get(struct.name, [])]


def _check_marks(struct: ResolvedStruct, checked: list[Checked],
		placement: Placement, when: str) -> list[str]:
	"""Where each checked tag's span starts and ends, and the check itself
	once both the tag and its span are behind the cursor."""
	lines: list[str] = []
	proto = _lua(struct.name)
	for one in checked:
		tag = _lua(_local(struct, one.tag))
		before = one.tag.tag_before
		if when == "before":
			if placement.path == one.first:
				lines += [f"\tlocal situ_{tag}_from = at",
				          f"\tlocal situ_{tag}_short = situ_check.short"]
			if placement.path == one.tag.path:
				lines.append(f"\tlocal situ_{tag}_at = at")
				# The MESSAGE ahead of the tag (26.1050): from its first
				# byte to where this tag sits in it.
				if before:
					lines += [f"\tlocal situ_{tag}_tvb = situ_root.message",
					          f"\tlocal situ_{tag}_from = 0",
					          f"\tlocal situ_{tag}_to = tvb:offset()"
					          " - situ_root.base + at"]
			continue
		if placement.path == one.last:
			lines += [f"\tlocal situ_{tag}_to = at",
			          f"\tlocal situ_{tag}_cut = situ_check.short"
			          f" ~= situ_{tag}_short"]
		# After whichever of the two comes later.
		later = (one.tag.path if before
		         else one.last if _after(struct, one.last, one.tag.path)
		         else one.tag.path)
		if placement.path != later:
			continue
		n      = (one.tag.size_bits or 0) // BITS_PER_BYTE
		little = "true" if one.tag.tag_codec_endian is ast.Endian.LITTLE \
			else "false"
		hole   = (f"situ_{tag}_at, {n}, {one.filler}"
		          if one.filler is not None else "0, 0, 0")
		# The span's tvb: the message's for `covers(before)` (26.1050).
		source = f"situ_{tag}_tvb" if before else "tvb"
		lines += [
			f"\t-- {one.tag.path}: {one.codec.name} over what it covers,"
			" as the readers",
			"\t-- compute it, and Wireshark's verdict beside it (26.1031).",
			f"\tif situ_{tag}_to <= {source}:len() and situ_{tag}_at + {n}"
			" <= tvb:len()" + ("" if before else f" and not situ_{tag}_cut")
			+ " then",
			f"\t\tlocal want = situ_check.{_lua(one.codec.name)}({source}, "
			f"situ_{tag}_from, situ_{tag}_to, {hole})",
			f"\t\tlocal got = situ_uint(tvb, situ_{tag}_at, {n}, {little})",
			"\t\tif got == want then",
			f"\t\t\tsubtree:add({proto}.fields.{tag}_status, "
			f'tvb(situ_{tag}_at, {n}), "Good")',
			"\t\telse",
			f"\t\t\tsubtree:add({proto}.fields.{tag}_status, "
			f"tvb(situ_{tag}_at, {n}),",
			f'\t\t\t\tstring.format("Bad, should be 0x%0{n * 2}x", want))'
			f":add_proto_expert_info({proto}_e.{tag}_bad)",
			"\t\tend",
			"\tend",
		]
	return lines


def _bump(cut: bool = True) -> str:
	"""The statement that counts a run cut short by the frame, where a tag
	is checked; nothing where none is, since `situ_check` is then absent.

	A declared length the frame does not hold is clamped, so the cursor
	alone cannot say a covered span was cut: `options[count]` with a count
	of ten in a two-byte frame advanced to the frame's end and the sum ran
	over what was there, reporting `Bad, should be ...` for a message every
	other reader refuses. Each place a run stops short adds one, and a
	check runs only where its span added none (cb6ce2ac, the walkers').
	"""
	counted = " situ_check.short = situ_check.short + 1" if _CHECKED else ""
	# And, in a body, the member's expert (26.1702): the frame holds less
	# of it than the message says there is.
	return counted + (f" {_CUT[0]}" if _CUT and cut else "")


def _stop_short(resolved: ResolvedSchema, element: ResolvedStruct,
		cut: bool = True, spent: str = "",
		passes: str | None = None, frame: str = "tvb:len()") -> list[str]:
	"""An element walk's stop: no progress ends it, an element reaching past
	the frame ends it as cut short -- malformed where `cut` says the
	readers refuse a run that stops so (26.1702).

	An element measuring nothing is one more cut one, unless its struct can
	be empty: a number in it runs off the frame, and is no bytes wide
	(26.1765). Where it can be empty a counted run of them is whole however
	many there are, as the readers have it, and `spent` says so.

	`passes`, the local counting elements, where one of no bytes is passed
	(26.1897), and stops a walk only past the most a frame, `frame` bytes, may declare."""
	if passes is not None:
		return [f"\t\tif size == 0 and {passes} >= 8 * {frame} +"
		        f" {traverse.EMPTIES} then{_bump(cut)} break end",
		        f"\t\tif at + size > tvb:len() then{_bump(cut)} break end"]
	if traverse.may_be_empty(resolved.structs, element.name):
		none = f" {spent}" if spent else ""
	else:
		none = _bump(cut)
	return [f"\t\tif size == 0 then{none} break end",
	        f"\t\tif at + size > tvb:len() then{_bump(cut)} break end"]


def _after(struct: ResolvedStruct, one: str, other: str) -> bool:
	"""Whether member `one` comes after member `other` in the struct."""
	order = [held.path for held in own_members(struct)]
	return order.index(one) > order.index(other)


def _check_helpers() -> list[str]:
	"""The kernels the checked tags name, once each, in one table.

	One local for all of them: the main chunk allows two hundred, and
	`edges` has reached that before (26.518). Bitwise operators are chosen
	at load time, because decision 0021 keeps Lua 5.2 working, where they
	are `bit32`, and Wireshark's own Lua is 5.4, where `bit32` is gone and
	the operators are syntax 5.2 cannot parse -- so they are loaded from a
	string rather than written.
	"""
	from situc.codegen.kernel_math import (crc_init, crc_register,
	                                       crc_shift, crc_start, crc_table,
	                                       crc_width, number)

	codecs = {one.codec.name: one.codec
	          for held in _CHECKED.values() for one in held}
	if not codecs:
		return []
	lines = ["",
	         "-- Checksums recomputed as the readers compute them (26.1031).",
	         "local situ_check = {}",
	         "-- Runs cut short by the frame, counted; a span that saw one is"
	         " not checked.",
	         "situ_check.short = 0",
	         "if bit32 then",
	         "\tsitu_check.xor, situ_check.band = bit32.bxor, bit32.band",
	         "\tsitu_check.shl, situ_check.shr = bit32.lshift, bit32.rshift",
	         "else",
	         "\tsitu_check.xor, situ_check.band, situ_check.shl,"
	         " situ_check.shr = load(",
	         '\t\t"return function(a, b) return a ~ b end, "',
	         '\t\t.. "function(a, b) return a & b end, "',
	         '\t\t.. "function(a, n) return a << n end, "',
	         '\t\t.. "function(a, n) return a >> n end")()',
	         "end",
	         "local function situ_check_byte(tvb, i, hole_at, hole_n, fill)",
	         "\tif i >= hole_at and i < hole_at + hole_n then",
	         "\t\treturn fill",
	         "\tend",
	         "\treturn tvb(i, 1):uint()",
	         "end"]
	for name, codec in sorted(codecs.items()):
		kernel = codec.kernel
		assert kernel is not None
		fn = f"situ_check.{_lua(name)}"
		if kernel.family is ast.KernelFamily.BYTE_SUM:
			modulus = 1 << number(codec, "width")
			negate  = kernel.flag("negate")
			lines += [
				f"-- {name}: the bytes added, modulo {modulus}"
				+ (", negated." if negate else "."),
				f"{fn} = function(tvb, from, to, hole_at, hole_n, fill)",
				"\tlocal total = 0",
				"\tfor i = from, to - 1 do",
				"\t\ttotal = (total + situ_check_byte(tvb, i, hole_at,"
				f" hole_n, fill)) % {modulus}",
				"\tend",
				*([f"\ttotal = ({modulus} - total) % {modulus}"]
				  if negate else []),
				"\treturn total",
				"end",
			]
			continue
		if kernel.family is ast.KernelFamily.FLETCHER:
			modulus = number(codec, "modulus")
			lines += [
				f"-- {name}: two sums modulo {modulus}, the second of the"
				" first.",
				f"{fn} = function(tvb, from, to, hole_at, hole_n, fill)",
				f"\tlocal one, two = {number(codec, 'init')}, 0",
				"\tfor i = from, to - 1 do",
				"\t\tone = (one + situ_check_byte(tvb, i, hole_at,"
				f" hole_n, fill)) % {modulus}",
				f"\t\ttwo = (two + one) % {modulus}",
				"\tend",
				f"\treturn two * {1 << number(codec, 'width') // 2} + one",
				"end",
			]
			continue
		if kernel.family is ast.KernelFamily.ONES_COMPLEMENT:
			complement = kernel.flag("complement")
			lines += [
				f"-- {name}: RFC 1071's sum, end-around carry"
				+ (", complemented" if complement else "") + ".",
				f"{fn} = function(tvb, from, to, hole_at, hole_n, fill)",
				"\tlocal total, i = 0, from",
				"\twhile i + 1 < to do",
				"\t\ttotal = total"
				" + situ_check_byte(tvb, i, hole_at, hole_n, fill) * 256",
				"\t\t\t+ situ_check_byte(tvb, i + 1, hole_at, hole_n, fill)",
				"\t\ti = i + 2",
				"\tend",
				"\tif i < to then",
				"\t\ttotal = total"
				" + situ_check_byte(tvb, i, hole_at, hole_n, fill) * 256",
				"\tend",
				"\twhile total > 0xFFFF do",
				"\t\ttotal = total % 65536 + math.floor(total / 65536)",
				"\tend",
				*(["\ttotal = 0xFFFF - total"] if complement else []),
				*(["\tif total == 0 then", "\t\ttotal = 0xFFFF", "\tend"]
				  if kernel.flag("zero_means_none") else []),
				"\treturn total",
				"end",
			]
			continue
		width   = crc_width(codec)
		assert width is not None
		poly    = number(codec, "poly")
		reflect = kernel.flag("reflect")
		table   = crc_table(width, poly, reflect)
		shift   = crc_shift(width, reflect)
		mask    = (1 << width) - 1
		holds   = crc_register(width, reflect) // 4
		started = crc_start(crc_init(codec), width, reflect)
		xorout  = number(codec, "xorout")
		# Lua arrays count from one, so every index below is `+ 1`.
		lines += [f"-- {name}: the backends' table, computed from the"
		          " polynomial.",
		          f"local situ_{_lua(name)}_table = {{"]
		lines += ["\t" + ", ".join(f"0x{table[row + column]:0{holds}X}"
		                           for column in range(8)) + ","
		          for row in range(0, 256, 8)]
		lines += ["}",
		          f"{fn} = function(tvb, from, to, hole_at, hole_n, fill)",
		          "\tlocal x, band = situ_check.xor, situ_check.band",
		          "\tlocal shl, shr = situ_check.shl, situ_check.shr",
		          f"\tlocal t, crc = situ_{_lua(name)}_table, 0x{started:X}",
		          "\tfor i = from, to - 1 do",
		          "\t\tlocal byte = situ_check_byte(tvb, i, hole_at, hole_n,"
		          " fill)"]
		if reflect:
			lines.append(f"\t\tcrc = band(x(t[band(x(crc, byte), 0xFF) + 1],"
			             f" shr(crc, 8)), 0x{mask:X})")
		elif width == 8 or shift:
			lines.append("\t\tcrc = t[x(crc, byte) + 1]")
		else:
			lines.append(f"\t\tcrc = band(x(t[band(x(shr(crc, {width - 8}),"
			             f" byte), 0xFF) + 1], shl(crc, 8)), 0x{mask:X})")
		held = f"shr(crc, {shift})" if shift else "crc"
		lines += ["\tend",
		          f"\treturn band(x({held}, 0x{xorout:X}), 0x{mask:X})",
		          "end"]
	return lines


def _below_the_least(struct: ResolvedStruct) -> list[str]:
	"""A frame shorter than the struct's least size, which every reader
	refuses before it places a member (section 20.2) and which returned 0
	here: `not mine` to Wireshark, so it showed `Data` where the readers
	say BOUNDS, and nothing at all for a nested struct (26.1760).

	Claimed, since whoever bound this dissector said the frame is one of
	these; a 0 would hand it on to whatever is asked next."""
	least = struct.layout.size_bytes
	if not least:
		return []
	proto = _lua(struct.name)
	said  = _raise(struct, re.sub(r"\W", "_", struct.name), "size_min",
	               f"`{struct.name}` is at least {least} bytes, and the"
	               " frame holds fewer")
	return [
		f"\tif tvb:len() < {least} then",
		f"\t\tpinfo.cols.protocol = \"{struct.name}\"",
		f"\t\tlocal subtree = tree:add({proto}, tvb())",
		f"\t\t{said}",
		"\t\treturn tvb:len()",
		"\tend",
		"",
	]


def _dissector(resolved: ResolvedSchema, struct: ResolvedStruct,
		members: list[Placement]) -> list[str]:
	proto  = _lua(struct.name)
	layout = struct.layout

	lines = [
		f"function {proto}.dissector(tvb, pinfo, tree)",
		*(["\tif not situ_root.nested then",
		   "\t\tsitu_root.message, situ_root.base = tvb, tvb:offset()",
		   "\t\tsitu_root.deep = {}",
		   "\tend"] if _ROOTED else []),
		*_below_the_least(struct),
		f"\tpinfo.cols.protocol = \"{struct.name}\"",
		f"\tlocal subtree = tree:add({proto}, tvb())",
		"\tlocal at = 0",
		"",
	]

	# Once a member's extent cannot be computed, the cursor is wrong and
	# every member declared after it is declined by name.
	#
	# Two shapes could in principle survive that -- a member with a static
	# offset, which assigns `at` outright, and a located one, which reads at
	# its driver's offset without consulting the cursor at all (9.8). Neither
	# is special-cased. A static offset cannot follow a member of unknown
	# extent in the first place, and no schema in this repository puts a
	# located member after one, so the exemption would be a branch of a code
	# generator that nothing in the tree exercises -- which is the thing this
	# file has been wrong about twice already.
	lost = False
	guessed = False
	capturable = {held.path for held in _capturable(struct, members)}
	wide = {held.path for held in _wide_capturable(struct, members)}
	sized = _sized_by_rule(struct, members)
	_captured.clear()
	_captured_wide.clear()
	_measured.clear()
	_starts.clear()
	checked = _CHECKED.get(struct.name, [])
	for placement in members:
		if not lost:
			lines.extend(_check_marks(struct, checked, placement, "before"))
		if placement.path in capturable and not lost:
			lines.append("\t" + _capture_line(
				placement, "at", _version_test(struct, placement)))
		if placement.path in wide and not lost:
			read = _u64_at(placement, "at", 0)
			if read is not None:
				name = f"{_lua(placement.name)}_wide"
				lines.append(f"\tlocal {name} = {read}")
				_captured_wide[placement.path] = name
		if lost:
			lines.append(f"\t-- {placement.path}: not shown, because the"
			             " member above it has no extent this")
			lines.append("\t-- dissector can compute, so this one's"
			             " offset is unknown")
			continue

		_CUT[:] = [] if guessed else [_raise(
			struct, _local(struct, placement), "fits_frame",
			f"`{_local(struct, placement)}` is cut short by the frame")]
		body = _member(resolved, struct, placement)
		_CUT.clear()
		guessed = guessed or _RAW in body
		if placement.path in sized and _LOST not in body:
			measure = f"{_lua(_local(struct, placement))}_size"
			body = [f"\tlocal {measure}_from = at", *body,
			        f"\tlocal {measure} = at - {measure}_from"]
			_measured[placement.name] = measure
		order = _ORDERED.get(struct.name, {}).get(placement.path)
		rules = _run_rules(struct).get(placement.path, [])
		# One placed by `at` is checked where it is read, and a run whose
		# footprint is stated over its content and not its padding (26.1839).
		local   = _lua(_local(struct, placement))
		spelled = ([] if placement.located is not None else
		           _byte_checks(resolved, struct, placement)
		           if pinned_bytes(placement) is None else
		           _byte_checks(resolved, struct, placement,
		                        (f"{local}_first",
		                         f"{local}_first + {local}_len")))
		asked = _asked_grammars(resolved, struct, placement)
		joined = _JOINS.get(struct.name, {}).get(placement.path)
		if (order is not None or rules or spelled or asked
		    or joined is not None) and _LOST not in body:
			lines.append(f"\tlocal {_lua(_local(struct, placement))}_first = at")
		lines.extend(line for line in body if line != _LOST)
		lost = _LOST in body
		if joined is not None and not lost:
			lines.extend(_join_lines(resolved, struct, joined))
		if order is not None and placement.located is None and not lost:
			lines.extend(_order_check(struct, placement, order))
		if spelled and not lost:
			lines.extend(spelled)
		if asked and not lost:
			lines.extend(_grammar_answers(resolved, struct, placement, asked))
		if rules and not lost:
			lines.extend(_rule_tallies(resolved, struct, placement, rules))
		if not lost:
			lines.extend(_check_marks(struct, checked, placement, "after"))

	lines.extend(_let_rows(struct))
	lines.extend(_conversation_calls(resolved, struct))
	lines.extend(_message_calls(struct, lost))
	lines.extend(["", "\treturn at", "end"])
	_captured.clear()
	_captured_wide.clear()
	_measured.clear()
	_starts.clear()
	return lines


#: 0051's three severities as Wireshark's. Wireshark has four and situ has
#: three, and the record refuses a fourth: adding one to match a consumer
#: would put situ in the business of somebody else's presentation model. So
#: `chat` is the level nothing maps onto, which is the right way round --
#: a schema saying less than a display can show costs nothing.
#:
#: `refuse` is MALFORMED rather than PROTOCOL, because that is what it means:
#: the message does not conform. The other two are remarks about one that
#: does.
_EXPERT = {
	ast.Severity.REFUSE: ("expert.group.MALFORMED", "expert.severity.ERROR"),
	ast.Severity.WARN:   ("expert.group.PROTOCOL", "expert.severity.WARN"),
	ast.Severity.NOTE:   ("expert.group.PROTOCOL", "expert.severity.NOTE"),
}


def _lua_string(text: str) -> str:
	"""A schema's sentence inside a Lua double-quoted string.

	A message may say anything -- it is prose a person wrote -- so the two
	characters that would end the string or start an escape are spelled out.
	Without this a text carrying a quote produces Lua that does not parse,
	and a dissector that fails to load is worse than one that divides.
	"""
	return text.replace("\\", "\\\\").replace('"', '\\"')


def _preferences(struct: ResolvedStruct) -> list[str]:
	"""One preference per `[stream]` parameter this struct takes (0050).

	The first preference this generator has ever emitted, and the case
	0050 says would justify one: a preference is per-dissector rather than
	per-packet, which is exactly the shape of a fact negotiated once and
	then fixed -- a cipher suite, a card class, a block size.

	The default is zero, and that is a deliberate refusal to guess. A
	dissector cannot know the argument; a person opening a capture sets it,
	and until they do the layout is described under whatever the schema's
	own expressions make of a zero. A guessed default would describe some
	other capture confidently.
	"""
	held = [placement for placement in own_members(struct)
	        if placement.parameter]
	if not held:
		return []

	proto = _lua(struct.name)
	lines = ["",
	         "-- Arguments this format's shape follows, which the message",
	         "-- does not carry (0050). A preference rather than a field:",
	         "-- the fact is negotiated once and fixed for a stream, and",
	         "-- nothing in a capture says what it was."]
	for placement in held:
		# A per-message argument is HANDED by the parent that reads it out
		# of the capture (0068), and `handing` sets it for the length of the
		# child's call; the preference is only what a struct dissected on
		# its own -- by Decode As -- reads in its place, zero by default
		# for the reason above. It was refused outright before 26.994, as
		# though no capture could carry one: a parent's always can.
		stream = any(one.name == "stream" for one in placement.attrs)
		lines.append(
			f"{proto}.prefs.{_lua(placement.name)} = Pref.uint("
			f'"{placement.name}", 0, '
			f'"{struct.name}.{placement.name}: '
			+ ("an argument the layout follows" if stream else
			   "handed by the message around it; this value only where "
			   "it is dissected alone")
			+ '")')
	return lines


def _experts(struct: ResolvedStruct) -> list[str]:
	"""One `ProtoExpert` per message this struct carries (0051).

	Declared whether or not the body can evaluate the predicate. The
	abbreviation is what a person filters a capture on, so it is derived from
	the NAME the schema gave -- which is the identity 0051 makes the contract
	-- and the text is the default rendering registered beside it.
	"""
	held    = _MESSAGES.get(struct.name, [])
	ordered = _ORDERED.get(struct.name, {})
	checked = _CHECKED.get(struct.name, [])
	spelled = [(entry.placement, kind) for entry in struct.entries
	           for kind in _byte_checked(_RESOLVED[0], struct, entry.placement)] \
		if _RESOLVED else []
	minimal = _spelled_varints(struct)
	raised  = _RAISED.get(struct.name, {})
	if not held and not ordered and not checked and not spelled \
			and not minimal and not raised:
		return []

	proto = _lua(struct.name)
	# A namespaced struct's `::` is no part of a filter's name to Wireshark,
	# which then loads nothing of the file: as `_field` spells it (26.1760).
	owner = re.sub(r"\W", "_", struct.name)
	# Each abbreviation under `situ.`, as every field's is: ICMPv6's rule
	# `code` was `icmpv6.code`, Wireshark's own ICMPv6 field, and no
	# dissector of the file loaded (26.1583).
	lines = [f"{proto}.experts = {{}}",
	         f"local {proto}_e = {proto}.experts"]
	# A checksum that disagrees with the bytes it covers, in Wireshark's own
	# group for it (26.1031).
	for one in checked:
		tag = _lua(_local(struct, one.tag))
		lines.append(
			f"{proto}_e.{tag}_bad = ProtoExpert.new("
			f'"situ.{owner}.{tag}.bad", "Bad {one.codec.name}", '
			"expert.group.CHECKSUM, expert.severity.ERROR)")
	# A run held in order and out of it is malformed, as a `refuse` is: the
	# six other readers refuse it (26.985, 26.988).
	for path in ordered:
		run = _local(struct, _placement_at(struct, path))
		lines.append(
			f"{proto}_e.{_lua(run)}_out_of_order = ProtoExpert.new("
			# A run inside each of a run is `some[].d`, and a bracket is no
			# part of a filter: nothing of the file loaded (26.1790).
			f'"situ.{owner}.{re.sub(r"[^A-Za-z0-9_.]", "_", run)}'
			'_out_of_order", '
			f'"`{run}` is not in ascending order", '
			"expert.group.MALFORMED, expert.severity.ERROR)")
	# A run's bytes outside its class or its grammar (26.1485).
	for placement, kind in spelled:
		run = _lua(_local(struct, placement))
		said = ("holds a byte outside its class" if kind == "chars"
		        else "is not a word of its grammar")
		lines.append(
			f"{proto}_e.{run}_{kind} = ProtoExpert.new("
			f'"situ.{owner}.{run}_{kind}", "`{_local(struct, placement)}` '
			f'{said}", expert.group.MALFORMED, expert.severity.ERROR)')
	# A `minimal` number in a longer spelling than its one (26.1700).
	for placement, _ in minimal:
		run = _local(struct, placement)
		lines.append(
			f"{proto}_e.{_lua(run)}_spelling = ProtoExpert.new("
			f'"situ.{owner}.{run}_spelling", "`{run}` is not in its'
			' one spelling", expert.group.MALFORMED, expert.severity.ERROR)')
	# A value `validate` refuses, and a member the frame cuts short
	# (26.1701, 26.1702), as the body raised them.
	# A discriminant no arm takes, UNDECODED (26.1735).
	for tag, (named, said, group) in raised.items():
		lines.append(
			f"{proto}_e.{tag} = ProtoExpert.new("
			f'"situ.{owner}.{named}", "{_lua_string(said)}", '
			f"{group})")
	for when in held:
		group, severity = _EXPERT[when.severity]
		lines.append(
			f"{proto}_e.{_lua(when.name)} = ProtoExpert.new("
			f'"situ.{owner}.{when.name}", "{_lua_string(when.text)}", '
			f"{group}, {severity})")
	return lines


#: The rule tallies a struct's body declared, by helper name: what
#: `_message_calls` may read (26.1170).
_TALLIED: set[str] = set()


#: `_wide_wanted`'s answers for the schema being generated.
_WIDE_WANTED: dict[str, set[str]] = {}


def _wide_wanted(name: str, seen: frozenset[str] = frozenset()) -> set[str]:
	"""The `u64` parameters of struct `name` a rule over one of its runs
	reads, or which it hands on to a struct whose rule does: what its
	holder hands whole beside the number (26.1644)."""
	if name in _WIDE_WANTED:
		return _WIDE_WANTED[name]
	struct = _STRUCTS.get(name)
	if struct is None or name in seen:
		return set()
	params = {held.name for held in traverse.arguments(struct)
	          if held.scalar is not None and not held.scalar.signed
	          and held.size_bits == 64}
	wanted: set[str] = set()
	if params:
		for rules in _run_rules(struct).values():
			for rule in rules:
				wanted.update(path for path in
				              (traverse.outer_path(read)
				               for read in rule.outer
				               if isinstance(read, ast.Access))
				              if path in params)
		for held in own_members(struct):
			if not held.arguments or held.type_name is None:
				continue
			on = _wide_wanted(held.type_name, seen | {name})
			wanted.update(source.strip() for taken, source in held.arguments
			              if taken in on and source.strip() in params)
	_WIDE_WANTED[name] = wanted
	return wanted


def _run_rules(struct: ResolvedStruct) -> "dict[str, list[traverse.RunRule]]":
	"""The rules over a run's elements this struct's `when`s ask, by run."""
	found: dict[str, list[traverse.RunRule]] = {}
	for when in _MESSAGES.get(struct.name, []):
		_, same = traverse.run_equalities(when.expr, struct, _STRUCTS,
		                                  when.name)
		for held in same.values():
			if isinstance(held, traverse.RunRule):
				found.setdefault(held.run.path, []).append(held)
	return found


def _rule_tallies(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, rules: "list[traverse.RunRule]") -> list[str]:
	"""The run just dissected walked again, each element asked each rule's
	body, as the other six readers ask it (26.1170).

	From the run's first byte to where its dissection stopped, each element
	measured by the stride the run's own loop measures it by, its body read
	at the element's offset. A rule whose body this cannot read is left
	untallied, and `_message_calls` declines it. `unique` keeps each key
	in a table, by its bytes or, for a bit field, its value.
	"""
	element = _STRUCTS.get(placement.type_name or "")
	stride  = (_element_stride(resolved, element)
	           if element is not None else None)
	if element is None or stride is None:
		return []
	bodies: list[tuple[str, str, list[str], list[str],
	                   list[tuple[str, str | None]], str]] = []
	keys = []
	outers: list[str] = []
	for rule in rules:
		if rule.kind == "unique":
			key = None if rule.key is None else _unique_key(element, rule.key)
			if key is not None:
				keys.append((_lua(rule.helper), key))
			continue
		# What the body reads of this struct (26.1487), read once before
		# the walk, where the dissection has passed it: a member after
		# the run has no value yet, and the rule is left untallied.
		before = [one.path for one in own_members(struct)]
		tally = _lua(rule.helper)
		outer: list[str] = []
		found_flags: list[str] = []
		for k, read in enumerate(rule.outer):
			if not isinstance(read, ast.Access):
				break
			# One element's member by position (26.1488), walked to over
			# the run just dissected.
			positioned = traverse.positional(read, struct, resolved.structs)
			if positioned is not None:
				walked = _positional_read(resolved, struct, placement,
				                          positioned, f"{tally}_outer{k}")
				if walked is None:
					break
				outer.extend(walked)
				found_flags.append(f"{tally}_outer{k}_found")
				continue
			path = traverse.outer_path(read)
			held = next((one for one in struct.layout.placements
			             if one.path == f"{struct.name}.{path}"), None)
			# Ordered by the member it is in, `screen` of `screen.width`
			# (26.1577).
			top = f"{struct.name}.{path.split('.')[0]}"
			value = (_over_fields(struct, path, "0")
			         if held is not None and top in before
			         and before.index(top)
			         < before.index(placement.path) else
			         # What a `let` names, whose fields stand ahead of it.
			         _let_ahead(struct, path, placement, before)
			         if held is None else None)
			if value is None:
				break
			outer.append(f"\tlocal {tally}_outer{k} = {value}")
		else:
			outer.append("")
		if not outer or outer[-1] != "":
			continue
		outer.pop()
		# What it reads through the element's own arm (26.1548), taken as
		# the walk reaches each.
		through: list[str] = []
		named = {f"{traverse.OUTER}{k}": f"{tally}_outer{k}"
		         for k in range(len(rule.outer))}
		for k, arm in enumerate(rule.inner):
			held_as = f"{tally}_inner{k}"
			read_by = _through_arm(arm, held_as)
			if read_by is None:
				break
			named[f"{traverse.INNER}{k}"] = held_as
			named[f"{traverse.THERE}{k}"] = f"({held_as}_found and 1 or 0)"
			through += [f"local {held_as}, {held_as}_found = 0, false", *read_by]
		if len(named) != len(rule.outer) + 2 * len(rule.inner):
			continue
		# What it keeps of the element before (26.1571).
		kept = [(f"{tally}_prior{k}", _over_fields(element, one.name, "at"))
		        for k, one in enumerate(rule.prior)]
		if any(read is None for _, read in kept):
			continue
		named.update({f"{traverse.PRIOR}{k}": name
		              for k, (name, _) in enumerate(kept)})
		read_as = [_over_fields(element, expr_to_source(compared(stage),
		                                                explicit=True),
		                        "at", extra = named,
		                        # `1 + (s.tag == 5)`: Lua adds no truth.
		                        tree = compared(stage)
		                        if counts_a_truth(stage) else None)
		           for stage in rule.stages()]
		if None in read_as or not _plain(element, rule.body, None, rule,
		                                 struct):
			# Past what a Lua number holds exactly -- GPT's `u64` sectors
			# against the usable range it is handed -- the body is
			# spelled whole in `UInt64` (26.1644), or the rule declines.
			wide = (None if found_flags else
			        _tally_wide(struct, rule, tally))
			if wide is None:
				continue
			wide_outer, shown = wide
			outers.extend(outer + wide_outer)
			bodies.append((tally, shown, through, [], kept, rule.kind))
			continue
		outers.extend(outer)
		*early, shown = [translate_operators(one or "", conj=" and ",
		                                     disj=" or ", ne=" ~= ",
		                                     neg="not ") for one in read_as]
		# A read by position that is not there makes the body false for
		# every element (26.1488).
		if found_flags:
			shown = f"{' and '.join(found_flags)} and ({shown})"
			early = [f"{' and '.join(found_flags)} and ({one})"
			         for one in early]
		# `at` asks the element at its position alone (26.1484): `_n` is
		# counted before the body is asked.
		if rule.kind == "at":
			shown = f"{_lua(rule.helper)}_n == {(rule.index or 0) + 1} and ({shown})"
		if rule.prior:
			shown = f"{tally}_n > 1 and ({shown})"
		bodies.append((tally, shown, through, early, kept, rule.kind))
	if not bodies and not keys:
		return []
	run = _lua(_local(struct, placement))
	lines = [f"\t-- {placement.path}: each element asked its rules (26.1170)",
	         *outers]
	for tally, _, _, early, kept, _ in bodies:
		lines.append(f"\tlocal {tally}_hits, {tally}_n = 0, 0")
		lines.extend(f"\tlocal {name} = 0" for name, _ in kept)
		if early:
			lines.append(f"\tlocal {tally}_stage = 0")
	for tally, _ in keys:
		lines.append(f"\tlocal {tally}_seen, {tally}_twice = {{}}, false")
	lines.append(f"\tlocal {run}_p, {run}_end = {run}_first, at")
	walk = [
		f"\twhile {run}_p < {run}_end do",
		f"\t\tlocal at = {run}_p",
		f"\t\tlocal size = {stride}",
		f"\t\tif size == nil or size <= 0 or at + size > {run}_end then"
		" break end",
	]
	for tally, shown, through, early, kept, kind in bodies:
		walk.extend([
			*(f"\t\t{line}" for line in through),
			f"\t\t{tally}_n = {tally}_n + 1",
			# `after` (26.1569): each stage of the elements behind the one
			# that met the stage before it.
			*(line for k, one in enumerate(early) for line in (
				f"\t\t{'elseif' if k else 'if'} {tally}_stage == {k} then",
				f"\t\t\tif ({one}) and ({one}) ~= 0 then"
				f" {tally}_stage = {k + 1} end")),
			f"\t\t{tally}_hits = {tally}_hits +"
			f" (({shown}) == true and 1 or ({shown}) or 0)"
			if kind == "sum" else
			f"\t\t{'elseif' if early else 'if'} ({shown}) and ({shown}) ~= 0"
			f" then {tally}_hits = {tally}_hits + 1 end",
			*(f"\t\t{name} = {read}" for name, read in kept),
		])
		_TALLIED.add(tally)
	for tally, key in keys:
		walk.extend([
			f"\t\tlocal {tally}_key = {key}",
			f"\t\tif {tally}_seen[{tally}_key] then {tally}_twice = true end",
			f"\t\t{tally}_seen[{tally}_key] = true",
		])
		_TALLIED.add(tally)
	walk.extend([f"\t\t{run}_p = at + size", "\tend"])
	handed = _handing_walk(struct, placement, walk)
	if handed is None:
		_TALLIED.difference_update(tally for tally, *_ in [*bodies, *keys])
		return []
	return [*lines, *handed]


def _let_ahead(struct: ResolvedStruct, name: str, run: Placement,
		before: list[str]) -> str | None:
	"""A value `struct` names, for a rule over `run`, where the dissection
	has passed all it is made of when it gets there (26.2027)."""
	for let in _LETS.get(struct.name, []):
		if let.name != name:
			continue
		made = [f"{struct.name}."
		        + re.split(r"[.\[]", traverse.local_name(struct, one))[0]
		        for one in traverse.fields_named(
			        struct, expr_to_source(let.expr))]
		if all(one in before and before.index(one) < before.index(run.path)
		       for one in made):
			return _let_reads(struct).get(name)
	return None


def _tally_wide(struct: ResolvedStruct, rule: "traverse.RunRule",
		tally: str) -> tuple[list[str], str] | None:
	"""A run rule's body over one element, spelled in `UInt64` by
	`_wide_value`, with what it reads of the struct the run is in: the
	lines reading those before the walk, and the truth each element is
	asked. None where any of it is not one of the comparisons spelled
	there (26.1644).

	Only a body asked once of each element, true or false: an `after`'s
	stages, a `sum`'s number, a read through an arm or of the element
	before are each declined as before. A 64-bit `[stream]` parameter is
	read as the holder handed it in `UInt64`, `<name>:w64` beside the Lua
	number in `<type>_arg` (`_handed`), or, as a preference, which is 32
	bits, from the number.
	"""
	if rule.kind not in ("all", "any", "count", "at") or rule.parts != 1 \
			or rule.inner or rule.prior:
		return None
	lines: list[str] = []
	named: dict[str, tuple[str, str]] = {}
	for k, read in enumerate(rule.outer):
		path = traverse.outer_path(read)
		held = next((one for one in struct.layout.placements
		             if one.path == f"{struct.name}.{path}"), None)
		if held is None or held.scalar is None:
			return None
		signed = held.scalar.signed
		if held.parameter and held.size_bits > 32:
			wide = (None if "." in path else
			        _wide_parameter(struct, held, f"{tally}_outer{k}"))
			if wide is None:
				return None
			value, kind = wide, "u"
		elif held.parameter:
			value, kind = f"situ_w64({tally}_outer{k})", "s" if signed else "n"
		else:
			spelled = _wide_value(struct, read)
			if spelled is None:
				return None
			value, kind = spelled
		lines.append(f"\tlocal {tally}_outer{k}_w64 = {value}")
		named[f"{traverse.OUTER}{k}"] = (f"{tally}_outer{k}_w64", kind)
	body = _wide_value(rule.element, rule.body, "at", named)
	if body is None:
		return None
	shown = f"{body[0]} ~= situ_zero64"
	if rule.kind == "at":
		shown = f"{tally}_n == {(rule.index or 0) + 1} and ({shown})"
	return lines, shown


def _wide_parameter(struct: ResolvedStruct, held: Placement,
		number: str) -> str | None:
	"""A `u64` `[stream]` parameter of `struct` as a `UInt64`, or None: as
	the holder handed it whole (`_handed`), or else from `number`, its Lua
	number, which is exact as a preference holds one, in 32 bits."""
	if held.scalar is None or held.scalar.signed or held.size_bits != 64:
		return None
	return (f"(rawget({_lua(struct.name)}_arg, \"{_lua(held.name)}:w64\")"
	        f" or situ_w64({number}))")


def _unique_key(element: ResolvedStruct, key: Placement) -> str | None:
	"""One element's `unique` key as a Lua value over `at`, or None.

	Its bytes where it is a byte run -- a fixed one, or a delimited one
	without its terminator, as every reader compares it -- or a whole-byte
	scalar; a bit field's value. Only at a constant offset in the element.
	"""
	if key.offset_bits is None or key.sized_by is not None \
			or key.size_expr is not None:
		return None
	if key.offset_bits % 8 or key.size_bits % 8:
		if key.delimiters or key.array_count is not None:
			return None
		return _over_fields(element, _local(element, key), "at")
	at = f"at + {key.offset_bits // 8}"
	if key.delimiters:
		# `situ_scan`'s first value is the content length; an empty key
		# is the empty string, which `tvb(x, 0)` need not be asked for.
		return (f"(function() local n = {_scan_call(key, f'({at})')}"
		        f" if n > 0 then return tvb({at}, n):raw() end"
		        " return \"\" end)()")
	return f"tvb({at}, {key.size_bits // 8}):raw()"


def _placement_at(struct: ResolvedStruct, path: str) -> Placement:
	return next(entry.placement for entry in struct.entries
	            if entry.placement.path == path)


def _byte_checked(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> tuple[str, ...]:
	"""Which of `[chars]` and `[matches]` this member carries and this
	dissector checks (26.1485): a run of the struct's own, counted, sized
	or to the end -- its bytes are from where it starts to `at` -- or a
	delimited one, its content from where it starts to its delimiter
	(26.1733)."""
	from situc import chars, grammar
	if "." in _local(struct, placement) \
			or placement.scalar is None or placement.scalar.bits != 8:
		return ()
	found = []
	if chars.of(placement.attrs) is not None:
		found.append("chars")
	if grammar.of(placement.attrs, resolved.layout.env.grammars) is not None:
		found.append("matches")
	return tuple(found)


def _through_arm(found: "traverse.Positional", name: str) -> list[str] | None:
	"""One element's member, read at `at` through its arm into `name`, with
	`name_found`, where the discriminant chooses that arm, the variant's
	stated size holds the arm's struct and the element holds the arm. None
	for an arm at no static offset or of no fixed size."""
	element = found.element
	assert found.arm is not None
	if found.framed:
		return _through_held(found, name)
	variant = next((one for one in element.layout.placements
	                if one.path == found.arm.path.rsplit(".", 1)[0]), None)
	arms = arm_members(element, variant) if variant is not None else []
	mine = next((arm for arm, member in arms
	             if member is not None and member.path == found.arm.path),
	            None)
	# The `default` arm is the one no case names: DHCP's options read
	# `o.body.data.length` through it, and `short_identifier` was a
	# comment (26.1628).
	others = [arm.value for arm, _ in arms
	          if arm is not mine and arm.value is not None]
	holder = found.holder.layout
	if variant is None or mine is None or found.arm.offset_bits is None \
			or found.arm.offset_bits % 8 \
			or mine.value is None and any(arm.value is None and arm is not mine
			                              for arm, _ in arms):
		return None
	# What the read needs of the arm: all of a fixed one; of one that
	# varies, its bytes as far as the member, which stands at a fixed
	# place in it -- GIF's `image.left`, ahead of its colour table, and
	# `outside` was a comment (26.1625). The element was measured whole,
	# so a message the readers accept holds the arm.
	member = next((one for one in found.holder.layout.placements
	               if one.path == f"{found.holder.name}.{found.member.name}"),
	              None)
	if holder.is_fixed_size:
		need = holder.size_bytes
	elif member is not None and member.offset_bits is not None \
			and variant.size_expr is None:
		need = -(-(member.offset_bits + member.size_bits) // 8)
	else:
		return None
	start = found.arm.offset_bits // 8
	chosen = _switched(element, variant, "at", RUN_EXTRA)
	stated = (_number_over(element, variant.size_expr, "at")
	          if variant.size_expr is not None else str(need))
	value = _over_fields(found.holder, found.member.name, f"(at + {start})")
	if chosen is None or stated is None or value is None:
		return None
	picked = (f"({chosen}) == {mine.value}" if mine.value is not None else
	          " and ".join(f"({chosen}) ~= {one}" for one in others) or "true")
	return [
		f"if {picked} and ({stated}) >= "
		f"{need} and size >= {start + need} then",
		f"\t{name} = {value}",
		f"\t{name}_found = true",
		"end",
	]


def _through_held(found: "traverse.Positional", name: str) -> list[str] | None:
	"""The same of what a run of bytes holds (26.2009): there where the run is
	inside `size` and enough for one of its struct. None where the run or the
	member is at no place an expression can say, or the member is a varint,
	which the run's end may cut."""
	held = found.arm
	assert held is not None
	if held.offset_bits is None or held.offset_bits % BITS_PER_BYTE \
			or found.member.varint is not None:
		return None
	start  = held.offset_bits // BITS_PER_BYTE
	length = (str(held.array_count) if held.array_count is not None else
	          _number_over(found.element, held.size_expr or held.sized_by or "",
	                       "at", extra={"remaining": f"(size - {start})"}))
	value  = _over_fields(found.holder, found.member.name, f"(at + {start})")
	if length is None or value is None:
		return None
	return [
		f"if ({length}) >= {found.holder.layout.size_bytes}"
		f" and size >= {start} + ({length}) then",
		f"\t{name} = {value}",
		f"\t{name}_found = true",
		"end",
	]


def _positional_read(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, found: "traverse.Positional",
		name: str) -> list[str] | None:
	"""Element N's member, read before a rule's tally walks the run just
	dissected (26.1488), into `name` and `name_found`: the run walked to
	the element by the stride the tally walks it by, and the member read
	through the arm only where the discriminant chooses it, the variant's
	stated size holds the arm's struct and the element holds the arm --
	what each backend's arm accessor asks. None for a shape this cannot
	read: another run, an arm at no static offset or of no fixed size."""
	element = found.element
	stride = _element_stride(resolved, element)
	if found.run.path != placement.path or stride is None:
		return None
	run = _lua(_local(struct, placement))
	walk = f"{name}_q"
	if found.arm is None:
		value = _over_fields(element, found.member.name, "at")
		if value is None:
			return None
		taken = [f"\t\t\t{name} = {value}", f"\t\t\t{name}_found = true"]
	else:
		through = _through_arm(found, name)
		if through is None:
			return None
		taken = [f"\t\t\t{line}" for line in through]
	loop = _handing_walk(struct, placement, [
		f"\twhile {walk} < {walk}_end do",
		f"\t\tlocal at = {walk}",
		f"\t\tlocal size = {stride}",
		f"\t\tif size == nil or size <= 0 or at + size > {walk}_end then",
		"\t\t\tbreak",
		"\t\tend",
		f"\t\tif {walk}_n == {found.index} then",
		*taken,
		"\t\t\tbreak",
		"\t\tend",
		f"\t\t{walk} = at + size",
		f"\t\t{walk}_n = {walk}_n + 1",
		"\tend",
	])
	return None if loop is None else [
		f"\t-- {found.run.path}[{found.index}].{found.member.name}, before"
		" the walk (26.1488)",
		f"\tlocal {name}, {name}_found = 0, false",
		f"\tlocal {walk}, {walk}_n, {walk}_end = {run}_first, 0, at",
		*loop,
	]


def _asked_grammars(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""The grammars this struct's `when`s ask of this run, `matches(s.f,
	g)` (26.1493) -- where its bytes are from where it starts to `at`, as
	`_byte_checked` holds a run to its own: not a delimited one."""
	if "." in _local(struct, placement) or placement.delimiters \
			or placement.scalar is None or placement.scalar.bits != 8:
		return []
	asked: list[str] = []
	for when in _MESSAGES.get(struct.name, []):
		_expr, held = traverse.run_equalities(
			when.expr, struct, resolved.structs, when.name)
		for one in held.values():
			if isinstance(one, traverse.RunMatches) \
					and one.run.path == placement.path \
					and one.grammar not in asked:
				asked.append(one.grammar)
	return asked


def _grammar_answers(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, asked: list[str]) -> list[str]:
	"""Each grammar a `when` asks of the run just dissected, run over its
	bytes into `<run>_is_<grammar>`, 1 or 0, as `[matches]`'s check runs
	it (26.1485, 26.1493)."""
	from situc import grammar
	run = _lua(_local(struct, placement))
	lines: list[str] = []
	for name in asked:
		dfa = grammar.flat(resolved.layout.env.grammars[name])
		accepting = ", ".join(
			"true" if (dfa.accepting[state >> 3] >> (state & 7)) & 1
			else "false" for state in range(dfa.states))
		held = f"{run}_{_lua(name)}"
		lines.extend([
			f"\t-- {placement.path}: matches it {name}? (26.1493)",
			f"\tlocal {held}_classes = {{{', '.join(map(str, dfa.classes))}}}",
			f"\tlocal {held}_table = {{{', '.join(map(str, dfa.table))}}}",
			f"\tlocal {held}_accepts = {{{accepting}}}",
			f"\tlocal {held}_state = 0",
			f"\tlocal {held}_i = {run}_first",
			f"\twhile {held}_i < at and {held}_i < tvb:len() do",
			f"\t\t{held}_state = {held}_table[{held}_state * {dfa.class_count}"
			f" + {held}_classes[tvb({held}_i, 1):uint() + 1] + 1]",
			f"\t\t{held}_i = {held}_i + 1",
			"\tend",
			f"\tlocal {run}_is_{_lua(name)} = "
			f"{held}_accepts[{held}_state + 1] and 1 or 0",
		])
	_ANSWERED.update(f"{placement.path} {name}" for name in asked)
	return lines


def _byte_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement,
		span: tuple[str, str] | None = None) -> list[str]:
	"""The run's bytes against its class and its grammar, as the six other
	readers check them, and expert info where they are not (26.1485).
	`span` is where its bytes start and end, `<run>_first` and `at` where
	it is None; a delimited run's are its content's, which `_delimited`
	gives (26.1733), and `at` is past its delimiter after it.

	A `while` and no `for`: a dissector's blocks are counted by their
	opening keyword, as `_order_check` says."""
	from situc import chars, grammar
	kinds = _byte_checked(resolved, struct, placement)
	code  = _encoding_code(struct, placement)
	if not (kinds or code is not None
	        or _encoding_source_of(struct, placement)) \
			or span is None and placement.delimiters:
		return []
	run   = _lua(_local(struct, placement))
	proto = _lua(struct.name)
	first, end = span or (f"{run}_first", "at")
	if not kinds:
		return _encoding_check(struct, placement, code, first, end)
	lines = [f"\t-- {placement.path}: its bytes' class and grammar (26.1485)"]
	if "chars" in kinds:
		held = chars.of(placement.attrs)
		assert held is not None
		table = ", ".join("true" if one in held else "false"
		                  for one in range(256))
		lines.extend([
			f"\tlocal {run}_class = {{{table}}}",
			f"\tlocal {run}_ci = {first}",
			f"\twhile {run}_ci < {end} and {run}_ci < tvb:len() do",
			f"\t\tif not {run}_class[tvb({run}_ci, 1):uint() + 1] then",
			f"\t\t\tsubtree:add_proto_expert_info({proto}_e.{run}_chars)",
			"\t\t\tbreak",
			"\t\tend",
			f"\t\t{run}_ci = {run}_ci + 1",
			"\tend",
		])
	if "matches" in kinds:
		matched = grammar.of(placement.attrs, resolved.layout.env.grammars)
		assert matched is not None
		dfa = matched[1]
		accepting = ", ".join(
			"true" if (dfa.accepting[state >> 3] >> (state & 7)) & 1
			else "false" for state in range(dfa.states))
		lines.extend([
			f"\tlocal {run}_classes = {{{', '.join(map(str, dfa.classes))}}}",
			f"\tlocal {run}_table = {{{', '.join(map(str, dfa.table))}}}",
			f"\tlocal {run}_accepts = {{{accepting}}}",
			f"\tlocal {run}_state = 0",
			f"\tlocal {run}_mi = {first}",
			f"\twhile {run}_mi < {end} and {run}_mi < tvb:len() do",
			f"\t\t{run}_state = {run}_table[{run}_state * {dfa.class_count}"
			f" + {run}_classes[tvb({run}_mi, 1):uint() + 1] + 1]",
			f"\t\t{run}_mi = {run}_mi + 1",
			"\tend",
			f"\tif not {run}_accepts[{run}_state + 1] then",
			f"\t\tsubtree:add_proto_expert_info({proto}_e.{run}_matches)",
			"\tend",
		])
	return lines + _encoding_check(struct, placement, code, first, end)


def _encoding_code(struct: ResolvedStruct,
		placement: Placement) -> int | None:
	"""The encoding a run of the struct's own is held to, as the packer's
	code for it, where the packer writes the row: a run with a declared
	count, one the data sizes, or a delimited one (26.1733). None for
	`from(f)`, whose encoding the message names, and for one no row can
	state."""
	from situc.pack import ENCODING_CODE
	if "." in _local(struct, placement) \
			or not (placement.delimiters or placement.array_count
			        or data_sized(placement)):
		return None
	said = next((one for one in placement.attrs if one.name == "encoding"),
	            None)
	name = getattr(said.value, "name", None) if said is not None else None
	return ENCODING_CODE.get(name) if name is not None else None


def _encoding_check(struct: ResolvedStruct, placement: Placement,
		code: int | None, first: str, end: str) -> list[str]:
	"""The bytes from `first` to `end` in the encoding `code` names, and
	`<run>_encoding` where they are not, named as the walker names the
	check (26.1733)."""
	local = _local(struct, placement)
	said  = f"`{local}` is not in its encoding"
	# `[encoding = from(f)]`: the one the word of `f` names (0058). A word
	# the set does not list names none, and is refused where it stands.
	source = _encoding_source_of(struct, placement)
	if source is not None and traverse.is_own_member(struct, placement):
		return _encoding_from(struct, placement, source, first, end, said)
	if code is None:
		return []
	return [f"\t-- {struct.name}.{local}: in its encoding? (26.1733)",
	        f"\tif not situ_encoded(tvb, {first}, {end}, {code}) then",
	        f"\t\t{_raise(struct, local, 'encoding', said)}",
	        "\tend"]


def _encoding_from(struct: ResolvedStruct, placement: Placement,
		source: str, first: str, end: str, said: str) -> list[str]:
	"""`_encoding_check` where the message names the encoding (26.1838)."""
	from situc.pack import ENCODING_CODE
	named = next((held for held in own_members(struct)
	              if held.path == source), None)
	words = _TOKENS.get(named.type_name or "") if named is not None else None
	if named is None or words is None \
			or not (named.delimiters or named.sized_by or named.size_expr) \
			or not (placement.delimiters or placement.array_count):
		return []
	runs = _RESOLVED[0].layout.env.token_sets.get(words.name, {})
	fold = words.case_insensitive
	if any(one not in ENCODING_CODE for one in runs):
		return []
	table = ", ".join(
		f"[{_lua_bytes(run.lower() if fold else run)}] = {ENCODING_CODE[one]}"
		for one, run in runs.items())
	local = _local(struct, placement)
	name  = f"{_lua(local)}_coded"
	word  = f"{_lua(_local(struct, named))}_said"
	return [f"\t-- {struct.name}.{local}: in the encoding"
	        f" `{_local(struct, named)}` names? (26.1838)",
	        f"\tlocal {name} = ({{{table}}})[{word}"
	        + (":lower()" if fold else "") + "]",
	        f"\tif {name} ~= nil and not situ_encoded(tvb, {first}, {end},"
	        f" {name}) then",
	        f"\t\t{_raise(struct, local, 'encoding', said)}",
	        "\tend"]


def _order_check(struct: ResolvedStruct, placement: Placement,
		order: RunOrdering, span: tuple[str, str] | None = None) -> list[str]:
	"""The run just dissected, its keys compared as the other six compare
	them, and expert info where one is not above the one before (26.989).

	Byte by byte from the most significant, which is the comparison for
	every kind: a run of bytes first byte first, an integer in the order
	its bytes are significant -- reversed for little-endian -- and a signed
	integer with its first such byte's sign bit flipped, so that bytes
	compare as the numbers do. One loop, and no 64-bit arithmetic for a Lua
	without it. `span` is where a run placed by `at` starts and stops.
	"""
	run    = _lua(_local(struct, placement))
	proto  = _lua(struct.name)
	key    = order.key
	little = key is not None and key.endian is ast.Endian.LITTLE
	signed = key is not None and key.scalar is not None and key.scalar.signed
	width  = order.key_bytes
	index  = f"({width - 1} - k)" if little else "k"
	first, stop = span or (f"{run}_first", "at")
	# No bare `do ... end` around it: a dissector's blocks are counted by
	# their opening keyword, and `do` is not one (the `for ... do` form
	# would count twice). The locals are named for the run instead.
	return [
		f"\t-- {placement.path}: each key above the one before (26.989)",
		f"\tlocal {run}_count = math.floor(({stop} - {first}) / {order.stride})",
		f"\tlocal {run}_i = 1",
		f"\twhile {run}_i < {run}_count do",
		f"\t\tlocal a = {first} + ({run}_i - 1) * {order.stride}"
		f" + {order.key_at}",
		f"\t\tlocal b = a + {order.stride}",
		f"\t\tif b + {width} > tvb:len() then",
		"\t\t\tbreak",
		"\t\tend",
		"\t\tlocal rank = 0",
		"\t\tlocal k = 0",
		f"\t\twhile k < {width} and rank == 0 do",
		f"\t\t\tlocal x = tvb(a + {index}, 1):uint()",
		f"\t\t\tlocal y = tvb(b + {index}, 1):uint()",
		*([
			"\t\t\tif k == 0 then",
			"\t\t\t\tx = (x + 128) % 256",
			"\t\t\t\ty = (y + 128) % 256",
			"\t\t\tend",
		] if signed else []),
		"\t\t\trank = y - x",
		"\t\t\tk = k + 1",
		"\t\tend",
		"\t\tif rank <= 0 then",
		f"\t\t\tsubtree:add_proto_expert_info({proto}_e.{run}_out_of_order)",
		"\t\t\tbreak",
		"\t\tend",
		f"\t\t{run}_i = {run}_i + 1",
		"\tend",
	]


def _local_tree(node: "ast.Expr", struct: ResolvedStruct) -> "ast.Expr":
	"""`node` with its struct's own name taken off each path, as `local` is
	spelled: `gpt_header.entries_lba` is `entries_lba`, and a member of a
	member `header.entries_lba`, the names `_over_fields` reads by."""
	def path(one: "ast.Expr") -> str | None:
		if isinstance(one, ast.NameRef):
			return one.name
		if isinstance(one, ast.Access):
			base = path(one.base)
			return None if base is None else f"{base}.{one.name}"
		return None

	def go(one: "ast.Expr") -> "ast.Expr":
		if isinstance(one, ast.Access):
			spelled = path(one)
			if spelled is not None \
					and spelled.startswith(f"{struct.name}."):
				return ast.NameRef(one.span,
				                   spelled[len(struct.name) + 1:])
			return one
		if isinstance(one, ast.Binary):
			return dataclasses.replace(one, left = go(one.left),
			                           right = go(one.right))
		if isinstance(one, ast.Unary):
			return dataclasses.replace(one, operand = go(one.operand))
		# `max(s.a > 1, s.b)`: a call's arguments are paths too.
		if isinstance(one, ast.Call):
			return dataclasses.replace(
				one, args = tuple(go(arg) for arg in one.args))
		return one
	return go(node)


def _message_calls(struct: ResolvedStruct, lost: bool = False) -> list[str]:
	"""Add the expert info for every message whose predicate holds.

	At the end of the dissection rather than beside a member, because a
	`when` is a predicate over the whole struct and there is no member it
	hangs off. No short circuit either: 0051 puts the reporting sibling
	beside `validate` rather than inside it for exactly this reason, and a
	dissector that stopped at the first would hide the rest of what the
	schema had to say about the packet.

	A predicate this backend cannot read comes out as a comment naming what
	stopped it, which is what every other declined expression here does. The
	expert is still registered, so a filter on its name is valid and simply
	never matches -- the alternative, a name that does not exist, is an error
	in the user's filter rather than an honest silence.

	`size(s)`, the struct's own extent, is the cursor here: every member
	above has advanced `at` past itself, and a located one leaves it alone
	(9.8). Unless a member above had no extent and `lost` the cursor, when
	it declines with the rest (26.981).
	"""
	held = _MESSAGES.get(struct.name)
	if not held:
		return []

	proto = _lua(struct.name)
	lines = ["", "\t-- what the schema says about this message (0051)"]
	for when in held:
		expr, same = traverse.run_equalities(when.expr, struct, _STRUCTS,
		                                     when.name)
		expr   = compared(expr)
		source = expr_to_source(expr, explicit=True)
		local  = re.sub(rf"\b{re.escape(struct.name)}\.", "", source)
		lengths = _same_reads(same, struct)
		extra  = {"remaining": "tvb:len()", **lengths,
		          **_let_reads(struct)}
		# A length local the struct's body declared, asked to exist: a
		# member the body declined, or declared inside a branch, leaves it
		# nil, and the rule then says nothing rather than failing to run.
		guards = "".join(f"{read} ~= nil and "
		                 for read in sorted(set(lengths.values()))
		                 if read.endswith("_len"))
		# What it reads through the struct's own arm (26.1551), taken before
		# the rule: an arm this cannot place leaves the name unread.
		through: list[str] = []
		for lifted, read in same.items():
			if not isinstance(read, traverse.ArmRead) or read.there:
				continue
			value  = f"{_lua(when.name)}_{lifted}"
			lifted_has = lifted.replace(traverse.OWN, traverse.OWN_HAS)
			taken = _through_arm(read.found, value)
			if taken is None:
				continue
			through += [f"local {value}, {value}_found = 0, false", "do",
			            "\tlocal at, size = 0, tvb:len()",
			            *(f"\t{line}" for line in taken), "end"]
			extra[lifted]     = value
			extra[lifted_has] = f"({value}_found and 1 or 0)"
		# A rule over a run's elements, from the tallies the run's second
		# walk declared (26.1170), asked to exist as a length is.
		for lifted, rule in same.items():
			if not isinstance(rule, traverse.RunRule):
				continue
			tally = _lua(rule.helper)
			if tally not in _TALLIED:
				continue
			if rule.kind == "unique":
				extra[lifted] = f"({tally}_twice and 0 or 1)"
				guards += f"{tally}_twice ~= nil and "
				continue
			extra[lifted] = {
				"any":   f"({tally}_hits > 0 and 1 or 0)",
				"after": f"({tally}_hits > 0 and 1 or 0)",
				"all":   f"({tally}_hits {'+ 1 >=' if rule.prior else '=='}"
				         f" {tally}_n and 1 or 0)",
				"sum":   f"{tally}_hits",
				"count": f"{tally}_hits",
				"at":    f"{tally}_hits"}[rule.kind]
			guards += f"{tally}_hits ~= nil and "
		if not lost:
			local = re.sub(rf"\bsize\(\s*{re.escape(struct.name)}\s*\)",
			               "situ_struct_extent", local)
			extra["situ_struct_extent"] = "at"
		# Where this struct sits in the message (26.1624): its sub-tvb's
		# place less the message's, which the outermost dissector recorded.
		# FS2's `backwards` refuses a chain link pointing at or before it.
		if _ROOTED:
			local = re.sub(rf"\boffset\(\s*{re.escape(struct.name)}\s*\)",
			               "situ_struct_offset", local)
			extra["situ_struct_offset"] = "(tvb:offset() - situ_root.base)"
		# A member's size, as the body measured it (26.1622); one it did not
		# measure stays `size(...)`, a call no reader here spells, and the
		# rule declines.
		for member, measure in _measured.items():
			local = re.sub(rf"\bsize\(\s*{re.escape(member)}\s*\)",
			               measure, local)
			extra[measure] = measure
		# `remaining` from the struct's start is its whole frame, as both
		# walkers and the four backends read it in a `when`.
		# The tree, where the text has an operator only it can spell: a
		# truth, since Lua's `if 0` holds (26.1615).
		tree = _local_tree(expr, struct)
		if not _is_truth(tree):
			tree = ast.Binary(tree.span, "!=", tree,
			                  ast.IntLiteral(tree.span, 0, "0"))
		shown  = _over_fields(struct, local, "0", extra = extra,
		                      tree = tree)
		if shown is None or not _plain(struct, expr, same):
			# A rule past what a Lua number holds exactly -- a sum of two
			# `u64`s, an unsigned 64-bit `let` -- or with a bitwise operator:
			# spelled whole in `UInt64` (26.1151, 26.1490).
			wide = _rule_wide(struct, expr)
			if wide is not None:
				lines.append(f"\tif {wide} then")
				lines.append(f"\t\tsubtree:add_proto_expert_info("
				             f"{proto}_e.{_lua(when.name)})")
				lines.append("\tend")
				continue
			why = (_unreadable(struct, local) if shown is None else
			       "its arithmetic may need more than the 64 bits there are"
			       " here")
			lines.append(f"\t-- {when.name}: {why}")
			continue
		# Lua spells these otherwise, and `&&` here is a file that does not
		# load, for every message in it and not this one (26.905).
		shown = translate_operators(shown, conj=" and ", disj=" or ",
		                            ne=" ~= ", neg="not ")
		if guards:
			shown = f"{guards}({shown})"
		lines.extend(f"\t{line}" for line in through)
		lines.append(f"\tif {shown} then")
		lines.append(f"\t\tsubtree:add_proto_expert_info("
		             f"{proto}_e.{_lua(when.name)})")
		lines.append("\tend")
	return lines


def _rule_wide(struct: ResolvedStruct, expr: "ast.Expr") -> str | None:
	"""A `when` spelled whole in `UInt64`, as `_wide_value` spells it, or
	None: it holds where the value is not zero."""
	spelled = _wide_value(struct, expr)
	return None if spelled is None else f"{spelled[0]} ~= situ_zero64"


def _wide_value(struct: ResolvedStruct, expr: "ast.Expr", base: str = "0",
		named: "Mapping[str, tuple[str, str]] | None" = None
		) -> tuple[str, str] | None:
	"""A `when` that reads a 64-bit `let`, spelled whole in `UInt64`, or
	None (26.1151, 26.1153).

	`_let_reads` hands a rule each let below 64 bits as a Lua number; a
	64-bit one stays a `UInt64`, which never equals or orders against a
	Lua number, so the rule was written out as a comment. Here every
	operand is a `UInt64` -- the let as `_let_wide` spells it, a field as
	`_let_wide` reads one, a literal in two words -- and the rule holds
	where the result is not zero.

	`UInt64` orders unsigned, and the readers compare what the values ARE:
	`walk.py` with Python's integers, the backends in `int64_t`. So each
	operand carries what it may be -- `n`, never negative and below 2^63;
	`s`, possibly negative; `u`, possibly 2^63 or more -- and a comparison
	with an `s` side orders signed, by flipping the sign bit of both,
	which is two's complement ordering, and an `s` against a `u` asks first
	whether it is negative. A sum, product or left shift that may pass
	2^64 carries whether it did beside its bits, and is compared as above
	every 64-bit number where it did (26.1646). Declined is the rest of
	what 64 bits do not hold, and anything outside the arithmetic,
	comparisons and `&&`, `||`, `!`.

	With `named` (26.1644), `expr` is over one element of a run, or an
	argument's source, read over `base`: its paths are bare, `first_lba`
	and `header.first_usable`, a name in `named` is already a `UInt64` of
	the kind given, and only the comparisons are spelled -- a let, which
	the element's own body computes, and arithmetic are declined.
	"""
	element = named is not None
	lets = ({} if element else
	        {let.name: let for let in _LETS.get(struct.name, [])})
	fields = {entry.placement.path[len(struct.name) + 1:]: entry.placement
	          for entry in struct.entries}
	sign = "UInt64(0, 2147483648)"

	class Declined(Exception):
		pass

	def literal(value: int) -> tuple[str, str]:
		kind = "n" if 0 <= value < 1 << 63 else "u"
		value &= 0xFFFF_FFFF_FFFF_FFFF
		return f"UInt64({value & 0xFFFFFFFF}, {value >> 32})", kind

	def name(held: str) -> tuple[str, str]:
		if held in _CONSTS:
			return literal(_CONSTS[held])
		if held in lets:
			bits, signed = _let_bits(lets[held])
			value = _let_wide(struct, lets[held], raw = True)
			if value is None:
				raise Declined(held)
			kind = "s" if signed else "u" if bits == 64 else "n"
			return (value if bits == 64 else f"situ_w64({value})"), kind
		placement = fields.get(held)
		if placement is None or placement.scalar is None \
				or placement.array_count is not None:
			raise Declined(held)
		width = placement.size_bits
		signed = placement.scalar.signed
		if element and placement.parameter and width > 32:
			# A parameter of the struct handing it on, as it was handed.
			number = _over_fields(struct, held, base)
			wide = (None if number is None or "." in held else
			        _wide_parameter(struct, placement, number))
			if wide is None:
				raise Declined(held)
			return wide, "u"
		if width > 32:
			start = _base_of(struct, placement) if "." in held else "0"
			# A member's own start is `base`; a nested one's recorded
			# start is the struct's, and only where `base` is too.
			start = base if start == "0" else start if base == "0" else None
			whole = None if start is None else _read_u64(placement, start)
			kind = "s" if signed else "u"
		else:
			whole = _over_fields(struct, held, base)
			whole = None if whole is None else f"situ_w64({whole})"
			kind = "s" if signed else "n"
		if whole is None:
			raise Declined(held)
		return whole, kind

	def go(node: "ast.Expr") -> tuple[str, str, str | None]:
		"""The node as `UInt64`, its kind, and, where it may reach 2^64,
		a Lua truth saying it did (26.1646): an unsigned sum, shift or
		product, whose bits are then the number's modulo 2^64, and whose
		number, being 2^64 or more, is above every one 64 bits hold."""
		if isinstance(node, ast.IntLiteral):
			return (*literal(node.value), None)
		if isinstance(node, ast.NameRef) and element \
				and node.name in (named or {}):
			return (*(named or {})[node.name], None)
		if isinstance(node, ast.NameRef):
			return (*name(node.name), None)
		written = expr_to_source(node)
		if element and isinstance(node, ast.Call) and node.name == ast.ELEMENT:
			# An entry of a table, which a run hands each element (26.1897).
			which = ast.element_parts(node)[1]
			try:
				return (_element_read(
					struct, expr_to_source(node, explicit=True),
					expr_to_source(which, explicit=True), base, which,
					whole=True), "u", None)
			except UnknownName:
				raise Declined(written) from None
		if element and isinstance(node, ast.Access) and written in fields:
			return (*name(written), None)
		if isinstance(node, ast.Access) \
				and written.startswith(f"{struct.name}."):
			return (*name(written[len(struct.name) + 1:]), None)
		if isinstance(node, ast.Access) and isinstance(node.base, ast.NameRef):
			members = _ENUMS.get(node.base.name)
			if members is not None and node.name in members:
				return (*literal(members[node.name]), None)
			raise Declined(node.name)
		if isinstance(node, ast.Unary):
			inner, kind, out = go(node.operand)
			if element and node.op != "!":
				raise Declined("arithmetic over an element")
			if node.op == "!":
				zero = f"{inner} == situ_zero64"
				if out is not None:
					zero = f"not ({out}) and {zero}"
				return f"situ_b64({zero})", "n", None
			if out is not None:
				raise Declined("the negation of what may pass 64 bits")
			if node.op == "-":
				if kind == "u":
					raise Declined("the negation of a 64-bit unsigned value")
				return f"(situ_zero64 - {inner})", "s", None
			if node.op == "~":
				if kind == "u":
					raise Declined("the complement of a 64-bit value")
				return f"({inner}):bnot()", "s", None
			raise Declined(node.op)
		if isinstance(node, ast.Binary):
			(left, lk, lo), (right, rk, ro) = go(node.left), go(node.right)
			if node.op in ("&&", "||"):
				word = "and" if node.op == "&&" else "or"
				# What reached 2^64 is not zero.
				lt = f"{left} ~= situ_zero64"
				rt = f"{right} ~= situ_zero64"
				lt = lt if lo is None else f"({lo} or {lt})"
				rt = rt if ro is None else f"({ro} or {rt})"
				return f"situ_b64({lt} {word} {rt})", "n", None
			compared = {"==": "==", "!=": "~=", "<": "<", "<=": "<=",
			            ">": ">", ">=": ">="}.get(node.op)
			if compared is not None and (lo is not None or ro is not None):
				# One side reached 2^64 or not; where it did, it is above
				# the other, which 64 bits hold unsigned, and where it did
				# not, both are their bits.
				if lo is not None and ro is not None:
					raise Declined("two sides that may pass 64 bits")
				if "s" in (lk, rk):
					raise Declined("a signed side against more than 64 bits")
				out = lo if lo is not None else ro
				above = ((">", ">=", "~=") if lo is not None else
				         ("<", "<=", "~="))
				plain = f"{left} {compared} {right}"
				return ((f"situ_b64({out} or {plain})"
				         if compared in above else
				         f"situ_b64(not ({out}) and {plain})"), "n", None)
			if compared is not None and {lk, rk} == {"s", "u"}:
				# A negative number is below every unsigned one, and one
				# that is not negative is its own bits.
				one   = left if lk == "s" else right
				below = ("<", "<=", "~=") if lk == "s" else (">", ">=", "~=")
				plain = f"{left} {compared} {right}"
				return ((f"situ_b64({one} >= {sign} or {plain})"
				         if compared in below else
				         f"situ_b64({one} < {sign} and {plain})"), "n", None)
			if compared is not None:
				kind = "s" if "s" in (lk, rk) else "n"
				if kind == "s" and compared not in ("==", "~="):
					left  = f"({left}):bxor({sign})"
					right = f"({right}):bxor({sign})"
				return f"situ_b64({left} {compared} {right})", "n", None
			if element:
				raise Declined("arithmetic over an element")
			# The bits are right modulo 2^64, and say the number where one
			# of the two 64-bit types holds every number it can be.
			held = _rule_of(struct, node).of(node)
			if lo is None and ro is None and held.within(exact.INT64):
				kind = "n" if held.low >= 0 else "s"
			elif lo is None and ro is None and held.within(exact.UINT64):
				kind = "u"
			else:
				return outgrown(node.op, left, lk, lo, right, rk, ro)
			spelled = {"+": f"({left} + {right})", "-": f"({left} - {right})",
			           "*": f"({left} * {right})",
			           "/": f"situ_div64({left}, {right})",
			           "%": f"situ_mod64({left}, {right})",
			           "<<": f"situ_shl64({left}, {right})",
			           ">>": f"situ_shr64({left}, {right})",
			           "&": f"({left}):band({right})",
			           "|": f"({left}):bor({right})",
			           "^": f"({left}):bxor({right})"}.get(node.op)
			if spelled is not None:
				if "s" in (lk, rk) and node.op in ("/", "%", ">>"):
					raise Declined("a signed division or shift")
				return spelled, kind, None
		raise Declined(type(node).__name__)

	def outgrown(op: str, left: str, lk: str, lo: str | None,
			right: str, rk: str, ro: str | None
			) -> tuple[str, str, str | None]:
		"""An operation over unsigned operands whose number may reach 2^64,
		as its bits and whether it did (26.1646). A sum or a product of
		numbers not below zero reaches it where either operand did, the
		other not being zero for a product, or where the bits carry; a
		shift by below 64 where the operand did or bits shift out, and by
		64 or more is 0. Anything else -- a difference, a quotient, a
		signed operand -- is not decided by whether it did, and declines."""
		if "s" in (lk, rk):
			raise Declined("a signed operand past 64 bits")
		if op == "+":
			out = f"situ_carry64({left}, {right})"
			out = " or ".join([*(one for one in (lo, ro) if one), out])
			return f"({left} + {right})", "u", f"({out})"
		if op == "<<" and ro is None:
			# A count of 64 or more leaves 0, whatever the operand was.
			out = f"situ_shlout64({left}, {right})"
			if lo is not None:
				out = f"{right} < UInt64(64, 0) and ({lo} or {out})"
			return f"situ_shl64({left}, {right})", "u", f"({out})"
		if op == "*":
			lt = f"{left} ~= situ_zero64"
			rt = f"{right} ~= situ_zero64"
			lt = lt if lo is None else f"({lo} or {lt})"
			rt = rt if ro is None else f"({ro} or {rt})"
			parts = []
			if lo is not None:
				parts.append(f"({lo} and {rt})")
			if ro is not None:
				parts.append(f"({ro} and {lt})")
			parts.append(f"situ_mulout64({left}, {right})")
			return f"({left} * {right})", "u", f"({' or '.join(parts)})"
		raise Declined("more than 64 bits")

	try:
		value, kind, out = go(expr)
	except Declined:
		return None
	# A value, not a comparison: what reached 2^64 has no 64 bits to be.
	return None if out is not None else (value, kind)


def _let_reads(struct: ResolvedStruct, base: str = "0",
		named: str | None = None) -> dict[str, str]:
	"""Each `let` a `when` may read, as the Lua number the row shows (26.1133).

	A let narrower than 64 bits is a Lua number either way -- `_let_value`'s
	exact arithmetic, or `_let_wide`'s `UInt64` held to the width and handed
	back by `tonumber`, exact below 2^53 and sign-extended. A 64-bit let
	stays a `UInt64` or `Int64`, and in Lua neither equals or orders against
	a plain number, so a rule reading one is still declined. The backends
	and both walkers have read a let in a `when` since 26.1102; this one
	wrote the rule out as a comment, unevaluated.

	Over the struct at `base`, and only those `named` names, if it is given:
	a rule over a run, and a run's own end, read one of the element
	(26.2027).
	"""
	reads = {}
	for let in _LETS.get(struct.name, []):
		if named is not None and not re.search(
				rf"(?<![.\w]){re.escape(let.name)}(?![.\w(])", named):
			continue
		bits, _ = _let_bits(let)
		value = _let_value(struct, let, base)
		if value is None and bits < 64:
			value = _let_wide(struct, let, base = base)
		# Or all of 64 that never comes past what a Lua number holds.
		elif value is None and _let_under(struct, let, 1 << 53):
			wide  = _let_wide(struct, let, base = base)
			value = None if wide is None else f"{wide}:tonumber()"
		if value is not None:
			reads[let.name] = f"({value})"
	return reads


def _same_reads(same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]",
		struct: ResolvedStruct | None = None) -> dict[str, str]:
	"""Each byte-run comparison of a `when` as Lua (26.1128).

	The runs' raw bytes as Lua strings, which compare by content: `uint`
	tops out at four bytes, so reading the runs as numbers was right for
	four-byte keys by accident and wrong for fuzznet's thirty-two. A number
	rather than a boolean, because the rule compares it with zero and in Lua
	no boolean equals a number. Where the packet is too short for both, it
	is neither equal nor unequal, as a reader would not have got this far.
	A run the data places has no constant offset and is left unread, which
	the caller declines as it declines any name it cannot read.
	"""
	reads = {}
	for name, held in same.items():
		if isinstance(held, traverse.ArmRead):
			continue		# `_message_calls` reads it first
		# A run's bytes counted (26.1171): a fixed run's count, or the
		# content length the member's own scan left in `<name>_len` --
		# only for a delimited member of this struct itself, whose local
		# the struct's body declares; `_message_calls` asks that it exists.
		if isinstance(held, traverse.RunLength):
			run = held.run
			if run.array_count is not None:
				reads[name] = str(run.array_count)
			elif struct is not None \
					and run.path == f"{struct.name}.{run.name}" \
					and (run.delimiters or pinned_bytes(run) is None):
				# A sized run's `_len` is its length unless `[size = N]`
				# pins a footprint, when `_len` is that and not the count.
				reads[name] = f"{_lua(_local(struct, run))}_len"
			continue
		# A run against a grammar (26.1493), answered where the run was
		# dissected; a run that answer was not made for -- a delimited one
		# -- is left unread, and the caller declines the `when`.
		if isinstance(held, traverse.RunMatches):
			if struct is not None \
					and f"{held.run.path} {held.grammar}" in _ANSWERED:
				reads[name] = (f"{_lua(_local(struct, held.run))}_is_"
				               f"{_lua(held.grammar)}")
			continue
		# A rule over a run's elements is not read here (26.1170): left
		# unread, the caller declines the `when` beside its expert.
		if not isinstance(held, traverse.RunEquality):
			continue
		left, right = held.left.offset_bits, held.right.offset_bits
		if left is None or right is None or left % 8 or right % 8:
			continue
		left, right = left // 8, right // 8
		reach = max(left, right) + held.length
		op    = "==" if held.equal else "~="
		reads[name] = (f"((tvb:len() >= {reach} and tvb({left}, "
		               f"{held.length}):raw() {op} tvb({right}, "
		               f"{held.length}):raw()) and 1 or 0)")
	return reads


def _key_read(resolved: ResolvedSchema, struct_name: str,
		path: str) -> str | None:
	"""Lua reading one key field, or None where its offset is not a constant.

	A conversation key has to be readable before the walk that would find it
	dynamically has run, so a field the *data* positions cannot serve as one.
	Declining says so rather than hashing a byte range that moves.
	"""
	struct = resolved.structs.get(struct_name)
	if struct is None:
		return None

	member = path.partition(".")[2]
	for entry in struct.entries:
		placement = entry.placement
		if placement.path != f"{struct_name}.{member}":
			continue
		if placement.offset_bits is None or placement.size_bits is None:
			return None
		# Its offset is from the struct holding it, and where that struct
		# follows a run it is from wherever the run ended: read as a place
		# in the frame, `reply.h.id` behind `u8 r[k]` keyed every frame on
		# its first two bytes (26.1438). The key is read before the walk,
		# so no recorded start can serve it; declined, as a moving key is.
		parts = placement.path.split(".")
		if any(held.offset_bits is None
		       for held in (entry.placement for entry in struct.entries)
		       if held.path in {".".join(parts[:depth])
		                        for depth in range(2, len(parts))}):
			return None
		if placement.offset_bits % 8 or placement.size_bits % 8:
			return None
		width = placement.size_bits // 8
		if width > 4:
			return None	# `uint` tops out at four bytes, as elsewhere here
		if _host_order(placement):
			return None	# no answer a capture can give
		little = _little(placement)
		if little is None:
			return None
		return (f"situ_uint(tvb, {placement.offset_bits // 8}, "
		        f"{width}, {little})")
	return None


def _conversation_calls(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> list[str]:
	"""Look this frame up as a reply, then record it as a request.

	In that order, so a frame does not match itself where both parameters
	name one struct -- which is the ordinary shape, `response_to(request:
	frame, response: frame)`.
	"""
	lines: list[str] = []
	for name, request, response, _pairs in _CONVERSATIONS:
		if struct.name == response:
			lines += ["",
			          f"	situ_conv_{name}_lookup(tvb, pinfo, subtree, "
			          f"{_lua(struct.name)}.fields.{name}_request)"]
		if struct.name == request:
			lines += [f"	situ_conv_{name}_record(tvb, pinfo)"]
	return lines


def _member(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""Add one member to the tree, and advance `at` past it.

	A versioned member is wrapped in the guard its accessors have. Without it
	the dissector read `tvb(3, 4)` on a three-byte v1 message and Wireshark
	showed the packet as malformed -- blaming the capture for the schema.
	"""
	lines = _member_body(resolved, struct, placement)
	held  = traverse.held_here(struct, placement)
	if held is not None:
		# The run's own row stands, and what it holds goes under it, framed
		# by exactly its bytes (26.898).
		start = f"{_lua(_local(struct, placement))}_held_at"
		lines = [f"\tlocal {start} = at", *lines,
		         f"\tif at > {start} then",
		         f"\t\tDissector.get(\"{held}\"):call("
		         f"tvb({start}, at - {start}):tvb(), pinfo, subtree)",
		         "\tend"]
		# None of it where what it holds has a least (26.1765): the other
		# short lengths are that dissector's own to flag.
		if _CUT and resolved.structs[held].layout.size_bytes:
			lines.insert(-1, f"\telse {_CUT[0]}")
	version = _version_test(struct, placement)
	if version is None:
		return lines

	# The version says the member is there, and the frame may still hold less
	# than all of it: malformed, as every reader has it, and said nowhere
	# (26.1766).
	holds = _reaches(placement)
	guard = version if holds is None else f"{holds} and {version}"
	return [f"\t-- present from version {placement.since}",
	        f"\tif {guard} then",
	        *[f"\t{line}" for line in lines],
	        *([f"\telseif {version} then", f"\t\t{_CUT[0]}"]
	          if holds is not None and _CUT else []),
	        "\tend"]


def _reaches(placement: Placement) -> str | None:
	"""`tvb:len() >= N`, where N is the byte after this member.

	The version guard says the *version* admits the member. Whether the
	capture is long enough to hold it is a second question, and a truncated
	v3 message answered the first and not the second: `tvb(3, 4)` on three
	bytes is a Lua error, and Wireshark shows the packet as malformed --
	blaming the capture for a message that simply stops early. Which is what
	the comment above this function already said about the *version*, one
	question short.
	"""
	span = byte_span(placement)
	if span is None:
		return None
	first, count = span
	return f"tvb:len() >= {first + count}"


def _version_test(struct: ResolvedStruct, placement: Placement) -> str | None:
	"""`<version> >= N`, reading the version where the accessors do."""
	if placement.since is None or placement.version_field is None:
		return None

	field = next((held for held in own_members(struct)
	              if held.name == placement.version_field), None)
	if field is not None and (field.parameter or field.path in _captured):
		return f"{_read_version(field)} >= {placement.since}"
	if field is None or field.offset_bits is None or field.scalar is None:
		return None

	span = byte_span(field)
	if span is None:
		return None

	if _host_order(field):
		return None		# no answer a capture can give

	first, count = span
	read  = "le_uint" if field.endian is ast.Endian.LITTLE else "uint"
	test  = f"tvb({first}, {count}):{read}() >= {placement.since}"
	if field.marker is not None:
		little = _little(field)
		if little is None or count > 4:
			return None
		test = f"situ_uint(tvb, {first}, {count}, {little}) >= {placement.since}"
	return test


def _located_body(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, name: str) -> list[str]:
	"""A member the data positions, read where the data says.

	The driver is named relative to the struct -- `file.pixel_offset` inside
	`bitmap_file` -- so the entry to read is `bitmap_file.file.pixel_offset`,
	which `_key_read` cannot find because it only ever looks one level down.

	Declines rather than guessing where the driver is not at a constant
	offset, which is the same answer `_key_read` gives and for the same
	reason: a byte range that moves is not one to read from.
	"""
	target = f"{struct.name}.{placement.located}"
	driver = next((entry.placement for entry in struct.entries
	               if entry.placement.path == target), None)

	# Counted from a struct it is carried in (26.1601): the place is in the
	# message, from that struct's start, which it handed down -- so it is
	# read in the message the outermost dissector recorded, not in this
	# struct's sub-tvb, whose offset 0 is its own first byte.
	if placement.located_handed is not None:
		where = _number_over(struct, placement.located or "", "0",
		                     tree = placement.located_ast)
		if where is None or not _ROOTED:
			return [f"\t-- {placement.path}: placed at `{placement.located_shown}`,"
			        " which this dissector cannot read"]
		return _in_message(resolved, struct, placement, field, name, where)

	def from_here(where: str) -> list[str]:
		"""Counted from this struct, whose bytes are this dissector's `tvb`
		where it is the message: a struct carried in another is handed no
		more than its own, and the place may lie past them (26.1921)."""
		if _ROOTED and _is_carried(resolved, struct):
			told = where if re.fullmatch(r"\w+(\([^()]*\))?", where) \
				else f"({where})"
			return _in_message(resolved, struct, placement, field, name,
			                   f"tvb:offset() - situ_root.base + {told}")
		return _located_lines(resolved, struct, placement, field, name, where)

	# A constant is an offset in it as it stands (26.1600).
	if placement.located_from_self \
			and isinstance(placement.located_ast, ast.IntLiteral):
		return from_here(str(placement.located_ast.value))

	def otherwise(why: str) -> list[str]:
		"""The place as an expression over the struct's fields, as any
		size is read: ELF64's `phoff`, a u64, and GPT's `header.entries_lba
		* sector` (26.1614). Declined, saying `why`, where one is not."""
		where = _number_over(struct, placement.located or "", "0",
		                     tree = placement.located_ast)
		if where is None:
			return [f"\t-- {placement.path}: placed by `{placement.located_shown}`,"
			        f" {why}"]
		if not placement.located_from_self and _ROOTED:
			return _in_message(resolved, struct, placement, field, name,
			                   where)
		return from_here(where)

	# An argument is in no message, and `at k` read a byte where it would
	# stand (26.2078).
	if driver is None or driver.parameter or driver.offset_bits is None \
			or driver.offset_bits % BITS_PER_BYTE \
			or driver.size_bits is None or driver.size_bits % BITS_PER_BYTE \
			or driver.size_bits // BITS_PER_BYTE > 4 or _host_order(driver):
		return otherwise("which this dissector cannot read at a constant"
		                 " offset")

	little = _little(driver)
	if little is None:
		return otherwise("whose byte order this dissector cannot read")
	base = _base_of(struct, driver)
	if base is None:
		return otherwise("which this dissector cannot read at a constant"
		                 " offset")
	where  = (f"situ_uint(tvb, {_at(base, driver.offset_bits // BITS_PER_BYTE)}, "
	          f"{driver.size_bits // BITS_PER_BYTE}, {little})")
	# Behind a member the data sizes, the frame may end before it, and what
	# is not there is no place: it read as 0, the message's first byte.
	if base != "0":
		end   = (driver.offset_bits + driver.size_bits) // BITS_PER_BYTE
		where = f"tvb:len() >= {_at(base, end)} and {where} or -math.huge"

	# A bare `at E` counts from the message, which is this struct's tvb
	# only where it is the outermost (26.1612).
	if not placement.located_from_self and _ROOTED:
		return _in_message(resolved, struct, placement, field, name, where)
	return from_here(where)


def _is_carried(resolved: ResolvedSchema, struct: ResolvedStruct) -> bool:
	"""Whether some struct has this one as a member, a run or an arm, or
	holds it in a run's bytes."""
	return any(entry.placement.type_name == struct.name
	           or traverse.holds_of(entry.placement) == struct.name
	           for held in resolved.structs.values()
	           for entry in held.entries)


def _in_message(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, name: str,
		where: str) -> list[str]:
	"""A member at `where`, a place in the message, read in the message the
	outermost dissector recorded rather than in this struct's sub-tvb,
	whose offset 0 is its own first byte (26.1610)."""
	# What it is handed is read here, in this struct's bytes, before `tvb`
	# names the message.
	handed = None
	if placement.arguments:
		handed = _handed(struct, placement, "0")
		if handed is None:
			return _uncomputable(placement.path, "an argument it is handed"
			                     " reads what this dissector cannot")
	head, *rest = _located_lines(resolved, struct, placement, field, name,
	                             where, handed)
	local = _lua(name)
	# A length read from this struct's fields, BMP's `info.image_size`, is
	# read here too; one measured where the member is, in the message.
	# What it is handed, read above, where its extent is measured too.
	if handed is not None:
		rest[1] = rest[1].replace(handed, f"{local}_args")
	own = [] if f"{local}_at" in rest[1] else [rest.pop(1)]
	# A bound over this struct's fields is read here too (26.1839).
	for one in placement.attrs:
		if one.name not in ("must_eq", "min", "max") or one.value is None:
			continue
		bound = _field_bound(struct, one.value)
		if bound is not None and "tvb" in bound:
			own.append(f"\tlocal {local}_{one.name} = {bound}")
			rest = [line.replace(bound, f"{local}_{one.name}")
			        for line in rest]
	return [head, rest[0], *own,
	        *([f"\tlocal {local}_args = {handed}"] if handed else []),
	        "\tdo",
	        "\t\tlocal tvb = situ_root.message",
	        *(f"\t{line}" for line in rest[1:]), "\tend"]


def _located_lines(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, name: str, where: str,
		handed: str | None = None) -> list[str]:
	"""The rows of a member placed at `where`, an offset in `tvb`.

	`handed`, where the caller read the member's arguments already: they
	are then `<name>_args`, a table the caller declared."""
	local  = _lua(name)
	# Measured where it is placed, not at the cursor: a struct the data
	# sizes was measured from `at`, which is wherever the walk had got to
	# -- a TIFF directory at `ifd_offset` 44 was measured from byte 8 and
	# never shown (26.968).
	length = _length(resolved, struct, placement, "0", f"{local}_at")
	extent = f"{local}_n" if length is not None else None

	lines = [f"\t-- {placement.path}: placed at `{placement.located_shown}`",
	         f"\tlocal {local}_at = {where}"]
	if extent is None:
		# Said as it is of a member in its order; one line of the list, since
		# what follows this member is still where it is.
		lines[0] += f", its size not read here;\n{_RAW}"
		lines.append(f"\tlocal {local}_n = tvb:len() - {local}_at")
		extent = f"{local}_n"
	else:
		lines.append(f"\tlocal {extent} = {length}")

	# A STRUCT is dissected there too, as a nested member is: its row was
	# the bytes alone, so a TIFF directory reached Wireshark as a run of
	# hex with no entry in it (26.978). Under the bytes' row, and handed
	# the member's arguments where it takes any.
	inner = resolved.structs.get(placement.type_name or "")
	nested: str | None = None
	if inner is not None:
		nested = (f"Dissector.get(\"{placement.type_name}\"):call("
		          f"tvb({local}_at, {extent}):tvb(), pinfo, {local}_tree)")
		if handed is not None:
			nested = (f"handing({_lua(placement.type_name or '')}_arg,"
			          f" {local}_args, function() return {nested} end)")
		elif placement.arguments:
			nested = _handing_call(struct, placement, "0",
			                       f"function() return {nested} end")
		# A struct that may hold itself through this member goes as deep
		# as its `[limit]` and no further, as the readers do: nothing else
		# stops a chain whose last link points at its first.
		depth = _DEPTHS.get(placement.type_name or "")
		if nested is not None and depth is not None and _ROOTED:
			nested = (f"situ_root.within(\"{placement.type_name}\", {depth},"
			          f" function() return {nested} end)")
	# A struct the message does not hold there is refused, as its readers do.
	short = [f"\telse {_CUT[0]}"] if _CUT and inner is not None else []
	some  = (f" and {extent} > 0" if inner is not None and _CUT
	         and not traverse.may_be_empty(resolved.structs, inner.name)
	         and not inner.layout.is_fixed_size else "")
	lines.extend([
		# Each held to the message on its own: a place past it made the
		# rest of the message a negative length, and a u64 place a float
		# no range takes, while their sum still came to `tvb:len()`
		# (26.1619).
		f"\tif {local}_at >= 0 and {extent} >= 0"
		f" and {local}_at + {extent} <= tvb:len(){some} then",
		*([f"\t\tlocal {local}_tree = subtree:add({field},"
		   f" tvb({local}_at, {extent}))",
		   f"\t\t{nested}"] if nested is not None else
		  [f"\t\tsubtree:add({field}, tvb({local}_at, {extent})"
		   f"{_shown_number(placement, f'{local}_at', extent)})"]),
		*short,
		"\tend",
		*([] if inner is not None else
		  _located_checks(resolved, struct, placement, local, extent)),
		# `at` is deliberately untouched: 9.8 again. The member after this one
		# sits where it would if this one were not declared.
	])
	return lines


def _located_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, local: str, extent: str) -> list[str]:
	"""What the readers hold a member placed by `at` to, there: one with a
	check of its own they refuse where the message does not hold it, and any
	other they leave to its accessor (9.8, 26.1839)."""
	place  = f"{local}_at"
	footprint = pinned_bytes(placement)
	head: list[str] = []
	width = extent
	if footprint is not None:
		# `[size = N]`: the content is what is checked, not its padding.
		said = _length(resolved, struct,
		               dataclasses.replace(placement, pinned_bits=None),
		               "0", place)
		if said is None:
			return []
		width = f"{local}_said"
		head  = [f"\tlocal {width} = {said}",
		         f"\tif {width} > {footprint} then",
		         *([f"\t\t{_CUT[0]}"] if _CUT else []),
		         f"\t\t{width} = {footprint}", "\tend"]
	stop   = f"{place} + {width}"
	scalar = placement.scalar
	run    = placement.array_count is not None or data_sized(placement)
	if run and scalar is not None and scalar.is_bcd:
		# As much of it as the message has: the readers ask no more of one
		# placed past the end.
		stop = f"math.min({stop}, tvb:len())"
		return [*head, f"\tif {place} >= 0 and {place} < tvb:len() then",
		        *(f"\t{line}" for line in
		          _each_checks(struct, placement, place, stop)),
		        "\tend"]
	order = _ORDERED.get(struct.name, {}).get(placement.path)
	checks = [
		*_value_checks(resolved, struct, placement,
		               _value_at(placement, place),
		               exact=_exact_at(placement, place)),
		*_run_checks(struct, placement, width, place),
		*_each_checks(struct, placement, place, stop),
		*_byte_checks(resolved, struct, placement, (place, stop)),
		*(_order_check(struct, placement, order, (place, f"({stop})"))
		  if order is not None else [])]
	if not checks:
		return head
	return [*head,
	        f"\tif {place} >= 0 and {width} >= 0"
	        f" and {stop} <= tvb:len() then",
	        *(f"\t{line}" for line in checks),
	        *([f"\telse {_CUT[0]}"] if _CUT else []),
	        "\tend"]


def _lead(placement: Placement) -> list[str]:
	"""The Lua that steps the cursor past a member's lead.

	A membership test repeated, which is what `skip` is: it stops at the
	first byte that is not in the set. Bounded by the tvb, since a lead that
	runs to the end of the capture leaves no member after it and reading one
	byte further is what raises inside Wireshark rather than in situ.
	"""
	if not placement.skip:
		return []

	test = " and ".join(f"byte ~= 0x{one:02X}" for one in placement.skip)
	return [
		f"\t-- {placement.path}: the whitespace in front of it is its own",
		"\twhile at < tvb:len() do",
		"\t\tlocal byte = tvb(at, 1):uint()",
		f"\t\tif {test} then break end",
		"\t\tat = at + 1",
		"\tend",
	]


def _member_body(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	name  = _local(struct, placement)
	field = f"{_lua(struct.name)}.fields.{_lua(name)}"

	# A static offset is assigned; a dynamic one is already in `at` from the
	# member before it, and `at = at` is noise.
	start = placement.offset_bits
	at    = "at" if start is None else str(start // BITS_PER_BYTE)
	seek  = [] if start is None else [f"\tat = {at}"]

	# `skip`: the whitespace in front of the member is the member's own, so
	# the cursor steps over it before anything is shown -- and it steps over
	# it exactly once, which is why this is threaded into `seek` rather than
	# repeated in each branch below. A dissector that read the member at the
	# cursor showed the first space and placed everything after it one run
	# early, which is the disagreement with the walker that found this.
	seek = seek + _lead(placement)

	# A member its parent hands arguments (0068). The child's reads of its
	# parameters are its own PREFERENCES here, which is right when it is the
	# top of a capture and wrong under a parent that says what they are --
	# so this read `entry.prefs.block` where the message said `vol.block`,
	# and placed everything after the member on that. Declined, which
	# stops the walk honestly, until the arguments are passed.
	if placement.arguments \
			and not nests_one_struct(resolved.structs, placement):
		return _handing_run(resolved, struct, placement)

	# `at expr`: the message says where this member is, so the cursor is the
	# wrong answer and advancing past it is a second wrong answer. Section 9.8
	# is explicit -- a located member "joins no offset chain: it contributes
	# nothing to the enclosing struct's extent, and the member declared after
	# it sits where it would if the located member were not there".
	#
	# `offset_bits` is None for one, so it fell through to the running cursor
	# and was dissected wherever the walk had reached. For a typical BMP that
	# is 54 and `file.pixel_offset` is also 54, which is why nothing noticed:
	# right by coincidence in the common case, and wrong in exactly the case
	# the construct exists for -- a gap, or a colour table, between the
	# headers and the pixels.
	if placement.located is not None:
		return _located_body(resolved, struct, placement, field, name)

	# `pad_to(n)`: the bytes from here to the next multiple of `n` (8.4,
	# decision 0043). There is nothing to show -- that is what padding is --
	# but it moves the cursor, and every member declared after it sits where
	# it leaves them.
	#
	# It was not handled at all, so the cursor walked straight past the
	# padding and `byte_run.trailer` was dissected wherever the run happened
	# to end. On a 14-byte run the generated C aligns to 16
	# (`situ_align_up_u32(offset, 4u, view.limit)`) and the walker reads 16;
	# this read 15, one byte early, and showed a value straddling the pad.
	# Relative to the current tvb rather than to the whole capture, which is
	# what C does with its own view base.
	if placement.pad_to:
		unit = placement.pad_to
		return [f"\t-- {placement.path}: pad to the next multiple of {unit}",
		        *seek,
		        *_run_checks(struct, placement,
		                     f"(({unit} - at % {unit}) % {unit})"),
		        f"\tat = at + (({unit} - at % {unit}) % {unit})"]

	# Before the nested-struct case. A run of records names a struct type and
	# is not one, and this used to reach the delimiter branch only because a
	# delimited member carried `array_count = 1` -- so the check below failed
	# for the wrong reason and the right thing happened by accident. Removing
	# that lie from the solver is what exposed it.
	if placement.delimiters:
		return _delimited(resolved, struct, placement, field, seek)

	# A VARINT's width is in its own bytes, and `byte_span` answers with the
	# scalar's MINIMUM -- one byte -- so the generic branch below showed a
	# three-byte SQLite varint as one, with the confidence of a decode, and
	# then declined every member after it. The decline was right and the row
	# was not: a wrong line is worse than a missing one, which is what
	# `_uncomputable` exists to say. The bytes are walked now, by the form's
	# own rules, so the members after it are placed too (26.932).
	decl = _one_varint(placement)
	if decl is not None:
		name = _lua(_local(struct, placement))
		return [
			f"\t-- {placement.path}: a varint, as wide as its own bytes say",
			*seek,
			f"\tlocal {name}_w, _, {name}_v = {_varint_name(decl)}(tvb, at)",
			# Where the bytes are no number, nothing after is placed: the
			# walker refuses the message there, and a cursor guessed past
			# it is the confident wrong line `_uncomputable` exists for.
			# Returned from rather than run to the frame's end, which
			# still drew a zero-length row for a run the number sized.
			f"\tif {name}_w == 0 then",
			*([f"\t\t{_CUT[0]}"] if _CUT else []),
			"\t\treturn at",
			"\tend",
			(f"\tsubtree:add({field}, tvb(at, {name}_w),"
			 f" {'situ_s64' if _signed_varint(placement) else 'situ_u64'}"
			 f"({name}_v))"),
			*_spelling_check(struct, placement, name),
			*_value_checks(resolved, struct, placement,
			               None if _signed_varint(placement)
			               else f"{name}_v", wraps=True),
			f"\tat = at + {name}_w",
		]
	if placement.varint is not None:
		return _varint_run(resolved, struct, placement, field, seek)

	if placement.kind == "tlv":
		walked = _tlv(struct, placement, field, seek)
		if walked is None:
			return _uncomputable(placement.path, "tag-length-value items"
			                     " whose grammar this dissector cannot"
			                     " render")
		return walked

	if placement.kind == "indexed":
		return _offset_table(resolved, struct, placement, field, seek)

	if placement.kind == "variant":
		return _variant(resolved, struct, placement, seek)

	if placement.repeat_while is not None:
		return _run(resolved, struct, placement, field, seek)

	# A nested struct gets its own dissector and its own subtree. Not a run
	# counted by arithmetic, `T x[n / 200]`, which has neither of the two
	# fields below and was dissected as one element, placing every member
	# after it wrong (26.188's shape, met by `unbounded_nest` in `edges`).
	if placement.type_name in resolved.structs and placement.array_count is None \
			and placement.sized_by is None and not data_sized(placement):
		nested = resolved.structs[placement.type_name]

		# A variable-size struct was handed `size_bytes`, which is its
		# *minimum* -- so a whole DNS name was dissected as its first byte and
		# every member after it placed on top of the rest. Its extent is a
		# question the bytes answer, and now one this file can ask.
		size = str(nested.layout.size_bytes)
		if not nested.layout.is_fixed_size:
			if not _extent_terms(resolved, nested):
				return _uncomputable(
					placement.path,
					f"one `{placement.type_name}` has no extent this"
					" dissector can compute")
			size = "size"

		lines = [f"\t-- {placement.path}", *seek]
		# Where it starts, for a field of it read later -- a member placed
		# by one, a rule over one -- whose offset is from here (26.1436).
		if placement.offset_bits is None \
				and _fields_named(struct, placement.name):
			begins = f"{_lua(_local(struct, placement))}_start"
			lines.append(f"\tlocal {begins} = at")
			_starts[placement.path] = begins
		# One with an offset table ends, to every reader, where the table
		# does, and its elements stand past that: it is handed what is left.
		window = "at" if _holds_a_table(resolved, nested) else f"at, {size}"
		dissect = (f"Dissector.get(\"{placement.type_name}\"):call("
		           f"tvb({window}):tvb(), pinfo, subtree)")
		measure = f"{_extent_name(nested)}(tvb, at)"
		if placement.arguments:
			# The child's reads go through `<type>_arg`, so the call is
			# made with this member's arguments set there (0068).
			got = _handing_call(
				struct, placement, "0", "function()"
				f" return {dissect} end")
			sized = _handing_call(struct, placement, "0",
			                      _extent_name(nested), "tvb", "at")
			if got is None or sized is None:
				return _uncomputable(placement.path, "an argument it is"
				                     " handed reads what this dissector"
				                     " cannot")
			dissect, measure = got, sized
		if size == "size":
			lines.append(f"\tlocal size = {measure}")
		# A struct that cannot be empty measured at none is a number the
		# frame cut (`may_be_empty`), as the readers take it.
		empty = size == "size" \
			and not traverse.may_be_empty(resolved.structs, nested.name)
		# And one that can be is not handed on at the frame's end: a tvb of
		# no bytes there is a Lua error, which a JSON member with nothing
		# after its colon was (26.1765).
		lines.extend([
			f"\tif tvb:len() >= at + {size}"
			+ (" and size > 0" if empty and _CUT else
			   " and at < tvb:len()" if size == "size" else "") + " then",
			f"\t\t{dissect}",
			*([f"\telse {_CUT[0]}"] if empty and _CUT or size != "size"
			  and _CUT else
			  [f"\telseif tvb:len() < at + size then {_CUT[0]}"] if _CUT
			  else []),
			"\tend",
			f"\tat = at + {size}",
		])
		return lines

	# Before `_repeated`, for the reason `_field` is: the bracket is a width.
	if placement.radix is not None:
		# One the message counts has a span of its least digits.
		span = byte_span(placement) if placement.is_fixed_size else None
		if span is not None:
			first, count = span
			# The digits as the value, over the whole width: shown as the
			# width's string, ustar's `chksum` -- six digits, a NUL and a
			# space -- drew Wireshark's "trailing stray characters" on
			# every header, measured with tshark (26.948).
			shown = (f", situ_padded_text(tvb, {first}, {count})"
			         if placement.radix_padded else "")
			return [
				f"\tsubtree:add({field}, tvb({first}, {count}){shown})",
				*(_digits_checks(resolved, struct, placement, str(first),
				                 str(count))
				  or _value_checks(resolved, struct, placement,
				                   _value_at(placement, None),
				                   _beyond(struct, first + count))),
				f"\tat = {first + count}",
			]
		# At an offset the walk decides, the same width from `at`. It fell
		# to `_repeated` and took `decimal u32 n[4]` for four u32s, sixteen
		# bytes where the digits are four -- unseen while the varint in
		# front of `edges.text_driver_moved` stopped the cursor (26.932).
		if placement.is_fixed_size and not placement.delimiters \
				and placement.size_bits % BITS_PER_BYTE == 0:
			digits = placement.size_bits // BITS_PER_BYTE
			shown = (f", situ_padded_text(tvb, at, {digits})"
			         if placement.radix_padded else "")
			asked = _digits_checks(resolved, struct, placement, "at",
			                       str(digits))
			return [
				f"\t-- {placement.path}: {digits} digits", *seek,
				f"\tif tvb:len() >= at + {digits} then",
				f"\t\tsubtree:add({field}, tvb(at, {digits}){shown})",
				*(f"\t{line}" for line in asked),
				"\tend",
				*([] if asked else
				  _value_checks(resolved, struct, placement,
				                _value_at(placement, "at"),
				                f"tvb:len() >= at + {digits}")),
				*([f"\tif at + {digits} > tvb:len() then{_bump()} end"]
				  if _CHECKED or _CUT else []),
				f"\tat = math.min(at + {digits}, tvb:len())",
			]

	# `data_sized` rather than `sized_by`, which holds a path and holds nothing
	# for `body[n + 1]`. Both asked the question themselves and both missed the
	# arithmetic form, so a run the data sizes was shown at its *minimum* --
	# one byte for `[n + 1]` -- and everything after it was placed on top of
	# its bytes. Silently: the note above the member still said "after a member
	# the data sizes", which is the one part of the output that was right.
	if data_sized(placement) or placement.array_count is not None:
		return _repeated(resolved, struct, placement, field, seek)

	# A bit field whose numbering runs from the least significant bit reads
	# its container the other way round: earlier bytes carry the less
	# significant bits, so the mask below applies to a LITTLE-endian
	# assembly. `add` reads big-endian and showed `usb_token.endpoint` --
	# four bits across a byte boundary -- as 4 where every other reading
	# says 14. Only a straddling field is affected: within one byte the two
	# assemblies are the same byte (26.375).
	#
	# And the other half: a BIT-PACKED field is assembled by its bit order
	# and never by `endian`, which orders whole-byte scalars -- the rule
	# every backend's load follows (`scalar.is_bit_packed`). An MSB-first
	# bit field in an `endian little` schema was assembled little-endian
	# here, and every straddling field of five layouts showed a number no
	# other reader gives (26.960).
	scalar = placement.scalar
	if scalar is not None and scalar.is_bit_packed:
		add = ("add_le" if placement.bit_order is ast.BitOrder.LSB_FIRST
		       and (placement.size_bits or 0) % BITS_PER_BYTE else "add")
	elif placement.bit_order is ast.BitOrder.LSB_FIRST \
			and (placement.size_bits or 0) % BITS_PER_BYTE:
		add = "add_le"
	else:
		add = "add_le" if placement.endian is ast.Endian.LITTLE else "add"
	# Where a marker decides, the message does: the method is chosen as
	# the member is shown (26.963).
	opener = f"subtree:{add}("
	order  = "true" if add == "add_le" else "false"
	if placement.marker is not None and not (scalar is not None
	                                         and scalar.is_bit_packed):
		little = _little(placement)
		if little is not None:
			opener = (f"subtree[{little} and \"add_le\" or \"add\"]"
			          "(subtree, ")
			order  = f"({little})"
	# A coded or sealed region the data sizes has no span, whatever its
	# minimum is: `byte_span` answers with `size_bits`, which for one is
	# the fixed part of its interior, and the member after it was placed
	# there -- `coded body(c) { u16 x; u8 data[n]; }` showed `k` two bytes
	# in for any `n` (26.965).
	span = (None if placement.kind in ("coded", "sealed")
	        and not placement.is_fixed_size else byte_span(placement))

	# The note the module docstring has promised since this backend was
	# written. `add` on a `ProtoField.bytes` shows the bytes whichever way it
	# is called, so the order argument is moot here -- what matters is that
	# the reader is told why they are looking at bytes rather than a number.
	note = ([f"\t-- {placement.path}: `endian native`. The capture does not"
	         " record which",
	         "\t-- machine wrote these, so they are shown as bytes rather"
	         " than guessed at."]
	        if _host_order(placement) else [])

	# Read at the frame's end and not at the cursor, which it leaves alone
	# (26.905).
	if placement.from_end is not None:
		back = placement.from_end
		wide = placement.size_bits // BITS_PER_BYTE
		return [
			f"\t-- {placement.path}: {back} bytes from the end of the frame",
			*note,
			f"\tif tvb:len() >= {back} then",
			"\t\t" + _timed(placement,
			                 f"{opener}{field}, tvb(tvb:len() - {back}, {wide}))",
			                 f"tvb:len() - {back}", str(wide), order),
			"\tend",
			*_value_checks(resolved, struct, placement,
			               _value_at(placement, f"tvb:len() - {back}"),
			               f"tvb:len() >= {back}",
			               exact=_exact_at(placement, f"tvb:len() - {back}")),
		]

	if span is None:
		# `byte_span` is None for a dynamic offset, and *where* it sits is the
		# only thing unknown -- how wide it is was never in doubt. Reported as
		# "no bytes of its own", which is a strange thing to say about a u16.
		width = _dynamic_width(placement)
		if width is None:
			# ...and where the *length* is an expression too, it is still a
			# run of bytes and the walk still has to step over it. A cpio
			# entry's padding is `align_up(110 + namesize, 4) - (110 +
			# namesize)`, and reporting "no bytes of its own" left `at` three
			# bytes short of the next entry for the whole archive.
			# Base "0": the fields this length reads are members of *this*
			# struct, at offsets from its own start, which is where the tvb
			# begins. `at` is the running cursor and would read the driver
			# from wherever the walk happens to have got to.
			length = _length(resolved, struct, placement, "0", "at")
			if length is None:
				return _uncomputable(placement.path,
				                     "a length this dissector cannot render")
			name = _lua(_local(struct, placement))
			return [
				f"\t-- {placement.path}: a length the data decides",
				*seek,
				# Never below zero: a length the message makes negative reads
				# as zero (14.2b), and `tvb(at, -12)` is the rest of the frame
				# in Wireshark, with the cursor moved back (26.1073).
				f"\tlocal {name}_n = math.max(0, {length})",
				# The declared length is the message's, so the frame need not
				# hold it. Advancing by it anyway walked a UDP header's cursor
				# sixteen bytes past an eight-byte packet -- and `consumed`
				# is what a caller chains dissectors on.
				f"\tif tvb:len() >= at + {name}_n then",
				f"\t\tsubtree:add({field}, tvb(at, {name}_n))",
				f"\t\tat = at + {name}_n",
				"\telse",
				"\t\tat = tvb:len()",
				*([f"\t\t{_CUT[0]}"] if _CUT else []),
				"\tend",
			]
		return [
			f"\t-- {placement.path}: after a member the data sizes",
			*note,
			*seek,
			f"\tif tvb:len() >= at + {width} then",
			"\t\t" + _timed(placement, f"{opener}{field}, tvb(at, {width}))",
			                 "at", str(width), order),
			*([f"\telse {_CUT[0]}"] if _CUT else []),
			"\tend",
			# A peeked member is SHOWN and not spent (0057): its lead is
			# gone -- `seek` took it -- and its own byte belongs to whatever
			# comes next, which is the arm a variant selects. Advancing here
			# put every member after it one byte late. Invisible in
			# `edges.kinded`, whose variant assigns `at` outright and
			# overwrote the mistake; visible in `example/json`, where the
			# discriminant is one this dissector cannot read, so the step
			# was all that was left and `value` reported a byte too many.
			*([] if placement.peek or placement.shares_byte
			  else [f"\tat = at + {width}"]),
			# Where it was read: `width` back, or here for one not spent.
			*(_value_checks(resolved, struct, placement,
			                _value_at(placement, "at"),
			                f"tvb:len() >= at + {width}",
			                exact=_exact_at(placement, "at"))
			  if placement.peek or placement.shares_byte else
			  _value_checks(resolved, struct, placement,
			                _value_at(placement, f"at - {width}"),
			                "at <= tvb:len()",
			                exact=_exact_at(placement, f"at - {width}"))),
		]

	first, count = span
	return [
		*note,
		"\t" + _timed(placement, f"{opener}{field}, tvb({first}, {count}))",
		              str(first), str(count), order),
		*_value_checks(resolved, struct, placement,
		               _value_at(placement, None),
		               _beyond(struct, first + count),
		               exact=_exact_at(placement, None)),
		# `peek` for the reason above. This branch appears to be
		# unobservable rather than merely untested: a peeked member is
		# always a discriminant, a variant either follows and assigns `at`
		# outright or cannot read it, and a discriminant at a static offset
		# is always readable. Sabotaging it leaves the suite green. Carried
		# anyway, because two branches of one rule that disagree are how the
		# reachable one gets "fixed" back to the wrong answer later.
		f"\tat = {first if placement.peek or placement.shares_byte else first + count}",
	]


def _region_length(resolved: ResolvedSchema, struct: ResolvedStruct,
		region: Placement, base: str, where: str) -> str | None:
	"""A coded or sealed region's bytes on the wire, in Lua (26.965).

	The backends' rule, `traverse.region_extent`: the interior's extent --
	its fixed part and each member the data sizes -- put through the
	codec's expansion, in the same integer arithmetic C's
	`_region_length` uses. None where that rule has no closed form, or
	where the interior's extent is versioned, and the caller declines.
	"""
	codec = _CODECS.get(region.type_name or "")
	rule  = traverse.region_extent(struct, region, codec, resolved.structs)
	if rule is None or rule.version is not None:
		return None
	parts = [str(rule.constant)]
	for member in rule.variable:
		# A number inside the region is the codec's output on the wire, so
		# nothing it says is a length: every reader declines what follows,
		# and this read a varint out of ciphertext and called the tag cut
		# short (26.1769).
		if member.varint is not None:
			return None
		# To the frame's end, less what follows, from where the run starts:
		# the region's own start and what stands before the run in it, which
		# an encoding that changes the length does not say (26.1762).
		starts = where
		if member.sized_by == "remaining" and member.size_expr is None:
			if rule.kind != "preserving" or len(rule.variable) > 1 \
					or member.offset_bits is None \
					or region.offset_bits is None:
				return None
			starts = _at(where, (member.offset_bits - region.offset_bits)
			             // BITS_PER_BYTE)
		length = _length(resolved, struct, member, base, starts)
		if length is None:
			return None
		parts.append(f"({length})")
	inner = "(" + " + ".join(parts) + ")"
	if rule.kind == "preserving":
		return inner
	if rule.kind == "add":
		return f"({inner} + {rule.add})"
	if rule.kind == "ratio":
		return f"math.floor({inner} * {rule.out} / {rule.into})"
	return (f"(math.floor(({inner} + {rule.group_in - 1}) / {rule.group_in})"
	        f" * {rule.group_out})")


def _dynamic_width(placement: Placement) -> int | None:
	"""A fixed-width member's bytes, where its offset is not fixed."""
	if placement.scalar is None or placement.array_count is not None:
		return None
	if not placement.is_fixed_size or placement.size_bits % BITS_PER_BYTE:
		return None
	return placement.size_bits // BITS_PER_BYTE



def _bytes_call(placement: Placement, at: str, width: str,
		of: str = "") -> str:
	"""A `number`'s value (26.1983) in `width` bytes from `at`: a Lua number,
	or OF them, Wireshark's `UInt64` or `Int64`."""
	assert placement.scalar is not None
	asked = (f"tvb, {at}, {width},"
	         f" {'true' if placement.radix == ast.BYTES_LOW else 'false'},"
	         f" {'true' if placement.scalar.signed else 'false'},"
	         f" {placement.scalar.bits}")
	return f"situ_bytes64({of}, {asked})" if of else f"situ_bytes({asked})"


def _shown_number(placement: Placement, at: str, width: str) -> str:
	"""What a `number`'s row is handed after its bytes, which Wireshark does
	not read as one; nothing for any other member."""
	if not placement.is_bytes or placement.scalar is None:
		return ""
	wide = "Int64" if placement.scalar.signed else "UInt64"
	return ", " + _bytes_call(placement, at, width,
	                          wide if placement.scalar.bits > 32 else "")


def _digits_value(placement: Placement, spot: str,
		width: str | None) -> str | None:
	"""What a number written in WIDTH bytes from `spot` spells, 0 where it
	spells none; a delimited one is as wide as its scan says."""
	if placement.delimiters:
		width = f"({_scan_call(placement, spot)})"
	if width is None:
		return None
	if placement.is_bytes:
		return _bytes_call(placement, spot, width)
	plus   = ", true" if placement.radix_signs & 1 else ""
	helper = ("situ_digits_padded" if placement.radix_padded
	          else "situ_digits")
	return f"{helper}(tvb, {spot}, {width}, {placement.radix}{plus})"


def _digit_width(placement: Placement, base: str) -> str | None:
	"""How many bytes a number written in them has, its struct starting at
	BASE: as many as the schema states, or as the message says -- the fewest
	it may have were read, so `u8 d[v]` after `decimal u32 v[n]` was none
	(26.1983). None where the count is not to be read from there."""
	if placement.is_fixed_size:
		return str((placement.size_bits or 0) // BITS_PER_BYTE)
	first, *rest = placement.path.split(".")
	structs = _RULED[0][1].structs if _RULED else {}
	struct  = structs.get(first)
	if struct is None or not rest or "remaining" in (
			placement.size_expr or placement.sized_by or "remaining"):
		return None
	if len(rest) == 1:
		return _counted_count(struct, placement, base)
	# In a struct inside it, whose own fields say it.
	for name in rest[:-1]:
		held = next((one for one in own_members(struct)
		             if one.name == name), None)
		struct = structs.get(held.type_name or "") if held else None
		if struct is None:
			return None
	inner = next((one for one in own_members(struct)
	              if one.name == rest[-1]), None)
	if inner is None or inner.offset_bits is None \
			or placement.offset_bits is None:
		return None
	start = (placement.offset_bits - inner.offset_bits) // BITS_PER_BYTE
	with _capturing():
		return _counted_count(struct, inner, _at(base, start))


def _scan_call(placement: Placement, at: str,
		end: str = "tvb:len()") -> str:
	"""`situ_scan(...)` for one member, from `at`, as far as `end`.

	Shared with `_delimited` so that the scan a length expression performs
	and the scan the member's own row performs cannot describe the member
	differently -- which is the shape of every defect in this file today.
	"""
	alts = ", ".join("{" + ", ".join(str(byte) for byte in one) + "}"
	                 for one in placement.delimiters)
	cap  = (end if placement.delimiter_cap is None
	        else f"math.min({at} + {placement.delimiter_cap}, {end})")
	quote  = ("nil" if placement.delimiter_quote is None
	          else str(placement.delimiter_quote))
	escape = ("nil" if placement.delimiter_escape is None
	          else str(placement.delimiter_escape))
	return f"situ_scan(tvb, {at}, {{{alts}}}, {cap}, {quote}, {escape})"


def _footprint_call(placement: Placement, at: str) -> str:
	"""How many bytes a delimited member occupies from `at`, in Lua.

	`_scan_call`'s content length, and the delimiter where it was found and
	the member owns it -- what `_delimited` advances by, as an expression.
	Without it a struct holding a delimited member had no extent here, so
	an HTTP header line could not be an element of anything this walks.
	"""
	consumed = "true" if placement.delimiter_consumed else "false"
	return f"situ_footprint({consumed}, {_scan_call(placement, at)})"


def _terminators(placement: Placement) -> str:
	"""A run's terminators as a Lua table of byte tables."""
	return "{" + ", ".join("{" + ", ".join(str(byte) for byte in one) + "}"
	                       for one in placement.delimiters) + "}"


def _record_walk(resolved: ResolvedSchema, placement: Placement,
		element: ResolvedStruct, dissect: str | None,
		unended: tuple[str, str] | None = None) -> list[str]:
	"""A run of records to its terminator, walked from `at` (26.930).

	The walk every reader makes: where a terminator stands the run ends,
	stepping past the longest one only where the run owns it; elsewhere an
	element starts, is measured, and is dissected when `dissect` names the
	call. An element of no extent or one the frame does not hold ends the
	walk, the two bounds every generated walk carries (invariant 24).
	`unended` is a flag's name and the statement raised where the walk
	stopped and no terminator stood (26.1731).
	"""
	# Past the element's lead, where it has one (26.995): the whitespace
	# before `)` is the lead of an element that turned out to be the
	# terminator. See `traverse.element_lead`.
	lead = traverse.element_lead(resolved.structs, placement)
	past = ([f"\t\tlocal past = situ_skip(tvb, at, {{"
	         + ", ".join(str(one) for one in lead) + "})"] if lead else [])
	flag, unended_raise = unended if unended is not None else ("", "")
	# `until D max N` ends within N bytes (26.2048): a terminator past them is
	# not this run's, which `unended` says.
	cap = placement.delimiter_cap
	return [
		*([f"\tlocal {flag} = false"] if flag else []),
		*([f"\tlocal run_end = at + {cap}"] if cap is not None else []),
		"\twhile at < tvb:len() do",
		*past,
		f"\t\tlocal took = situ_stands(tvb, at{' + past' if lead else ''},"
		f" {_terminators(placement)})",
		"\t\tif took > 0" + ("" if cap is None else
		                  f" and at{' + past' if lead else ''} + took <= run_end")
		+ " then",
		*(["\t\t\tat = at + past"] if lead else []),
		*(["\t\t\tat = at + took"] if placement.delimiter_consumed else
		  ["\t\t\t-- `before`: the terminator is the next member's"]),
		*([f"\t\t\t{flag} = true"] if flag else []),
		"\t\t\tbreak",
		"\t\tend",
		f"\t\tlocal size = {_element_stride(resolved, element)}",
		# `| end` lets an element the frame cuts end the run, where the
		# readers do not ask how it ended (`asks_its_end`): id3's frames
		# stop at the tag's padding.
		*_stop_short(resolved, element, traverse.asks_its_end(placement)),
		*(["\t\tif at + size > run_end then break end"]
		  if cap is not None else []),
		*([f"\t\t{dissect}"] if dissect else []),
		"\t\tat = at + size",
		*_next_index(placement, "\t\t"),
		"\tend",
		*([f"\tif not {flag} then",
		   f"\t\t{unended_raise}",
		   "\tend"] if flag else []),
	]


def _at(base: str, offset: int) -> str:
	"""`base + offset`, without the halves that are zero."""
	if base == "0":
		return str(offset)
	return base if offset == 0 else f"{base} + {offset}"


#: Length fields the body being written has read at the cursor: path -> local.
#: Empty outside `_dissector`, because only its walk has a cursor (26.900).
_captured: dict[str, str] = {}

#: A field of five to eight bytes a rule reads, recorded as a `UInt64` at
#: the cursor where only the walk knows its place: path -> local. Apart
#: from `_captured`, whose locals are Lua numbers.
_captured_wide: dict[str, str] = {}

#: A member a rule asks the size of, measured by the body as the cursor's
#: move across it: name -> local (26.1622).
_measured: dict[str, str] = {}


def _sized_by_rule(struct: ResolvedStruct,
		members: list[Placement]) -> set[str]:
	"""The members of `struct` a rule of its own asks `size(...)` of, or a
	`sum(...)` of at no fixed place, that the body's cursor passes: not one
	placed by `at`, which moves nothing, nor one only some versions carry
	(26.1622, 26.1629)."""
	def asked(call: str) -> set[str]:
		return {name for when in _MESSAGES.get(struct.name, [])
		        for name in re.findall(rf"\b{call}\(\s*(?:"
		                               + re.escape(struct.name)
		                               + r"\.)?(\w+)\s*\)",
		                               expr_to_source(when.expr))}
	sized, summed = asked("size"), asked("sum")
	# A run a `sum` reads where only the walk knows its start (26.1629).
	# And one an element is read of (26.1895).
	summed |= {run for source in (
		           *(text for entry in struct.entries
		             for text in traverse.sources_read(entry.placement)),
		           *struct.layout.let_sources)
	           for run, _ in elements_named(source)}
	return {held.path for held in members
	        if (held.name in sized
	            or held.name in summed and held.offset_bits is None)
	        and held.located is None and held.since is None}

#: Where a nested struct the body passed at a measured offset starts: member
#: path -> local. Its fields' `offset_bits` are from that start (26.1436).
_starts: dict[str, str] = {}


def _fields_named(struct: ResolvedStruct, member: str) -> bool:
	"""Whether anything in `struct` reads a field of its member `member` --
	a size, a discriminant, an argument, an `at` or a `when` -- so that the
	body has a reason to record where it starts. A local nobody reads is a
	slot of the two hundred Lua gives a function (26.518)."""
	said = " ".join([
		*(held.sized_by or held.size_expr or held.discriminant
		  or held.located or "" for held in (entry.placement
		                                      for entry in struct.entries)),
		*(source for entry in struct.entries
		  for _, source in entry.placement.arguments),
		*(expr_to_source(when.expr)
		  for when in _MESSAGES.get(struct.name, [])),
		# And what a named value reads (26.1948).
		*struct.layout.let_sources, *struct.layout.let_elements])
	return re.search(rf"\b{re.escape(member)}\.", said) is not None


def _base_of(struct: ResolvedStruct, placement: Placement) -> str | None:
	"""What a nested field's `offset_bits` is measured from: `"0"`, the
	struct's own start, where every member holding it has a constant
	offset; the local holding where the innermost one that does not
	starts, where the body recorded it; None where nothing did.

	`zip`'s `archive.end` follows a run, so `end.cd_offset`'s 16 is from
	`end` -- and the dissector read byte 16 of the archive for it, placing
	the central directory wherever that pointed (26.1436)."""
	parts = placement.path.split(".")
	base = "0"
	for depth in range(2, len(parts)):
		holder = ".".join(parts[:depth])
		held = next((entry.placement for entry in struct.entries
		             if entry.placement.path == holder), None)
		if held is not None and held.offset_bits is None:
			got = _starts.get(holder)
			if got is None:
				return None
			base = got
	return base


def _capturable(struct: ResolvedStruct,
		members: list[Placement]) -> list[Placement]:
	"""What drives a later member from an offset the message decided.

	`u8 n; u8 s[n]; u16 m; u8 t[m];` has `m` where only the walk knows, so
	no constant offset reads it. Everything after `t` then went unshown, and
	that is most formats past their first variable member.
	"""
	# And what a variant switches on: `cluster` peeks a byte after a
	# varint ID, at an offset only the walk knows, and its variant was
	# declined as reading what this cannot (26.932).
	# And what a member hands its child (0068): DNS hands every `rdata`
	# arm `size = rdlength`, past an owner name only the walk measures, and
	# the variant was declined as having an arm of no length.
	# And what a `when` reads: pcapng's `trailing_length` sits behind the
	# block's body, and the rule comparing it with `total_length` was
	# declined as reading what this cannot (26.1435).
	# And what sizes a member inside a region: keystore's `sealed` holds
	# `plaintext[length]`, its `length` behind a variant, and neither the
	# region nor the tag after it was shown (26.1767).
	inside = [entry.placement for entry in struct.entries
	          if any(entry.placement.path.startswith(f"{held.path}.")
	                 for held in members if held.kind in ("sealed", "coded")
	                 and traverse.stated_region(held) is None)]
	driving = " ".join([*(held.sized_by or held.size_expr or held.discriminant
	                      or "" for held in [*members, *inside]),
	                    *(source for entry in struct.entries
	                      for _, source in entry.placement.arguments)])
	ruled = " ".join(expr_to_source(when.expr)
	                 for when in _MESSAGES.get(struct.name, []))
	# And the version its later members ask, behind a run (26.1795).
	asked = " ".join(held.version_field or "" for held in members if held.since)
	named = f"{driving} {ruled} {asked}"
	# A signed one only for a rule, which `_over_fields` reads through
	# `situ_signed`: png's `pcal_body.zero` and `most` follow a name, and
	# `empty_range` comparing them was a comment. A signed length or
	# discriminant is still left to decline where it was.
	return [held for held in members
	        if _varint_value(held) is not None and held.offset_bits is None
	        and re.search(rf"\b{re.escape(held.name)}\b", named)
	        # And a number written in digits or bytes, wherever its width is
	        # to be read: nothing after `d[v]` was shown where `v` followed a
	        # run (26.1983).
	        or held.kind == "field" and held.radix is not None
	        and held.offset_bits is None and held.scalar is not None
	        and held.scalar.bits <= 32
	        and (not held.scalar.signed or held.is_bytes)
	        and not (held.scaled or held.trimmed or held.skip)
	        and held.located is None and held.since is None
	        and "remaining" not in (held.size_expr or held.sized_by or "")
	        and re.search(rf"\b{re.escape(held.name)}\b", named)
	        or held.kind == "field" and held.scalar is not None
	        and held.offset_bits is None and held.array_count is None
	        and (not held.scalar.signed
	             or re.search(rf"\b{re.escape(held.name)}\b", ruled)
	             and not re.search(rf"\b{re.escape(held.name)}\b", driving))
	        and held.radix is None
	        and held.located is None
	        and (held.since is None or _version_test(struct, held) is not None)
	        and held.size_bits in (8, 16, 24, 32)
	        and not _host_order(held)
	        and held.marker is None
	        and re.search(rf"\b{re.escape(held.name)}\b", named)]


def _wide_capturable(struct: ResolvedStruct,
		members: list[Placement]) -> list[Placement]:
	"""A field of five to eight bytes a rule of the struct reads, where only
	the walk knows its place (26.1621).

	`_capturable` keeps Lua numbers, exact below 2^53; a `u64` past a
	variable member was then read by no one, and every rule naming it was a
	comment -- two in three of two hundred drawn rules, behind one
	delimited name. `_rule_wide` reads it as the `UInt64` recorded here.
	"""
	ruled = " ".join(expr_to_source(when.expr)
	                 for when in _MESSAGES.get(struct.name, []))
	return [held for held in members
	        if held.kind == "field" and held.scalar is not None
	        and held.offset_bits is None and held.array_count is None
	        and 32 < held.size_bits <= 64
	        and held.located is None and held.since is None
	        and re.search(rf"\b{re.escape(held.name)}\b", ruled)]


def _capture_line(placement: Placement, spot: str,
		there: str | None = None, base: str = "0") -> str:
	"""`local <name>_value = ...`, a length's driver read where it stands.

	Shared by a dissector's body, where it stands at `at`, and an extent
	function, where it stands at the running `n`, and recorded in
	`_captured` so that `_read` names the local rather than an offset. Zero
	where its version, asked by `there`, has not got it (26.1792).
	"""
	name = f"{_lua(placement.name)}_value"
	_captured[placement.path] = name
	# Where its lead ends, for a member that skips one: read at the cursor,
	# JSON's `kind` read the space in front of `[` and chose the number arm
	# for an array (26.938).
	if placement.skip:
		lead = "{" + ", ".join(str(one) for one in placement.skip) + "}"
		spot = f"{spot} + situ_skip(tvb, {spot}, {lead})"
	decl = _varint_value(placement)
	if decl is not None:
		return f"local {name} = select(2, {_varint_name(decl)}(tvb, {spot}))"
	if placement.radix is not None:
		# From the spot, whose struct starts where its driver is read.
		value = _digits_value(placement, spot, _digit_width(placement, base))
		if value is None:
			del _captured[placement.path]
			return f"-- {placement.path}: a count this cannot read here"
		return f"local {name} = {value}"
	little = "true" if placement.endian is ast.Endian.LITTLE else "false"
	if placement.from_end is not None:
		spot = f"tvb:len() - {placement.from_end}"
	value = _as_number(placement,
	                   f"situ_uint(tvb, {spot}, "
	                   f"{placement.size_bits // BITS_PER_BYTE}, {little})")
	return f"local {name} = " + (value if there is None
	                             else f"({there}) and {value} or 0")


def _read(placement: Placement, base: str) -> str | None:
	"""Reading one field's value in Lua, from `base`: the number it holds,
	so packed decimal's digits (26.1428). A captured local holds that
	already."""
	if placement.path in _captured:
		return _captured[placement.path]
	bits = _read_bits(placement, base)
	return None if bits is None else _as_number(placement, bits)


def _read_bits(placement: Placement, base: str) -> str | None:
	"""Reading one field's bits in Lua, from `base`.

	Arithmetic rather than a bit library. Wireshark ships Lua BitOp in most
	builds and not in all of them, and a dissector that fails to load is worse
	than one that divides: these are field widths, not hot code.
	"""
	if placement.path in _captured:
		return _captured[placement.path]
	# A varint's value is what it spells, which only a walk of its bytes
	# says. At a fixed offset, from the byte it starts in -- the one it
	# shares with the fields before it, for the forms that share one.
	decl = _varint_value(placement)
	if decl is not None and placement.offset_bits is not None:
		start = placement.offset_bits // BITS_PER_BYTE
		return f"select(2, {_varint_name(decl)}(tvb, {_at(base, start)}))"
	if placement.scalar is None or placement.offset_bits is None:
		return None

	width = placement.size_bits
	off   = placement.offset_bits

	if off % BITS_PER_BYTE == 0 and width % BITS_PER_BYTE == 0:
		first = off // BITS_PER_BYTE
		count = width // BITS_PER_BYTE

		# Digits are parsed, not loaded. `tvb(94, 8):uint()` over eight ASCII
		# characters is a number nobody wrote -- and Wireshark's `uint` tops
		# out at four bytes, so for a cpio header it is an error rather than a
		# wrong answer. Lua's own `tonumber` takes the base.
		if placement.radix is not None:
			# ...and never negative. Lua's `tonumber` takes a leading minus,
			# so four bytes reading "-26" gave a length of -26, an offset of
			# -48, and `tvb(-48, 2)` -- an arithmetic-on-nil out of the
			# harness rather than a short field. A text number in situ is
			# digits (8.6.2); the compiled backends have no sign to read and
			# this had one.
			#
			# A DELIMITED one is as wide as its digits and `count` above is
			# the scalar's width, so this read a fixed two-byte window at
			# the member's start. `texty` is `decimal u16 count until
			# "\r\n"` driving `u8 body[count]`, and a frame declaring 123
			# was dissected as 12 -- a valid message, every member after the
			# run placed on the wrong bytes, and Lua's `tonumber` tolerating
			# a trailing `\r` is the only reason one and two digits worked.
			#
			# Scanned inline rather than declined: the parentheses truncate
			# `situ_scan` to its first return, and the helper is emitted for
			# any schema that has a delimiter to scan for.
			spot = _at(base, first)
			return _digits_value(placement, spot,
			                     _digit_width(placement, base))

		if _host_order(placement):
			return None		# no answer a capture can give
		little = _little(placement, base)
		if little is None or (count > 4 and placement.marker is not None):
			return None
		if count > 4:
			# `uint` tops out at four bytes, so a wider one is two reads
			# and arithmetic: exact as a Lua 5.4 integer, and as near as a
			# float is in 5.2. Matroska's `wide_cluster` switches on a
			# peeked u64 -- the unknown size, 0x01FFFFFFFFFFFFFF -- and was
			# declined as reading what this cannot (26.939).
			if count > 8 or placement.scalar is None:
				return None
			rest = count - 4
			if placement.scalar.signed:
				# The top word sign-extended, then the low one added: exact
				# as a Lua 5.4 integer and below 2^53 in 5.2. A switch on
				# an `i64` was declined for it (26.1429).
				if little == "true":
					high = f"situ_uint(tvb, {_at(base, first + 4)}, {rest}, true)"
					low  = f"situ_uint(tvb, {_at(base, first)}, 4, true)"
				else:
					high = f"situ_uint(tvb, {_at(base, first)}, {rest}, false)"
					low  = f"situ_uint(tvb, {_at(base, first + rest)}, 4, false)"
				return (f"situ_swide({high}, {low}, {1 << (8 * rest - 1)},"
				        f" {1 << (8 * rest)})")
			if little == "true":
				return (f"situ_wide(situ_uint(tvb, {_at(base, first + 4)},"
				        f" {rest}, true), situ_uint(tvb,"
				        f" {_at(base, first)}, 4, true))")
			if rest == 4:
				return (f"situ_wide(situ_uint(tvb, {_at(base, first)}, 4,"
				        f" false), situ_uint(tvb, {_at(base, first + 4)}, 4,"
				        f" false))")
			return (f"(situ_uint(tvb, {_at(base, first)}, 4, false) *"
			        f" {1 << (8 * rest)} + situ_uint(tvb,"
			        f" {_at(base, first + 4)}, {rest}, false))")
		return f"situ_uint(tvb, {_at(base, first)}, {count}, {little})"

	# A bit field, and only one that sits inside a single byte: a straddling
	# one is refused rather than guessed at, and no length field straddles.
	position = placement.bit_position
	if position is None or position.straddles:
		return None

	# The byte from `offset_bits`, as every whole-byte read here is:
	# `bit_position.byte` counts from the field's own struct, so GIF's
	# `screen.global_table` was read at byte 4 of the file where the screen
	# puts it at 10, and the colour table counted none (26.1615).
	if off % BITS_PER_BYTE != position.offset_in_byte:
		return None
	byte = f"situ_uint(tvb, {_at(base, off // BITS_PER_BYTE)}, 1, false)"
	if position.shift:
		byte = f"math.floor({byte} / {1 << position.shift})"
	return f"({byte} % {1 << position.width})"


#: Every `const` the schema declares, so an expression naming one folds rather
#: than reaching Lua as a global. Set once per `generate`, because a dissector
#: is rendered for one schema at a time and threading it through nine call
#: sites would be nine parameters for one dictionary.
_CONSTS: dict[str, int] = {}

#: Each enum's members by name, for an expression that names one.
_ENUMS: dict[str, dict[str, int]] = {}

#: Each byte-run enum's arms, for a variant switching on one (26.1468).
_BYTE_ENUMS: dict[str, dict[str, bytes]] = {}

#: The schema being rendered, for `_experts`, which is handed a struct
#: alone (26.1485).
_RESOLVED: list[ResolvedSchema] = []

#: `run.path grammar` for each `matches(s.f, g)` the struct body answered
#: (26.1493), which `_same_reads` names.
_ANSWERED: set[str] = set()

#: Every struct, for what a member hands its type, set beside `_CONSTS`.
_STRUCTS: dict[str, ResolvedStruct] = {}

#: Every codec, for a region's expansion (26.965).
_CODECS: dict[str, ast.CodecDecl] = {}
#: Each struct's `let`s (26.1056), which the body shows as generated rows
#: where `_let_value` can compute them exactly (26.1060).
_LETS: dict[str, "list[ast.Let]"] = {}
#: Each struct's integer fields as ranges, which order a `let`'s comparison
#: (26.1431).
_ORDERABLE: dict[str, "dict[str, Interval]"] = {}

#: The tags each struct's dissector checks, by struct name (26.1031).
_CHECKED: dict[str, list["Checked"]] = {}

#: Whether some checked tag covers the message before it (26.1050), which
#: is what the root helper and the entry bookkeeping are emitted for.
_ROOTED = False

#: The message a `covers(before)` checksum sums from its first byte. A nested
#: dissector is handed a sub-tvb whose offset 0 is its own struct's, and
#: Wireshark's Lua gives no way from one back to the message's -- which is
#: itself usually a lower layer's sub-tvb. So the outermost call records the
#: message's tvb and its offset, and every nested call goes through
#: `situ_root.call`, which says it is nested. One local, since `edges`
#: has met the main chunk's two hundred before (26.518).
ROOT_HELPER = [
	"",
	"-- The message, recorded where the outermost dissector is entered: a",
	"-- checksum over everything before it sums from its first byte, and a",
	"-- member counted from a struct it is carried in is read in it.",
	"local situ_root = { nested = false, message = nil, base = 0, deep = {} }",
	"situ_root.call = function (into, tvb, pinfo, tree)",
	"\tlocal was = situ_root.nested",
	"\tsitu_root.nested = true",
	"\tlocal got = into(tvb, pinfo, tree)",
	"\tsitu_root.nested = was",
	"\treturn got",
	"end",
]

#: A depth for a struct reached through a member placed by `at`, which
#: nothing else bounds (26.1612); dropped from a file that calls it nowhere.
WITHIN_HELPER = [
	"-- A struct reached through a member placed by `at` that may hold",
	"-- itself, `depth` deep at most, as its `[limit]` says.",
	"situ_root.within = function (name, depth, f)",
	"\tlocal was = situ_root.deep[name] or 0",
	"\tif was >= depth then",
	"\t\treturn 0",
	"\tend",
	"\tsitu_root.deep[name] = was + 1",
	"\tlocal ok, got = pcall(f)",
	"\tsitu_root.deep[name] = was",
	"\tif not ok then",
	"\t\terror(got, 0)",
	"\tend",
	"\treturn got",
	"end",
]


#: Every `endian_marker`, for the literal a governed member is compared against.
_MARKERS: dict[str, ast.EndianMarkerDecl] = {}


def _little(placement: Placement, base: str = "0") -> str | None:
	"""Whether `placement` reads little-endian, as a Lua boolean expression.

	`true` or `false` where the schema decides. Where an `endian_marker`
	does, the message decides, and this read the member big-endian whatever
	the marker said: a little-endian TIFF showed `magic` as 10752, and a
	pcap file's `version_major` as 512 (26.963). So the marker is read
	here, big-endian as every reader reads one, and compared against its
	`little` literal -- or, where the struct takes its order as an argument
	(26.961), the argument is.

	None where the marker is somewhere this cannot read from the struct's
	own frame, and the caller declines as for any read it cannot make.
	"""
	if placement.marker is None:
		return "true" if placement.endian is ast.Endian.LITTLE else "false"
	owner = _STRUCTS.get(placement.path.partition(".")[0])
	if owner is None:
		return None
	given = traverse.marker_argument(owner, placement)
	if given is not None:
		littles = _little_literals(_MARKERS.get(given.type_name or ""))
		if not littles:
			return None
		held = f"{_lua(owner.name)}_arg.{_lua(given.name)}"
		return "(" + " or ".join(f"{held} == {one}" for one in littles) + ")"
	marker = next((held for held in own_members(owner)
	               if held.kind == "marker" and held.name == placement.marker),
	              None)
	decl    = None if marker is None else _MARKERS.get(marker.type_name or "")
	# The literals as the packer takes them for the walkers' table.
	littles = _little_literals(decl)
	if marker is None or not littles or marker.offset_bits is None \
			or marker.offset_bits % BITS_PER_BYTE \
			or marker.size_bits not in (8, 16, 24, 32):
		return None
	held = (f"situ_uint(tvb, {_at(base, marker.offset_bits // BITS_PER_BYTE)},"
	        f" {marker.size_bits // BITS_PER_BYTE}, false)")
	return "(" + " or ".join(f"{held} == {one}" for one in littles) + ")"


def _little_literals(decl: ast.EndianMarkerDecl | None) -> list[int]:
	"""Every literal value that says little, where all are plain numbers:
	a format may write more than one for an order (26.975)."""
	if decl is None:
		return []
	found = [getattr(one, "value", None) for one in decl.literals("little")]
	return [int(one) for one in found if one is not None] \
		if all(one is not None for one in found) else []


#: Operators the schema has and Lua either spells differently or does not have,
#: on the oldest Lua this backend targets (decision 0021: Wireshark bundles 5.2
#: in older builds, and a dissector that fails to load is worse than one that
#: divides).
#:
#:   `/`   Lua divides in floating point. `tvb(at, 2.5)` is not a short read,
#:         it is `bad argument #1 to 'format'` at the first packet.
#:   `^`   is exponentiation, not exclusive or. `(units ^ 1) + 1` is a number
#:         Lua computes happily and nobody meant -- the one silently wrong
#:         answer in this list.
#:   `<< >> & |`  arrived in Lua 5.3. This file reads bit-packed fields with
#:         arithmetic for that reason; an expression is no different.
#:
#: 26.37 recorded that no schema in this repository has a bare `/`. It was true
#: of `example/`, and `test/schema/edges.situ` has one in every operator on
#: this list -- which is what it is for. Nothing reached them, because until
#: now every member sized by arithmetic was declined for a different reason.
#: `&&` and `||` are not on it: `translate_operators` renders those as `and`
#: and `or`, and every `while` condition in this repository has one -- the
#: first version of this matched the halves and declined every run walk in the
#: file.
_UNSPELLABLE = re.compile(r"/|\^|<<|>>|(?<!&)&(?!&)|(?<!\|)\|(?!\|)")
#: situ's `!x`, which is Lua's `not` and no operator of its own (26.1981).
_A_NOT = re.compile(r"!(?!=)")
_A_TRUTH = re.compile(r"[<>!]|==|&&|\|\|")


def _let_under(struct: ResolvedStruct, let: "ast.Let", most: int) -> bool:
	"""Whether what a named value is made of keeps it from 0 to `most`."""
	schema, resolved = _RULED[0]
	decl = next(one for one in schema.structs() if one.name == struct.name)
	got  = let_interval(let.expr, traverse.let_ranges(struct, decl),
	                    resolved.layout.env.named_constants)
	return got is not None and got.lo_known and got.lo >= 0 \
		and got.hi is not None and got.hi <= most


def _let_bits(let: "ast.Let") -> tuple[int, bool]:
	scalar = let.type_ref.scalar
	assert scalar is not None
	return scalar.bits, scalar.signed


def _let_value(struct: ResolvedStruct, let: "ast.Let",
		base: str = "0") -> str | None:
	"""A named value as Lua arithmetic, where that is exactly the backends'
	answer, or None (26.1060).

	The backends compute modulo 2^64 and hold the result to its width; Lua
	here computes in numbers exact to 2^53 and has no bit operators
	(0021). The two agree where the value can only set bits the width
	holds, below 2^53 and clear of a signed value's sign bit -- which
	`_bit_range` proves from the fields' widths alone, and which is the
	shape a value assembled from two places has: `.mfa`'s 48-bit offset,
	`(high << 32) | low`. Anything else is declined rather than shown wrong.
	"""
	bits, signed = _let_bits(let)
	widths = {entry.placement.path[len(struct.name) + 1:]:
	          entry.placement.size_bits
	          for entry in struct.entries
	          if entry.placement.scalar is not None
	          and not entry.placement.scalar.signed}
	held = _bit_range(let.expr, widths)
	if held is None or held[1] > min(bits - (1 if signed else 0), 53):
		return None
	return _number_over(struct, expr_to_source(let.expr), base,
	                    tree=let.expr)


def _let_wide(struct: ResolvedStruct, let: "ast.Let",
		raw: bool = False, base: str = "0") -> str | None:
	"""A named value in Wireshark's `UInt64`, held to its width, or None
	(26.1112).

	Where `_let_value` declines -- a subtraction, a variable shift, a
	product that wraps -- the value is still computable exactly: `UInt64`
	is in every Wireshark's Lua, Lua 5.2's included (0021), and does the
	backends' modulo-2^64 arithmetic. A field of at most 32 bits reads as
	a Lua number and is widened; a wider one -- five to eight whole bytes
	-- reads as two words put together in a `UInt64` (26.1151), since its
	Lua number is a double and inexact past 2^53. A text number or a
	token is declined, whose reads are their own; everything else spells
	through `traverse.let_source` with the guards every reader uses.

	The result is held to the value's width as the getters hold it: a
	`u64` is the `UInt64` itself, a narrower one its masked low word, a
	signed one sign-extended from its top bit.
	"""
	bits, signed = _let_bits(let)
	reads: dict[str, str] = {}
	wide: dict[str, str] = {}
	for entry in struct.entries:
		placement = entry.placement
		local = placement.path[len(struct.name) + 1:]
		if placement.scalar is None or placement.radix is not None \
				or placement.array_count is not None \
				or "." in local and (
					"[" in local or local not in struct.layout.let_elements):
			continue
		if placement.size_bits > 32:
			# A nested struct's from where that one starts (26.1948).
			start = (base if "." not in local else
			         _base_of(struct, placement) if base == "0" else None)
			whole = None if start is None or start == "0" and nest_of(
				struct, local) is not None else _read_u64(placement, start)
			if whole is not None:
				wide[local] = whole
			continue
		got = _over_fields(struct, local, base)
		if got is None:
			continue
		reads[local] = got

	class Declined(Exception):
		pass

	def read(name: str) -> str:
		if name in wide:
			return wide[name]
		if name not in reads:
			raise Declined(name)
		return f"situ_w64({reads[name]})"

	def literal(value: int) -> str:
		return f"UInt64({value & 0xFFFFFFFF}, {value >> 32})"

	def binary(op: str, left: str, right: str) -> str:
		spelled = {"+": f"({left} + {right})", "-": f"({left} - {right})",
		           "*": f"({left} * {right})",
		           "/": f"situ_div64({left}, {right})",
		           "%": f"situ_mod64({left}, {right})",
		           "<<": f"situ_shl64({left}, {right})",
		           ">>": f"situ_shr64({left}, {right})",
		           "&": f"({left}):band({right})",
		           "|": f"({left}):bor({right})",
		           "^": f"({left}):bxor({right})"}
		if op not in spelled:
			raise Declined(op)
		return spelled[op]

	def compare(op: str, left: str, right: str) -> str:
		lua = {"==": "==", "!=": "~=", "<": "<", "<=": "<=", ">": ">",
		       ">=": ">="}[op]
		return f"situ_b64({left} {lua} {right})"

	def compare_signed(op: str, left: str, right: str) -> str:
		# `UInt64` orders unsigned; the sign bit flipped orders signed, as
		# `_rule_wide` does (26.1153, 26.1431).
		sign = "UInt64(0, 2147483648)"
		return compare(op, f"({left}):bxor({sign})", f"({right}):bxor({sign})")

	def element(source: str, index: str) -> str:
		which = ast.with_elements(parsed(index))
		try:
			return _element_read(struct, source, index, "0", which, whole=True)
		except UnknownName:
			pass
		try:
			held = _element_read(struct, source, index, "0", which)
		except UnknownName:
			raise Declined(source) from None
		if "situ_wide(" in held:
			raise Declined(source)		# past what a Lua number holds
		return f"situ_w64({held})"

	spell = traverse.LetSpelling(
		read = read, literal = literal, binary = binary,
		negate = lambda inner: f"(situ_zero64 - {inner})",
		invert = lambda inner: f"({inner}):bnot()",
		compare = compare, compare_signed = compare_signed,
		lookup = lambda index, values: "situ_w64(" + lua_spelling(
			ast.LOOKUP, [f"({index}):tonumber()", *map(str, values)]) + ")",
		element = element)
	try:
		value = traverse.let_source(let.expr, spell, dict(_CONSTS),
		                            fields=_ORDERABLE.get(struct.name, {}))
	except (Declined, ValueError, AssertionError):
		return None
	if bits == 64:
		# `raw`: a signed one's bits as the `UInt64` they are, which
		# `_rule_wide` orders signed by itself (26.1153).
		return value if not signed or raw \
			else f"(function (v) return Int64(v:lower(), v:higher()) end)({value})"
	mask = (1 << bits) - 1
	held = f"({value}):band(UInt64({mask & 0xFFFFFFFF}, {mask >> 32})):tonumber()"
	if not signed:
		return held
	return (f"(function (n) if n >= {1 << (bits - 1)} then"
	        f" return n - {1 << bits} end return n end)({held})")


def _let_fields(struct: ResolvedStruct) -> list[str]:
	"""A `ProtoField` for each named value (26.1060).

	Every one, and not each the body can show: whether it can is answered
	while the body is written, where a field behind a run has been taken
	into a local, and asked here, before that, it said no for a value the
	row then showed -- `tree:add` of a nil field, on the first packet
	(26.1427). A field no row fills costs Wireshark nothing.
	"""
	proto = _lua(struct.name)
	owner = re.sub(r"\W", "_", struct.name)
	lines: list[str] = []
	for let in _LETS.get(struct.name, []):
		bits, signed = _let_bits(let)
		kind = f"{'int' if signed else 'uint'}{bits}"
		lines.append(f"{proto}.fields.{_lua(let.name)} = ProtoField.{kind}("
		             f"\"situ.{owner}.{let.name}\", \"{let.name}\", base.DEC)")
	return lines


def _let_rows(struct: ResolvedStruct) -> list[str]:
	"""Each named value as a generated row: not bytes in the packet, a
	number its fields assemble (26.1056, 26.1060)."""
	proto = _lua(struct.name)
	lines: list[str] = []
	for let in _LETS.get(struct.name, []):
		value = _let_value(struct, let)
		bits, _ = _let_bits(let)
		if value is None:
			# In `UInt64` where the doubles path cannot be exact (26.1112).
			shown = _let_wide(struct, let)
			if shown is None:
				lines.append(f"\t-- {struct.name}.{let.name}: not shown, a"
				             " value this dissector cannot compute exactly")
				continue
		else:
			shown = f"situ_u64({value})" if bits == 64 else value
		lines.append(f"\tsubtree:add({proto}.fields.{_lua(let.name)},"
		             f" {shown}):set_generated()")
	return lines


def _read_u64(placement: Placement, base: str) -> str | None:
	"""A field of five to eight whole bytes as Wireshark's `UInt64`, exact,
	or None (26.1151).

	`_read` gives such a field as a Lua number -- two four-byte reads and
	arithmetic -- which is a double in Lua 5.2 and loses the low bits past
	2^53, so a `let` over a `u64` was declined. Here the two words become
	`UInt64(low, high)`. A signed field only at 64 bits, where its bits are
	its value modulo 2^64 as every reader computes it; a narrower signed
	one would need extending and is declined.
	"""
	if placement.path in _captured_wide:
		return _captured_wide[placement.path]
	if placement.offset_bits is None or placement.offset_bits % BITS_PER_BYTE:
		return None
	return _u64_at(placement, base, placement.offset_bits // BITS_PER_BYTE)


def _u64_at(placement: Placement, base: str, first: int) -> str | None:
	"""`_read_u64`'s read, of the field standing `first` bytes from `base`:
	its own offset, or the cursor where the body records one (26.1621)."""
	if placement.scalar is None \
			or placement.radix is not None or placement.delimiters \
			or placement.marker is not None or placement.parameter \
			or placement.path in _captured or _varint_value(placement) is not None \
			or _host_order(placement):
		return None
	width = placement.size_bits
	if width % BITS_PER_BYTE \
			or not 32 < width <= 64 \
			or (placement.scalar.signed and width != 64):
		return None
	little = _little(placement, base)
	if little is None:
		return None
	rest  = width // BITS_PER_BYTE - 4
	if little == "true":
		low  = f"situ_uint(tvb, {_at(base, first)}, 4, true)"
		high = f"situ_uint(tvb, {_at(base, first + 4)}, {rest}, true)"
	else:
		high = f"situ_uint(tvb, {_at(base, first)}, {rest}, false)"
		low  = f"situ_uint(tvb, {_at(base, first + rest)}, 4, false)"
	return f"UInt64({low}, {high})"


def _number_over(struct: ResolvedStruct, source: str, base: str,
		extra: "dict[str, str] | None" = None,
		tree: "ast.Expr | None" = None) -> str | None:
	"""`_over_fields` where a number is wanted: a size, a count, a place, an
	argument, what a `switch` asks.

	A comparison there is 1 or 0, as in C; Lua's is a boolean. TIFF's `far =
	count * W > 4` was the first met, handed to a struct (26.1610), then a
	`switch`'s (26.1882); `u8 b[c > 1]`, an optional field, raised at the
	first packet, and `u8 b[c > 1 && d]` was a file that does not load
	(26.1981)."""
	if " * " in source and not exact.MARKED.search(source) \
			and not re.search(r"[%&|^~<>=]", source.replace("<<", "")):
		# Lua's integers wrap past 64 bits as C's do, and nothing here is
		# held as a leaf of C's is (26.2023). Only where the whole grows
		# with what it reads: a remainder wants the number, and has its own
		# way to it from a field's words.
		whole = tree if tree is not None else _parsed(source)
		if whole is not None:
			kept, _ = exact.held_products(whole, struct, _CONSTS,
			                              (1 << 64) - 1)
			if kept is not whole:
				source = expr_to_source(kept, explicit=True)
				tree   = None if tree is None else kept
	node = _parsed(source) if _A_TRUTH.search(source) else None
	if tree is None and node is not None and counts_a_truth(node):
		tree = node
	said = _over_fields(struct, source, base, extra=extra, tree=tree)
	if said is None or node is None or not is_truth(node):
		return said
	said = translate_operators(said, conj=" and ", disj=" or ",
	                           ne=" ~= ", neg="not ")
	return f"(({said}) and 1 or 0)"


def _over_fields(struct: ResolvedStruct, source: str, base: str,
		extra: dict[str, str] | None = None,
		tree: "ast.Expr | None" = None) -> str | None:
	"""A schema expression rewritten as Lua reads over `base`.

	`extra` carries names that are not fields of `struct` -- `remaining` is
	the only one, and only a repeat-while asks for it. The four code backends
	took this parameter when respec reported `remaining` reaching `wire` and
	dying in the backends; the dissector is the fifth description and was not
	given it then, so it declined the whole condition and the run came out as
	a comment. A gap in one description is invisible to a differential that
	compares only what both sides speak about.

	`align_up` comes out as `math.floor` arithmetic rather than as `//`, for
	decision 0021's reason: Wireshark bundles Lua 5.2 in older builds, `//`
	is a syntax error there, and a dissector that fails to load is worse than
	one that divides. A bare `/` in a schema expression is the one place this
	file still parts from the compiled backends -- Lua's is float division,
	theirs truncates -- and no schema in this repository has one (26.37).
	"""
	# A bare number in `&&` is asked whether it is 0, which Lua calls true:
	# `k = n && m`, handed to a struct, was always 1 (26.2078).
	source = asked_as_truths(source)
	tree   = None if tree is None else compared(tree)
	lets = _let_reads(struct, base, source)
	if lets:
		extra = {**lets, **(extra or {})}
	if "sum(" in source:
		try:
			source, sums = with_sums(
				source, lambda run: _sum_read(struct, run, base))
		except UnknownName:
			return None
		extra = {**(extra or {}), **sums}
		# And in the tree, where the caller has one: the calls in the
		# order the text named them, `situ_call_<n>` (26.1629). cpio's
		# `sum(data) & 0xFFFFFFFF` is spelled only from the tree.
		if tree is not None:
			tree = _sums_named(tree, len(sums))

	if "[" in source:
		calls = [] if tree is None else elements.outermost(tree)
		try:
			source, held_there = with_elements(
				source, lambda text, index: _element_read(
					struct, text, index, base,
					next((ast.element_parts(call)[1] for call in calls
					      if expr_to_source(call, explicit=True) == text
					      or expr_to_source(call) == text), None)))
		except UnknownName:
			return None
		extra = {**(extra or {}), **held_there}
		if tree is not None:
			if len(calls) != len(held_there):
				return None
			tree = elements.named(tree, dict(zip(map(id, calls), held_there)))

	if elements.reads_index(source):
		source, extra = with_index(source, extra)
		if tree is not None:
			tree = elements.named(tree, {id(call): EACH_TOKEN for call in
			                             elements.calls_in(tree, ast.EACH)})

	reads: dict[str, str] = {}
	for entry in struct.entries:
		# A byte-run enum is read whole, first byte most significant,
		# whatever the schema's byte order: the word its cases were folded
		# to (26.1468). Read as itself it was its declared order's number.
		held = traverse.run_word_placement(_BYTE_ENUMS, entry.placement) \
			or entry.placement
		if held.scalar is None and _varint_value(held) is None:
			continue
		# Nested scalars too: a cpio entry's padding is an expression over
		# `header.namesize`, and stopping at the dot left the dotted path in
		# the emitted Lua as a global that does not exist.
		local = held.path[len(struct.name) + 1:]
		if "." in local and held.offset_bits is None:
			continue
		# From where the struct holding it starts, where that is measured
		# (26.1436); unread where nothing recorded it.
		holder_base = _base_of(struct, held) if "." in local else "0"
		if holder_base is None:
			continue
		# Counted from a struct the message places, and `_read` takes the
		# number as a place in the frame. Left out, so an expression naming
		# it is declined rather than read wrong (26.916) -- unless the body
		# recorded where that struct starts, which is the place it is read
		# from then.
		if holder_base == "0" \
				and nest_of(struct, local_name(struct, held)) is not None:
			continue
		# A `[stream]` parameter is read from the dissector's own
		# preference rather than from the capture (0050). Nothing in a
		# capture carries an argument, which is why a per-message one
		# cannot reach a dissector at all and is refused before this.
		if held.parameter:
			reads[local] = f"{_lua(struct.name)}_arg.{_lua(held.name)}"
			continue
		# One whose width the message says is read over the fields saying it,
		# and so only where it is asked for: its own width asked for itself.
		if held.radix is not None and not held.is_fixed_size \
				and not re.search(rf"(?<![\w.]){re.escape(local)}(?![\w.])",
				                  source):
			continue
		one = _read(held, base if holder_base == "0" else holder_base)
		if one is not None and held.scalar is not None and held.scalar.signed \
				and held.radix is None and held.size_bits <= 32:
			# `uint` and the bit arithmetic read the bytes unsigned: an `i8`
			# of -1 was 255 to a rule and to a length (26.1490).
			one = f"situ_signed({one}, {1 << held.size_bits})"
		if one is not None:
			reads[local] = one

	for name, value in _CONSTS.items():
		reads.setdefault(name, str(value))
	# And an enum's members, which every other description folds as the
	# constants they are: `span_base.narrow + n` was "a size this
	# dissector cannot read" for the enumerator, not for `n`.
	for enum, members in _ENUMS.items():
		for member, value in members.items():
			reads.setdefault(f"{enum}.{member}", str(value))
	# And a byte-run enum's, as its field is read above: the run first
	# byte most significant (26.1471).
	for enum, runs in _BYTE_ENUMS.items():
		for member, run in runs.items():
			if len(run) <= 8:
				reads.setdefault(f"{enum}.{member}",
				                 str(int.from_bytes(run, "big")))
	if extra is not None:
		reads.update(extra)

	# Nothing to read is a refusal only for an expression that names
	# something: `count(dns_servers.servers)` asks each element `1`, and an
	# element of bytes alone has no field, so the rule was a comment
	# (26.1623).
	if not reads and traverse.names_written(source):
		return None

	# Every name the expression uses has to be one of them. `over_fields`
	# substitutes what it is given and leaves the rest alone, so a field this
	# backend declines to read -- a host-order length, say -- came out as a
	# bare identifier and Lua saw a global: `attempt to perform arithmetic on
	# a nil value (global 'nla_len')`, at the first packet. Declining the
	# whole expression is the honest answer, and every caller already handles
	# it.
	for entry in struct.entries:
		local = entry.placement.path[len(struct.name) + 1:]
		if entry.placement.scalar is None or local in reads:
			continue
		if re.search(rf"\b{re.escape(local)}\b", source):
			return None

	# A truth used as a number, `first_data_block != (log_block_size ==
	# 0)`, is 1 or 0 to every reader and Lua's `true` to the text: `1 ~=
	# true` holds, so ext4's every real superblock was refused (26.1697).
	# The tree spells it as a number.
	# A 64-bit field's remainder is only exact from its words (26.1935).
	wide = "%" in source and any(
		_wide_words(read) is not None
		and re.search(rf"\b{re.escape(name)}\b", source)
		for name, read in reads.items())
	if _UNSPELLABLE.search(source) or wide or _A_NOT.search(source) \
			or (tree is not None and counts_a_truth(tree)):
		# The tree, where the caller has it: shifts by constants, masks of
		# contiguous bits and `|` over disjoint bits are arithmetic, and
		# anything else is still declined (26.940).
		if tree is None and (wide or _A_NOT.search(source)):
			tree = _parsed(source)
		if tree is None:
			return None
		widths = {entry.placement.path[len(struct.name) + 1:]:
		          entry.placement.size_bits
		          for entry in struct.entries
		          if entry.placement.scalar is not None
		          and not entry.placement.scalar.signed}
		return _lua_expr(tree, reads, widths)
	try:
		return expand_calls(
			over_fields(sorted(reads), source, lambda name: reads[name]),
			lua_spelling)
	except KeyError:
		return None		# names something this cannot read


def _sums_named(tree: "ast.Expr", count: int) -> "ast.Expr | None":
	"""`tree` with its `sum(run)` calls as the names `with_sums` gave them in
	the text, left to right; None where the two do not count alike."""
	calls: list[ast.Call] = []

	def find(node: "ast.Expr") -> None:
		if isinstance(node, ast.Call):
			if node.name == "sum":
				calls.append(node)
				return
			for one in node.args:
				find(one)
		elif isinstance(node, ast.Binary):
			find(node.left)
			find(node.right)
		elif isinstance(node, ast.Unary):
			find(node.operand)
	find(tree)
	if len(calls) != count:
		return None
	order = {id(call): at for at, call in enumerate(
		sorted(calls, key=lambda call: call.span.start))}

	def swap(node: "ast.Expr") -> "ast.Expr":
		if isinstance(node, ast.Call):
			if id(node) in order:
				return ast.NameRef(node.span, f"situ_call_{order[id(node)]}")
			return dataclasses.replace(node, args=tuple(swap(one)
			                                            for one in node.args))
		if isinstance(node, ast.Binary):
			return dataclasses.replace(node, left=swap(node.left),
			                           right=swap(node.right))
		if isinstance(node, ast.Unary):
			return dataclasses.replace(node, operand=swap(node.operand))
		return node
	return swap(tree)


def _sum_read(struct: ResolvedStruct, run: str, base: str) -> str | None:
	"""`sum(run)` as Lua, where the run sits at a constant offset.

	A table of lengths comes before what it sizes and usually first, and one
	placed by the data has no offset an expression can name, so that declines.
	"""
	member = next((entry.placement for entry in struct.entries
	               if entry.placement.path == f"{struct.name}.{run}"), None)
	if member is None:
		return None
	# Where the body measured it (26.1622), a run the data places: cpio's
	# file data follows its name, and `sum_mismatch` was a comment
	# (26.1629).
	start = (str(member.offset_bits // BITS_PER_BYTE)
	         if member.offset_bits is not None
	         and member.offset_bits % BITS_PER_BYTE == 0 else
	         f"{_measured[member.name]}_from"
	         if base == "0" and member.name in _measured else None)
	if start is None:
		return None
	count = (str(member.array_count) if member.array_count is not None
	         else _over_fields(struct, member.size_expr or member.sized_by or "",
	                           base))
	if count is None:
		return None
	width  = summed_width(member)
	little = _little(member, base)
	if little is None:
		return None
	at = (_at(base, int(start)) if start.isdigit() else start)
	return f"situ_sum(tvb, {at}, {count}, {width}, {little})"


def _element_read(struct: ResolvedStruct, source: str, index: str,
		base: str, tree: "ast.Expr | None", whole: bool = False) -> str:
	"""One element of a run, `table[k].length`, as Lua (26.1895); no name of
	this where the run is at no place the body measured, or the value is
	wider than the two reads make. `whole`: as a `UInt64`, exact past what a
	Lua number holds."""
	read  = elements.of_text(source, struct.name, _STRUCTS)
	where = ("0" if read.arm is not None else
	         _over_fields(struct, index, base, tree=tree))
	if where is None:
		raise UnknownName(source)
	held = ""
	for holder in read.through:
		# A nested struct's: as that one reads it from where it starts, and 0
		# where the frame does not hold it (26.1939).
		start = (_at(base, holder.offset_bits // BITS_PER_BYTE)
		         if holder.offset_bits is not None else
		         f"{_measured[holder.name]}_from"
		         if base == "0" and holder.name in _measured else
		         _starts.get(holder.path) if base == "0" else None)
		if start is None:
			raise UnknownName(source)
		base  = f"({start})"		# never "0": `_measured` is this body's
		held += (f"tvb:len() >= {base} + "
		         f"{traverse.least_bytes(_STRUCTS, holder)} and ")
		struct = _STRUCTS[holder.type_name]
	value = _element_of(struct, read, where, base, whole, source)
	return f"({held}{value} or {'UInt64(0)' if whole else '0'})" if held \
		else value


def _element_of(struct: ResolvedStruct, read: "elements.ElementRead",
		where: str, base: str, whole: bool, source: str) -> str:
	"""`read`, of a run or an arm of the struct at `base`, as Lua."""
	run  = read.run
	at   = (_at(base, run.offset_bits // BITS_PER_BYTE)
	        if run.offset_bits is not None else
	        f"{_measured[run.name]}_from"
	        if base == "0" and run.name in _measured else None)
	if read.arm is not None:
		# A run of the one arm chosen, within the variant's stated size
		# (26.1896).
		count = _arm_count(struct, read, base)
		if run.size_expr is not None and count is not None:
			room  = _number_over(struct, run.size_expr, base, tree=run.size_ast)
			count = None if room is None else (
				f"({room} >= {read.stride} and {count} or 0)")
	else:
		count = (str(run.array_count) if run.array_count is not None else
		         _number_over(struct, run.size_expr or run.sized_by or "",
		                      base, tree=run.size_ast))
	if at is None or count is None \
			or read.width > 4 and (read.signed or not read.whole):
		raise UnknownName(source)

	def load(first: int, width: int) -> str:
		return (f"situ_element(tvb, {at}, {where}, {count}, {read.stride},"
		        f" {first}, {width}, {str(not read.big).lower()})")

	if read.width > 4:
		high, low = ((read.first, read.first + read.width - 4) if read.big
		             else (read.first + 4, read.first))
		upper, lower = load(high, read.width - 4), load(low, 4)
		return f"UInt64({lower}, {upper})" if whole else \
			f"situ_wide({upper}, {lower})"
	if whole:
		raise UnknownName(source)
	value = load(read.first, read.width)
	if read.shift:
		value = f"math.floor({value} / {1 << read.shift})"
	if not read.whole:
		value = f"({value} % {1 << read.bits})"
	return (f"situ_signed({value}, {1 << read.bits})" if read.signed
	        else value)


def _arm_count(struct: ResolvedStruct, read: "elements.ElementRead",
		base: str) -> str | None:
	"""1 where the variant chose the arm `read` is of, and 0 elsewhere."""
	assert read.arm is not None
	disc = _switched(struct, read.run, base)
	if disc is None:
		return None
	tests = ([f"{disc} == {read.arm.value}"] if read.arm.value is not None else
	         [f"{disc} ~= {arm.value}" for arm in read.run.arm_cases
	          if arm.value is not None])
	return f"({' and '.join(tests) or 'true'}) and 1 or 0"


def _extent_functions(resolved: ResolvedSchema) -> list[str]:
	"""Every measurable struct's extent, in an order Lua accepts.

	`local function` binds where it is written, so one calling another has to
	come after it, and a struct is emitted once everything it names has been.
	That means its arms too: reading members alone, `ipv4_option` came before
	the `sized_option` an arm names, and `tcp_option` worked because of how
	its name sorts (26.913). A struct that can contain itself has no extent,
	so waiting on one would be a cycle and is not asked for.
	"""
	pending = dict(sorted(resolved.structs.items()))
	lines: list[str] = []
	done: set[str] = set()

	cycle = [struct for name, struct in pending.items()
	         if is_recursive(resolved.structs, name)
	         and _extent_terms(resolved, struct) is not None]
	if cycle:
		lines.extend([
			"",
			"-- A struct that can contain itself, declared ahead so that its",
			"-- cycle's extents can call each other, and how deep each is now.",
			"local " + ", ".join(_extent_name(one) for one in cycle),
			*(f"local {_nesting_name(one)} = 0" for one in cycle),
		])

	while pending:
		ready = [name for name, struct in pending.items()
		         if all(held.placement.type_name in done
		                or held.placement.type_name not in resolved.structs
		                or is_recursive(resolved.structs,
		                                held.placement.type_name)
		                for held in struct.entries)]
		if not ready:
			break			# a cycle the resolver should have refused
		for name in ready:
			struct = pending.pop(name)
			# The run's walk first: the struct's own extent sums it, and the
			# walk needs the element's extent, which is already emitted
			# because the element is a struct this one names.
			for entry in struct.entries:
				lines.extend(_tally_walk(resolved, struct, entry.placement))
				lines.extend(_run_span(resolved, struct, entry.placement))
			lines.extend(_extent_function(resolved, struct))
			done.add(name)
	return lines


def _tally_walk(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""How many elements of a run add up to a number (26.1979): one more than
	the frame holds where it ends first, as the four backends' walk has it."""
	element = resolved.structs.get(placement.type_name or "")
	if placement.tally_each is None or element is None:
		return []
	stride = _element_stride(resolved, element)
	adds   = _number_over(element, placement.tally_each, "at",
	                      tree=placement.tally_ast)
	if stride is None or adds is None or _host_order_inside(element):
		return []
	name = _span_name(struct, placement).removesuffix("_span") + "_tally"
	_TALLY_WALKS[placement.path] = name
	return [
		"",
		f"-- How many elements of `{placement.path}` add up to `goal`,"
		f" by `{placement.size_shown}`:",
		"-- one more than the frame holds where it ends first.",
		f"local function {name}(tvb, at, goal)",
		"	local n, sum = 0, 0",
		"	while at < tvb:len() and sum < goal do",
		f"		local size = {stride}",
		"		if size <= 0 or at + size > tvb:len() then break end",
		f"		sum = sum + math.max(0, {adds})",
		"		at  = at + size",
		"		n   = n + 1",
		*_next_index(placement, "\t\t"),
		"	end",
		"	return sum < goal and n + 1 or n",
		"end",
	]


def _tally_count(struct: ResolvedStruct, placement: Placement, base: str,
		where: str) -> str | None:
	"""That walk asked of the run at `where`, its number read over `base`."""
	named = _TALLY_WALKS.get(placement.path)
	held  = tallies.parts(placement.size_expr or "")
	if named is None or held is None:
		return None
	assert isinstance(placement.size_ast, ast.Call)
	goal = _number_over(struct, held[1], base, extra=RUN_EXTRA,
	                    tree=placement.size_ast.args[0])
	return None if goal is None else f"{named}(tvb, {where}, {goal})"


def _span_name(struct: ResolvedStruct, placement: Placement) -> str:
	return f"{_lua(struct.name)}_{_lua(_local(struct, placement))}_span"


def _run_span(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""How far a `while` run reaches, as a Lua function.

	A loop, not an expression: how many elements there are is whichever one
	first fails the condition, so the only way to know where the run ends is
	to walk it. The same shape the C backend emits, and bounded the same two
	ways -- by the buffer, and by refusing to advance on a zero-extent
	element.
	"""
	if placement.varint is not None and _one_varint(placement) is None:
		return _varint_run_span(struct, placement)
	counted = is_counted_run(resolved.structs, placement)
	record  = bool(placement.delimiters) \
		and placement.type_name in resolved.structs
	if placement.repeat_while is None and not counted and not record:
		return []

	element = resolved.structs.get(placement.type_name or "")
	if element is None or _element_stride(resolved, element) is None:
		return []

	if record:
		return [
			"",
			f"-- How far `{placement.path}` reaches from `at`: its records,"
			" and the",
			"-- terminator that ends them where the run owns it.",
			f"local function {_span_name(struct, placement)}"
			"(tvb, at, at_struct)",
			"	local _ = at_struct",
			"	local start = at",
			*_record_walk(resolved, placement, element, None),
			"	return at - start",
			"end",
		]

	# A run the message *counts*, whose elements each say how long they are.
	# There is no stride to multiply, so the only way to know where it ends is
	# the same walk -- with the count as the stopping rule rather than a
	# condition. Without it this fell through to the length branch below and
	# measured a run of `n` records as `n` bytes: the wrong-answer half of what
	# 26.46 found in C, in the artifact that has no compiler to catch it.
	if counted:
		return _counted_span(resolved, struct, placement, element)

	# Not None past the `counted` return above: a run is one or the other, and
	# `wellformed` refuses a member that says twice where its run ends.
	assert placement.repeat_while is not None
	if _over_fields(element, placement.repeat_while, "last",
			_condition_reads(element)) is None:
		return []
	condition = _run_condition(resolved, struct, placement)

	name = _span_name(struct, placement)
	cap  = placement.repeat_cap
	guard = "" if cap is None else f" and n < {cap}"
	return [
		"",
		f"-- How far `{placement.path}` reaches from `at`.",
		f"-- The run ends after the element for which"
		f" `{placement.repeat_shown or placement.repeat_while}`",
		"-- is false -- that element is part of it, the condition being asked",
		"-- once it has been read.",
		f"local function {name}(tvb, at, at_struct)",
		"	local _ = at_struct",
		"	local start = at",
		"	local n = 0",
		f"	while at < tvb:len(){guard} do",
		f"		local size = {_element_stride(resolved, element)}",
		*_stop_short(resolved, element),
		"		local last = at",
		"		n = n + 1",
		"		at = at + size",
		f"		if not ({condition}) then break end",
		*_next_index(placement, "\t\t"),
		"	end",
		"	return at - start",
		"end",
	]


#: Each struct's `join`s, by the path of the run each joins (26.1508).
_JOINS: dict[str, dict[str, "traverse.Joined"]] = {}


def _join_lines(resolved: ResolvedSchema, struct: ResolvedStruct,
		joined: "traverse.Joined") -> list[str]:
	"""A join's bytes as a data source of their own (26.1620): the run
	walked again once dissected, each element's condition and take read
	where the element stands, the taken bytes appended in order, and the
	whole shown in a tab of its own, as Wireshark shows a reassembled
	stream. Nothing past the join's `[max]`, as the others refuse there.

	Declined, saying so, where an element has no extent here, the condition
	reads what this file cannot, or the take is not a byte run at a
	constant place in its element with a length this can read."""
	run, element, take = joined.run, joined.element, joined.take
	name  = _lua(_local(struct, run))
	field = f"{_lua(struct.name)}.fields.{name}_join"
	why   = f"\t-- {run.path}: its join is not shown, "
	if _extent_terms(resolved, element) is None:
		return [why + f"`{element.name}` having no extent here"]
	test = "true" if joined.condition is None else _over_fields(
		element, expr_to_source(joined.condition), "e",
		tree = joined.condition)
	if test is None:
		return [why + "its condition reading what this cannot"]
	if take.offset_bits is None or take.offset_bits % BITS_PER_BYTE:
		return [why + f"`{take.path}` standing at no constant place"]
	# How long the take is: as a field of the element says, or, a run to
	# the end of a variant's window, as the window says.
	holder = next((one.placement for one in element.entries
	               if take.path.startswith(one.placement.path + ".")
	               and one.placement.kind == "variant"), None)
	source = take.size_expr or (
		take.sized_by if take.sized_by not in (None, "remaining") else
		(holder.size_expr or holder.sized_by)
		if holder is not None and take.sized_by == "remaining" else None)
	length = None if source is None else \
		_over_fields(element, source, "e")
	if length is None:
		return [why + f"`{take.path}` having no length this can read"]
	return [
		f"\t-- {run.path}: the join's bytes, a data source of their own",
		"\tdo",
		"\t\tlocal joined, over = ByteArray.new(), false",
		f"\t\tlocal e = {name}_first",
		"\t\twhile e < at do",
		f"\t\t\tlocal size = {_extent_name(element)}(tvb, e)",
		"\t\t\tif size <= 0 or e + size > at then break end",
		f"\t\t\tif {test} then",
		f"\t\t\t\tlocal take_at = e + {take.offset_bits // BITS_PER_BYTE}",
		f"\t\t\t\tlocal take_n = {length}",
		"\t\t\t\tif take_n < 0 or take_at + take_n > e + size then"
		" break end",
		f"\t\t\t\tif joined:len() + take_n > {joined.most} then",
		"\t\t\t\t\tover = true",
		"\t\t\t\t\tbreak",
		"\t\t\t\tend",
		"\t\t\t\tif take_n > 0 then",
		"\t\t\t\t\tjoined:append(tvb(take_at, take_n):bytes())",
		"\t\t\t\tend",
		"\t\t\tend",
		"\t\t\te = e + size",
		"\t\tend",
		"\t\tif not over and joined:len() > 0 then",
		f"\t\t\tsubtree:add({field}, joined:tvb(\"{run.path}, joined\")"
		":range())",
		"\t\tend",
		"\tend",
	]


def _extent_name(struct: ResolvedStruct) -> str:
	return f"{_lua(struct.name)}_extent"


def _element_stride(resolved: ResolvedSchema,
		element: ResolvedStruct) -> str | None:
	"""One element's size in bytes, as Lua over `tvb` and `at`.

	`traverse.extent_parts` answers None for two different structs: a fixed
	one, because there is nothing to compute, and an unmeasurable one,
	because there is nothing to compute it from. Reading the first as the
	second is what made a `while` run over fixed elements dissect as
	`elements of no size this dissector can compute` -- which was false, the
	element being eight bytes. Two states with one piece of evidence, which
	invariant 154 says to tell apart rather than to collapse.

	The four code backends had the fixed arm already: C walks the same run
	with `SITU_CHUNK_SIZE_FIXED`. This is that arm in Lua, and the reason it
	is a function rather than a line at each site is that three sites ask.
	"""
	if element.layout.is_fixed_size:
		return (str(element.layout.size_bytes)
		        if element.layout.is_byte_sized else None)
	if _extent_terms(resolved, element) is None:
		return None
	return f"{_extent_name(element)}(tvb, at)"


def _counted_count(struct: ResolvedStruct, placement: Placement,
		base: str, where: str = "at", left: bool = False) -> str | None:
	"""How many records a counted run holds, as Lua over `base`. `left` where
	the run starts at `where`, from which `remaining` counts.

	A count the SCHEMA gives as well: neither `size_expr` nor `sized_by`
	holds one, so `_over_fields` was handed "" and answered "" -- not None,
	so the guard let it through and the walk came out `while n < () and
	...`, which is not Lua (26.267).
	"""
	if placement.array_count is not None:
		return str(placement.array_count)
	if placement.tally_each is not None:
		return _tally_count(struct, placement, base, where)
	source = placement.size_expr or placement.sized_by
	if not source:
		return None
	count = _number_over(struct, source, base,
	                     extra=_left_from(where) if left else None,
	                     tree=placement.size_ast if placement.size_expr
	                     else None)
	return f"({count})" if count else None


def _counted_span(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, element: ResolvedStruct) -> list[str]:
	"""How far a counted run of variable records reaches, as a Lua function.

	The four backends' `_span_from` in Lua: walk until the count runs out,
	and stop early on a zero-length element or one the frame does not hold --
	the two bounds every generated walk carries (invariant 24).
	"""
	# The count is the caller's, rendered where it is readable: a count
	# standing past a variable member is readable only as a value the
	# caller's walk captured, which this function, emitted once for every
	# caller, cannot name. Reading it from `at_struct` here named a span
	# that was then never written when the count was such a one (26.936).
	name = _span_name(struct, placement)
	return [
		"",
		f"-- How far `{placement.path}` reaches from `at`.",
		"-- The count says how many, and each element says how long it is, so",
		"-- the run is walked rather than multiplied.",
		f"local function {name}(tvb, at, count)",
		"	local start = at",
		"	local n = 0",
		f"	while n < count and {_in_frame(placement)} do",
		f"		local size = {_extent_name(element)}(tvb, at)",
		*_stop_short(resolved, element, spent="n = count",
		             passes="n" if _BY_INDEX.get(placement.path) else None),
		"		at = at + size",
		"		n = n + 1",
		*_next_index(placement, "\t\t"),
		"	end",
		*([f"	if n < count then{_bump()} end"] if _CHECKED else []),
		"	return at - start",
		"end",
	]


def _extent_function(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> list[str]:
	"""How many bytes one instance occupies, as a Lua function.

	The same question `situ_<s>_extent` answers in C, and the same parts:
	`traverse.extent_parts` says what to add up, and only the reads are Lua's.
	Emitted as a function rather than inlined because a run calls it once per
	element, which is exactly what the C backend does and for the same reason.
	"""
	terms = _extent_terms(resolved, struct)
	if terms is None:
		return []

	constant, parts = terms
	if not parts:
		return [
			"",
			f"-- How many bytes one `{struct.name}` occupies at `at`.",
			f"local function {_extent_name(struct)}(tvb, at)",
			f"	return {_versioned_constant(struct, constant)}",
			"end",
		]

	# Accumulating, not a sum of independent terms. Each term is measured
	# where its member starts, and where a member starts is everything before
	# it -- so a flat sum measured the second variable member, and every
	# nested struct after the first, from the start of the frame. It read as
	# one expression and was M answers about one offset.
	body = ["	local n = at", *_extent_steps(resolved, struct)]
	if struct.name in _DEPTHS:
		# Declared ahead of every extent, so the cycle's functions can name
		# each other, and bounded the way a walker is: past the struct's
		# depth it measures nothing, and a run or a nested member asked
		# about a zero-length element stops there.
		depth = _DEPTHS[struct.name]
		count = _nesting_name(struct)
		return [
			"",
			f"-- How many bytes one `{struct.name}` occupies at `at`, to"
			f" {depth} deep.",
			f"{_extent_name(struct)} = function(tvb, at)",
			f"	if {count} >= {depth} then return 0 end",
			f"	{count} = {count} + 1",
			*body,
			f"	{count} = {count} - 1",
			"	return n - at",
			"end",
		]
	return [
		"",
		f"-- How many bytes one `{struct.name}` occupies at `at`.",
		"--",
		"-- Accumulating, because a term is measured where its member starts",
		"-- and that is the sum of everything before it.",
		f"local function {_extent_name(struct)}(tvb, at)",
		*body,
		"	return n - at",
		"end",
	]


def _nesting_name(struct: ResolvedStruct) -> str:
	"""How deep the walk is inside `struct` right now, a Lua local."""
	return f"{_lua(struct.name)}_nesting"


def _extent_steps(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> list[str]:
	"""Each member's bytes, in order, as Lua measured from the running `n`.

	Runs of fixed members collapse into one number, which is what
	`traverse.extent_parts` does for the constant and what keeps the emitted
	arithmetic the shape a reader can check against the map.
	"""
	steps: list[str] = []
	bits  = 0
	tail  = versioned_tail(resolved.structs, struct)
	added: str | None = None

	with _capturing():
		capturable = {held.path
		              for held in _capturable(struct, own_members(struct))}
		for placement in own_members(struct):
			# By version, below (26.768); read by now where it stands behind
			# a variable member (26.1795).
			if tail is not None and placement.since:
				added = _version_term(tail)
				if added is not None:
					continue
			# Placed by `at`, it is elsewhere in the message and adds
			# nothing (9.8): a chain's `following` was added after `data`,
			# so its extent ran on through every section after it (26.1617).
			if placement.located is not None:
				continue
			# A field a later length reads, at an offset only this walk
			# knows: read where it stands, as the body reads it at `at`.
			if placement.path in capturable \
					and bits % BITS_PER_BYTE == 0:
				spot = "n" if not bits else f"n + {bits // BITS_PER_BYTE}"
				steps.append("\t" + _capture_line(
					placement, spot, _version_held(struct, placement), "at"))
			# The SPAN, as every other function that adds members up asks
			# it (`traverse.fixed_span_bits`): a `parameter` and a `peek`
			# occupy nothing. This added `size_bits`, so `entry`'s extent
			# counted its `parameter u16 block` as two bytes (26.808).
			# A tail of more than fixed members, each by the version (26.1792).
			held = _version_held(struct, placement)
			if occupies_fixed_bytes(placement) and held is None:
				bits += fixed_span_bits(placement)
				continue
			if bits:
				steps.append(f"\tn = n + {bits // BITS_PER_BYTE}")
				bits = 0
			one = (str(fixed_span_bits(placement) // BITS_PER_BYTE)
			       if occupies_fixed_bytes(placement)
			       else _length(resolved, struct, placement, "at", "n") or "0")
			steps.append(f"\tn = n + {one}" if held is None
			             else f"\tn = n + ({held} and {one} or 0)")
	if bits:
		steps.append(f"\tn = n + {bits // BITS_PER_BYTE}")
	if added is not None:
		steps.append(f"\tn = n + {added}")
	return steps


@contextlib.contextmanager
def _capturing() -> Iterator[None]:
	"""A fresh `_captured` for one walk, and the caller's back after it.

	An extent is asked for in the middle of a dissector's body -- a run's
	stride, a nested member's size -- whose own captures name locals of
	that body, which mean nothing inside the extent function.
	"""
	saved = dict(_captured)
	saved_wide = dict(_captured_wide)
	starts = dict(_starts)
	_captured.clear()
	_captured_wide.clear()
	_starts.clear()
	try:
		yield
	finally:
		_captured.clear()
		_captured.update(saved)
		_captured_wide.clear()
		_captured_wide.update(saved_wide)
		_starts.clear()
		_starts.update(starts)


def _read_version(field: Placement) -> str | None:
	"""The version field read at `at`, or None where a capture cannot say.

	`situ_uint` answers zero for a field the frame does not reach, which
	is version zero and so the shortest length -- the answer the four
	backends give a frame too short to say. One handed down is no byte here
	(26.1793): the message around it says it, or the preference.
	"""
	if field.parameter:
		return f"{_lua(field.path.rpartition('.')[0])}_arg.{_lua(field.name)}"
	if field.path in _captured:
		return _captured[field.path]
	span = byte_span(field)
	if span is None or _host_order(field):
		return None
	first, count = span
	little = _little(field, "at")
	if little is None:
		return None
	return _as_number(field,
	                  f"situ_uint(tvb, at + {first}, {count}, {little})")


def _versioned_constant(struct: ResolvedStruct, constant: int) -> str:
	"""A fixed-offset struct's length at the message's own version.

	`extent_parts` answers the newest version's for one whose members all
	sit at static offsets, and the four backends answer by version since
	26.766 (`traverse.version_steps`). Without it a version-1 struct nested
	in another placed everything after it where a newest one ends.
	"""
	by_version = version_steps(struct)
	if by_version is None:
		return str(constant)
	field, base, after = by_version
	read = _read_version(field)
	if read is None:
		return str(constant)
	chain = str(base)
	for since, end in after:
		chain = f"(({read} >= {since}) and {end} or {chain})"
	return chain


def _version_held(struct: ResolvedStruct, placement: Placement) -> str | None:
	"""Whether the message at `at` has this `[since]` member; None for one
	every message has, and where the version is unreadable."""
	field = next((held for held in own_members(struct)
	              if held.name == placement.version_field), None)
	read = _read_version(field) if field is not None and placement.since \
		and (field.parameter or field.offset_bits is not None
		     or field.path in _captured) else None
	return None if read is None else f"({read} >= {placement.since})"


def _version_term(tail: tuple[Placement, int,
                              tuple[tuple[int, int], ...]]) -> str | None:
	"""The bytes a variable struct's `[since]` tail carries at the
	message's version (26.768), or None where the version is unreadable
	and the tail is summed as it was."""
	field, _, steps = tail
	read = _read_version(field)
	if read is None:
		return None
	chain   = "0"
	carried = 0
	for since, added in steps:
		carried += added
		chain = f"(({read} >= {since}) and {carried} or {chain})"
	return chain


def _extent_terms(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> tuple[int, list[str]] | None:
	# A struct that can contain itself is measured on the assumption that
	# its own cycle measures, which is `traverse.has_computable_extent`'s
	# `seen`: asked without it, the question did not terminate through an
	# arm that is the recursion, and `gen-dissector` died on the stack
	# (26.904). Its function is declared ahead of every extent and bounded
	# by the struct's `[depth]` or `[limit]` (26.936).
	if struct.name in _MEASURING:
		return 0, []
	if not _MEASURING and struct.name in _TERMS:
		return _TERMS[struct.name]
	_MEASURING.add(struct.name)
	try:
		answer = _measured_terms(resolved, struct)
	finally:
		_MEASURING.discard(struct.name)
	if not _MEASURING:
		_TERMS[struct.name] = answer
	return answer


#: Structs whose extent is being asked for, outermost first, so a cycle is
#: assumed to measure rather than asked again forever.
_MEASURING: set[str] = set()

#: Each struct's extent terms, asked once per schema: a recursive struct's
#: question reaches every struct in its cycle, every time it is asked.
_TERMS: dict[str, tuple[int, list[str]] | None] = {}

#: How deep the dissector follows each recursive struct (`[limit]`, else
#: `[depth]`), filled once per schema.
_DEPTHS: dict[str, int] = {}


def _measured_terms(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> tuple[int, list[str]] | None:
	"""`_extent_terms`, asked afresh."""
	parts = extent_parts(resolved.structs, struct)
	if parts is None:
		return None

	constant, variable = parts
	terms: list[str] = []
	# In order, capturing as `_extent_steps` will, so a length reading a
	# field past a variable member renders: DNS's `rdata` arms read
	# `rdlength`, which stands after the owner name (26.934).
	with _capturing():
		capturable = {held.path
		              for held in _capturable(struct, own_members(struct))}
		for placement in own_members(struct):
			if placement.path in capturable:
				_capture_line(placement, "n", base="at")
			if not any(one is placement for one in variable):
				continue
			one = _length(resolved, struct, placement)
			if one is None:
				return None
			terms.append(one)
	return constant, terms


def _clamped(count: str, each: int) -> str:
	"""`count` elements of `each` bytes, the count held to one more than the
	frame holds, as a run's body holds it (26.1442): a u64 count read as a
	Lua integer wraps past 2^63 when multiplied, and a walk handed the
	negative end read before the frame (26.1619)."""
	# Only where a count can reach that far: a 64-bit read, or a shift by
	# a field, or a product held for it (26.2023). A u32 times any element
	# is exact, and the file is read.
	wide = re.search(r"situ_s?wide\(| \^ |math\.min\(.*, \d{10,}\)",
	                 count) is not None
	# And never below zero, which a length the message makes negative reads
	# as (14.2b): a TCP option of length 1 measured its value at -1, and a
	# record shorter than its own header walked a run backwards (26.1765).
	falls = " - " in count or "(-" in count or "situ_signed(" in count
	held = f"math.max(0, math.min({count}, tvb:len() + 1))" if wide \
		else f"math.max(0, {count})" if falls else count
	if each == 1:
		return held
	return f"{held} * {each}" if wide or falls else f"({count}) * {each}"


def _bits_clamped(count: str, placement: Placement) -> str:
	"""`count` elements that are no whole number of bytes, as the bytes they
	take: rounded up to the one the last ends in (26.1837). The count is held
	to more than the frame has bits, whatever it says, as `_clamped` holds
	one."""
	assert placement.scalar is not None
	return (f"math.floor((math.max(0, math.min({count}, (tvb:len() + 1) * 8))"
	        f" * {placement.scalar.bits} + 7) / 8)")


def _length(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, base: str = "at",
		where: str | None = None) -> str | None:
	"""How many bytes one variable member occupies, in Lua.

	`base` is where the *struct* starts. In an extent function that is `at`,
	which is what the function is handed; in a dissector it is 0, because the
	member is dissected from a tvb of its own and `at` has already walked past
	the fields the length is read from. Getting that wrong read the
	discriminant from the byte after itself.

	`where` is where the *member* starts, which is a different question and was
	answered with the first: a length field is read at the struct's base plus
	its own constant offset, and a *measurement* -- a nested struct's extent, a
	scan, a walk -- begins where the member does. The two coincide only for a
	struct's first member, which every variable member in this repository
	happens to be. A composed schema put a nested struct after a
	variable-length one and `s_extent` measured it from the start of the
	frame.
	"""
	where = base if where is None else where
	# A run measures every element with what the parent hands it (0068):
	# the whole measurement runs with the values set, as `_handing_run`
	# dissects it.
	if placement.arguments \
			and not nests_one_struct(resolved.structs, placement):
		values = _handed(struct, placement, base)
		plain  = _length(resolved, struct,
		                 dataclasses.replace(placement, arguments=()),
		                 base, where)
		if values is None or plain is None:
			return None
		return (f"handing({_lua(placement.type_name or '')}_arg, {values},"
		        f" function() return {plain} end)")
	# A member's lead, and then the member where the lead ends. It had no
	# length, so a JSON member -- `u8 open skip`, whitespace and a quote --
	# left `member`, `object`, `array` and every value holding one without
	# an extent (26.938). The member itself by its SPAN: a peek that skips
	# owns its lead and occupies nothing after it.
	if placement.skip:
		lead  = ("situ_skip(tvb, {at}, {{"
		         + ", ".join(str(one) for one in placement.skip) + "}})")
		after = f"({where} + {lead.format(at=where)})"
		inner = dataclasses.replace(placement, skip=())
		if occupies_fixed_bytes(inner):
			span = fixed_span_bits(inner)
			if span % BITS_PER_BYTE:
				return None
			rest: str | None = str(span // BITS_PER_BYTE)
		else:
			rest = _length(resolved, struct, inner, base, after)
		if rest is None:
			return None
		return f"({lead.format(at=where)} + {rest})"

	if placement.kind == "variant":
		return _variant_length(resolved, struct, placement, base, where)

	entry = traverse.index_entry_bytes(placement)
	if entry is not None:
		count = _table_entries(struct, placement, base)
		return None if count is None else _clamped(count, entry)

	# `[size = N]`: N bytes, whatever the message says of what is in them.
	footprint = pinned_bytes(placement)
	if footprint is not None:
		return str(footprint)

	if placement.kind in ("coded", "sealed"):
		# Stated by the message rather than by the interior (26.1498): the
		# bytes it occupies are a run's, and a PNG zTXt's or a gzip
		# member's stream had no length here, so nothing after it was
		# placed (26.1532).
		stated = traverse.stated_region(placement)
		return (_region_length(resolved, struct, placement, base, where)
		        if stated is None
		        else _length(resolved, struct, stated, base, where))

	# A pad, to the next multiple of its unit from where the struct starts,
	# as the body's own pad counts from the start of the struct's tvb. An
	# arm that is only a pad -- radiotap's `[align = 8]` before `mactime`
	# -- had no length, so the variant holding it stopped the cursor and no
	# field after the presence words was shown (26.932).
	if placement.pad_to:
		unit = placement.pad_to
		into = where if base == "0" else f"({where} - {base})"
		return f"(({unit} - {into} % {unit}) % {unit})"

	if placement.varint is not None and _one_varint(placement) is None:
		count = _varint_run_count(struct, placement, base, where)
		if count is None or not _varint_run_span(struct, placement):
			return None
		return f"{_span_name(struct, placement)}(tvb, {where}, {count})"

	decl = _one_varint(placement)
	if decl is not None:
		# A number no reader can read has no width, and an extent holding
		# one is none a checksum may sum: flac's `frame_header` with a
		# coded number of 0xFF was summed over the four bytes before it
		# and called Bad where the readers refuse the sum (26.1699).
		if _CHECKED:
			return f"situ_whole({_varint_name(decl)}(tvb, {where}))"
		# The parentheses keep the width and drop the value.
		return f"({_varint_name(decl)}(tvb, {where}))"

	# A run to the frame's end is as long as the frame is from there, as the
	# walkers measure it (26.907). It had no length here, so an ISO-BMFF
	# `box`, one of whose arms is `to_end[remaining]`, had no extent, and a
	# file of them was one raw row (26.1762).
	if placement.sized_by == "remaining" and placement.size_expr is None:
		left = str(placement.tail_bytes) if placement.tail_bytes else ""
		if placement.tail_source is not None:
			behind = _number_over(struct, placement.tail_source, base)
			if behind is None:
				return None
			left = f"({placement.tail_bytes} + {behind})"
		return (f"math.max(0, tvb:len() - {where}"
		        + (f" - {left}" if left else "") + ")")

	if placement.repeat_while is not None \
			or is_counted_run(resolved.structs, placement) \
			or (placement.delimiters
			    and placement.type_name in resolved.structs):
		# Before the nested-struct case below, which named the element's
		# extent and so measured a run of labels as one label.
		if not _run_span(resolved, struct, placement):
			return None
		if is_counted_run(resolved.structs, placement):
			count = _counted_count(struct, placement, base, where, True)
			if count is None:
				return None
			return (f"{_span_name(struct, placement)}(tvb, {where},"
			        f" {count})")
		# From where the *run* starts, not where the struct does. Every run in
		# this repository is its struct's first member, so the two coincided
		# and the walk was handed the struct's base -- which for a run at any
		# other offset walks the members before it as though they were
		# elements. A composed schema put one at offset 3 and said so.
		return f"{_span_name(struct, placement)}(tvb, {where}, {base})"

	# Measured where the member starts, as its row scans it.
	if placement.delimiters:
		return _footprint_call(placement, where)

	if placement.size_expr is not None:
		rendered = (_tally_count(struct, placement, base, where)
		            if placement.tally_each is not None else
		            _number_over(struct, placement.size_expr, base,
		                         extra=_left_from(where),
		                         tree=placement.size_ast))
		if traverse.bit_run(placement):
			return None if rendered is None else _bits_clamped(rendered,
			                                                   placement)
		each     = element_bytes(placement)
		return None if rendered is None else _clamped(rendered, each)

	if placement.sized_by is not None and placement.sized_by != "remaining":
		count = _over_fields(struct, placement.sized_by, base)
		if count is None:
			return None
		if traverse.bit_run(placement):
			return _bits_clamped(count, placement)
		# Digits are a byte each, however wide the number they spell.
		width = 1 if placement.radix is not None \
			else _element_bytes(resolved, placement)
		return None if width is None else _clamped(count, width)

	nested = resolved.structs.get(placement.type_name or "")
	if nested is not None and not nested.layout.is_fixed_size \
			and placement.array_count is None and not placement.delimiters:
		# ...and only where that extent function exists. A struct ending in
		# `[remaining]` has none -- where it ends is where the *frame* does,
		# which its own bytes never say -- and naming one anyway is a Lua
		# global that is nil, which is an error at the first packet rather
		# than a bad number. MQTT's SUBSCRIBE body is that shape and is an
		# arm of a variant, so the variant's own length reached for it.
		if _extent_terms(resolved, nested) is None:
			return None
		if placement.arguments:
			return _handing_call(struct, placement, base,
			                     _extent_name(nested), "tvb", where)
		return f"{_extent_name(nested)}(tvb, {where})"

	if placement.is_fixed_size and placement.size_bits % BITS_PER_BYTE == 0:
		return str(placement.size_bits // BITS_PER_BYTE)
	return None


def _left_from(where: str) -> dict[str, str]:
	"""`remaining` in the size of a member that starts at `where`: SCTP's
	`padding[min(align_up(length, 4) - length, remaining)]` had no length, so
	its chunks were one raw row (26.2074). Never below zero: a header the
	frame does not hold is not made whole by a tail of less than nothing."""
	return {"remaining": f"math.max(0, tvb:len() - {where})"}


def _variant_length(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, base: str = "at",
		where: str | None = None) -> str | None:
	"""The selected arm's length, as nested Lua `and`/`or`.

	Lua has no conditional expression, and `a and b or c` is the idiom -- safe
	here because every `b` is a length, and a length is never `false` or `nil`
	even when it is zero.
	"""
	# `variant body[length]` (26.1040): as long as it says.
	if placement.size_expr is not None:
		sized = _number_over(struct, placement.size_expr, base)
		if sized is None:
			return None
		# Held to the frame as a run's is where the number is a u64: the
		# walk went on past 2^63, in a float (26.2078).
		window = _clamped(sized, 1)
		return window if "tvb:len() + 1" in window \
			else f"math.max(0, {sized})"

	if not placement.arm_cases or placement.discriminant is None:
		return None

	held = _switched(struct, placement, base, _left_from(where or base))
	if held is None:
		return None

	refused = f"({held})" if traverse.takes_what_remains(placement) else "0"
	chain   = refused
	for arm, member in reversed(arm_members(struct, placement)):
		if member is None:
			# `error`: the zero above, or under a `default` that holds
			# something that value's own (26.1911).
			if arm.value is not None and chain != refused:
				chain = f"(({held}) == {arm.value} and {refused} or {chain})"
			continue
		member = traverse.opaque_as_bytes(member)
		# Where the variant starts, as `_length` measures any member: an arm
		# after a variable member was measured from the struct's start.
		one = _length(resolved, struct, member, base, where)
		# Placed by `at`, so none of its bytes are the variant's (26.1044).
		if member.located is not None:
			one = "0"
		if one is None:
			return None
		chain = one if arm.value is None \
			else f"(({held}) == {arm.value} and {one} or {chain})"
	return chain


def _no_arm_taken(struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A discriminant no arm takes, under `default: error` or no default
	(26.1735): `<variant>_arm_selected`, as the walker names it, over the
	discriminant's bytes where the struct places them.

	The readers call it VERSION, a message this build cannot read rather
	than one that breaks a rule (26.89), so it is UNDECODED at WARN, not
	MALFORMED. `arm` is the discriminant as every arm compares it, a
	byte-run enum's run as its word (26.1468). `case 3: error;` is refused
	as `default: error` is, whatever the default holds (26.1911). A
	discriminant the frame does not hold is not asked, as the walker
	calls that BOUNDS: where the struct places it, by its bytes, and
	elsewhere by the frame reaching the variant, which it precedes."""
	refused = traverse.discriminant_refused(placement, "arm", " and ", " or ",
	                                        str, unlike="~=")
	if refused is None:
		return []
	local = _local(struct, placement)
	asked = f"({refused[0]})" if " or " in refused[0] else refused[0]
	test  = f"arm ~= nil and {asked}"
	# Read before the variant (9.6), so a frame that ends before the
	# variant starts may not hold it: `situ_uint` answers zero there.
	over: str | None = None
	held = f"tvb:len() >= at and {test}"
	named = next((entry.placement for entry in struct.entries
	              if entry.placement.path
	              == f"{struct.name}.{placement.discriminant}"), None)
	base  = None if named is None else _base_of(struct, named)
	if named is not None and base is not None \
			and named.offset_bits is not None \
			and named.offset_bits % BITS_PER_BYTE == 0 \
			and named.size_bits % BITS_PER_BYTE == 0 and named.size_bits:
		start  = named.offset_bits // BITS_PER_BYTE
		length = named.size_bits // BITS_PER_BYTE
		over   = f"tvb({_at(base, start)}, {length})"
		held   = f"tvb:len() >= {_at(base, start + length)} and {test}"
	said = (f"`{local}`: no arm takes this value of"
	        f" `{placement.chosen_by}`, a message this dissector"
	        " cannot read")
	return [f"\tif {held} then",
	        f"\t\t{_raise(struct, local, 'arm_selected', said, _UNDECODED, over)}",
	        "\tend"]


def _switched(struct: ResolvedStruct, variant: Placement, base: str,
		extra: dict[str, str] | None = None) -> str | None:
	"""What a variant switches on, as a Lua number: a comparison there is 1 or
	0, where Lua's `true` equals no number (26.1882)."""
	source = variant.discriminant or ""
	return _number_over(struct, source, base, extra=extra,
	                    tree=parsed(source) if source else None)


def _variant(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, seek: list[str]) -> list[str]:
	"""The arm the discriminant selects, and only that one.

	It showed nothing at all before -- `no bytes of its own` -- so a reader
	saw the discriminant and not the bytes it discriminates, which is the half
	that matters. Which arm is added is a question about the packet.

	An arm whose type is a STRUCT has no `ProtoField` of its own: `_field`
	returns "" for one, because a nested struct gets a subtree instead. This
	said "every arm has a ProtoField" and added one anyway, so such an arm
	emitted `subtree:add(nil, ...)` -- a Lua error at the first packet
	rather than a wrong display. No schema in the tree had the shape until
	0057's corpus struct, so nothing had ever run it.

	Asked through `_field` rather than by repeating its predicate here: two
	copies of one rule is a second thing to be wrong, and the first version
	of this fix repeated it.
	"""
	# Both declines below go through `_uncomputable`, which stops the
	# cursor: a bare comment left `at` where the variant began, and every
	# member after it was placed there (26.803).
	# `switch (remaining)` (26.1125): the bytes from the variant, where the
	# seek below leaves `at`, to the end of the frame.
	held = _switched(struct, placement, "0", RUN_EXTRA)
	if held is None:
		return _uncomputable(placement.path,
		                     _unreadable(struct, placement.discriminant))

	lines = [f"\t-- {placement.path}: whichever arm"
	         f" `{placement.chosen_by}` selects", *seek,
	         f"\tlocal arm = {held}",
	         *_no_arm_taken(struct, placement)]
	last = own_members(struct)[-1] is placement

	first = True
	for arm, member in arm_members(struct, placement):
		if member is None and arm.opaque and placement.size_expr is not None:
			# As long as the variant says it is (26.1096), whatever it is:
			# the cursor stood still over it, so a member after the
			# variant was read from inside it (26.1763).
			length = _variant_length(resolved, struct, placement, "0", "at")
			if length is None:
				return _uncomputable(placement.path, "a length this"
				                     " dissector cannot render")
			lines.extend([
				# Alone, it is every value's, as a member's is (26.1771).
				"\tif true then" if arm.value is None and first else
				"\telse" if arm.value is None else
				f"\t{'if' if first else 'elseif'} arm == {arm.value} then",
				f"\t\tlocal n = {length}",
				*([f"\t\tif tvb:len() < at + n then {_CUT[0]} end"]
				  if _CUT else []),
				"\t\tat = at + n"])
			first = False
			continue
		if member is None:
			continue		# `default: error`; nothing to show
		opaque = member.kind == "opaque"
		member = traverse.opaque_as_bytes(member)
		length = _length(resolved, struct, member, "0", "at")
		# A variant stating its size is each arm's window (26.1040).
		if placement.size_expr is not None:
			length = _variant_length(resolved, struct, placement, "0", "at")
		# An arm that runs to the frame's end has the rest of the buffer,
		# where nothing follows the variant -- fuzznet's call `frame`, whose
		# body ends in `u8 media[remaining]`, and with it the whole variant
		# was declined (26.981).
		# Placed by `at` (26.1044): its bytes are where the message puts
		# them, not here, so the cursor does not move over them.
		if member.located is not None:
			length = "0"
		if length is None and last \
				and member.type_name in resolved.structs \
				and ends_in_the_frame(resolved.structs,
				                      resolved.structs[member.type_name]):
			length = "math.max(0, tvb:len() - at)"
		# And a run to the end of the frame -- ICMPv6's `rest`, ISO-BMFF's
		# `to_end`, PNG's sPLT entries: the variant was declined whole, and
		# every ICMPv6 body with it (26.1627). The rest of the frame, as a
		# run to the end outside an arm takes it: a part of an element is
		# no `bytes_after` to the readers, which refuse it as BOUNDS.
		if length is None and last and member.sized_by == "remaining" \
				and not member.tail_bytes and member.tail_source is None:
			length = "math.max(0, tvb:len() - at)"
		if length is None:
			return _uncomputable(placement.path, "one arm has no length"
			                     " this dissector can compute")

		name  = _lua(_local(struct, member))
		field = f"{_lua(struct.name)}.fields.{name}"
		# A default with no case before it is every value's (26.1771): an
		# `else` alone is no Lua, and Wireshark refused the whole file.
		test  = ("if true then" if arm.value is None and first
		         else "else" if arm.value is None
		         else f"{'if' if first else 'elseif'} arm == {arm.value} then")
		# Placed by `at`, it is read where it says, as a member outside an
		# arm is: TIFF's `value_at.where.out`, a value counted from its
		# entry, showed nothing (26.1610), and so did a chain of them,
		# `edges.linked_list`, which goes as deep as its `[limit]`.
		if member.located is not None:
			lines.extend([f"\t{test}",
			              *(f"\t{line}" for line in
			                _located_body(resolved, struct, member, field,
			                              name))])
			first = False
			continue
		shown = bool(_field(resolved, struct, member)) \
			and member.located is None
		# Little-endian as a member outside an arm is: this said `add`
		# for every arm, so radiotap's `mactime` read byte-reversed in
		# Wireshark once its arms were reached (26.932).
		add   = ("add_le" if member.scalar is not None
		         and member.endian is ast.Endian.LITTLE else "add")
		adder = f"subtree:{add}("
		little = (_little(member) if member.scalar is not None
		          and member.marker is not None else None)
		if little is not None:
			adder = (f"subtree[{little} and \"add_le\" or \"add\"]"
			         "(subtree, ")
		# One struct goes to its own dissector, as a nested member does;
		# it was stepped over, so radiotap's channel was never shown.
		nested = (not shown and member.located is None
		          and nests_one_struct(resolved.structs, member))
		call   = (f"Dissector.get(\"{member.type_name}\"):call("
		          "tvb(at, n):tvb(), pinfo, subtree)")
		if nested and member.arguments:
			# Inside `handing`, as a nested member with arguments is: the
			# child reads `<type>_arg` and finds what this arm hands it.
			call = _handing_call(struct, member, "0",
			                     f"function() return {call} end") or ""
			nested = bool(call)
		# A struct of no bytes is still called where it places members by
		# `at`, which read elsewhere: TIFF's `value_at` is one, the values
		# its entries point at (26.1610). Otherwise the empty arm shows
		# nothing and is not called.
		placing = nested and any(
			entry.placement.located is not None
			for entry in resolved.structs[member.type_name or ""].entries)
		# An arm the frame holds less of than its length (26.1702), or
		# none of, where the arm cannot be empty: a number the frame cuts
		# measures no bytes (`may_be_empty`).
		empty = member.type_name in resolved.structs \
			and not traverse.may_be_empty(resolved.structs,
			                              member.type_name or "")
		# An arm its version does not have is no bytes, and nothing of it
		# is cut short (26.1769).
		since = _version_test(struct, member)
		if since is not None:
			length = f"({since}) and {length} or 0"
			empty  = False
		cut = ["\t\telseif tvb:len() < at + n"
		       + (" or n == 0" if empty else "") + " then",
		       f"\t\t\t{_CUT[0]}"] if _CUT else []
		# And a part of an element at the end of a run to it (26.1766).
		part = 1
		if shown and member.sized_by == "remaining" \
				and member.type_name not in resolved.structs \
				and member.radix is None:
			part = _element_bytes(resolved, member) or 1
		# Its declared cap, of elements of one size (26.1803).
		most = traverse.cap_bytes(resolved.structs, member)
		over = [] if most is None or not _CUT else [
			f"\t\tif math.min(n, tvb:len() - at) > {most} then"
			f" {_past_max(struct, member)} end"]
		run = None if nested \
			else _arm_run(resolved, struct, placement, member)
		# How much of a window or a footprint the arm's own bytes take: a
		# u16 in a variant of five bytes is two of them, and in one of one
		# is cut short (26.1839).
		# An `opaque` one is not held to its window by any reader.
		own, width = None, "n"
		if shown and since is None and not opaque:
			own = _arm_own_bytes(resolved, struct, placement, member)
		if own is not None:
			width = f"{name}_own"
		if run is not None:
			lines.extend([f"\t{test}", f"\t\tlocal n = {length}", *over,
			              *run,
			              "\t\tat = at + n"])
			first = False
			continue
		# To the end of a variant that states its size (26.1900).
		asked = _arm_checks(
			resolved, struct, member, width, "tvb:len()"
			if placement.size_expr is None
			else "math.min(at + n, tvb:len())") if shown else []
		# An arm of no bytes is still asked what no bytes may break: a
		# number has a digit, and a delimited one its delimiter.
		bare = bool(asked) and (
			member.radix is not None or bool(member.delimiters)
			or any(one.name == "matches" for one in member.attrs))
		lines.extend([
			f"\t{test}" if arm.value is None else f"\t{test}",
			f"\t\tlocal n = {length}",
			*over,
			*([
				f"\t\tlocal {width} = {own}",
				"\t\tif tvb:len() < at + n"
				+ (f" or {width} > n" if placement.size_expr is not None
				   else "") + " then",
				*([f"\t\t\t{_CUT[0]}"] if _CUT else []),
				"\t\telse",
				*([f"\t\t\t{adder}{field}, tvb(at, {width}))"]
				  if own.isdigit() and own != "0" else
				  [f"\t\t\tif {width} > 0 then",
				   f"\t\t\t\t{adder}{field}, tvb(at, {width}))",
				   "\t\t\tend"]),
				*(f"\t\t{line}" for line in asked),
				"\t\tend",
			] if own is not None else [
				"\t\tif tvb:len() >= at + n then",
				"\t\t\tif n > 0 then",
				f"\t\t\t\t{adder}{field}, tvb(at, n))",
				"\t\t\tend",
				*([f"\t\t\tif n % {part} ~= 0 then {_CUT[0]} end"]
				  if part > 1 and _CUT else []),
				*(f"\t\t{line}" for line in asked),
				*([f"\t\telse {_CUT[0]}"] if _CUT else []),
				"\t\tend",
			] if bare else []),
			*([] if own is not None or bare else [
				"\t\tif n > 0 and tvb:len() >= at + n then",
				f"\t\t\t{adder}{field}, tvb(at, n))",
				*([f"\t\t\tif n % {part} ~= 0 then {_CUT[0]} end"]
				  if part > 1 and _CUT else []),
				*(f"\t\t{line}" for line in asked),
				*cut,
				"\t\tend",
			] if shown else [
				"\t\tif tvb:len() >= at + n then" if placing else
				"\t\tif n > 0 and tvb:len() >= at + n then",
				f"\t\t\t{call}",
				*cut,
				"\t\tend",
			] if nested else [
				f"\t\t-- `{member.name}` has no field of its own to add",
				"\t\t-- here. The bytes are still stepped over, or every",
				"\t\t-- member after this one would be placed on the wrong",
				"\t\t-- ones.",
			]),
			"\t\tat = at + n",
		])
		first = False

	if first:
		return [f"\t-- {placement.path}: every arm selects nothing"]

	# One no arm takes is refused, and what follows a variant of one size
	# is still behind it, as the readers have it (26.2078).
	if placement.is_fixed_size and placement.size_bits and not last \
			and not {"\telse", "\tif true then"} & set(lines):
		lines.extend(["\telse", "\t\tat = at"
		              f" + {placement.size_bits // BITS_PER_BYTE}"])
	lines.append("\tend")
	return lines


def _arm_own_bytes(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, member: Placement) -> str | None:
	"""How many bytes an arm's member takes of itself, where that is not
	the `n` its variant steps by: in a variant that states its size, and
	behind a `[size = N]`. None for one that takes what there is, or whose
	delimiter says, or that is no field."""
	pinned = pinned_bytes(member)
	if placement.size_expr is None and pinned is None \
			or member.kind not in ("field", "reserved") \
			or member.kind == "reserved" and data_sized(member) \
			or member.type_name in resolved.structs or member.delimiters \
			or member.pad_to or member.sized_by == "remaining" \
			or member.varint is not None:
		return None
	inner = dataclasses.replace(member, pinned_bits=None)
	own   = _length(resolved, struct, inner, "0", "at")
	if own is None or pinned is None:
		return own
	return f"math.min({own}, {pinned})"


def _arm_run(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, member: Placement) -> list[str] | None:
	"""A run of records an arm holds, `n` bytes of it at `at`, each record to
	its own dissector (26.1763); None where it is no such run or is one this
	declines, whose bytes are stepped over.

	They were stepped over in every schema, so DTLS's handshake fragments
	reached Wireshark as nothing, and one its record cuts, or one whose
	type no version names, without a word. Walked inside a tvb of the arm's
	own, which is what `remaining` ends at in there: a variant stating its
	size is its arm's window (26.1040). The count is read outside it, where
	the fields it names stand. A record cut short is the variant's, as the
	walkers name it."""
	element = resolved.structs.get(member.type_name or "")
	if element is None or member.located is not None \
			or nests_one_struct(resolved.structs, member) \
			or _host_order_inside(element):
		return None
	stride = _element_stride(resolved, element)
	if stride is None:
		return None
	# What the parent hands each record, read out here where its fields
	# stand; the records' extent and dissector find it in `<type>_arg`, as
	# `_handing_run` has it for a run of the struct's own (26.1788).
	values = None
	if member.arguments:
		values = _handed(struct, member, "0", "math.max(0, tvb:len() - at)")
		if values is None:
			return None
	cut  = f" {_CUT[0]}" if _CUT else ""
	call = (f"Dissector.get(\"{member.type_name}\"):call("
	        "tvb(at, size):tvb(), pinfo, subtree)")
	head: list[str] = []
	if member.repeat_while is not None:
		if not _run_span(resolved, struct, member):
			return None
		walk = _run(resolved, struct, member, "", [])
	elif member.delimiters:
		walk = _record_walk(resolved, member, element, call,
		                    _unended(struct, member))
	else:
		count: str | None = None
		if member.sized_by != "remaining" or member.size_expr is not None:
			count = _count_expression(resolved, struct, member)
			if count is None:
				return None
			head = [f"\tlocal count = math.max(0, {count})"]
		begun, one, none = _counted_cap(resolved, struct, member)
		walk = [
			*begun,
			*(["\tlocal k = 0"] if count is not None else []),
			"\twhile " + ("k < count and " if count is not None else "")
			+ f"{_in_frame(member)} do",
			*one,
			f"\t\tlocal size = {stride}",
			*_stop_short(resolved, element, count is None,
			             none if count is None else "k = count",
			             "k" if _BY_INDEX.get(member.path) else None,
			             "frame"),
			f"\t\t{_shown_element(member, call)}",
			"\t\tat = at + size",
			*(["\t\tk = k + 1"] if count is not None else []),
			*_next_index(member, "\t\t"),
			"\tend",
			*([f"\tif k < count then{cut} end"]
			  if count is not None and cut else []),
		]
	# What the frame lacks of a stated size, or of a fixed run's; a counted
	# run says so itself, by the records it did not reach (26.1916).
	short = ([f"\t\tif tvb:len() < at + n then{cut} end"]
	         if cut and (traverse.states_its_size(placement) or not head)
	         else [])
	return [
		*short,
		*(f"\t{line}" for line in head),
		"\t\tdo" if values is None else
		f"\t\thanding({_lua(member.type_name or '')}_arg, {values}, function()",
		*(["\t\t\tlocal frame = tvb:len()"]
		  if _BY_INDEX.get(member.path) else []),
		"\t\t\tlocal tvb, at = situ_window(tvb, at, n), 0",
		*(f"\t\t{line}" for line in walk),
		"\t\tend" if values is None else "\t\tend)",
	]


def _arm_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		member: Placement, width: str = "n",
		end: str = "tvb:len()") -> list[str]:
	"""What `validate` holds the selected arm's bytes to, `width` of them
	from `at` (26.1734): its class, its grammar, its delimiter, its
	encoding and a text number's digits, and, since 26.1839, its value, the
	bytes it is stated to hold and its word -- the rows the packer writes for an arm,
	asked of the arm's span as `_arm_selects` asks them. A delimited
	arm's content is what its scan finds."""
	from situc import chars, grammar
	from situc.pack import ENCODING_CODE
	local = _local(struct, member)
	name  = _lua(local)
	lines: list[str] = []
	stop  = f"at + {width}"
	if member.delimiters:
		lines.append(f"\tlocal {name}_len, {name}_end ="
		             f" {_scan_call(member, 'at', end)}")
		stop = f"at + {name}_len"
	# The bytes' class and grammar, each as a run of the struct's own has
	# them checked (26.1485), and in that order.
	held = chars.of(member.attrs) \
		if member.scalar is not None and member.scalar.bits == 8 else None
	if held is not None:
		table = ", ".join("true" if one in held else "false"
		                  for one in range(256))
		said = f"`{local}` holds a byte outside its class"
		lines.extend([
			f"\tlocal {name}_class = {{{table}}}",
			f"\tlocal {name}_ci = at",
			f"\twhile {name}_ci < {stop} and {name}_ci < tvb:len() do",
			f"\t\tif not {name}_class[tvb({name}_ci, 1):uint() + 1] then",
			f"\t\t\t{_raise(struct, local, 'chars', said)}",
			"\t\t\tbreak",
			"\t\tend",
			f"\t\t{name}_ci = {name}_ci + 1",
			"\tend"])
	matched = grammar.of(member.attrs, resolved.layout.env.grammars) \
		if member.scalar is not None and member.scalar.bits == 8 else None
	if matched is not None:
		dfa = matched[1]
		accepting = ", ".join(
			"true" if (dfa.accepting[state >> 3] >> (state & 7)) & 1
			else "false" for state in range(dfa.states))
		said = f"`{local}` is not a word of its grammar"
		lines.extend([
			f"\tlocal {name}_classes = {{{', '.join(map(str, dfa.classes))}}}",
			f"\tlocal {name}_table = {{{', '.join(map(str, dfa.table))}}}",
			f"\tlocal {name}_accepts = {{{accepting}}}",
			f"\tlocal {name}_state = 0",
			f"\tlocal {name}_mi = at",
			f"\twhile {name}_mi < {stop} and {name}_mi < tvb:len() do",
			f"\t\t{name}_state = {name}_table[{name}_state * {dfa.class_count}"
			f" + {name}_classes[tvb({name}_mi, 1):uint() + 1] + 1]",
			f"\t\t{name}_mi = {name}_mi + 1",
			"\tend",
			f"\tif not {name}_accepts[{name}_state + 1] then",
			f"\t\t{_raise(struct, local, 'matches', said)}",
			"\tend"])
	if member.delimiters and traverse.must_be_terminated(member):
		said = f"`{local}` does not end at its delimiter"
		lines.extend([f"\tif not {name}_end then",
		              f"\t\t{_raise(struct, local, 'terminated', said)}",
		              "\tend"])
	# An encoding where the packer writes its row for an arm: a delimited
	# one, or a run with a count or one the data sizes.
	said_as = next((one for one in member.attrs if one.name == "encoding"),
	               None)
	spelling = getattr(said_as.value, "name", None) \
		if said_as is not None else None
	code = ENCODING_CODE.get(spelling) if spelling is not None else None
	if code is not None and (member.delimiters or member.array_count
	                         or data_sized(member)):
		lines.extend(_encoding_check(struct, member, code, "at", stop))
	# A text number's digits; not a trimmed one's, whose digits start
	# past what `[trim]` removes.
	if not member.trimmed:
		lines.extend(_digits_checks(
			resolved, struct, member, "at",
			f"{name}_len" if member.delimiters else width,
			delimited=bool(member.delimiters)))
	if member.delimiters:
		return lines + _word_check(struct, member, "at", stop)
	# A reserved arm's bytes are asked where it is one number or a pad of a
	# width the schema states, as the packer writes them.
	pad = bool(member.pad_to)
	if pad and not member.size_bits:
		return lines
	if member.kind == "reserved" and not pad \
			and (member.array_count is not None or data_sized(member)):
		return lines
	if pad or traverse.pinned_runs(member) is not None:
		lines.extend(_run_checks(struct, member, width))
	elif member.array_count is None and not data_sized(member) \
			and member.radix is None:
		lines.extend(_value_checks(resolved, struct, member,
		                           _value_at(member, "at"),
		                           exact=_exact_at(member, "at")))
	return lines + _each_checks(struct, member, "at", stop)


#: The field names an arithmetic size expression mentions. `relation.paths_in`
#: walks an AST and this has only the rendered text, which is what the
#: placement carries by the time a dissector sees it.
def paths_in_expr(source: str) -> list[str]:
	return re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", source)


def _count_declined(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> str:
	"""Why a run's count cannot be read, in the reader's terms.

	One message covered five refusals: a driver at a sub-byte offset, a
	varint driver, an operator decision 0021 declines, a host-order driver,
	and a driver genuinely absent. Only the last is "cannot locate", and the
	other four were reported as it -- so nine members in the corpus named
	the wrong cause, and `edges`' `arithmetic` sent a reader looking for a
	field that is right there. `_run_declined` above argues this for the
	other half of the same question; this is the half it did not cover.
	"""
	written = placement.size_shown or placement.size_expr or placement.sized_by
	if placement.size_expr is not None and _UNSPELLABLE.search(placement.size_expr):
		return (f"sized by `{written}`, whose operator this dissector does"
		        " not spell (decision 0021)")

	# The driver of an arithmetic size is named inside the expression rather
	# than in `sized_by`, which holds a bare path and holds nothing for one.
	# Looking only there reported `varint_driver.d`, sized by `n + 1`, as a
	# field nobody could find -- when `n` is right there and is a varint.
	named = placement.sized_by
	if named is None and placement.size_expr is not None:
		for path in paths_in_expr(placement.size_expr):
			if resolved.find(f"{struct.name}.{path}") is not None:
				named = path
				break

	driver = resolved.find(f"{struct.name}.{named}") if named else None
	if driver is None:
		return f"sized by `{written}`, which this dissector cannot locate"
	if driver.placement.varint is not None:
		return (f"sized by `{written}`, a varint, whose width is in its own"
		        " bytes")
	if _host_order(driver.placement):
		return (f"sized by `{written}`, which is `endian native`: the capture"
		        " does not record which machine wrote it")
	return f"sized by `{written}`, which this dissector cannot read"


def _run_declined(resolved: ResolvedSchema, placement: Placement,
		element: ResolvedStruct | None) -> str:
	"""Why a `while` run is not walked, in the reader's terms.

	One message covered two refusals: an element whose size this cannot
	compute, and a *condition* it cannot render. They want opposite looks --
	the first sends a reader to the element, the second to the operator --
	and a run over a two-byte element reported the size as the reason. A
	specific wrong cause is more actionable than a vague one and sends the
	next person somewhere, which is why it is worth separating rather than
	softening.
	"""
	if element is None:
		return "elements of a type this dissector does not know"
	if _element_stride(resolved, element) is None:
		return "elements of no size this dissector can compute"
	if placement.repeat_while is not None and _over_fields(
			element, placement.repeat_while, "last",
			_condition_reads(element)) is None:
		return "a condition this dissector cannot render"
	return "elements of no size this dissector can compute"


def _run(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, seek: list[str]) -> list[str]:
	"""A `while` run, walked and dissected element by element.

	It showed nothing before -- `elements of no fixed size` -- because the
	elements have no *fixed* size, which is a different thing from having no
	size. Each one is measured and handed to its own dissector, which is the
	whole reason a record run is worth generating one for.
	"""
	element = resolved.structs.get(placement.type_name or "")
	if element is not None and _host_order_inside(element):
		return [f"\t-- {placement.path}: an element's length is `endian"
		        " native`, and the",
		        "\t-- capture does not record which machine wrote it."]
	if element is None or not _run_span(resolved, struct, placement):
		return _uncomputable(placement.path,
		                     _run_declined(resolved, placement, element))

	cap   = placement.repeat_cap
	guard = "" if cap is None else f" and n < {cap}"
	# Ended by its condition, or by its cap, which the walker counts as an
	# end; `| end` lets a walk that reached the frame's end end it too, and
	# not one stopped short of it (26.927, 26.1731).
	flag, unended = _unended(struct, placement) or ("", "")
	stopped = " and ".join(
		[f"not {flag}"]
		+ ([f"n < {cap}"] if cap is not None else [])
		+ (["at < tvb:len()"] if placement.repeat_or_end else []))
	return [
		f"\t-- {placement.path}: walked, not indexed", *seek,
		"\tlocal n = 0",
		*([f"\tlocal {flag} = false"] if flag else []),
		f"\twhile at < tvb:len(){guard} do",
		f"\t\tlocal size = {_element_stride(resolved, element)}",
		*_stop_short(resolved, element),
		"\t\tlocal last = at",
		"\t\tn = n + 1",
		f"\t\tDissector.get(\"{placement.type_name}\"):call("
		"tvb(at, size):tvb(), pinfo, subtree)",
		"\t\tat = at + size",
		f"\t\tif not ({_run_condition(resolved, struct, placement)}) then"
		+ (f" {flag} = true" if flag else "") + " break end",
		*_next_index(placement, "\t\t"),
		"\tend",
		*([f"\tif {stopped} then", f"\t\t{unended}", "\tend"]
		  if flag else []),
	]


#: What `remaining` means where a repeat-while asks it: the bytes after the
#: element just read, the condition being asked once the cursor has passed it.
#:
#: The other four saturate -- `situ_remaining_u32` in C, `saturating_sub` in
#: Rust, `max(0, ...)` in Python -- and this does not, because it cannot go
#: negative and because spelling it `math.max` here does not survive. Both
#: walks break when `at + size > tvb:len()`, so `at` is at most the length
#: after the advance the condition is asked about. And the builtin expansion
#: rewrites `max` wherever it finds one, including inside what it has just
#: produced, which is `math.math.max` (invariant 53) -- the same trap
#: `situ_digits` carries a comment about.
RUN_EXTRA = {"remaining": "(tvb:len() - at)"}


def _condition_reads(element: ResolvedStruct) -> dict[str, str]:
	"""What a `while` condition may read of the element just walked.

	`RUN_EXTRA`, and every field at an offset the walk decides that stands
	a fixed distance from the element's END: the condition is asked once
	the cursor has passed the element, so `at` is its end. JSON's
	`member entries[] while (sep == ',')` reads `sep`, the member's last
	byte, behind a key and a value of any length; with no constant offset
	it could not be read, and objects, arrays and every value holding one
	had no extent here (26.938).
	"""
	reads = dict(RUN_EXTRA)
	behind = 0
	for held in reversed(own_members(element)):
		# A member that skips a lead is its value's width from wherever the
		# lead ends, so its value stands that far from the end -- and
		# nothing before it does, the lead being any length. JSON's `sep`
		# is `u8 sep skip`.
		lead = bool(held.skip)
		inner = dataclasses.replace(held, skip=()) if lead else held
		if not occupies_fixed_bytes(inner):
			break
		span = fixed_span_bits(inner)
		if span % BITS_PER_BYTE:
			break
		behind += span // BITS_PER_BYTE
		if held.offset_bits is not None or held.scalar is None \
				or held.scalar.signed or held.size_bits not in (8, 16, 24, 32) \
				or _host_order(held) or held.radix is not None \
				or held.marker is not None:
			if lead:
				break
			continue
		little = "true" if held.endian is ast.Endian.LITTLE else "false"
		# `behind` counts this field and everything after it, so the
		# field starts that far back from the element's end.
		reads.setdefault(
			held.name,
			_as_number(held, f"situ_uint(tvb, at - {behind}, "
			           f"{held.size_bits // BITS_PER_BYTE}, {little})"))
		if lead:
			break
	return reads


def _run_condition(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> str:
	element = resolved.structs[placement.type_name or ""]
	said    = placement.repeat_while or ""
	tree    = parsed(said)
	asked   = compared(tree, asked=True)
	if asked is not tree:
		said = expr_to_source(asked, explicit=True)
	source  = _over_fields(element, said, "last", _condition_reads(element))
	assert source is not None, "_run_span checks this first"
	return translate_operators(source, conj=" and ", disj=" or ",
	                           ne=" ~= ", neg="not ")


def _delimited(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, seek: list[str]) -> list[str]:
	"""A member that ends at a delimiter (section 8.6.1).

	The scan is emitted rather than the length, because there is no length:
	Wireshark has the same bytes situ does and has to look for the same thing
	in them. A run of records is walked instead: where a terminator stands
	the run ends, and elsewhere an element starts and goes to its own
	dissector. It said "Not unrolled" and stopped the cursor until 26.931,
	so nothing after an HTTP request's headers was ever shown.
	"""
	name  = _lua(_local(struct, placement))
	delim = placement.delimiter
	assert delim is not None

	element = resolved.structs.get(placement.type_name or "")
	if element is not None:
		shown = " or ".join(render_delimiter(one)
		                    for one in placement.delimiters)
		if _host_order_inside(element):
			return _uncomputable(placement.path, "an element's length is"
			                     " `endian native`, and the capture does"
			                     " not record which machine wrote it")
		# Declined with `_LOST`, which stops the cursor: advancing by
		# nothing drew `edges.kv_block.payload` from offset 0, over the
		# run it follows.
		if _element_stride(resolved, element) is None:
			return _uncomputable(placement.path,
			                     _run_declined(resolved, placement, element))
		return [
			f"\t-- {placement.path}: a run of {placement.type_name} to "
			f"{shown}, walked", *seek,
			*_record_walk(resolved, placement, element,
			              f"Dissector.get(\"{placement.type_name}\"):call("
			              "tvb(at, size):tvb(), pinfo, subtree)",
			              _unended(struct, placement)),
		]

	# EVERY alternative, not just the first. `placement.delimiter` is the
	# one this used to read, and `until "\r\n" | "\n"` has two: a header
	# line ending in a bare newline was never found, so the member ran to
	# the end of the buffer and everything after it moved.
	return [
		f"\t-- {placement.path}, to the first {render_delimiter(delim)}",
		*seek,
		f"\tlocal {name}_len, {name}_end, {name}_took =",
		f"\t\t{_scan_call(placement, 'at')}",
		# `[trim]` moves the VALUE and not the frame, so the advance below
		# reads `_len` either way. Shown trimmed because that is what every
		# generated accessor hands a caller: `_ptr` starts past the
		# whitespace and `_len` stops before it.
		*([f"\tlocal {name}_at, {name}_shown = situ_trim(tvb, at, "
		   f"{name}_len,",
		   "\t\t{" + ", ".join(str(byte) for byte in placement.trim_set)
		   + "})",
		   f"\tif {name}_shown > 0 then",
		   f"\t\tsubtree:add({field}, tvb({name}_at, {name}_shown))",
		   "\tend"] if placement.trimmed else
		  [f"\tif {name}_len > 0 then",
		   f"\t\tsubtree:add({field}, tvb(at, {name}_len))",
		   "\tend"]),
		*_scanned_checks(resolved, struct, placement),
		f"\tat = at + {name}_len",
		# Three conditions, and this had none of them. The delimiter is
		# consumed because it was FOUND rather than because the buffer had
		# room; by the width that MATCHED rather than the first
		# alternative's; and only where the member owns it -- `before` says
		# the delimiter belongs to what follows, so consuming it there put
		# the next member one byte on.
		(f"\tif {name}_end then" if placement.delimiter_consumed else
		 f"\t-- `before`: the delimiter belongs to the member after this"
		 f" one,\n\t-- so `at` stops in front of it rather than past it."),
		*([f"\t\tat = at + {name}_took", "\tend"]
		  if placement.delimiter_consumed else []),
	]


def _scanned_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""What `validate` holds a delimited member's content to, from `at`,
	`<name>_len` long, once its scan has run, in the walker's order: its
	delimiter, where the readers require one (`must_be_terminated`, the
	packer's row) -- a member none ends ran to the frame's end or its cap
	(26.1731) -- and, where it is there, a text number's digits, then
	the content's class, grammar and encoding (26.1733)."""
	local = _local(struct, placement)
	name  = _lua(local)
	ended = traverse.must_be_terminated(placement)
	lines: list[str] = []
	if ended:
		said = f"`{local}` does not end at its delimiter"
		lines.extend([f"\tif not {name}_end then",
		              f"\t\t{_raise(struct, local, 'terminated', said)}",
		              "\tend"])
	# A text number's digits are what `[trim]` leaves, as `digits_of`
	# reads them; the other three read the content untrimmed, as
	# `_span_bytes` does.
	at, width = ((f"{name}_at", f"{name}_shown") if placement.trimmed
	             else ("at", f"{name}_len"))
	lines = [*_word_kept(struct, placement, "at", f"at + {name}_len"),
	         *lines]
	content = [*_word_check(struct, placement, "at", f"at + {name}_len"),
	           *_digits_checks(resolved, struct, placement, at, width,
	                           delimited=True),
	           *_byte_checks(resolved, struct, placement,
	                         ("at", f"at + {name}_len"))]
	if content and ended:
		return [*lines, f"\tif {name}_end then",
		        *(f"\t{line}" for line in content), "\tend"]
	return lines + content


def _base_digits(value: int, base: int) -> str:
	"""`value`, not negative, as lower-case digits in `base`."""
	text = ""
	while True:
		value, digit = divmod(value, base)
		text = "0123456789abcdef"[digit] + text
		if not value:
			return text


def _bytes_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, at: str, width: str) -> list[str]:
	"""`_digits_checks` of a `number` (26.1983)."""
	assert placement.scalar is not None
	local   = _local(struct, placement)
	name    = _lua(local)
	minimal = traverse.spelling_check(placement) is not None
	asked   = _bytes_call(placement, at, width)[len("situ_bytes("):-1]
	lines   = [f"\t-- {struct.name}.{local}: whether its type holds it"
	           " (26.1983)",
	           f"\tlocal {name}_refused = situ_bytes_refused({asked},"
	           f" {'true' if minimal else 'false'})"]
	if minimal:
		said = f"`{local}` has a byte its value does not need"
		lines.extend([f"\tif {name}_refused == \"digits_minimal\" then",
		              f"\t\t{_raise(struct, local, 'digits_minimal', said)}",
		              "\tend"])
	said = f"`{local}` is past what `{placement.type_name}` holds"
	lines.extend([f"\tif {name}_refused == \"digits\" then",
	              f"\t\t{_raise(struct, local, 'digits', said)}",
	              "\tend"])
	return [*lines, *_value_checks(
		resolved, struct, placement, _bytes_call(placement, at, width),
		f"{name}_refused == nil",
		exact=_bytes_call(placement, at, width, "UInt64"))]


def _digits_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, at: str, width: str,
		delimited: bool = False) -> list[str]:
	"""A text number's bytes, `width` of them from `at`, against what
	`validate` holds them to (26.1732): `digits_minimal` where its
	`[minimal]` spelling is not the one, `digits` where they do not parse
	or pass its ceiling, named as the walker names the checks.

	Where the packer writes the rows, and with what it writes in them: a
	member of `TEXT_NUMBER`'s check or a delimited one, the spelling row
	`_spelled` where `spelling_check` asks one, and the ceiling of
	`digits_ceiling` -- `radix_max`, the least value its negation. Not
	where the walkers decline, `[plus_sign]` and `-0` admitted, or a
	ceiling no row holds."""
	from situc.pack import _spelled, digits_ceiling
	scalar = placement.scalar
	radix  = placement.radix
	if radix is None or scalar is None or placement.radix_signs \
			or digits_ceiling(placement) is None:
		return []
	if not delimited and traverse.classify_check(
			struct, placement, resolved.structs) \
			is not traverse.Check.TEXT_NUMBER:
		return []
	if placement.is_bytes:
		return _bytes_checks(resolved, struct, placement, at, width)
	base = 10 if placement.scaled else radix
	if not 2 <= base <= 16:
		return []
	ceiling = placement.radix_max
	assert ceiling is not None
	spelling = (str(_spelled(placement))
	            if traverse.spelling_check(placement) else "nil")
	padded = not placement.delimiters \
		and (placement.radix_padded or placement.trimmed)
	top = _base_digits(ceiling, base)
	low = _base_digits(ceiling + 1, base) if scalar.signed else top
	local = _local(struct, placement)
	name  = _lua(local)
	flags = ", ".join("true" if one else "false"
	                  for one in (scalar.signed, placement.scaled, padded))
	lines = [f"\t-- {struct.name}.{local}: its digits, as `validate` reads"
	         " them (26.1732)",
	         f"\tlocal {name}_refused = situ_digits_refused(tvb, {at}, {width},",
	         f"\t\t{spelling}, {radix}, {flags}, \"{top}\", \"{low}\")"]
	if spelling != "nil":
		said = f"`{local}` is not in its one spelling"
		lines.extend([f"\tif {name}_refused == \"digits_minimal\" then",
		              f"\t\t{_raise(struct, local, 'digits_minimal', said)}",
		              "\tend"])
	said = f"`{local}` is not a number its digits can hold"
	lines.extend([f"\tif {name}_refused == \"digits\" then",
	              f"\t\t{_raise(struct, local, 'digits', said)}",
	              "\tend"])
	# And the number they spell against its own bounds, where they spell one
	# (26.1838).
	if not placement.scaled:
		lines.extend(_value_checks(
			resolved, struct, placement,
			f"situ_number(tvb, {at}, {width}, {base})",
			f"{name}_refused == nil"))
	return lines


def _unended(struct: ResolvedStruct,
		placement: Placement) -> tuple[str, str] | None:
	"""A run of records the readers require to end by its own rule
	(`asks_its_end`, the packer's row): its flag's name and the expert
	`terminated` raised where its walk stopped without that end, named
	as the walker names the check (26.1731)."""
	if not traverse.asks_its_end(placement):
		return None
	local = _local(struct, placement)
	return (f"{_lua(local)}_ended",
	        _raise(struct, local, "terminated",
	               f"`{local}` does not end by its own rule"))


def _holds_a_table(resolved: ResolvedSchema, struct: ResolvedStruct,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Whether `struct` has an offset table, itself or in a struct it holds
	one of."""
	return any(held.kind == "indexed"
	           or held.type_name in resolved.structs
	           and held.type_name not in seen
	           and nests_one_struct(resolved.structs, held)
	           and _holds_a_table(resolved, resolved.structs[held.type_name],
	                              seen | {struct.name})
	           for held in own_members(struct))


def _table_entries(struct: ResolvedStruct, placement: Placement,
		base: str) -> str | None:
	"""How many entries an offset table holds, as Lua over `base`."""
	table = placement.index_table
	assert table is not None
	if table.count_fixed is not None:
		return str(table.count_fixed)
	return _counted_count(struct, placement, base)


def _offset_table(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, seek: list[str]) -> list[str]:
	"""An `indexed` region: its table as one row, and each element where its
	entry says (9.3, 26.1915).

	The elements were laid one after another from the table's first byte, so
	a SQLite page's cells were read out of its pointers. The cursor goes past
	the table and no further, as every reader places what follows. An entry
	that leads past the message is malformed, as `validate` has it.
	"""
	table = placement.index_table
	assert table is not None
	entry = traverse.index_entry_bytes(placement)
	count = _table_entries(struct, placement, "0")
	order = _little(placement)
	if entry is None or count is None:
		return _uncomputable(placement.path, "an offset table whose entries"
		                     " this dissector cannot count")
	name  = _lua(_local(struct, placement))
	lines = [
		f"\t-- {placement.path}: an offset table, and its elements where"
		" it says",
		*seek,
		f"\tlocal {name}_table = at",
		f"\tlocal {name}_n = math.max(0, math.min({count}, tvb:len() + 1))",
		f"\tat = math.min(at + {name}_n * {entry}, tvb:len())",
		f"\tif at > {name}_table then",
		f"\t\tsubtree:add({field}, tvb({name}_table, at - {name}_table))",
		"\tend",
		*([f"\tif {name}_table + {name}_n * {entry} > tvb:len()"
		   f" then{_bump()} end"] if _CHECKED or _CUT else []),
	]
	element = resolved.structs.get(table.element or "")
	stride  = None if element is None else _element_stride(resolved, element)
	origin: str | None = f"{name}_table"
	if table.base == "message":
		origin = "0"
	elif table.base == "member":
		held = next((one for one in own_members(struct)
		             if one.name == table.base_member), None)
		origin = None if held is None or held.offset_bits is None \
			else str(held.offset_bits // BITS_PER_BYTE)
	if element is None or stride is None or order is None or origin is None or entry > 4 \
			or table.base == "message" and not _ROOTED:
		return [*lines, f"\t-- {placement.path}: the elements are not shown,"
		        " this dissector having no way to place one or to say how"
		        " long it is"]
	return [
		*lines,
		f"\tfor i = 0, math.floor((at - {name}_table) / {entry}) - 1 do",
		f"\t\tlocal at = {origin} + situ_uint(tvb,"
		f" {name}_table + i * {entry}, {entry}, {order})",
		*(["\t\tlocal tvb = situ_root.message"]
		  if table.base == "message" else []),
		f"\t\tlocal size = at < tvb:len() and {stride} or 0",
		"\t\tif at + size > tvb:len()"
		+ ("" if traverse.may_be_empty(resolved.structs, element.name)
		   else " or size == 0") + f" then{_bump()}",
		"\t\telseif size > 0 then",
		f"\t\t\tDissector.get(\"{placement.type_name}\"):call("
		"tvb(at, size):tvb(), pinfo, subtree)",
		"\t\tend",
		"\tend",
	]


def _repeated(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, field: str, seek: list[str]) -> list[str]:
	"""An array, or a member whose length the data decides.

	Where the elements are a struct this loops and calls their dissector, which
	is the whole reason to have one: a repeated record shown as a run of bytes
	tells a reader nothing they could not get from the hex pane.
	"""
	# A region the message sizes is the bytes it occupies (26.1532).
	placement = traverse.stated_region(placement) or placement
	name    = _lua(_local(struct, placement))
	element = resolved.structs.get(placement.type_name or "")

	count = _count_expression(resolved, struct, placement)
	if count is None:
		# Whichever way the length is written. It said "sized by `None`" for
		# every member sized by arithmetic, `sized_by` holding a path and
		# holding nothing for those -- a note naming the field it could not
		# read, naming instead the fact that it had not looked.
		# The shown form: this is a note for a person reading the dissector,
		# and `size_expr` is parenthesised at every operator so that a host
		# compiler cannot regroup it.
		return [
			f"\t-- {placement.path}: "
			f"{_count_declined(resolved, struct, placement)};",
			_RAW,
			*seek,
			"\tif tvb:len() > at then",
			f"\t\tsubtree:add({field}, tvb(at)"
			f"{_shown_number(placement, 'at', 'tvb:len() - at')})",
			"\tend",
			"\tat = tvb:len()",
		]

	if placement.sized_by == "remaining" \
			and (placement.tail_bytes or placement.tail_source is not None):
		# The frame less the fixed members after it (26.894), and less what
		# a value read earlier says follows it (26.905).
		left: int | str = placement.tail_bytes
		if placement.tail_source is not None:
			left = (f"({placement.tail_bytes} + "
			        f"{_over_fields(struct, placement.tail_source, '0')})")
		return [
			f"\t-- {placement.path}: to {left} bytes from the end of the frame",
			*seek,
			*_rest_checks(resolved, struct, placement, f"tvb:len() - {left}"),
			f"\tif tvb:len() - {left} > at then",
			f"\t\tsubtree:add({field}, tvb(at, tvb:len() - {left} - at)"
			f"{_shown_number(placement, 'at', f'tvb:len() - {left} - at')})",
			f"\t\tat = tvb:len() - {left}",
			"\tend",
		]

	if traverse.bit_run(placement) and placement.array_count is not None:
		# Values side by side like bit fields: the bytes they touch, the
		# last of which may hold the member after them too (26.1837).
		span = byte_span(placement)
		if span is None:
			return _uncomputable(placement.path, "no place of its own")
		first, wide = span
		return [
			f"\t-- {placement.path}: {placement.array_count} of"
			f" {placement.element_bits} bits each",
			f"\tsubtree:add({field}, tvb({first}, {wide}))",
			f"\tat = {first + wide}",
		]

	seek = [*seek, *_over_the_cap(resolved, struct, placement)]
	if placement.sized_by == "remaining" and element is not None:
		stride = _element_stride(resolved, element)
		if stride is not None:
			begun, one, none = _counted_cap(resolved, struct, placement)
			# Each element dissected, as a counted run's is: a whole list of
			# records in one raw row says nothing about any of them.
			return [
				f"\t-- {placement.path}: walked to the end of the frame",
				*seek,
				*begun,
				"\twhile at < tvb:len() do",
				*one,
				f"\t\tlocal size = {stride}",
				*_stop_short(resolved, element, spent=none),
				f"\t\tDissector.get(\"{placement.type_name}\"):call("
				"tvb(at, size):tvb(), pinfo, subtree)",
				"\t\tat = at + size",
				*_next_index(placement, "\t\t"),
				"\tend",
				"\tif tvb:len() > at then",
				f"\t\tsubtree:add({field}, tvb(at))",
				"\tend",
				"\tat = tvb:len()",
			]

	if placement.sized_by == "remaining":
		# A part of an element at the end is one cut short, as the readers
		# take it (26.736): a PNG histogram of an odd number of bytes.
		# Digits are a byte each, whatever number they spell.
		wide = 1 if placement.radix is not None \
			else _element_bytes(resolved, placement) or 1
		return [
			f"\t-- {placement.path}: to the end of the frame",
			*seek,
			*([f"\tif at < tvb:len() and (tvb:len() - at) % {wide} ~= 0 then",
			   f"\t\t{_CUT[0]}", "\tend"] if wide > 1 and _CUT else []),
			# Records of no size known here: whether the last is whole is
			# not either, and a checksum over them has no verdict (26.2074).
			*(["\tif at < tvb:len() then", f"\t\t{_CUT[0]}", "\tend"]
			  if element is not None and _CUT else []),
			*_rest_checks(resolved, struct, placement, "tvb:len()"),
			"\tif tvb:len() > at then",
			f"\t\tsubtree:add({field}, tvb(at)"
			f"{_shown_number(placement, 'at', 'tvb:len() - at')})",
			"\tend",
			"\tat = tvb:len()",
		]

	# A text number's count is its DIGITS, a byte each, however wide the
	# scalar giving its domain is: `decimal u32 count[n]` is one number in n
	# bytes, and this showed n * 4, so every member after it sat past where
	# six other readers put it (26.1101).
	each = 1 if placement.kind == "opaque" or placement.radix is not None \
		else _element_bytes(resolved, placement)
	stride = None if element is None else _element_stride(resolved, element)
	if each is None and stride is not None and element is not None \
			and not _host_order_inside(element):
		# A count of records each saying how long it is: walked, as the
		# extent's `_counted_span` walks it, each element to its own
		# dissector. It declined, so a Bitcoin transaction showed its
		# version and nothing after its inputs (26.932).
		return [
			f"\t-- {placement.path}: "
			f"{placement.size_shown or placement.size_expr or placement.sized_by or placement.array_count}"
			" records, each as long as it says", *seek,
			f"\tlocal {name}_n = math.max(0, {count})",
			f"\tlocal {name}_k = 0",
			f"\twhile {name}_k < {name}_n and {_in_frame(placement)} do",
			f"\t\tlocal size = {stride}",
			*_stop_short(resolved, element, spent=f"{name}_k = {name}_n",
			             passes=f"{name}_k" if _BY_INDEX.get(placement.path)
			             else None),
			"\t\t" + _shown_element(placement,
				f"Dissector.get(\"{placement.type_name}\"):call("
				"tvb(at, size):tvb(), pinfo, subtree)"),
			"\t\tat = at + size",
			f"\t\t{name}_k = {name}_k + 1",
			*_next_index(placement, "\t\t"),
			"\tend",
			*([f"\tif {name}_k < {name}_n then{_bump()} end"]
			  if _CHECKED or _CUT else []),
		]
	packed = traverse.bit_run(placement)
	if each is None and not packed:
		return _uncomputable(placement.path, "elements of no fixed size")

	# Never below zero, as above: TCP's `(data_offset - 5) * 4` with a
	# data offset of two showed the frame's last 22 bytes as options and
	# walked the cursor back twelve (26.1073).
	# And never past one more than the frame holds: every element is a byte
	# at least, so no count above that fits, and the clamp keeps the
	# product below 2^63. fuzznet's `leaf_len[count]` with a `u64` count
	# drawn as 8e18 overflowed Lua 5.4's integers to a negative length and
	# walked the cursor to -4e18, where `payload` was shown (26.1442).
	# One more, so an overrun still reads as one.
	lines = [f"\t-- {placement.path}", *seek,
	         f"\tlocal {name}_n = {_bits_clamped(count, placement)}" if packed
	         else f"\tlocal {name}_n = math.max(0, math.min({count},"
	         f" tvb:len() + 1))"]

	if element is None:
		# Scalar elements: one range, shown as bytes.
		scale = "" if each == 1 or packed else f" * {each}"
		# `[size = N]` pins the FOOTPRINT while the length stays whatever
		# the message says, so the member is `min(declared, N)` bytes and
		# the next member starts N on regardless. `traverse.pinned_bytes`
		# is the shared decision and its docstring counts six readers; this
		# was a seventh that never asked. `pinned.body[used] [size = 16]`
		# with `used = 48` was shown as 48 bytes, three times the member.
		footprint = pinned_bytes(placement)
		lines.extend([
			f"\tlocal {name}_len = {name}_n{scale}",
			*([f"\tif {name}_len > {footprint} then",
			   *([f"\t\t{_CUT[0]}"] if _CUT else []),
			   f"\t\t{name}_len = {footprint}\t-- `[size = {footprint}]`",
			   "\tend"] if footprint is not None else []),
			f"\tif tvb:len() >= at + {name}_len then",
			f"\t\tsubtree:add({field}, tvb(at, {name}_len)"
			f"{_shown_number(placement, 'at', f'{name}_len')})",
			"\tend",
			*_word_kept(struct, placement, "at", f"at + {name}_len"),
			*_run_checks(struct, placement, f"{name}_len"),
			*_each_checks(struct, placement, "at", f"at + {name}_len"),
			*_counted_digits(resolved, struct, placement, f"{name}_len"),
			# Clamped, because the length is the message's claim and not the
			# frame's: the `if` above already declines to *show* bytes that
			# are not there, and the advance below went on to count them
			# anyway. A dissector returns what it consumed, so an eight-byte
			# UDP header declaring a length of 24 reported consuming 24 --
			# and the run walking it is the same shape.
			*([f"\tif at + {footprint or name + '_len'} > tvb:len()"
			   f" then{_bump()} end"] if _CHECKED or _CUT else []),
			(f"\tat = math.min(at + {footprint}, tvb:len())"
			 if footprint is not None else
			 f"\tat = math.min(at + {name}_len, tvb:len())"),
		])
		return lines

	lines.extend([
		f"\tfor i = 0, {name}_n - 1 do",
		# Cut short, the cursor goes to the frame's end, as a counted run
		# of bytes is clamped there and as every reader places what
		# follows: left after the last whole element, `message`'s
		# `trailer[remaining]` was shown over a record's first bytes
		# where the others find none (26.1698).
		f"\t\tif tvb:len() < at + {each} then{_bump()} at = tvb:len()"
		" break end",
		f"\t\tDissector.get(\"{placement.type_name}\"):call("
		f"tvb(at, {each}):tvb(), pinfo, subtree)",
		f"\t\tat = at + {each}",
		*_next_index(placement, "\t\t"),
		"\tend",
	])
	return lines


def _counted_digits(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, length: str) -> list[str]:
	"""A text number the message counts, from `at`: its digits and its
	bounds, where the frame holds them all (26.1838)."""
	asked = _digits_checks(resolved, struct, placement, "at", length)
	return [f"\tif at + {length} <= tvb:len() then",
	        *(f"\t{line}" for line in asked), "\tend"] if asked else []


def _rest_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, stop: str) -> list[str]:
	"""What `validate` holds a run from `at` to `stop`, near or at the
	frame's end, to besides its class, grammar and encoding (26.1838). A
	bounded pad's bytes are not asked, as the walkers do not ask them."""
	length = "tvb:len() - at" if stop == "tvb:len()" else f"{stop} - at"
	return [*_word_kept(struct, placement, "at", stop),
	        *_pad_checks(struct, placement),
	        *([] if placement.pad_bounds is not None else
	          _run_checks(struct, placement, length)),
	        *_each_checks(struct, placement, "at", stop),
	        *_digits_checks(resolved, struct, placement, "at",
	                        f"math.max(0, {length})")]


def _counted_cap(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> tuple[list[str], list[str], str]:
	"""`past_max` for a `[remaining] max N` run whose elements are of no one
	size, which only its walk counts (26.1802): a line before the loop, what
	each turn of it begins with, and what an element of no bytes says, which
	leaves the rest behind. The walk goes on, as over a run of fixed ones."""
	most = traverse.cap_count(resolved.structs, placement)
	if most is None or not _CUT:
		return [], [], ""
	name = f"{_lua(_local(struct, placement))}_seen"
	said = _past_max(struct, placement)
	return ([f"\tlocal {name} = 0"],
	        [f"\t\tif {name} == {most} then {said} end",
	         f"\t\t{name} = {name} + 1"], said)


def _past_max(struct: ResolvedStruct, placement: Placement) -> str:
	"""The expert a run longer than its `max` raises (26.1766)."""
	local = _local(struct, placement)
	return _raise(struct, local, "past_max",
	              f"`{local}` is longer than its max of"
	              f" {placement.remaining_cap}")


def _over_the_cap(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""Malformed where a `[remaining] max N` run finds more than its N in
	the frame, which every reader refuses (0059): it takes all there is, so
	a longer frame is a longer run (26.1766)."""
	if placement.remaining_cap is None or not _CUT \
			or placement.size_max_bits is None \
			or traverse.cap_count(resolved.structs, placement) is not None:
		return []
	# In whole bytes from the one the run starts in, as the walkers have it:
	# three nibbles behind a nibble are two bytes (26.1804).
	most = ((placement.offset_bits or 0) % BITS_PER_BYTE
	        + placement.size_max_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE
	return [f"\tif tvb:len() - at > {most} then",
	        f"\t\t{_past_max(struct, placement)}", "\tend"]


def _count_expression(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> str | None:
	"""How many elements there are, as Lua.

	A static count is a literal. A dynamic one is read back out of the buffer
	the same way the generated C reads it -- from a field parsed earlier, which
	is therefore at a static offset.
	"""
	if placement.array_count is not None:
		return str(placement.array_count)
	if placement.sized_by == "remaining":
		return "remaining"

	# An arithmetic size. `sized_by` holds a path and holds nothing for it, so
	# the lookup below found no driver and the member was shown as "sized by
	# `None`, which this dissector cannot locate" -- for `body[n + 1]`, whose
	# driver is `n` and is right there.
	if placement.tally_each is not None:
		return _tally_count(struct, placement, "0", "at")
	if placement.size_expr is not None:
		# `"0"`, matching the absolute offset the driver read below uses: a
		# length field precedes the member it sizes, so it is at a constant
		# offset from the struct, and the struct a dissector dissects starts
		# at the frame.
		# `remaining` too: what the frame holds from here, `at` being where
		# this member starts. gzip's `deflated` and zip's `body` are `max(
		# remaining, N) - N` and were shown raw to the end, their trailers
		# not at all, as a driver this dissector "cannot locate" (26.1434).
		# The tree is held only where it names no `remaining`, and is what
		# spells `/`: a pack index's `max(remaining, 40) / 8 - 5` was shown
		# raw to the end, over both its checksums (26.1767).
		return _number_over(struct, placement.size_expr, "0",
		                    extra=RUN_EXTRA,
		                    tree=placement.size_ast
		                    or _source_tree(placement.size_expr))

	driver = traverse.driver_of(resolved, struct, placement)
	if driver is None:
		return None

	# A `[stream]` driver is an argument rather than bytes, so `_read`
	# below would read the buffer at its offset -- which is where this very
	# member begins, a parameter occupying nothing. Read from the
	# preference instead, which is what `_over_fields` does for the
	# arithmetic form a few lines above; without this the two forms of one
	# construct disagreed, and the plain `body[n]` was the one that was
	# wrong (0050).
	if driver.placement.parameter:
		return f"{_lua(struct.name)}_arg.{_lua(driver.placement.name)}"

	# `_read`, rather than a second reader beside it. This hand-rolled the
	# load and said so -- "`_read` above says the same thing for the same
	# reason; this is the copy that decides how long a *run* is" -- and the
	# copy knew less than the original. It refused a driver at a sub-byte
	# offset outright, so `edges`' `packed_driver.d`, sized by a nibble, was
	# declined with "sized by `n`, which this dissector cannot locate" while
	# `_read` spells that very nibble as
	# `(situ_uint(tvb, 0, 1, false) % 16)` and the same generated file shows
	# the field two lines above the claim. A parallel accessor family is a
	# backend that has to be finished twice (invariant 77), and this is the
	# half that was not.
	#
	# `_read` answers None for what it genuinely cannot read -- a host-order
	# field, a width Wireshark's `uint` cannot take -- so the refusals that
	# were true survive and only the false ones go.
	# Counted from a struct the message places, and `_read` takes the number
	# as a place in the frame: declined rather than read wrong (26.916).
	if nest_of(struct, local_name(struct, driver.placement)) is not None:
		# ...unless the body recorded where that struct starts, which is
		# where the driver is read from then (26.1436).
		begins = _base_of(struct, driver.placement)
		if begins is None or begins == "0":
			return None
		return _read(driver.placement, begins)
	return _read(driver.placement, "0")


def _element_bytes(resolved: ResolvedSchema, placement: Placement) -> int | None:
	element = resolved.structs.get(placement.type_name or "")
	if element is not None:
		return int(element.layout.size_bytes) if element.layout.is_fixed_size else None
	if placement.scalar is not None and placement.scalar.bits % BITS_PER_BYTE == 0:
		return max(placement.scalar.bits // BITS_PER_BYTE, 1)
	return None


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def _outermost(resolved: ResolvedSchema, names: list[str]) -> str | None:
	"""The struct nothing else contains, which is the one on the wire.

	`record` is not the protocol; `message` is. Suggesting the wrong one in the
	registration example sends a reader to bind a dissector for a struct that
	only ever appears inside another.
	"""
	contained = {
		entry.placement.type_name
		for name in names
		for entry in resolved.structs[name].entries
		if entry.placement.type_name in resolved.structs
	}
	free = [name for name in names if name not in contained]
	if not free:
		return names[-1] if names else None

	# Among the free ones, the largest: a schema can describe several
	# independent messages, and the biggest is the likeliest to be the point.
	return max(free, key=lambda name: resolved.structs[name].layout.size_bytes)


def _registration(resolved: ResolvedSchema, names: list[str]) -> list[str]:
	"""How a user reaches the dissector.

	Nothing here knows which UDP port or EtherType the protocol lives on --
	that is not in the schema and guessing it would be wrong. So the dissectors
	register by name, which makes them available to "Decode As" and to any
	other dissector that calls them, and the file says how to bind one.
	"""
	outermost = _outermost(resolved, names)
	if outermost is None:
		return []

	return [
		"",
		"-- The schema does not say which port or EtherType this protocol runs",
		"-- on, so nothing is bound automatically. Either use Decode As..., or",
		"-- bind it here, for example:",
		"--",
		f"--     DissectorTable.get(\"udp.port\"):add(9999, {_lua(outermost)})",
	]


# ---------------------------------------------------------------------------


def _local(struct: ResolvedStruct, placement: Placement) -> str:
	"""The member's name, with the synthetic brackets a reserved field carries
	stripped: `<reserved0>` is not a name Wireshark accepts in an abbrev."""
	return re.sub("[<>]", "", local_name(struct, placement))


#: Lua's own words. A schema may name a field `function` or `end` -- situ
#: reserves neither -- and Lua will not take one as a table key or a local, so
#: the generated file does not parse at all. Modbus is the first schema here
#: with such a field: `function_code function;` is what section 4.1 of the
#: application protocol calls it, and calling it anything else in the schema
#: to suit the dissector would be the tail wagging the protocol (26.57).
#: What a dissector function names itself: its parameters and its cursor. A
#: proto of one of these was hidden inside its own dissector, so `struct tree`
#: made `tree:add(tree, tvb())` add the tree to itself and not load (26.908).
LUA_TAKEN = frozenset({"tree", "tvb", "pinfo", "subtree", "at"})

#: The globals a dissector calls, Lua's and Wireshark's: SMBIOS's `struct
#: table` was the proto where `table.pack` was meant (26.2079).
LUA_GLOBALS = frozenset({
	"ByteArray", "Dissector", "DissectorTable", "Field", "Int64", "Pref",
	"Proto", "ProtoExpert", "ProtoField", "UInt64", "assert", "base",
	"error", "expert", "ftypes", "ipairs", "load", "math", "next", "os",
	"pairs", "pcall", "rawget", "rawset", "require", "select",
	"setmetatable", "string", "table", "tonumber", "tostring", "type",
	"unpack",
})

LUA_KEYWORDS = frozenset({
	"and", "break", "do", "else", "elseif", "end", "false", "for", "function",
	"goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
	"then", "true", "until", "while",
})


def _lua(name: str) -> str:
	"""A Lua identifier. `::` from a namespace is the only thing that appears
	in a situ name and not in a Lua one -- and a keyword, which is not a
	spelling problem but a parse error.

	Suffixed rather than renamed: what Wireshark *shows* is the abbrev and the
	display name, which are strings and keep the schema's spelling, so the
	underscore is visible only to somebody reading the Lua.
	"""
	flattened = "".join(char if char.isalnum() or char == "_" else "_"
	                    for char in name)
	return f"{flattened}_" if flattened in LUA_KEYWORDS | LUA_TAKEN | _hidden \
		else flattened

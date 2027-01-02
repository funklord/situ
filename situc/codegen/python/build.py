"""Append-only building in Python: the write half of rung 2 (26.855).

C has had this since 26.610 and no other backend had any of it, so
`--layer edit` emitted `--layer view`'s output in three languages and said
nothing about it until 26.854. This is the first increment of the port and
it is deliberately one CLASS of struct rather than one feature of the
builder: every member a whole-byte fixed scalar, stated in `plain_build`
for all three languages that have one. Every other struct is named on stderr, which
is C's own stance -- a caller who asked for a builder and found their
struct missing would conclude the generator was broken.

**C's shape, not a Python reinvention of it.** The sequence is the one
`c/build.py` emits and `26.610` settled: bounds-check the remaining
capacity, write the member's bytes at the cursor, advance, and when every
member is down take a view over exactly what was written and `validate()`
it. That last step is the reason this is small -- "constraints are the
view's to state and this reuses them rather than restating them: two
checks of one schema is how they come to disagree."

**Why not call the setters instead**, which would reuse the accessor's own
arithmetic: a `reserved` member has no setter, a field inside an
authenticated region has no plain one, and a driving field's setter
invalidates the view it was written through. The builder would then need
the same decline logic the accessors have, by a second route -- and the
two backends' builders would stop being comparable, which is what the
four-way differential is for.
"""

from __future__ import annotations

import ast as pyast
import builtins
import keyword
import re
from collections.abc import Mapping

from situc import ast, traverse
from situc.codegen import plain_build
from situc.codegen.c.build import (ARG, BETWEEN, ROOM, counts_by_walk, room_of, INDEXED, INSIDE, LOCATED, SEALED, SEALTAG, WRITABLE_CODES, FRAMED, MARKER, ARMTAG, BITS, CHOSEN, ENDED, LITERAL, NESTED,
                                   PAD, PEEKED, REPEAT, RUN, SCALAR, SIZE, SPAN,
                                   OPAQUE, TAG, VARINT, VARRUN, WIDE, ZERO, ArmOf, Part, Shape,
                                   every_part)
from situc.codegen.plain_build import plain
from situc.codegen.c.build import (every_part as _every, is_float, peeked_byte,
                                   reads_another, wide_peek)
from situc.codegen.varint import varint_put_tail, varint_stem
from situc.codegen.python.emit import py_name
from situc.layout import BITS_PER_BYTE
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.versions import described
from situc import __version__

#: `Shape` is C's and is re-exported rather than rebuilt: the CLI
#: needs one to ask `refusals`, and a second construction here would
#: be a second set of inputs to that decision.
__all__ = ["generate", "plain", "declined", "Shape"]


def declined(resolved: ResolvedSchema,
		shape: Shape) -> list[tuple[str, str]]:
	"""What this builder does not build, and why, for stderr."""
	return plain_build.declined(resolved, shape, "Python")


def _room(size: str, path: str) -> list[str]:
	return [f"\tif len(situ_out) - situ_at < {size}:",
	        f'\t\traise BoundsError("{path}: {{}} byte(s) needed, {{}} left"',
	        f"\t\t\t.format({size}, len(situ_out) - situ_at))"]


def _bit_store(part: Part, value: str) -> list[str]:
	"""Set a field inside a group `_bits` zeroed; the cursor stays put.

	Through a view over the group, so the assembly is the runtime's and
	not a second copy of it.
	"""
	held = part.placement
	assert held.scalar is not None
	msb = traverse.bit_extractor(held.scalar, held) == "msb"
	return [f"\tView(Message(memoryview(situ_out)), situ_at, len(situ_out) - situ_at)"
	        f"._set_bits({part.bit_at}, {held.size_bits}, {value}, msb={msb})"]


def _wide(part: Part) -> list[str]:
	"""Elements wider than a byte: the caller passes values, and the byte
	order is the writer's to apply."""
	from situc.codegen.python.emit import _byte_order

	held  = part.placement
	assert held.scalar is not None
	local = py_name(part.local)
	each  = part.bit_at
	# A name of its own for a float, the two loops being of one function and
	# a strict checker holding a variable to its first type.
	each_value = "situ_float" if is_float(held) else "situ_value"
	value = (f"float_to_bits(situ_float, {held.scalar.bits})"
	         if is_float(held) else "situ_value")
	order = (f'("little" if situ_little_{held.marker} else "big")'
	         if held.marker else _byte_order(held.endian))
	return [
		*([f"\tif len({local}) != {part.bytes}:",
		   f'\t\traise ConstraintError("{held.path}: not {part.bytes} '
		   'elements")'] if part.bytes else []),
		*_room(f"len({local}) * {each}", held.path),
		f"\tfor {each_value} in {local}:",
		*([] if is_float(held) else _fits(
			each_value, held.scalar.bits, held.scalar.signed, held.path,
			"\t\t")),
		f"\t\tsitu_out[situ_at:situ_at + {each}] = {value}.to_bytes("
		f"{each}, {order}, signed={held.scalar.signed})",
		f"\t\tsitu_at += {each}",
	]


def _tally(structs: Mapping[str, ResolvedStruct], part: Part,
		parts: list[Part]) -> list[str]:
	"""Count the structs a varint or a bit field states, ahead of it, as a
	whole-byte size field does (26.1424)."""
	return _walk(structs, next(one for one in parts
	                           if one.placement is part.sizes), parts) \
		if counts_by_walk(part) else []


def _varint(part: Part, parts: list[Part]) -> list[str]:
	"""A number as wide as its own value.

	The declaration bounds the value, not the bytes, and the runtime's `put`
	writes the minimal encoding, which satisfies a `minimal` declaration by
	construction. A size field states what it measures, as any other does.
	"""
	assert part.declared is not None
	most = (1 << part.value) - 1
	tail = varint_put_tail(part.declared)
	path = part.placement.path
	call = f"{varint_stem(part.declared)}_put"
	if part.stated is not None:
		held  = str(part.stated)
		value = held
	elif part.sizes is not None:
		run   = next(one.local for one in parts
		             if one.placement is part.sizes)
		held  = "situ_count" if part.inner else f"len({py_name(run)})"
		value = held
	elif part.minimal:
		held  = f"{py_name(part.local)} & 0xFFFFFFFFFFFFFFFF"
		value = f"zigzag_encode({py_name(part.local)})"
	else:
		held  = f"{py_name(part.local)} & 0xFFFFFFFFFFFFFFFF"
		value = held
	return [
		*([f"\tif {py_name(part.local)} in {tuple(part.others)!r}:",
		   f'\t\traise ConstraintError("{path}: another arm\'s value")']
		  if part.others else []),
		*([f"\tif {held} > {most}:",
		   f'\t\traise ConstraintError("{path}: wider than it may be")']
		  if part.value < 64 else []),
		f"\tsitu_used = {call}(situ_out, situ_at, {value}{tail})",
		"\tif situ_used == 0:",
		f'\t\traise BoundsError("{path}: no room")',
		"\tsitu_at += situ_used",
	]


def _varrun(part: Part) -> list[str]:
	"""A run of varints, each written as wide as its own value: the caller
	hands values and not bytes, as C's takes them (26.683)."""
	assert part.declared is not None
	most  = (1 << part.value) - 1
	tail  = varint_put_tail(part.declared)
	path  = part.placement.path
	value = "zigzag_encode(situ_one)" if part.minimal \
		else "situ_one & 0xFFFFFFFFFFFFFFFF"
	return [
		f"\tfor situ_one in {py_name(part.local)}:",
		*([f"\t\tif ({value}) > {most}:",
		   f'\t\t\traise ConstraintError("{path}: wider than it may be")']
		  if part.value < 64 else []),
		f"\t\tsitu_used = {varint_stem(part.declared)}_put(situ_out, situ_at,"
		f" {value}{tail})",
		"\t\tif situ_used == 0:",
		f'\t\t\traise BoundsError("{path}: no room")',
		"\t\tsitu_at += situ_used"]


def _nested(part: Part) -> list[str]:
	"""One whole inner struct the caller built.

	Its extent is its own to state, so the writer asks rather than trusting
	the length it was given: three bytes too many shift every member after
	it. And where its first byte is a peeked discriminant it has to say
	which arm this is, or the bytes are a valid message of another arm.
	"""
	local = py_name(part.local)
	path  = part.placement.path
	inner = f"situ_schema.{py_name(part.placement.type_name or '')}"
	refuse = f'\t\traise ConstraintError("{path}: not one whole {inner}")'
	if part.equals:
		# C's: an arm whose extent is its argument is as long as the field
		# the argument is; its content is validated with the message
		# (26.1012, 26.1020).
		return [f"\tif len({local}) != {py_name(part.equals)}:", refuse,
		        *_room(f"len({local})", path),
		        f"\tsitu_out[situ_at:situ_at + len({local})] = {local}",
		        f"\tsitu_at += len({local})"]
	return [
		# A peek wider than the arm's first byte is held to its case by the
		# reader once the message is whole, as C's is (26.1028, 26.1033).
		*([] if (not part.others and part.value <= 0) or wide_peek(part)
		  else [
			f"\tif not {local}:", refuse,
			(f"\tif {peeked_byte(local, part)} != {part.value}:" if part.value >= 0
			 else f"\tif {peeked_byte(local, part)} in {tuple(part.others)!r}:"),
			refuse]),
		# An arm that ends the message: its bytes are one whole value
		# however long, if they validate as one (26.973).
		# Unless it takes arguments only the message supplies, which the
		# closing validation then checks it with (26.1022).
		*([] if part.deferred else ["\ttry:",
		   f"\t\t{inner}.at(Message(bytearray({local})), 0,"
		   f" len({local})).validate()",
		   "\texcept SituError:",
		   f"\t{refuse}"] if part.tail else [
		"\ttry:",
		f"\t\tsitu_need = {inner}.required({local})",
		"\texcept TruncatedError:",
		"\t\tsitu_need = -1",
		f"\tif situ_need != len({local}):", refuse]),
		*_room(f"len({local})", path),
		f"\tsitu_out[situ_at:situ_at + len({local})] = {local}",
		f"\tsitu_at += len({local})",
	]


def _walk(structs: Mapping[str, ResolvedStruct], part: Part,
		parts: list[Part]) -> list[str]:
	"""Step through a run of inner structs the caller built.

	C's `_walk`, and its reasons: the element's own `required` says where
	one ends, a zero-byte element would never advance the loop, and a
	delimiter breaks the run only at an element boundary, where the reader
	would stop. An element the buffer ended rather than `required` measured
	is taken on approval, and a failure there means the bytes are not a
	whole number of elements.
	"""
	local  = py_name(part.local)
	path   = part.placement.path
	held   = part.placement.type_name or ""
	inner  = f"situ_schema.{py_name(held)}"
	framed = not structs[held].layout.is_fixed_size
	count  = plain_build.counts_elements(part, parts)
	refuse = f'raise ConstraintError("{path}: not whole elements")'
	# An argued element's arguments, by the reader's keywords (26.1018).
	given  = "".join(
		f", {traverse.argument_name(param)}={py_name(value)}"
		for param, value in zip(traverse.arguments(structs[held]),
		                        part.args))
	return [
		*(["\tsitu_count = 0"] if count else []),
		"\tsitu_scan = 0",
		f"\tsitu_elements = Message(bytearray({local}))",
		f"\twhile situ_scan < len({local}):",
		*([f"\t\tif {local}[situ_scan:situ_scan + {len(part.delimiter)}]"
		   f" == {part.delimiter!r}:",
		   f"\t\t\t{refuse}"] if part.delimiter else []),
		"\t\tsitu_tail = False",
		"\t\ttry:",
		f"\t\t\tsitu_need = {inner}.required({local}[situ_scan:]{given})",
		"\t\texcept TruncatedError:",
		f"\t\t\tsitu_need = len({local}) - situ_scan",
		"\t\t\tsitu_tail = True",
		"\t\tif situ_need == 0:",
		f"\t\t\t{refuse}",
		"\t\ttry:",
		# Named for the run: two runs of different elements in one
		# builder gave one name two types, which `mypy --strict` refuses
		# (26.1249).
		f"\t\t\tsitu_{local}_element = {inner}.at(situ_elements, situ_scan"
		+ (f", len({local}) - situ_scan" if framed else "") + f"{given})",
		"\t\texcept SituError as situ_refused:",
		f"\t\t\t{refuse} from situ_refused",
		"\t\ttry:",
		f"\t\t\tsitu_{local}_element.validate()",
		"\t\texcept SituError:",
		"\t\t\tif situ_tail:",
		f"\t\t\t\t{refuse} from None",
		"\t\t\traise",
		"\t\tsitu_scan += situ_need",
		*(["\t\tsitu_count += 1"] if count else []),
	]


def _needle(part: Part) -> list[str]:
	"""The delimiter that ends a run, and the cursor past it."""
	wide = len(part.delimiter)
	return [*_room(f"{wide}", part.placement.path),
	        f"\tsitu_out[situ_at:situ_at + {wide}] = {part.delimiter!r}",
	        f"\tsitu_at += {wide}"]


def _encoded(part: Part) -> list[str]:
	"""A coded region from its content, through the kernel the module
	defines (26.996): C's `_encoded`."""
	from situc.kernels import STUFFING_BOUNDS

	worst, per, over = STUFFING_BOUNDS[part.code]
	own  = WRITABLE_CODES[part.code]
	tail = 0 if own else len(part.delimiter)
	local = py_name(part.local)
	codec = (part.placement.codec or "").lower()
	return [*_room(f"(len({local}) * {worst} + {per - 1}) // {per}"
	               f" + {over + tail}", part.placement.path),
	        # Into the caller's buffer through a view, as everything here
	        # writes: nothing allocates.
	        f"\tsitu_at += situ_schema.{codec}_encode(bytes({local}),"
	        f" len({local}), memoryview(situ_out)[situ_at:])",
	        *([] if own else _needle(part))]


def _ended(part: Part) -> list[str]:
	"""Bytes, then the delimiter that ends them.

	C's two forms. With no escape a run holding the delimiter would read
	back short, and is refused. With one the caller hands over content, and
	exactly two kinds of byte carry the escape: the delimiter's first byte
	where it begins one, and the escape itself.
	"""
	if part.code:
		return _encoded(part)
	if part.trim:
		# C's: content its reader would trim is refused (26.1014).
		name = py_name(part.local)
		trim = [f"\tif {name} and ({name}[0] in {bytes(part.trim)!r}"
		        f" or {name}[-1] in {bytes(part.trim)!r}):",
		        f'\t\traise ConstraintError("{part.placement.path}: starts or'
		        ' ends with a byte its reader trims")']
		saved, part.trim = part.trim, ()
		try:
			return [*trim, *_ended(part)]
		finally:
			part.trim = saved
	local  = py_name(part.local)
	path   = part.placement.path
	wide   = len(part.delimiter)
	needle = repr(part.delimiter)
	escape = part.placement.delimiter_escape
	if escape is None:
		return [f"\tif {needle} in {local}:",
		        f'\t\traise ConstraintError("{path}: holds its delimiter")',
		        *_room(f"len({local})", path),
		        f"\tsitu_out[situ_at:situ_at + len({local})] = {local}",
		        f"\tsitu_at += len({local})",
		        *_needle(part)]
	return [f"\tfor situ_scan in range(len({local})):",
	        f"\t\tif {local}[situ_scan] == {escape} or "
	        f"{local}[situ_scan:situ_scan + {wide}] == {needle}:",
	        *(f"\t\t{line}" for line in _room("1", path)),
	        f"\t\t\tsitu_out[situ_at] = {escape}",
	        "\t\t\tsitu_at += 1",
	        *(f"\t{line}" for line in _room("1", path)),
	        f"\t\tsitu_out[situ_at] = {local}[situ_scan]",
	        "\t\tsitu_at += 1",
	        *_needle(part)]


def _repeat(structs: Mapping[str, ResolvedStruct], part: Part,
		parts: list[Part]) -> list[str]:
	local = py_name(part.local)
	path  = part.placement.path
	return [
		*([] if plain_build.walked_at_size(part, parts)
		  else _walk(structs, part, parts)),
		*([f"\tif situ_count != {part.digits}:",
		   f'\t\traise ConstraintError("{path}: not {part.digits} elements")']
		  if part.digits > 0 else []),
		# The count an argument states, which no member writes (26.1177).
		*([f"\tif situ_count != {part.counted_by}:",
		   f'\t\traise ConstraintError("{path}: not `{part.counted_by}`'
		   ' elements")']
		  if part.counted_by else []),
		*_room(f"len({local})", path),
		f"\tsitu_out[situ_at:situ_at + len({local})] = {local}",
		f"\tsitu_at += len({local})",
		*(_needle(part) if part.delimiter else []),
	]


def _bcd(part: Part) -> bool:
	return part.placement.scalar is not None and part.placement.scalar.is_bcd


def _bcd_bound(part: Part, local: str) -> list[str]:
	"""C's: refused past what the field holds (26.1029, 26.1032)."""
	scalar = part.placement.scalar
	assert scalar is not None
	return [f"\tif {local} & 0xFFFFFFFFFFFFFFFF > {scalar.decimal_max}:",
	        f'\t\traise ConstraintError("{part.placement.path}: more than '
	        'its digits hold")']


def _bcd_value(part: Part, local: str) -> str:
	"""Packed decimal is its digits, through the runtime's own encoder."""
	scalar = part.placement.scalar
	if scalar is None or not scalar.is_bcd:
		return local
	return f"bcd_encode({local}, {scalar.digits})"


def _bits(part: Part, parts: list[Part]) -> list[str]:
	"""One field of a byte several share.

	The group is zeroed when it opens, which is what writes `must_be_zero`,
	and the bytes are spent when it closes. A value wider than its field is
	refused rather than masked. Compared as C compares it, an unsigned
	64-bit number, so a negative value is refused as it is there.
	"""
	held  = part.placement
	path  = held.path
	limit = (1 << (held.size_bits or 0)) - 1
	lines = [*_room(str(part.bytes), path),
	         f"\tsitu_out[situ_at:situ_at + {part.bytes}] = bytes({part.bytes})"] \
		if part.opens else []
	if part.sizes is not None:
		run = next(one.local for one in parts
		           if one.placement is part.sizes)
		lines += _size(part, "situ_count" if part.inner
		               else f"len({py_name(run)})")
	elif part.chooser is not None:
		tag = f"{py_name(part.chooser.local)}.situ_tag"
		lines += [*([f"\tif {tag} & 0xFFFFFFFFFFFFFFFF > {limit}:",
		             f'\t\traise ConstraintError("{path}: wider than its field")']
		            if any(one.tag for one in part.chooser.arms) else []),
		          *_bit_store(part, tag)]
	elif part.stated is not None:
		lines += _bit_store(part, str(part.stated))
	elif plain_build.takes_value(part):
		local = py_name(part.local)
		lines += [*([f"\tif {local} in {tuple(part.others)!r}:",
		             f'\t\traise ConstraintError("{path}: reads as something else")']
		            if part.others else []),
		          *(_bcd_bound(part, local) if _bcd(part) else
		            [f"\tif {local} & 0xFFFFFFFFFFFFFFFF > {limit}:",
		             f'\t\traise ConstraintError("{path}: wider than its field")']),
		          *_bit_store(part, _bcd_value(part, local))]
	elif plain_build.stated_ones(part):
		lines += _bit_store(part, str(limit))
	if part.closes:
		lines.append(f"\tsitu_at += {part.bytes}")
	return lines


def _lower_case(part: Part, count: str) -> list[str]:
	"""`[minimal]`'s one spelling is lower case above radix ten, and the
	formatter writes upper, so the builder refused its own `FF`."""
	if not part.placement.radix_rules & 2 or (part.radix or 10) <= 10:
		return []
	return [f"\tsitu_out[situ_at:situ_at + {count}] = "
	        f"bytes(situ_out[situ_at:situ_at + {count}]).lower()"]


def _digits(part: Part, value: str) -> list[str]:
	"""A number written as text: `digits` wide, or as few as it needs.

	C's `_value`. The fixed form pads with zeros, and the minimal form is
	that with the width counted first, then the byte that ends it. A
	negative value's digits are its magnitude's, and the sign is a byte more.
	"""
	assert part.placement.scalar is not None
	path   = part.placement.path
	call   = "format_int" if part.placement.scalar.signed else "format_uint"
	refuse = f'\t\traise ConstraintError("{path}: too wide for its digits")'
	if not part.minimal:
		return [*_room(str(part.digits), path),
		        f"\tif not {call}(situ_out, situ_at, {part.digits}, "
		        f"{part.radix}, {value}):", refuse,
		        *_lower_case(part, str(part.digits)),
		        f"\tsitu_at += {part.digits}"]
	return [
		"\tsitu_digits = 1",
		f"\tsitu_left = abs({value})",
		f"\twhile situ_left >= {part.radix}:",
		f"\t\tsitu_left //= {part.radix}",
		"\t\tsitu_digits += 1",
		*([f"\tif {value} < 0:", "\t\tsitu_digits += 1"]
		  if part.placement.scalar.signed else []),
		*_room(f"situ_digits + {len(part.delimiter)}", path),
		f"\tif not {call}(situ_out, situ_at, situ_digits, "
		f"{part.radix}, {value}):", refuse,
		# `[minimal]` is lower case above radix ten and the formatter
		# writes upper, so the builder refused its own `FF`.
		*_lower_case(part, "situ_digits"),
		"\tsitu_at += situ_digits",
		*(line for byte in part.delimiter for line in (
			f"\tsitu_out[situ_at] = {byte}", "\tsitu_at += 1")),
	]


def _fits(value: str, bits: int, signed: bool, path: str,
		tabs: str = "\t") -> list[str]:
	"""A value its field cannot hold is refused as the docstring says, and as
	a narrower one's is: C's argument has a type, and `to_bytes` raised an
	`OverflowError` past a caller catching `SituError` (26.1424)."""
	low  = -(1 << (bits - 1)) if signed else 0
	high = (1 << (bits - 1 if signed else bits)) - 1
	return [f"{tabs}if not {low} <= {value} <= {high}:",
	        f'{tabs}\traise ConstraintError("{path}: wider than its field")']


def _store(part: Part, value: str) -> list[str]:
	"""`_store_value`, and for a member whose reader skips leading bytes
	(`skip`), a refusal of a value that begins with one: the reader would
	pass over it and take what follows for the member, a message `validate`
	accepts and every reader reads otherwise (26.1430)."""
	lines = _store_value(part, value)
	skip = part.placement.skip
	if not skip or part.role == BITS or part.radix:
		return lines
	width = (part.placement.scalar.bits if part.placement.scalar else 8) // 8
	return [*lines,
	        f"\tif situ_out[situ_at - {width}] in {tuple(skip)!r}:",
	        f'\t\traise ConstraintError("{part.placement.path}: begins with '
	        'a byte its reader skips")']

def _store_value(part: Part, value: str) -> list[str]:
	"""One scalar's bounds check, write and advance -- C's three steps.

	**The byte order comes from the emitter's own helper**, not from a test
	here. Written as `is not LITTLE -> big` first, which is the exact
	derivation `_byte_order`'s docstring records as having been wrong twice
	already -- and it read netlink's little-endian header back as
	353637138 where 303240213 went in. One question, one predicate.

	**And the value is not CALLED.** `int({local})` was defensive and was
	the one line that could not survive a member named `int`, which
	`edges.keywords` has: the parameter shadows the builtin, so `int(int)`
	calls an integer. The annotation says what the argument is; calling it
	is the fault `test_a_member_named_for_a_builtin_is_read_and_not_called`
	is about, met from the writing side.
	"""
	from situc.codegen.python.emit import _byte_order

	placement = part.placement
	assert placement.scalar is not None
	if part.role == BITS:
		return _bit_store(part, value)
	if part.radix:
		return _digits(part, value)
	width  = placement.scalar.bits // BITS_PER_BYTE
	order  = (f'("little" if situ_little_{placement.marker} else "big")'
	          if placement.marker else _byte_order(placement.endian))
	return [
		*(_fits(value, placement.scalar.bits, placement.scalar.signed,
		        placement.path) if value == py_name(part.local) else []),
		*_room(str(width), placement.path),
		f"\tsitu_out[situ_at:situ_at + {width}] = ({value}).to_bytes("
		f"{width}, {order}, signed={placement.scalar.signed})",
		f"\tsitu_at += {width}",
	]


def _size(part: Part, length: str) -> list[str]:
	"""A size field, from the length of the run it measures."""
	assert part.placement.scalar is not None
	path  = part.placement.path
	# A text number holds what its scalar holds, whatever its digits' width.
	limit = (1 << (part.placement.scalar.bits if part.radix
	               else part.placement.size_bits or 0)) - 1
	refuse = (f'\t\traise ConstraintError("{path}: the run is longer than '
	          'this can say")')
	if part.solved is None:
		return [f"\tif {length} > {limit}:", refuse,
		        *_store(part, f"{length}")]
	scale, offset = part.solved.scale, part.solved.offset
	shift = f" + {-offset}" if offset < 0 else f" - {offset}" if offset else ""
	each = f" * {part.solved.each}" if part.solved.each != 1 else ""
	return [
		f"\tsolved = {length}{each}{shift}",
		"\tif solved < 0"
		+ (f" or solved % {scale} != 0" if scale != 1 else "") + ":",
		refuse,
		*([f"\tsolved //= {scale}"] if scale != 1 else []),
		f"\tif solved > {limit}:", refuse,
		*_store(part, "solved"),
	]


def _arm_type(struct: ResolvedStruct, part: Part) -> str:
	name = traverse.local_name(struct, part.placement)
	return f"{struct.name}_{name}_arm"


def _arm_values(struct: ResolvedStruct, part: Part) -> list[str]:
	"""The class a variant's arm travels in, and one maker per arm.

	Each maker fixes which arm this is and what the discriminant holds, so
	a value cannot say one arm and carry another's body.
	"""
	held  = _arm_type(struct, part)
	name  = traverse.local_name(struct, part.placement)
	lines = [
		"",
		f"class {held}:",
		f'\t"""Which arm of `{name}` a {struct.name} carries."""',
		"",
		'\t__slots__ = ("situ_arm", "situ_tag", "situ_values")',
		"",
		"\tdef __init__(self, situ_arm: int, situ_tag: int,",
		"\t             *situ_values: object) -> None:",
		"\t\tself.situ_arm = situ_arm",
		"\t\tself.situ_tag = situ_tag",
		"\t\tself.situ_values = situ_values",
	]
	for at, arm in enumerate(part.arms):
		given = _parameters(struct, [one for one in (arm.tag, arm.part)
		                             if one is not None])
		tag   = py_name(arm.tag.local) if arm.tag else str(arm.value or 0)
		body  = [py_name(arm.part.local)] if arm.part else []
		lines.extend([
			"",
			"\t@staticmethod",
			f"\tdef {py_name(arm.name)}({', '.join(given)}) -> {held}:",
			f"\t\treturn {held}({', '.join([str(at), tag, *body])})",
		])
	return lines


def _chosen(struct: ResolvedStruct, structs: Mapping[str, ResolvedStruct],
		part: Part, parts: list[Part]) -> list[str]:
	"""A variant's slot: whichever arm the caller's value holds.

	The arm's part is written as it is for a builder of that arm alone,
	with what it reads bound to the name it expects. Nothing but the class
	stops an arm of another variant arriving here, so the class is asked.
	"""
	local = py_name(part.local)
	path  = part.placement.path
	lines = [f"\tif not isinstance({local}, {_arm_type(struct, part)}):",
	         f'\t\traise ConstraintError("{path}: not an arm of this variant")']
	if part.agrees is not None:
		lines += [f"\tif {local}.situ_tag != {py_name(part.agrees.local)}.situ_tag:",
		          f'\t\traise ConstraintError("{path}: another arm was chosen")']
	for at, arm in enumerate(part.arms):
		lines.append(f"\t{'el' if at else ''}if {local}.situ_arm == {at}:")
		body: list[str] = []
		if arm.tag is not None:
			body += [f"\tif {local}.situ_tag in {tuple(arm.tag.others)!r}:",
			         f'\t\traise ConstraintError("{path}: reads as something else")']
		if arm.lead is not None:
			body += _write(struct, structs, arm.lead, parts)
		if arm.part is not None:
			# The class carries `object`s, one maker per arm, so the value
			# is cast to what that arm's maker took: unchecked, as the
			# maker's annotation is, and what lets a type checker follow
			# the write (26.1249).
			given = _parameters(struct, [arm.part])
			if len(given) == 1:
				name, kind = given[0].split(": ", 1)
				body += [f'\t{name} = situ_cast("{kind}", {local}.situ_values[0])']
			else:
				body += [f"\t({py_name(arm.part.local)},) = {local}.situ_values"]
			body += _write(struct, structs, arm.part, parts)
		lines.extend(f"\t{line}" for line in body or ["\tpass"])
	return lines


def _write(struct: ResolvedStruct, structs: Mapping[str, ResolvedStruct],
		part: Part, parts: list[Part]) -> list[str]:
	"""One part, as `c/build.py` writes it."""
	if part.role == MARKER:
		# C's: one of the schema's literals, written as the table spells
		# it, whose value says the order of its scope (26.1007).
		local = py_name(part.local)
		values = (*part.little, *part.big)
		return [f"\tif {local} not in {values!r}:",
		        f'\t\traise ConstraintError("{part.placement.path}: not one '
		        'of the schema\'s literals")',
		        *_room(str(part.bytes), part.placement.path),
		        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = "
		        f"{local}.to_bytes({part.bytes}, \"big\")",
		        f"\tsitu_at += {part.bytes}",
		        f"\tsitu_little_{part.placement.name} = "
		        f"{local} in {part.little!r}"]
	if part.role == INSIDE:
		return []		# read by the closing validation (26.1191)
	if part.role == INDEXED:
		return _indexed(part)
	if part.role == SEALED:
		# C's: the plaintext, sealed once the tag's slot is down (26.1192).
		local = py_name(part.local)
		return [*_room(f"len({local})", part.placement.path),
		        "\tsitu_sealed_at = situ_at",
		        f"\tsitu_out[situ_at:situ_at + len({local})] = {local}",
		        f"\tsitu_at += len({local})"]
	if part.role == SEALTAG:
		return _seal(struct, part, parts)
	if part.role == ROOM:
		# C's: zeros for what a run leaves of its `[size = N]` (26.1424).
		run  = room_of(part, parts)
		used = f"len({py_name(run.local)})"
		path = part.placement.path
		left = f"{part.bytes} - {used}" + (
			f" * {part.bit_at}" if run.role == WIDE else "")
		return [f"\tif {used} > {part.bytes // part.bit_at}:",
		        f'\t\traise ConstraintError("{path}: longer than its'
		        f' {part.bytes} bytes")',
		        *_room(left, path),
		        f"\tsitu_out[situ_at:situ_at + {left}] = bytes({left})",
		        f"\tsitu_at += {left}"]
	if part.role == BETWEEN:
		# C's: zeros to where the reader puts the member after it, every
		# field that offset reads being down (26.1024, 26.1026).
		assert part.reaches is not None
		path = part.placement.path
		held = f"situ_schema.{py_name(struct.name)}"
		after = py_name(traverse.local_name(struct, part.reaches))
		return ["\tsitu_whole = "
		        f"{held}.at(Message(memoryview(situ_out)), 0"
		        + ("" if struct.layout.is_fixed_size else ", len(situ_out)")
		        + ")",
		        f"\tsitu_to = situ_whole.{after}_offset",
		        "\tif situ_to < situ_at:",
		        f'\t\traise ConstraintError("{path}: the member after it '
		        'is behind the cursor")',
		        *_room("situ_to - situ_at", path),
		        "\tsitu_out[situ_at:situ_to] = bytes(situ_to - situ_at)",
		        "\tsitu_at = situ_to"]
	if part.role == LOCATED and part.equals:
		# C's: a located struct at the offset the caller handed, its
		# bytes down first and the reader asked after where it finds them
		# and how long they are (26.1190).
		local = py_name(part.local)
		to    = py_name(part.equals)
		path  = part.placement.path
		name  = py_name(traverse.local_name(struct, part.placement))
		held  = f"situ_schema.{py_name(struct.name)}"
		refuse = (f'\t\traise ConstraintError("{path}: not where, or not as '
		          'long as, the message puts it")')
		return [f"\tif {to} < situ_at:", refuse,
		        f"\tif {to} > len(situ_out) or len(situ_out) - {to} < "
		        f"len({local}):",
		        f'\t\traise BoundsError("{path}: past the buffer")',
		        f"\tsitu_out[situ_at:{to}] = bytes({to} - situ_at)",
		        f"\tsitu_out[{to}:{to} + len({local})] = {local}",
		        f"\tsitu_at = {to} + len({local})",
		        "\ttry:",
		        "\t\tsitu_whole = "
		        f"{held}.at(Message(memoryview(situ_out)[:situ_at]), 0"
		        + ("" if struct.layout.is_fixed_size else ", situ_at")
		        + ")",
		        f"\t\tsitu_placed = situ_whole.{name}_offset == {to} and "
		        f"len(situ_whole.{name}) == len({local})",
		        "\texcept SituError:",
		        "\t\tsitu_placed = False",
		        "\tif not situ_placed:", refuse]
	if part.role == LOCATED:
		# C's: where the offset already written puts it, as the reader
		# finds it over the whole backing; zeros up to there, and an offset
		# behind the cursor refused (26.1015, 26.1025).
		local = py_name(part.local)
		path  = part.placement.path
		name  = py_name(traverse.local_name(struct, part.placement))
		held  = f"situ_schema.{py_name(struct.name)}"
		return ["\tsitu_whole = "
		        f"{held}.at(Message(memoryview(situ_out)), 0"
		        + ("" if struct.layout.is_fixed_size else ", len(situ_out)")
		        + ")",
		        f"\tsitu_to = situ_whole.{name}_offset",
		        f"\tif situ_to < situ_at or len(situ_whole.{name}) != "
		        f"len({local}):",
		        f'\t\traise ConstraintError("{path}: not where, or not as '
		        'long as, the message puts it")',
		        f"\tsitu_out[situ_at:situ_to] = bytes(situ_to - situ_at)",
		        f"\tsitu_out[situ_to:situ_to + len({local})] = {local}",
		        f"\tsitu_at = situ_to + len({local})"]
	if part.role == ARG:
		# C's: a struct argument is no byte, and where it is a byte order
		# the fields in its scope are stored in the order it says
		# (26.1018).
		name = traverse.argument_name(part.placement)
		# C's: one that chooses the arm this builder writes is held to
		# it, or the reader reads the arm it names (26.1189).
		test = (f"{name} != {py_name(part.chooser.local)}.situ_tag"
		        if part.chooser is not None
		        else f"{name} != {part.stated}" if part.stated is not None
		        else f"{name} in {tuple(part.others)!r}" if part.others
		        else "")
		return [*([f"\tif {test}:",
		           f'\t\traise ConstraintError("{part.placement.path}: '
		           'chooses another arm")'] if test else []),
		        *([f"\tsitu_little_{part.placement.name} = {name} in "
		           f"{part.little!r}"] if part.little else [])]
	if part.role == FRAMED:
		# C's: zeros to where the struct's own framing ends it (26.1004).
		return ["\ttry:",
		        f"\t\tsitu_end = situ_schema.{py_name(struct.name)}.required("
		        "memoryview(situ_out)[:situ_at])",
		        "\texcept TruncatedError as situ_short:",
		        "\t\tsitu_end = situ_short.needed",
		        "\tif situ_end < situ_at:",
		        f'\t\traise ConstraintError("{part.placement.path}: the '
		        'framing ends before what is written")',
		        *_room("situ_end - situ_at", part.placement.path),
		        "\tsitu_out[situ_at:situ_end] = bytes(situ_end - situ_at)",
		        "\tsitu_at = situ_end"]
	if part.role == CHOSEN:
		return _chosen(struct, structs, part, parts)
	path = part.placement.path
	if part.role == BITS:
		return [*_tally(structs, part, parts), *_bits(part, parts)]
	if part.role == NESTED:
		return _nested(part)
	if part.role == REPEAT:
		return _repeat(structs, part, parts)
	if part.role == ENDED:
		return _ended(part)
	if part.role == VARINT:
		return [*_tally(structs, part, parts), *_varint(part, parts)]
	if part.role == WIDE:
		return _wide(part)
	if part.role == VARRUN:
		return _varrun(part)
	if part.role == PAD:
		# To the next boundary, from this struct's own base, which is where
		# the cursor counts from.
		align = traverse.pad_alignment(part.placement)
		return [f"\tsitu_pad = -situ_at % {align}",
		        *_room("situ_pad", part.placement.path),
		        "\tsitu_out[situ_at:situ_at + situ_pad] = bytes(situ_pad)",
		        "\tsitu_at += situ_pad"]
	if part.role == TAG:
		# Its value covers bytes not written yet, so its place is kept and
		# it is filled once the message is whole.
		held = py_name(part.local)
		return [*_room(f"{part.bytes}", part.placement.path),
		        f"\tsitu_tag_{held} = situ_at",
		        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = "
		        f"bytes({part.bytes})",
		        f"\tsitu_at += {part.bytes}"]
	if part.role == ARMTAG:
		return _store(part, (f"{py_name(part.chooser.local)}.situ_tag"
		                     if part.chooser else str(part.value)))
	if part.role == PEEKED:
		return []		# the bytes it reads belong to what follows
	if part.role == SCALAR:
		# A value a named arm claims would make the message read as that
		# arm, so the default builder refuses it.
		local = py_name(part.local)
		return [*([f"\tif {local} in {tuple(part.others)!r}:",
		           f'\t\traise ConstraintError("{path}: reads as something else")']
		          if part.others else []),
		        *(_bcd_bound(part, local) if _bcd(part) else []),
		        *_store(part, _bcd_value(part, local)
		                if not is_float(part.placement)
		                else f"float_to_bits({local}, {8 * part.bytes})")]
	if part.role == SIZE:
		measured = next(one for one in parts if one.placement is part.sizes)
		if part.width is not None:
			return _size(part, str(part.width))	# its width (26.1575)
		if measured.role == INDEXED:
			return _size(part, f"len({py_name(measured.local)}_offsets)")
		if part.inner:
			return [*_walk(structs, measured, parts), *_size(part, "situ_count")]
		return _size(part, f"len({py_name(measured.local)})")
	if part.role == ZERO:
		ones = traverse.reserved_policy(part.placement.attrs) == "must_be_one"
		fill = r"\xff" if ones else r"\x00"
		return [*_room(str(part.bytes), path),
		        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = "
		        f"b\"{fill}\" * {part.bytes}",
		        f"\tsitu_at += {part.bytes}"]
	if part.role == LITERAL:
		return [*_room(str(part.bytes), path),
		        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = {bytes(part.literal)!r}",
		        f"\tsitu_at += {part.bytes}"]
	local = py_name(part.local)
	if part.role in (RUN, OPAQUE):
		# A byte-run discriminant in the default arm must not spell a named
		# arm's case, read as the readers read it (26.1468).
		spelled = ([] if not part.others else [
			f"\tif int.from_bytes({local}, 'big') in {tuple(part.others)!r}:",
			f'\t\traise ConstraintError("{path}: another arm\'s spelling")'])
		return [f"\tif len({local}) != {part.bytes}:",
		        f'\t\traise BoundsError("{path}: {part.bytes} byte(s) are '
		        'wanted")',
		        *spelled,
		        *_room(str(part.bytes), path),
		        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = {local}",
		        f"\tsitu_at += {part.bytes}"]
	assert part.role == SPAN, part.role
	stated = []
	if part.argued is not None:
		# As Rust's: the bytes carry a length and the argument states one.
		source, scale, offset = part.argued
		wanted = plain_build.times_plus(traverse.argument_name(source),
		                                scale, offset)
		stated = [f"\tif len({local}) != {wanted}:",
		          f'\t\traise ConstraintError("{path}: not as long as '
		          f'`{source.name}` states")']
	return [*stated,
	        *([f"\tif len({local}) != len({py_name(part.twin)}):",
	           f'\t\traise ConstraintError("{path}: as long as '
	           f'`{part.twin}`, whose size field states both")']
	          if part.twin else []),
	        *_room(f"len({local})", path),
	        f"\tsitu_out[situ_at:situ_at + len({local})] = {local}",
	        f"\tsitu_at += len({local})"]


def _parameters(struct: ResolvedStruct, parts: list[Part]) -> list[str]:
	found: list[str] = []
	for part in parts:
		if part.role == CHOSEN:
			found.append(f"{py_name(part.local)}: {_arm_type(struct, part)}")
		elif plain_build.takes_value(part):
			kind = "float" if is_float(part.placement) else "int"
			found.append(f"{py_name(part.local)}: {kind}")
		elif part.role in (LOCATED, SEALED):
			found.append(f"{py_name(part.local)}: bytes")
		elif part.role == INDEXED:
			found.append(f"{py_name(part.local)}_offsets: list[int]")
			found.append(f"{py_name(part.local)}: bytes")
		elif part.role == ARG:
			# The reader's keyword, so one value has one spelling.
			found.append(f"{traverse.argument_name(part.placement)}: int")
		elif part.role == VARRUN:
			found.append(f"{py_name(part.local)}: list[int]")
		elif part.role in (RUN, OPAQUE) \
				or part.role in plain_build.MEASURED:
			found.append(f"{py_name(part.local)}: bytes")
		elif part.role == TAG and part.opens:
			# The pseudo-header its codec sums, which no member holds.
			found.append(f"{py_name(part.local)}_prefix: bytes")
		elif part.role == WIDE:
			kind = "float" if is_float(part.placement) else "int"
			found.append(f"{py_name(part.local)}: list[{kind}]")
	found.extend(_held(parts))
	if any(part.role == SEALTAG for part in parts):
		found.append("situ_seal: Callable[[Sealing], object]")
	return found


def _asked(parts: list[Part]) -> str:
	"""The struct's arguments as the reader's `at` takes them."""
	names = [traverse.argument_name(one.placement)
	         for one in parts if one.role == ARG]
	return "".join(f", {one}={one}" for one in names)


def _held(parts: list[Part]) -> list[str]:
	"""A sealed region's nonce and key the caller holds, as parameters
	(26.1512)."""
	region = next((one for one in parts if one.role == SEALED), None)
	if region is None:
		return []
	return [f"{py_name(held.name)}: bytes"
	        for held in (region.held_nonce, region.held_key)
	        if held is not None]


def _given(region: Part, path: str,
		wipe: list[str]) -> tuple[list[str], str | None, str]:
	"""The width checks on a held nonce and key, the nonce's expression
	where the caller holds it, and the key's (26.1512): each refused at
	any width but the schema's, before the seal or open sees it."""
	checks: list[str] = []
	for held in (region.held_nonce, region.held_key):
		if held is None:
			continue
		name = py_name(held.name)
		checks += [f"\tif len({name}) != {held.size_bytes}:",
		           *wipe,
		           f'\t\traise ConstraintError("{path}: `{held.name}` is '
		           f'{held.size_bytes} bytes")']
	nonce = (f"bytes({py_name(region.held_nonce.name)})"
	         if region.held_nonce is not None else None)
	key = (f"bytes({py_name(region.held_key.name)})"
	       if region.held_key is not None else "None")
	return checks, nonce, key


def _indexed(part: Part) -> list[str]:
	"""C's offset table as the caller states it, each element where its
	entry puts it, zeros between, and each read back as handed (26.1195)."""
	held = part.placement
	assert held.index_table is not None
	local = py_name(part.local)
	path = held.path
	width = part.bytes
	order = "little" if held.endian is ast.Endian.LITTLE else "big"
	base = (str(part.reaches.offset_bits // 8)
	        if part.reaches is not None and part.reaches.offset_bits is not None
	        else "situ_table")
	element = f"situ_schema.{py_name(held.index_table.element or '')}"
	refuse = f'raise ConstraintError("{path}: not as its table says")'
	return [
		"\tsitu_table = situ_at",
		*_room(f"len({local}_offsets) * {width}", path),
		f"\tfor situ_one in {local}_offsets:",
		f"\t\tif not 0 <= situ_one < {1 << (width * 8)}:",
		f"\t\t\t{refuse}",
		f"\t\tsitu_out[situ_at:situ_at + {width}] = "
		f"situ_one.to_bytes({width}, \"{order}\")",
		f"\t\tsitu_at += {width}",
		"\tsitu_end = situ_at",
		"\tsitu_taken = 0",
		"\tsitu_placed = []",
		f"\tfor situ_one in {local}_offsets:",
		"\t\ttry:",
		f"\t\t\tsitu_need = {element}.required({local}[situ_taken:])",
		"\t\texcept SituError:",
		"\t\t\tsitu_need = 0",
		f"\t\tsitu_to = {base} + situ_one",
		"\t\tif situ_need <= 0 or situ_to < situ_at:",
		f"\t\t\t{refuse}",
		"\t\tif situ_to + situ_need > len(situ_out):",
		f'\t\t\traise BoundsError("{path}: past the buffer")',
		"\t\tsitu_placed.append((situ_to, situ_taken, situ_need))",
		"\t\tsitu_taken += situ_need",
		"\t\tsitu_end = max(situ_end, situ_to + situ_need)",
		f"\tif situ_taken != len({local}):",
		f"\t\t{refuse}",
		"\tsitu_out[situ_at:situ_end] = bytes(situ_end - situ_at)",
		"\tfor situ_to, situ_from, situ_need in situ_placed:",
		"\t\tsitu_out[situ_to:situ_to + situ_need] = "
		f"{local}[situ_from:situ_from + situ_need]",
		"\tfor situ_to, situ_from, situ_need in situ_placed:",
		"\t\tif situ_out[situ_to:situ_to + situ_need] != "
		f"{local}[situ_from:situ_from + situ_need]:",
		f"\t\t\t{refuse}",
		"\tsitu_at = situ_end",
		"\tdel situ_table",
	]


def _seal(struct: ResolvedStruct, part: Part, parts: list[Part]) -> list[str]:
	"""C's: the tag's slot, then the caller's seal over the region before
	it, the reader asked which bytes are which (26.1192)."""
	region = part.region
	held  = f"situ_schema.{py_name(struct.name)}"
	tag   = py_name(traverse.local_name(struct, part.placement))
	if region is None:
		# A MAC or a signature: the whole coverage, nothing to encrypt
		# (26.1193).
		path = part.placement.path
		wipe = [f"\t\tsitu_out[situ_at - {part.bytes}:situ_at] = "
		        f"bytes({part.bytes})"]
		return [*_room(str(part.bytes), path),
		        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = "
		        f"bytes({part.bytes})",
		        f"\tsitu_at += {part.bytes}",
		        "\ttry:",
		        f"\t\tsitu_whole = {held}.at(Message(memoryview(situ_out)"
		        "[:situ_at]), 0"
		        + ("" if struct.layout.is_fixed_size else ", situ_at")
		        + _asked(parts) + ")",
		        f"\t\tsitu_cover, situ_span = situ_whole.{tag}_covered()",
		        "\texcept SituError:",
		        "\t\tsitu_cover, situ_span = -1, 0",
		        f"\tif situ_cover < 0 or situ_cover + situ_span > "
		        f"situ_at - {part.bytes}:",
		        *wipe,
		        f'\t\traise ConstraintError("{path}: covers bytes it does '
		        'not precede")',
		        "\tsitu_window = memoryview(situ_out)",
		        "\ttry:",
		        "\t\tsitu_seal(Sealing(None, None,",
		        "\t\t                  bytes(situ_window[situ_cover:"
		        "situ_cover + situ_span]),",
		        f"\t\t                  situ_window[situ_at - {part.bytes}:"
		        f"situ_at - {part.bytes}],",
		        f"\t\t                  situ_window[situ_at - {part.bytes}:"
		        "situ_at]))",
		        "\texcept Exception as situ_refused:",
		        *wipe,
		        f'\t\traise TagError("{path}: the seal refused") '
		        "from situ_refused"]
	local = py_name(region.local)
	path  = region.placement.path
	if region.nonce_inside is not None:
		outer, _, inner = (region.placement.sealed_nonce or "").partition(".")
		nonce = f"bytes(situ_whole.{py_name(outer)}.{py_name(inner)})"
	elif region.nonce is not None:
		nonce = f"bytes(situ_whole.{py_name(region.nonce.placement.name)})"
	else:
		nonce = "None"
	key = (f"int(situ_whole.{py_name(region.key.placement.name)})"
	       if region.key is not None else "None")
	end = f"situ_sealed_at + len({local})"
	wipe = [f"\t\tsitu_out[situ_sealed_at:situ_at] = "
	        "bytes(situ_at - situ_sealed_at)"]
	checks, held_nonce, held_key = _given(region, path, wipe)
	nonce = held_nonce or nonce
	return [*checks, *_room(str(part.bytes), part.placement.path),
	        f"\tsitu_out[situ_at:situ_at + {part.bytes}] = bytes({part.bytes})",
	        f"\tsitu_at += {part.bytes}",
	        "\ttry:",
	        f"\t\tsitu_whole = {held}.at(Message(memoryview(situ_out)"
	        "[:situ_at]), 0"
	        + ("" if struct.layout.is_fixed_size else ", situ_at")
	        + _asked(parts) + ")",
	        f"\t\tsitu_cover, situ_span = situ_whole.{tag}_covered()",
	        f"\t\tsitu_nonce = {nonce}",
	        f"\t\tsitu_key = {key}",
	        "\texcept SituError:",
	        "\t\tsitu_cover, situ_span = -1, 0",
	        f"\tif situ_cover < 0 or situ_cover > situ_sealed_at "
	        f"or situ_cover + situ_span != {end}:",
	        *wipe,
	        f'\t\traise ConstraintError("{path}: not where, or not as long '
	        'as, the message puts it")',
	        "\tsitu_window = memoryview(situ_out)",
	        "\ttry:",
	        "\t\tsitu_seal(Sealing(situ_key, situ_nonce,",
	        "\t\t                  bytes(situ_window[situ_cover:situ_sealed_at]),",
	        f"\t\t                  situ_window[situ_sealed_at:{end}],",
	        f"\t\t                  situ_window[{end}:situ_at], {held_key}))",
	        "\texcept Exception as situ_refused:",
	        *wipe,
	        f'\t\traise TagError("{path}: the seal refused") '
	        "from situ_refused"]


def _filled(struct: ResolvedStruct, parts: list[Part]) -> list[str]:
	"""Each tag, computed over what was written, stored, and checked: the
	check is what proves the store. Ahead of them each length an invariant
	derives, which a tag may cover (26.2125)."""
	found = [f"\tsitu_view.recompute_"
	         f"{py_name(traverse.local_name(struct, part.placement))}()"
	         for part in parts if part.rederived]
	for part in parts:
		name  = py_name(traverse.local_name(struct, part.placement))
		if part.tagged:
			# In bits, stored through the reader as C's is (26.1027).
			found.extend([f"\tsitu_view.{name}_store(situ_view.{name}_compute())",
			              f"\tsitu_view.{name}_check()"])
			continue
		if part.role != TAG:
			continue
		order = "little" if plain_build.tag_order(part) == "le" else "big"
		at    = f"situ_tag_{py_name(part.local)}"
		over  = f"{py_name(part.local)}_prefix" if part.opens else ""
		found.extend([
			f"\tsitu_out[{at}:{at} + {part.bytes}] = "
			f"situ_view.{name}_compute({over}).to_bytes({part.bytes}, "
			f"\"{order}\")",
			f"\tsitu_view.{name}_check({over})"])
	return found


def _closing(struct: ResolvedStruct, parts: list[Part],
		shape: Shape) -> list[str]:
	"""The reader's checks, then `validate`.

	With a span its expression sizes (26.1016), C's answer: the reader
	stops at the bytes there are, so a stated length past them is met as
	truncation -- and a writer holding the whole message reports that as
	the caller's length disagreeing with their bytes."""
	held = _held_to_the_reader(struct, parts, shape)
	if any(part.held for part in _every(parts)):
		# C's: an arm only the whole message measures, so the message is
		# held to the extent its reader states (26.1189).
		held = [*held, "\tsitu_view.validate()",
		        "\tif situ_view._extent != situ_at:",
		        f'\t\traise ConstraintError("{struct.name}: read as ending '
		        'elsewhere than it was written")']
	else:
		held = [*held, "\tsitu_view.validate()"]
	if not any(part.verify or part.held or part.recounted
	           for part in _every(parts)):
		return held
	return ["\ttry:", *("\t" + line for line in held),
	        "\texcept (BoundsError, TruncatedError) as situ_short:",
	        f'\t\traise ConstraintError("{struct.name}: the message states '
	        'more than was written") from situ_short']


def _held_to_the_reader(struct: ResolvedStruct,
		parts: list[Part], shape: Shape) -> list[str]:
	"""A `while` run ends where a predicate stops holding, which is the
	reader's to evaluate, so its count is asked rather than reproduced."""
	found: list[str] = []
	for part in parts:
		if part.role == REPEAT and part.value == 1:
			name = py_name(traverse.local_name(struct, part.placement))
			found.extend([
				f"\tif situ_view.{name}_count != situ_count:",
				f'\t\traise ConstraintError("{part.placement.path}: '
				'the reader counts otherwise")'])
	for part in _every(parts):
		if wide_peek(part):
			assert part.peeked is not None
			got = (f"situ_view."
			       f"{py_name(traverse.local_name(struct, part.peeked))}")
			test = (f"{got} != {part.value}" if part.value >= 0 else
			        f"{got} in {tuple(part.others)!r}")
			found.extend([f"\tif {test}:",
			              f'\t\traise ConstraintError("{part.placement.path}'
			              ': reads as another arm")'])
		test = reads_another(
			part, lambda one: shape.chooses(struct, one, "situ_view"),
			str, " and ", " or ",
			lambda at, one: f"{py_name(part.local)}.situ_arm == {at}")
		if test:
			# C's: what is written chooses the arm (26.1987). The reader's
			# words for it call the runtime by names a member may have too.
			test = re.sub(r"(?<![\w.])[a-z_]\w*(?=\()", _by_the_runtime,
			              test)
			found.extend([f"\tif {test}:",
			              f'\t\traise ConstraintError("{part.placement.path}'
			              ': reads as another arm")'])
		if part.recounted:
			# C's: as many as the reader counts (26.2056).
			name = py_name(traverse.local_name(struct, part.placement))
			found.extend([
				f"\tif situ_view.{name}_count != len({py_name(part.local)}):",
				f'\t\traise ConstraintError("{part.placement.path}: not as '
				'many as the message says")'])
		if part.verify:
			# C's: a span its expression sizes is as long as the reader
			# says, once the message is whole (26.1016).
			name = py_name(plain_build.span_of(struct, part))
			found.extend([
				f"\tif len(situ_view.{name}) != len({py_name(part.local)}):",
				f'\t\traise ConstraintError("{part.placement.path}: not as '
				'long as the message says")'])
	return found


#: What the reader imports under a name of its own, by that name.
ALIASED = {"_situ_element": "element_at", "_situ_lookup": "lookup",
           "_situ_upto": "upto"}


def _by_the_runtime(called: re.Match[str]) -> str:
	name = str(called.group())
	return name if hasattr(builtins, name) or keyword.iskeyword(name) \
		else f"situ_rt.{ALIASED.get(name, name)}"


def _unseal(struct: ResolvedStruct, parts: list[Part]) -> list[str]:
	"""C's `<region>_unseal`: open the region in place through the caller's
	open, and hand out the gate only if it verified (26.1194)."""
	region = next((one for one in parts if one.role == SEALED), None)
	sealer = next((one for one in parts if one.role == SEALTAG), None)
	if region is None or sealer is None or not region.ranged:
		return []
	held = py_name(struct.name)
	name = py_name(traverse.local_name(struct, region.placement))
	tag = py_name(traverse.local_name(struct, sealer.placement))
	if region.nonce_inside is not None:
		outer, _, inner = (region.placement.sealed_nonce or "").partition(".")
		nonce = f"bytes(situ_view.{py_name(outer)}.{py_name(inner)})"
	elif region.nonce is not None:
		nonce = f"bytes(situ_view.{py_name(region.nonce.placement.name)})"
	else:
		nonce = "None"
	key = (f"int(situ_view.{py_name(region.key.placement.name)})"
	       if region.key is not None else "None")
	path = region.placement.path
	checks, held_nonce, held_key = _given(region, path, [])
	nonce = held_nonce or nonce
	return [
		"",
		"",
		f"def unseal_{held}_{name}(situ_view: situ_schema.{held},",
		"\t\tsitu_open: Callable[[Sealing], object]"
		+ "".join(f", {one}" for one in _held(parts))
		+ f") -> \"situ_schema.{held}._{name}_gate\":",
		f'\t"""Open `{region.placement.name}` in place through `situ_open`,',
		"\tand hand out the gate only if it verified.",
		"",
		"\t`situ_open` is handed what the builder's seal was: the nonce, the",
		"\ttag's coverage before the region, the ciphertext to decrypt where",
		"\tit lies and the tag to check. Raising refuses with TagError, and",
		'\tthe region is zeroed so no unauthenticated plaintext is left."""',
		*checks,
		f"\tsitu_cover, situ_span = situ_view.{tag}_covered()",
		f"\tsitu_at, situ_len = situ_view.{name}_range()",
		"\tif situ_cover > situ_at or situ_cover + situ_span != "
		"situ_at + situ_len:",
		f'\t\traise BoundsError("{path}: not where its tag\'s coverage '
		'ends")',
		f"\tsitu_nonce = {nonce}",
		f"\tsitu_key = {key}",
		"\tsitu_window = situ_view._msg.buffer",
		"\tsitu_base = situ_view._at",
		"\tsitu_text = situ_window[situ_base + situ_at:"
		"situ_base + situ_at + situ_len]",
		"\ttry:",
		"\t\tsitu_open(Sealing(situ_key, situ_nonce,",
		"\t\t                  bytes(situ_window[situ_base + situ_cover:"
		"situ_base + situ_at]),",
		"\t\t                  situ_text,",
		"\t\t                  situ_window[situ_base + situ_at + situ_len:",
		f"\t\t                              situ_base + situ_at + situ_len + "
		f"{sealer.bytes}], {held_key}))",
		"\texcept Exception as situ_refused:",
		"\t\tsitu_text[:] = bytes(situ_len)",
		f'\t\traise TagError("{path}: the open refused") from situ_refused',
		f"\treturn situ_view.open_{name}(True)",
	]


def _past_parameters(text: str, units: list[plain_build.Unit]) -> str:
	"""Point a call that means a builtin past a parameter of its name.

	A member is a parameter here, so `u8 len[n]` made every `len(...)` in
	its builder call the bytes it was handed, and a struct with a member of
	that name could not be built at all. 26.879 is this from the reader's
	side, where a struct takes the name for the whole module. Only a call
	to a name some part holds is touched, so nothing else moves. Parsed
	rather than matched, because `def len(` is an arm's maker and not a call.
	"""
	names = {py_name(part.local) for unit in units
	         for part in every_part(list(unit.parts))} & set(dir(builtins))
	sites = [node.func for node in pyast.walk(pyast.parse(text))
	         if isinstance(node, pyast.Call)
	         and isinstance(node.func, pyast.Name) and node.func.id in names]
	if not sites:
		return text
	lines = text.split("\n")
	for site in sorted(sites, key=lambda one: (one.lineno, one.col_offset),
	                   reverse=True):
		line = lines[site.lineno - 1]
		lines[site.lineno - 1] = (f"{line[:site.col_offset]}situ_builtins."
		                          f"{line[site.col_offset:]}")
	text = "\n".join(lines)
	return text.replace("from __future__ import annotations\n\n",
	                    "from __future__ import annotations\n\n"
	                    "import builtins as situ_builtins\n", 1)


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, shape: Shape | None = None) -> dict[str, str]:
	"""`<basename>_build.py`, or nothing where no struct qualifies.

	A rung adds files rather than changing them (0032), which is why this
	is its own module and not more of `<basename>.py`.
	"""
	schema, resolved = described(schema, resolved)
	shape = shape or plain_build.shape(schema, resolved)
	built = plain_build.units(resolved, shape)
	if not built:
		return {}
	from situc.codegen.python.emit import Emitter
	shape.chooses = Emitter(schema, resolved, basename)._disc

	lines = [
		f'"""Generated by situc {__version__} from {basename}.situ'
		" -- do not edit.",
		"",
		"Append-only building: the write half of rung 2. Each member goes",
		"down in schema order into backing you supply, nothing moves once",
		"written, and no view into the buffer exists while it is being",
		"filled -- which is why this needs rung 2's permission and nothing",
		"above it.",
		"",
		"A layout this cannot write forward has no builder here, and",
		"`situc build` names it. Nothing here allocates: the caller's",
		"`bytearray` is the message.",
		'"""',
		"",
		"from __future__ import annotations",
		"",
		# By the module, for a nested member's struct: `header header;`
		# makes the parameter shadow the class of the same name.
		f"import {basename} as situ_schema",
		f"from {basename} import *  # noqa: F403",
		# Named rather than left to the star import: `NATIVE_BIG` is not in
		# the base module's `__all__`, and a `native` member's write reads
		# it -- netlink's header is `native` and the generated module raised
		# `NameError` on its first line until this said so.
		#
		# ...and only WHERE one is native, as the base module imports it
		# only then. Both names from the runtime that defines them: the
		# base module only imports them, and `mypy --strict` refuses a name
		# a module does not re-export (26.1249).
		"from typing import cast as situ_cast",
		"from situ_runtime import Message",
		*(["from situ_runtime import NATIVE_BIG"] if any(
			one.placement.endian is ast.Endian.NATIVE
			for unit in built for one in every_part(list(unit.parts))
			if one.role in (ARMTAG, SCALAR, SIZE)) else []),
		*(["from collections.abc import Callable", ""] if any(
			one.role == SEALTAG for unit in built for one in unit.parts)
		  else []),
		"from situ_runtime import (BoundsError, ConstraintError, SituError,",
		"                          Sealing, TagError,",
		"                          bcd_encode, float_to_bits,",
		"                          TruncatedError, View, format_int,",
		"                          format_uint, varint_be_put, varint_put,",
		"                          varint_bertag_put, varint_bijective_put,",
		"                          varint_cbor_put,",
		"                          varint_compactsize_put, varint_der_put,",
		"                          varint_ebml_id_put, varint_ebml_put,",
		"                          varint_hpack_put, varint_lacing_put,",
		"                          varint_lebprefix_put,",
		"                          varint_lenenc_put, varint_quic_put,",
		"                          varint_sleb_put, varint_utf8_put,",
		"                          varint_websocket_put, zigzag_encode)",
		"",
	]

	unsealed: set[str] = set()
	for unit in built:
		struct = unit.struct
		held   = py_name(struct.name)
		parts  = list(unit.parts)
		name   = f"{held}_{py_name(unit.ending)}" if unit.suffix else held
		for part in parts:
			if part.role == CHOSEN:
				lines.extend(_arm_values(struct, part))
		lines.extend([
			"",
			f"def build_{name}(situ_out: bytearray"
			+ "".join(f", {one}" for one in _parameters(struct, parts))
			+ ") -> int:",
			f'\t"""Build a {struct.name} into `situ_out` and return its length.',
			"",
			"\tOne member at a time in schema order, then the result is",
			"\tvalidated through the ordinary view before it is reported:",
			"\tconstraints are the view's to state and this reuses them",
			"\trather than restating them, two checks of one schema being",
			"\thow they come to disagree.",
			"",
			"\tRaises BoundsError where `situ_out` is short of what the members",
			"\tsitu_need, ConstraintError where a run is longer than its size",
			'\tfield can say, and whatever `validate` raises for the result."""',
			"\tsitu_at = 0",
		])
		for part in parts:
			lines.extend(_write(struct, resolved.structs, part, parts))
		lines.extend([
			"",
			"\t# The view over exactly what was written, not over `situ_out`: a",
			"\t# longer buffer would hide a struct that came out short.",
			f"\tsitu_view = situ_schema.{held}.at(Message(memoryview(situ_out)[:situ_at]), 0"
			+ ("" if struct.layout.is_fixed_size else ", situ_at")
			+ _asked(parts) + ")",
			*_filled(struct, parts),
			*_closing(struct, parts, shape),
			"\treturn situ_at",
		])
		# Once per struct, from its first unit that seals: a reader opens
		# the region whatever arm wrote it (26.1194).
		if struct.name not in unsealed:
			opened = _unseal(struct, parts)
			if opened:
				unsealed.add(struct.name)
				lines.extend(opened)

	if any("situ_rt." in line for line in lines):
		lines.insert(lines.index(f"import {basename} as situ_schema"),
		             "import situ_runtime as situ_rt")
	return {f"{basename}_build.py": _past_parameters(
		"\n".join(lines).rstrip("\n") + "\n", built)}

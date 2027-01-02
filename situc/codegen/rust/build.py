"""Append-only building in Rust: the write half of rung 2 (26.858, 26.860).

`plain_build` says which structs and C's plan what each part is. The
sequence is C's: bounds-check what is left, store at the cursor, advance,
and take a view over exactly what was written and `validate()` it, because
constraints are the view's to state and two checks of one schema is how
they come to disagree.

**A member is taken as its integer, not its enum.** A Rust enum cannot hold
a value nothing names, and `default = pass` says a message may carry one.

**A fixed run is `&[u8; N]`**, so the compiler holds the length C's header
can only ask for; a measured run is a slice, whose `len()` is its size.

**The backing is `&mut [u8]`**, so the compiler already says what C's
header asks for: no view of the buffer exists while it is being filled.
"""

from __future__ import annotations

import re

from situc import __version__, ast, traverse
from situc.codegen import plain_build
from situc.codegen.c.build import (ARG, BETWEEN, ROOM, counts_by_walk, room_of, INDEXED, INSIDE, LOCATED, SEALED, SEALTAG, WRITABLE_CODES, FRAMED, MARKER, ARMTAG, BITS, CHOSEN, ENDED, LITERAL, NESTED,
                                   PAD, PEEKED, REPEAT, RUN, SCALAR, SIZE, SPAN,
                                   OPAQUE, TAG, VARINT, VARRUN, WIDE, ZERO, ArmOf, Part, Shape)
from situc.codegen.plain_build import plain
from situc.codegen.c.build import (every_part as _every, is_float, peeked_byte,
                                   reads_another, wide_peek)
from situc.codegen.varint import varint_put_tail, varint_stem
from situc.codegen.rust.edit import _scalar
from situc.codegen.rust.emit import (clippy_allowed, _composed, _ident, _pascal,
                                     _pascal_part, _writer)
from situc.codegen.c.names import c_name
from situc.layout import BITS_PER_BYTE
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.versions import described

__all__ = ["generate", "plain", "declined", "Shape"]


def declined(resolved: ResolvedSchema,
		shape: Shape) -> list[tuple[str, str]]:
	"""What this builder does not build, and why, for stderr."""
	return plain_build.declined(resolved, shape, "Rust")


def _room(size: str) -> list[str]:
	return [f"\tif situ_out.len() - situ_at < {size} {{",
	        "\t\treturn Err(Error::Bounds);", "\t}"]


def _bit_store(part: Part, value: str) -> list[str]:
	"""Set a field inside a group `_bits` zeroed; the cursor stays put."""
	held = part.placement
	assert held.scalar is not None
	msb = traverse.bit_extractor(held.scalar, held) == "msb"
	return [f"\tsitu_rt::write_bits(&mut situ_out[situ_at..], {part.bit_at},"
	        f" {held.size_bits}, {str(msb).lower()}, {value} as u64);"]


def _lower_case(part: Part, count: str, indent: str) -> list[str]:
	"""`[minimal]`'s one spelling is lower case above radix ten, and the
	formatter writes upper, so the builder refused its own `FF`."""
	if not part.placement.radix_rules & 2 or (part.radix or 10) <= 10:
		return []
	return [f"{indent}situ_out[situ_at..situ_at + {count}]"
	        ".make_ascii_lowercase();"]


def _digits(part: Part, value: str) -> list[str]:
	"""A number written as text: `digits` wide, or as few as it needs.

	C's `_value`. The fixed form pads with zeros, and the minimal form is
	that with the width counted first, then the byte that ends it. A
	negative value's digits are its magnitude's, and the sign is a byte more.
	"""
	assert part.placement.scalar is not None
	signed = part.placement.scalar.signed
	call   = "situ_rt::format_int" if signed else "situ_rt::format_uint"
	widest = "i64" if signed else "u64"
	held   = f"({value} as {widest})"
	# Bare where it stands alone -- an argument, or the right of a `let` --
	# for a plain name or call: rustc's `unused_parens` refuses the wrapped
	# form under `-D warnings`. Kept wherever a method or comparison
	# follows, and for anything with an operator in it.
	bare   = (f"{value} as {widest}"
	          if re.fullmatch(r"[\w.]+(\(\))?", value) else held)
	refuse = ["\t\treturn Err(Error::Constraint);", "\t}"]
	if not part.minimal:
		return [*_room(str(part.digits)),
		        f"\tif !{call}(&mut situ_out[situ_at..situ_at + {part.digits}],"
		        f" {part.radix}, {bare}) {{", *refuse,
		        *_lower_case(part, str(part.digits), "\t"),
		        f"\tsitu_at += {part.digits};"]
	left = f"{held}.unsigned_abs()" if signed else bare
	return [
		"\t{",
		"\t\tlet mut situ_digits = 1usize;",
		f"\t\tlet mut situ_left: u64 = {left};",
		f"\t\twhile situ_left >= {part.radix} {{",
		f"\t\t\tsitu_left /= {part.radix};",
		"\t\t\tsitu_digits += 1;",
		"\t\t}",
		*([f"\t\tif {held} < 0 {{", "\t\t\tsitu_digits += 1;", "\t\t}"]
		  if signed else []),
		"\t\tif situ_out.len() - situ_at < situ_digits"
		f" + {len(part.delimiter)} {{",
		"\t\t\treturn Err(Error::Bounds);",
		"\t\t}",
		f"\t\tif !{call}(&mut situ_out[situ_at..situ_at + situ_digits],"
		f" {part.radix}, {bare}) {{",
		"\t\t\treturn Err(Error::Constraint);",
		"\t\t}",
		# `[minimal]` is lower case above radix ten and the formatter
		# writes upper, so the builder refused its own `FF`.
		*_lower_case(part, "situ_digits", "\t\t"),
		"\t\tsitu_at += situ_digits;",
		*(line for byte in part.delimiter for line in (
			f"\t\tsitu_out[situ_at] = {byte:#04x};", "\t\tsitu_at += 1;")),
		"\t}",
	]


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
	test = " || ".join(f"situ_out[situ_at - {width}] == 0x{one:02X}"
	                   for one in skip)
	return [*lines, f"\tif {test} {{", "\t\treturn Err(Error::Constraint);",
	        "\t}"]

def _store_value(part: Part, value: str) -> list[str]:
	"""One scalar's bounds check, store and advance -- C's three steps."""
	assert part.placement.scalar is not None
	if part.role == BITS:
		return _bit_store(part, value)
	if part.radix:
		return _digits(part, value)
	bits  = part.placement.scalar.bits
	width = bits // BITS_PER_BYTE
	# A width with no word of its own arrives in the next one up, so a
	# value too wide for it is refused rather than truncated (26.1003).
	most  = (1 << bits - 1) - 1
	wide  = ([(f"\tif !(-{most} - 1..={most}).contains(&{value}) {{"
	           if part.placement.scalar.signed else
	           f"\tif {value} as u64 > {(1 << bits) - 1:#x} {{"),
	          "\t\treturn Err(Error::Constraint);", "\t}"]
	         if bits not in (8, 16, 32, 64) else [])
	if part.placement.marker:
		# In a marker's scope, whose value chose the order (26.1007).
		flag = f"situ_little_{part.placement.marker}"
		return [*_room(str(width)), *wide,
		        f"\tif {flag} {{",
		        f"\t\tsitu_rt::write_le(situ_out, situ_at, {width},"
		        f" {value} as u64);",
		        "\t} else {",
		        f"\t\tsitu_rt::write_be(situ_out, situ_at, {width},"
		        f" {value} as u64);",
		        "\t}",
		        f"\tsitu_at += {width};"]
	return [
		*_room(str(width)),
		*wide,
		f"\tsitu_rt::{_writer(part.placement.endian)}(situ_out, situ_at,"
		f" {width}, {value} as u64);",
		f"\tsitu_at += {width};",
	]


def _size(part: Part, length: str) -> list[str]:
	"""A size field, from the length of the run it measures."""
	assert part.placement.scalar is not None
	# A text number holds what its scalar holds, whatever its digits' width.
	width = (part.placement.scalar.bits if part.radix
	         else part.placement.size_bits or 0)
	limit = (1 << width) - 1
	if part.solved is None:
		return [
			*([f"\tif {length} as u64 > {limit} {{",
			   "\t\treturn Err(Error::Constraint);", "\t}"]
			  if width < 64 else []),
			*_store(part, f"{length}"),
		]
	scale, offset = part.solved.scale, part.solved.offset
	shift = f" + {-offset}" if offset < 0 else f" - {offset}" if offset else ""
	each = f" * {part.solved.each}" if part.solved.each != 1 else ""
	return [
		"\t{",
		f"\t\tlet situ_solved = {length} as i64{each}{shift};",
		"\t\tif situ_solved < 0"
		+ (f" || situ_solved % {scale} != 0" if scale != 1 else "") + " {",
		"\t\t\treturn Err(Error::Constraint);",
		"\t\t}",
		*([f"\t\tlet situ_solved = situ_solved / {scale};"]
		  if scale != 1 else []),
		*([f"\t\tif situ_solved > {limit} {{",
		   "\t\t\treturn Err(Error::Constraint);",
		   "\t\t}"] if limit < (1 << 63) - 1 else []),
		*(f"\t{line}" for line in _store(part, "situ_solved")),
		"\t}",
	]


def _wide(part: Part) -> list[str]:
	"""Elements wider than a byte: the caller passes values, and the byte
	order is the writer's to apply."""
	local = _ident(part.local)
	each  = part.bit_at
	value = ("situ_value.to_bits() as u64" if is_float(part.placement)
	         else "*situ_value as u64")
	return [
		*([f"\tif {local}.len() != {part.bytes} {{",
		   "\t\treturn Err(Error::Constraint);", "\t}"]
		  if part.bytes else []),
		f"\tif {local}.len() > (situ_out.len() - situ_at) / {each} {{",
		"\t\treturn Err(Error::Bounds);", "\t}",
		f"\tfor situ_value in {local} {{",
		*([f"\t\tif situ_little_{part.placement.marker} {{",
		   f"\t\t\tsitu_rt::write_le(situ_out, situ_at, {each}, {value});",
		   "\t\t} else {",
		   f"\t\t\tsitu_rt::write_be(situ_out, situ_at, {each}, {value});",
		   "\t\t}"] if part.placement.marker else
		  [f"\t\tsitu_rt::{_writer(part.placement.endian)}(situ_out, situ_at,"
		   f" {each}, {value});"]),
		f"\t\tsitu_at += {each};",
		"\t}",
	]


def _tally(part: Part, parts: list[Part]) -> list[str]:
	"""Count the structs a varint or a bit field states, ahead of it, as a
	whole-byte size field does (26.1424)."""
	return _walk(next(one for one in parts if one.placement is part.sizes),
	             parts) if counts_by_walk(part) else []


def _varint(part: Part, parts: list[Part]) -> list[str]:
	"""A number as wide as its own value.

	The declaration bounds the value, not the bytes, and the runtime's `put`
	writes the minimal encoding, which satisfies a `minimal` declaration by
	construction. A size field states what it measures, as any other does.
	"""
	assert part.declared is not None
	most = (1 << part.value) - 1
	tail = varint_put_tail(part.declared)
	call = f"situ_rt::{varint_stem(part.declared)}_put"
	if part.stated is not None:
		held  = f"{part.stated}u64"
		value = held
	elif part.sizes is not None:
		run   = next(one.local for one in parts
		             if one.placement is part.sizes)
		held  = ("situ_count as u64" if part.inner
		         else f"{_ident(run)}.len() as u64")
		value = held
	elif part.minimal:
		held  = f"{_ident(part.local)} as u64"
		value = f"situ_rt::zigzag_encode({_ident(part.local)})"
	else:
		held  = f"{_ident(part.local)} as u64"
		value = held
	return [
		*(["\tif " + " || ".join(f"{_ident(part.local)} == {v}"
		                         for v in part.others)
		   + " {", "\t\treturn Err(Error::Constraint);", "\t}"]
		  if part.others else []),
		# A stated value is the schema's, so whether it fits is known now;
		# a constant comparison is `unused_comparisons` under `-D warnings`.
		*([f"\tif {held} > {most} {{",
		   "\t\treturn Err(Error::Constraint);", "\t}"]
		  if part.value < 64 and (part.stated is None
		                          or part.stated > most) else []),
		f"\tlet situ_used = {call}(&mut situ_out[situ_at..], {value}{tail});",
		"\tif situ_used == 0 {",
		"\t\treturn Err(Error::Bounds);",
		"\t}",
		"\tsitu_at += situ_used;",
	]


def _varrun(part: Part) -> list[str]:
	"""A run of varints, each written as wide as its own value: the caller
	hands values and not bytes, as C's takes them (26.683)."""
	assert part.declared is not None
	most  = (1 << part.value) - 1
	tail  = varint_put_tail(part.declared)
	value = "situ_rt::zigzag_encode(situ_one)" if part.minimal else "situ_one"
	return [
		f"\tfor &situ_one in {_ident(part.local)} {{",
		*([f"\t\tif {value} > {most} {{",
		   "\t\t\treturn Err(Error::Constraint);", "\t\t}"]
		  if part.value < 64 else []),
		f"\t\tlet situ_used = situ_rt::{varint_stem(part.declared)}_put("
		f"&mut situ_out[situ_at..], {value}{tail});",
		"\t\tif situ_used == 0 {",
		"\t\t\treturn Err(Error::Bounds);",
		"\t\t}",
		"\t\tsitu_at += situ_used;",
		"\t}"]


def _nested(part: Part) -> list[str]:
	"""One whole inner struct the caller built.

	Its extent is its own to state, so the writer asks rather than trusting
	the length it was given: three bytes too many shift every member after
	it. And where its first byte is a peeked discriminant it has to say
	which arm this is, or the bytes are a valid message of another arm.
	"""
	local = _ident(part.local)
	inner = _pascal(part.placement.type_name or "")
	refuse = ["\t\treturn Err(Error::Constraint);", "\t}"]
	if part.equals:
		# C's: an arm whose extent is its argument is as long as the field
		# the argument is; its content is validated with the message
		# (26.1012, 26.1020).
		return [f"\tif {local}.len() as u64 != {_ident(part.equals)} as u64 {{",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        *_room(f"{local}.len()"),
		        f"\tsitu_out[situ_at..situ_at + {local}.len()]"
		        f".copy_from_slice({local});",
		        f"\tsitu_at += {local}.len();"]
	return [
		# A peek wider than the arm's first byte is held to its case by the
		# reader once the message is whole, as C's is (26.1028, 26.1033).
		*([] if (not part.others and part.value <= 0) or wide_peek(part)
		  else [
			f"\tif {local}.is_empty() {{", *refuse,
			(f"\tif {peeked_byte(local, part)} != {part.value} {{" if part.value >= 0
			 else "\tif "
			      + " || ".join(f"{peeked_byte(local, part)} == {v}" for v in part.others)
			      + " {"),
			*refuse]),
		# An arm that ends the message: its bytes are one whole value
		# however long, if they validate as one (26.973).
		# Unless it takes arguments only the message supplies, which the
		# closing validation then checks it with (26.1022).
		*([] if part.deferred else
		  [f"\tif {inner}::new({local}).and_then(|held| held.validate())"
		   ".is_err() {",
		   *refuse] if part.tail else [
		f"\tmatch {inner}::required({local}) {{",
		f"\t\tsitu_rt::Framing::Complete(situ_n) if situ_n == {local}.len() => {{}}",
		"\t\t_ => return Err(Error::Constraint),",
		"\t}"]),
		*_room(f"{local}.len()"),
		f"\tsitu_out[situ_at..situ_at + {local}.len()]"
		f".copy_from_slice({local});",
		f"\tsitu_at += {local}.len();",
	]


def _walk(part: Part, parts: list[Part]) -> list[str]:
	"""Step through a run of inner structs the caller built.

	C's `_walk`, and its reasons: the element's own `required` says where
	one ends, a zero-byte element would never advance the loop, and a
	delimiter breaks the run only at an element boundary, where the reader
	would stop. An element the buffer ended rather than `required` measured
	is taken on approval, and a failure there means the bytes are not a
	whole number of elements.
	"""
	local  = _ident(part.local)
	inner  = _pascal(part.placement.type_name or "")
	count  = plain_build.counts_elements(part, parts)
	# An argued element's arguments, after the bytes (26.1018).
	# The start of the struct that holds all of it is an address to a
	# reader: here a place in the bytes the caller brought, as the other
	# languages have it and the closing validation in `_handed` (26.2005).
	starts = {traverse.argument_name(one.placement) for one in parts
	          if one.role == ARG and one.placement.located_handed is not None}
	given  = "".join(
		f", {local}.as_ptr() as u64 + {_ident(value)}"
		f".min({local}.len() as u64 + 1)" if value in starts
		else f", {_ident(value)}" for value in part.args)
	needle = ", ".join(f"{byte:#04x}" for byte in part.delimiter)
	return [
		*(["\tlet mut situ_count = 0usize;"] if count else []),
		"\t{",
		"\t\tlet mut situ_scan = 0usize;",
		f"\t\twhile situ_scan < {local}.len() {{",
		*([f"\t\t\tif {local}[situ_scan..].starts_with(&[{needle}]) {{",
		   "\t\t\t\treturn Err(Error::Constraint);",
		   "\t\t\t}"] if part.delimiter else []),
		f"\t\t\tlet (situ_need, situ_tail) = match {inner}::required("
		f"&{local}[situ_scan..]{given}) {{",
		"\t\t\t\tsitu_rt::Framing::Complete(situ_n) => (situ_n, false),",
		f"\t\t\t\t_ => ({local}.len() - situ_scan, true),",
		"\t\t\t};",
		"\t\t\tif situ_need == 0 {",
		"\t\t\t\treturn Err(Error::Constraint);",
		"\t\t\t}",
		f"\t\t\tlet situ_element = {inner}::new(&{local}[situ_scan..]{given})"
		".map_err(|_| Error::Constraint)?;",
		"\t\t\tif let Err(situ_verdict) = situ_element."
		+ (f"validate_in({local})" if part.placed_in else "validate()") + " {",
		"\t\t\t\treturn Err(if situ_tail { Error::Constraint } "
		"else { situ_verdict });",
		"\t\t\t}",
		"\t\t\tsitu_scan += situ_need;",
		*(["\t\t\tsitu_count += 1;"] if count else []),
		"\t\t}",
		"\t}",
	]


def _needle(delimiter: bytes) -> list[str]:
	"""The delimiter that ends a run, and the cursor past it."""
	wide   = len(delimiter)
	spelt  = ", ".join(f"{byte:#04x}" for byte in delimiter)
	return [*_room(f"{wide}"),
	        f"\tsitu_out[situ_at..situ_at + {wide}]"
	        f".copy_from_slice(&[{spelt}]);",
	        f"\tsitu_at += {wide};"]


def _encoded(part: Part) -> list[str]:
	"""A coded region from its content, through the native kernel the
	module defines (26.996): C's `_encoded`, with no `unsafe`."""
	from situc.kernels import STUFFING_BOUNDS

	worst, per, over = STUFFING_BOUNDS[part.code]
	own  = WRITABLE_CODES[part.code]
	tail = 0 if own else len(part.delimiter)
	local = _ident(part.local)
	codec = (part.placement.codec or "").lower()
	return [*_room(f"({local}.len() * {worst} + {per - 1}) / {per}"
	               f" + {over + tail}"),
	        f"\tsitu_at += {codec}_encode({local}, {local}.len(),"
	        " &mut situ_out[situ_at..]);",
	        *([] if own else _needle(part.delimiter))]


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
		set_ = ", ".join(f"{one:#04x}" for one in part.trim)
		name = _ident(part.local)
		trim = [f"\tif let (Some(first), Some(last)) = ({name}.first(), {name}.last()) {{",
		        f"\t\tif [{set_}].contains(first) || [{set_}].contains(last) {{",
		        "\t\t\treturn Err(Error::Constraint);", "\t\t}", "\t}"]
		saved, part.trim = part.trim, ()
		try:
			return [*trim, *_ended(part)]
		finally:
			part.trim = saved
	local  = _ident(part.local)
	spelt  = ", ".join(f"{byte:#04x}" for byte in part.delimiter)
	escape = part.placement.delimiter_escape
	if escape is None:
		return [f"\tif {local}.windows({len(part.delimiter)})"
		        f".any(|situ_w| situ_w == [{spelt}]) {{",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        *_room(f"{local}.len()"),
		        f"\tsitu_out[situ_at..situ_at + {local}.len()]"
		        f".copy_from_slice({local});",
		        f"\tsitu_at += {local}.len();",
		        *_needle(part.delimiter)]
	return [f"\tfor situ_scan in 0..{local}.len() {{",
	        f"\t\tif {local}[situ_scan] == {escape:#04x}"
	        f" || {local}[situ_scan..].starts_with(&[{spelt}]) {{",
	        "\t\t\tif situ_out.len() - situ_at < 1 {",
	        "\t\t\t\treturn Err(Error::Bounds);",
	        "\t\t\t}",
	        f"\t\t\tsitu_out[situ_at] = {escape:#04x};",
	        "\t\t\tsitu_at += 1;",
	        "\t\t}",
	        "\t\tif situ_out.len() - situ_at < 1 {",
	        "\t\t\treturn Err(Error::Bounds);",
	        "\t\t}",
	        f"\t\tsitu_out[situ_at] = {local}[situ_scan];",
	        "\t\tsitu_at += 1;",
	        "\t}",
	        *_needle(part.delimiter)]


def _repeat(part: Part, parts: list[Part]) -> list[str]:
	local  = _ident(part.local)
	return [
		*([] if plain_build.walked_at_size(part, parts)
		  else _walk(part, parts)),
		*([f"\tif situ_count != {part.digits} {{",
		   "\t\treturn Err(Error::Constraint);", "\t}"]
		  if part.digits > 0 else []),
		*([f"\tif situ_count != {_ident(part.counted_by)} as usize {{",
		   "\t\treturn Err(Error::Constraint);", "\t}"]
		  if part.counted_by else []),
		*_room(f"{local}.len()"),
		f"\tsitu_out[situ_at..situ_at + {local}.len()]"
		f".copy_from_slice({local});",
		f"\tsitu_at += {local}.len();",
		*(_needle(part.delimiter) if part.delimiter else []),
	]


def _bcd_digits(part: Part) -> int:
	scalar = part.placement.scalar
	return scalar.digits if scalar is not None and scalar.is_bcd else 0


def _bcd_max(part: Part, limit: int) -> int:
	"""C's bound: what a packed-decimal field holds, else its bits (26.1032)."""
	scalar = part.placement.scalar
	return scalar.decimal_max if scalar is not None and scalar.is_bcd \
		else limit


def _bcd_value(part: Part, local: str) -> str:
	"""Packed decimal is its digits, through the runtime's own encoder."""
	digits = _bcd_digits(part)
	return (f"situ_rt::bcd_encode({local} as u64, {digits})"
	        if digits else local)


def _bits(part: Part, parts: list[Part]) -> list[str]:
	"""One field of a byte several share.

	The group is zeroed when it opens, which is what writes `must_be_zero`,
	and the bytes are spent when it closes. A value wider than its field is
	refused rather than masked.
	"""
	held  = part.placement
	limit = (1 << (held.size_bits or 0)) - 1
	lines = [*_room(str(part.bytes)),
	         f"\tsitu_out[situ_at..situ_at + {part.bytes}].fill(0);"] \
		if part.opens else []
	if part.tagged:
		# Filled once the message is whole, from where the group began.
		lines.append(f"\tlet situ_tag_{part.local} = situ_at;")
	elif part.sizes is not None:
		run = next(one.local for one in parts
		           if one.placement is part.sizes)
		lines += _size(part, "situ_count" if part.inner
		               else f"{_ident(run)}.len()")
	elif part.chooser is not None:
		lines += [*([f"\tif {_tag(part)} > {limit} {{",
		             "\t\treturn Err(Error::Constraint);", "\t}"]
		            if any(one.tag for one in part.chooser.arms) else []),
		          *_bit_store(part, _tag(part))]
	elif part.stated is not None:
		lines += _bit_store(part, str(part.stated))
	elif plain_build.takes_value(part):
		local = _ident(part.local)
		lines += [*([f"\tif {' || '.join(traverse.is_case(local, v, part.placement, plain='{} as u64 == {}', signed='{} as i64') for v in part.others)} {{",
		             "\t\treturn Err(Error::Constraint);", "\t}"]
		            if part.others else []),
		          f"\tif {local} as u64 > {_bcd_max(part, limit)} {{",
		          "\t\treturn Err(Error::Constraint);", "\t}",
		          *_bit_store(part, _bcd_value(part, local))]
	elif plain_build.stated_ones(part):
		lines += _bit_store(part, str(limit))
	if part.closes:
		lines.append(f"\tsitu_at += {part.bytes};")
	return lines


def _tag(part: Part) -> str:
	"""What a discriminant holds, from the arm the caller handed over."""
	assert part.chooser is not None
	return f"{_ident(part.chooser.local)}.situ_tag()"


def _arm_type(struct: ResolvedStruct, part: Part) -> str:
	name = traverse.local_name(struct, part.placement)
	return f"{_pascal_part(struct.name)}{_pascal_part(name)}Arm"


def arm_variant(name: str) -> str:
	"""An arm's case in its enum: `self` capitalises into a keyword."""
	spelt = _pascal_part(name)
	return f"{spelt}_" if spelt == "Self" else spelt


def _arm_fields(struct: ResolvedStruct, arm: ArmOf) -> list[str]:
	"""The types an arm's value holds, its discriminant first."""
	held = [one for one in (arm.tag, arm.part) if one is not None]
	return [one.split(": ", 1)[1] for one in _parameters(struct, held)]


def _borrows(struct: ResolvedStruct, part: Part) -> bool:
	return any("&" in kind for arm in part.arms
	           for kind in _arm_fields(struct, arm))


def _elided(struct: ResolvedStruct, part: Part) -> str:
	return "<'_>" if _borrows(struct, part) else ""


def _arm_values(struct: ResolvedStruct, part: Part,
		asked: bool) -> list[str]:
	"""The enum a variant's arm travels in, and what its discriminant then
	holds where that is `asked`.

	Which case it is says what the discriminant holds, so a value cannot
	say one arm and carry another's body.
	"""
	held     = _arm_type(struct, part)
	name     = traverse.local_name(struct, part.placement)
	lifetime = "<'a>" if _borrows(struct, part) else ""
	lines = [
		"",
		f"/// Which arm of `{name}` a {struct.name} carries.",
		"#[derive(Clone, Copy)]",
		f"pub enum {held}{lifetime} {{",
	]
	for arm in part.arms:
		fields = ", ".join(kind.replace("&", "&'a ")
		                   for kind in _arm_fields(struct, arm))
		lines.append(f"\t{arm_variant(arm.name)}" + (f"({fields})," if fields
		                                         else ","))
	lines.extend([
		"}",
	])
	if not asked:
		return lines
	lines.extend([
		"",
		f"impl {held}{_elided(struct, part)} {{",
		"\tfn situ_tag(&self) -> u64 {",
		"\t\tmatch self {",
	])
	for arm in part.arms:
		case = f"Self::{arm_variant(arm.name)}"
		if arm.tag is not None:
			lines.append(f"\t\t\t{case}(situ_given, ..) => *situ_given as u64,")
			continue
		shape = "(..)" if arm.part is not None else ""
		lines.append(f"\t\t\t{case}{shape} => {arm.value or 0}i64 as u64,")
	lines.extend(["\t\t}", "\t}", "}"])
	return lines


def _chosen(struct: ResolvedStruct, part: Part, parts: list[Part]
		) -> list[str]:
	"""A variant's slot: whichever arm the caller's value holds.

	The arm's part is written as it is for a builder of that arm alone, the
	pattern binding what it reads to the name it expects.
	"""
	held  = _arm_type(struct, part)
	lines = [*([f"\tif {_ident(part.local)}.situ_tag() != "
	            f"{_ident(part.agrees.local)}.situ_tag() {{",
	            "\t\treturn Err(Error::Constraint);", "\t}"]
	           if part.agrees is not None else []),
	         f"\tmatch {_ident(part.local)} {{"]
	for arm in part.arms:
		bound = [*(["situ_given"] if arm.tag else []),
		         *([_ident(arm.part.local)] if arm.part else [])]
		lines.append(f"\t\t{held}::{arm_variant(arm.name)}"
		             + (f"({', '.join(bound)})" if bound else "") + " => {")
		if arm.tag is not None:
			claimed = " || ".join(
				traverse.is_case("situ_given", value, arm.tag.placement,
				                 plain  = "{} as u64 == {}",
				                 signed = "{} as i64")
				for value in arm.tag.others)
			lines.extend([f"\t\t\tif {claimed} {{",
			              "\t\t\t\treturn Err(Error::Constraint);",
			              "\t\t\t}"])
		for one in (arm.lead, arm.part):
			if one is not None:
				lines.extend(f"\t\t{line}" if line else ""
				             for line in _write(struct, one, parts))
		lines.append("\t\t}")
	lines.append("\t}")
	return lines


def _write(struct: ResolvedStruct, part: Part, parts: list[Part]
		) -> list[str]:
	"""One part, as `c/build.py` writes it."""
	if part.role == MARKER:
		# C's: one of the schema's literals, written as the table spells
		# it, whose value says the order of its scope (26.1007).
		local = _ident(part.local)
		allowed = " || ".join(f"{local} == {v:#x}"
		                      for v in (*part.little, *part.big))
		little = " || ".join(f"{local} == {v:#x}" for v in part.little)
		return [f"\tif !({allowed}) {{",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        *_room(str(part.bytes)),
		        f"\tsitu_rt::write_be(situ_out, situ_at, {part.bytes},"
		        f" {local} as u64);",
		        f"\tsitu_at += {part.bytes};",
		        f"\tlet situ_little_{part.placement.name} = {little};",
		        # Used, even where nothing in its scope is stored: a TLV
		        # region the caller hands encoded reads it in no store.
		        f"\tlet _ = situ_little_{part.placement.name};"]
	if part.role == INSIDE:
		return []		# read by the closing validation (26.1191)
	if part.role == INDEXED:
		return _indexed(part)
	if part.role == SEALED:
		# C's: the plaintext, sealed once the tag's slot is down (26.1192).
		local = _ident(part.local)
		return [f"\tif situ_out.len() - situ_at < {local}.len() {{",
		        "\t\treturn Err(Error::Bounds);", "\t}",
		        "\tlet situ_sealed_at = situ_at;",
		        f"\tsitu_out[situ_at..situ_at + {local}.len()]"
		        f".copy_from_slice({local});",
		        f"\tsitu_at += {local}.len();"]
	if part.role == SEALTAG:
		return _seal(struct, part, parts)
	if part.role == ROOM:
		# C's: zeros for what a run leaves of its `[size = N]` (26.1424).
		run  = room_of(part, parts)
		used = f"{_ident(run.local)}.len()"
		left = f"{part.bytes} - {used}" + (
			f" * {part.bit_at}" if run.role == WIDE else "")
		return [f"\tif {used} > {part.bytes // part.bit_at} {{",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        f"\tlet situ_to = situ_at + {left};",
		        "\tif situ_out.len() < situ_to {",
		        "\t\treturn Err(Error::Bounds);", "\t}",
		        "\tsitu_out[situ_at..situ_to].fill(0);",
		        "\tsitu_at = situ_to;"]
	if part.role == BETWEEN:
		# C's: zeros to where the reader puts the member after it, every
		# field that offset reads being down (26.1024, 26.1026).
		assert part.reaches is not None
		held  = _pascal(struct.name)
		after = traverse.local_name(struct, part.reaches)
		return [f"\tlet situ_to = {held}::new(&situ_out[..])"
		        f".map_err(|_| Error::Bounds)?.{after}_offset();",
		        "\tif situ_to < situ_at {",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        *_room("situ_to - situ_at"),
		        "\tsitu_out[situ_at..situ_to].fill(0);",
		        "\tsitu_at = situ_to;"]
	if part.role == LOCATED and part.equals:
		# C's: a located struct at the offset the caller handed, its
		# bytes down first and the reader asked after where it finds them
		# and how long they are (26.1190).
		local = _ident(part.local)
		held  = _pascal(struct.name)
		name  = traverse.local_name(struct, part.placement)
		return [f"\tlet situ_to = usize::try_from({_ident(part.equals)})"
		        ".map_err(|_| Error::Bounds)?;",
		        "\tif situ_to < situ_at {",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        f"\tif situ_to > situ_out.len() || situ_out.len() - situ_to < {local}.len() {{",
		        "\t\treturn Err(Error::Bounds);", "\t}",
		        "\tsitu_out[situ_at..situ_to].fill(0);",
		        f"\tsitu_out[situ_to..situ_to + {local}.len()]"
		        f".copy_from_slice({local});",
		        f"\tsitu_at = situ_to + {local}.len();",
		        "\t{",
		        f"\t\tlet situ_whole = {held}::new(&situ_out[..situ_at])"
		        ".map_err(|_| Error::Constraint)?;",
		        f"\t\tlet situ_run = situ_whole.{name}(&situ_out[..situ_at])"
		        ".map_err(|_| Error::Constraint)?;",
		        "\t\tif situ_run.as_ptr() as usize - situ_out.as_ptr() as usize"
		        f" != situ_to || situ_run.len() != {local}.len() {{",
		        "\t\t\treturn Err(Error::Constraint);", "\t\t}",
		        "\t}"]
	if part.role == LOCATED:
		# C's: where the offset already written puts it, as the reader
		# finds it over the whole backing; zeros up to there (26.1015,
		# 26.1025). The run's place is its pointer's distance from the
		# backing's start, taken before anything is written.
		local = _ident(part.local)
		held  = _pascal(struct.name)
		name  = traverse.local_name(struct, part.placement)
		return ["\tlet situ_to = {",
		        f"\t\tlet situ_whole = {held}::new(&situ_out[..])"
		        ".map_err(|_| Error::Bounds)?;",
		        f"\t\tlet situ_run = situ_whole.{name}(&situ_out[..])"
		        ".map_err(|_| Error::Bounds)?;",
		        f"\t\tif situ_run.len() != {local}.len() {{",
		        "\t\t\treturn Err(Error::Constraint);", "\t\t}",
		        "\t\tsitu_run.as_ptr() as usize - situ_out.as_ptr() as usize",
		        "\t};",
		        "\tif situ_to < situ_at {",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        "\tsitu_out[situ_at..situ_to].fill(0);",
		        f"\tsitu_out[situ_to..situ_to + {local}.len()]"
		        f".copy_from_slice({local});",
		        f"\tsitu_at = situ_to + {local}.len();"]
	if part.role == ARG:
		# C's: no byte, and where it is a byte order the fields in its
		# scope are stored in the order it says (26.1018).
		name = _ident(traverse.argument_name(part.placement))
		# C's: one that chooses the arm this builder writes is held to
		# it, or the reader reads the arm it names (26.1189).
		test = (f"u64::from({name}) != u64::from({_tag(part)})"
		        if part.chooser is not None
		        else f"u64::from({name}) != {part.stated}"
		        if part.stated is not None else
		        " || ".join(f"u64::from({name}) == {v}" for v in part.others))
		return [*([f"\tif {test} {{",
		           "\t\treturn Err(Error::Constraint);", "\t}"]
		          if test else []),
		        *([f"\tlet situ_little_{part.placement.name} = "
		           + " || ".join(f"{name} == {v:#x}" for v in part.little)
		           + ";", f"\tlet _ = situ_little_{part.placement.name};"]
		          if part.little else [])]
	if part.role == FRAMED:
		# C's: zeros to where the struct's own framing ends it (26.1004).
		return [f"\tlet situ_end = match {_pascal(struct.name)}::required("
		        "&situ_out[..situ_at]) {",
		        "\t\tsitu_rt::Framing::Complete(n) | situ_rt::Framing::Need(n)"
		        " => n,",
		        "\t\tsitu_rt::Framing::Refused(e) => return Err(e),",
		        "\t};",
		        "\tif situ_end < situ_at {",
		        "\t\treturn Err(Error::Constraint);", "\t}",
		        *_room("situ_end - situ_at"),
		        "\tsitu_out[situ_at..situ_end].fill(0);",
		        "\tsitu_at = situ_end;"]
	if part.role == BITS:
		return [*_tally(part, parts), *_bits(part, parts)]
	if part.role == NESTED:
		return _nested(part)
	if part.role == REPEAT:
		return _repeat(part, parts)
	if part.role == ENDED:
		return _ended(part)
	if part.role == VARINT:
		return [*_tally(part, parts), *_varint(part, parts)]
	if part.role == WIDE:
		return _wide(part)
	if part.role == VARRUN:
		return _varrun(part)
	if part.role == PAD:
		# To the next boundary, from this struct's own base, which is where
		# the cursor counts from.
		align = traverse.pad_alignment(part.placement)
		# An alignment of one pads nothing, and `x % 1` is clippy's
		# deny-by-default `modulo_one` (radiotap, 26.1242).
		if align == 1:
			return []
		return ["\t{",
		        *(f"\t{line}" for line in [f"\tlet situ_pad = ({align} - situ_at % {align}) % {align};",
		                                     *_room("situ_pad"),
		                                     "\tsitu_out[situ_at..situ_at + situ_pad].fill(0);",
		                                     "\tsitu_at += situ_pad;"]),
		        "\t}"]
	if part.role == TAG:
		# Its value covers bytes not written yet, so its place is kept and
		# it is filled once the message is whole.
		return [*_room(f"{part.bytes}"),
		        f"\tlet situ_tag_{part.local} = situ_at;",
		        f"\tsitu_out[situ_at..situ_at + {part.bytes}].fill(0);",
		        f"\tsitu_at += {part.bytes};"]
	if part.role == ARMTAG:
		return _store(part, _tag(part) if part.chooser else str(part.value)
		              if part.value >= 0 else f"({part.value}i64)")
	if part.role == CHOSEN:
		return _chosen(struct, part, parts)
	if part.role == PEEKED:
		return []		# the bytes it reads belong to what follows
	if part.role == SCALAR:
		# A value a named arm claims would make the message read as that
		# arm, so the default builder refuses it.
		local = _ident(part.local)
		return [*([f"\tif {' || '.join(traverse.is_case(local, v, part.placement, plain='{} as u64 == {}', signed='{} as i64') for v in part.others)} {{",
		           "\t\treturn Err(Error::Constraint);", "\t}"]
		          if part.others else []),
		        *([f"\tif {local} as u64 > {_bcd_max(part, 0)} {{",
		           "\t\treturn Err(Error::Constraint);", "\t}"]
		          if _bcd_digits(part) else []),
		        *_store(part, _bcd_value(part, local)
		                if not is_float(part.placement)
		                else f"{local}.to_bits()")]
	if part.role == SIZE:
		measured = next(one for one in parts if one.placement is part.sizes)
		if part.width is not None:
			return _size(part, str(part.width))	# its width (26.1575)
		if measured.role == INDEXED:
			return _size(part, f"{_composed(measured.local)}_offsets.len()")
		if part.inner:
			return [*_walk(measured, parts), *_size(part, "situ_count")]
		return _size(part, f"{_ident(measured.local)}.len()")
	if part.role == ZERO:
		ones = traverse.reserved_policy(part.placement.attrs) == "must_be_one"
		return [*_room(str(part.bytes)),
		        f"\tsitu_out[situ_at..situ_at + {part.bytes}]"
		        f".fill({'0xFF' if ones else '0'});",
		        f"\tsitu_at += {part.bytes};"]
	if part.role == LITERAL:
		spelt = ", ".join(f"0x{byte:02X}" for byte in part.literal)
		return [*_room(str(part.bytes)),
		        f"\tsitu_out[situ_at..situ_at + {part.bytes}]"
		        f".copy_from_slice(&[{spelt}]);",
		        f"\tsitu_at += {part.bytes};"]
	local = _ident(part.local)
	if part.role in (RUN, OPAQUE):
		# A byte-run discriminant in the default arm must not spell a named
		# arm's case, read as the readers read it (26.1468).
		spelled = ([] if not part.others else [
			f"\tlet situ_word = {local}.iter()"
			".fold(0u64, |word, &byte| (word << 8) | u64::from(byte));",
			"\tif " + " || ".join(f"situ_word == {v}" for v in part.others)
			+ " {",
			"\t\treturn Err(Error::Constraint);",
			"\t}"])
		return [*spelled,
		        *_room(str(part.bytes)),
		        f"\tsitu_out[situ_at..situ_at + {part.bytes}]"
		        f".copy_from_slice({local});",
		        f"\tsitu_at += {part.bytes};"]
	assert part.role == SPAN, part.role
	stated = []
	if part.argued is not None:
		# The slice carries a length and the struct's argument states one:
		# held to each other, C taking the one and no other (26.1391).
		source, scale, offset = part.argued
		wanted = plain_build.times_plus(
			f"{_ident(traverse.argument_name(source))} as i64", scale, offset)
		stated = [f"\tif {local}.len() as i64 != {wanted} {{",
		          "\t\treturn Err(Error::Constraint);", "\t}"]
	return [*stated,
	        *([f"\tif {local}.len() != {_ident(part.twin)}.len() {{",
	           "\t\treturn Err(Error::Constraint);", "\t}"]
	          if part.twin else []),
	        *_room(f"{local}.len()"),
	        f"\tsitu_out[situ_at..situ_at + {local}.len()]"
	        f".copy_from_slice({local});",
	        f"\tsitu_at += {local}.len();"]


def _handed(parts: list[Part], written: bool = True) -> str:
	"""The struct's own arguments, as its reader's `new` takes them.

	Where a holder's start is one of them the reader takes an address, and
	this builder a place counted from `situ_out`, as the other languages'
	do: an address the caller has is of a holder that begins elsewhere
	(26.1926). Not where the message was not `written` here but is opened."""
	found = ""
	for one in parts:
		if one.role != ARG:
			continue
		name = _ident(traverse.argument_name(one.placement))
		if written and one.placement.located_handed is not None:
			# Held to just past the bytes, where nothing is, so that no
			# number a caller hands wraps to an address inside them.
			name = (f"situ_out.as_ptr() as u64 + "
			        f"{name}.min(situ_out.len() as u64 + 1)")
		found += f", {name}"
	return found


def _parameters(struct: ResolvedStruct, parts: list[Part]) -> list[str]:
	found: list[str] = []
	for part in parts:
		name = _ident(part.local)
		if part.role == CHOSEN:
			found.append(f"{name}: {_arm_type(struct, part)}"
			             f"{_elided(struct, part)}")
		elif part.role in (LOCATED, SEALED):
			found.append(f"{name}: &[u8]")
		elif part.role == INDEXED:
			found.append(f"{name}_offsets: &[u64]")
			found.append(f"{name}: &[u8]")
		elif part.role == ARG:
			found.append(f"{_ident(traverse.argument_name(part.placement))}"
			             f": {_scalar(part.placement)}")
		elif part.role == VARINT and plain_build.takes_value(part):
			found.append(f"{name}: {'i64' if part.minimal else 'u64'}")
		elif plain_build.takes_value(part):
			found.append(f"{name}: {_scalar(part.placement)}")
		elif part.role in (RUN, OPAQUE):
			found.append(f"{name}: &[u8; {part.bytes}]")
		elif part.role == VARRUN:
			found.append(f"{name}: &[{'i64' if part.minimal else 'u64'}]")
		elif part.role == TAG and part.opens:
			# The pseudo-header its codec sums, which no member holds.
			found.append(f"{part.local}_prefix: &[u8]")
		elif part.role == WIDE:
			found.append(f"{name}: &[{_scalar(part.placement)}]")
		elif part.role in plain_build.MEASURED:
			found.append(f"{name}: &[u8]")
	found.extend(_held(parts))
	if any(part.role == SEALTAG for part in parts):
		found.append("situ_seal: &mut dyn FnMut(&mut situ_rt::Sealing<'_>) "
		             "-> bool")
	return found


def _held(parts: list[Part]) -> list[str]:
	"""A sealed region's nonce and key the caller holds, as parameters
	whose type is the schema's width (26.1512): another one does not
	compile."""
	region = next((one for one in parts if one.role == SEALED), None)
	if region is None:
		return []
	return [f"{_ident(held.name)}: &[u8; {held.size_bytes}]"
	        for held in (region.held_nonce, region.held_key)
	        if held is not None]


def _given(region: Part, nonce: str) -> tuple[str, str]:
	"""The `nonce` and `key` fields of the `Sealing`: the caller's own
	where it holds them (26.1512)."""
	if region.held_nonce is not None:
		nonce = f"{_ident(region.held_nonce.name)}"
	key = (f"{_ident(region.held_key.name)}"
	       if region.held_key is not None else "&[]")
	return f"nonce: {nonce},", f"key: {key},"


def _indexed(part: Part) -> list[str]:
	"""C's offset table as the caller states it, each element where its
	entry puts it, zeros between, and each read back as handed (26.1195)."""
	held = part.placement
	assert held.index_table is not None
	local = _ident(part.local)
	width = part.bytes
	order = "le" if held.endian is ast.Endian.LITTLE else "be"
	base = (str(part.reaches.offset_bits // 8)
	        if part.reaches is not None and part.reaches.offset_bits is not None
	        else "situ_table")
	element = _pascal(held.index_table.element or "")
	return [
		"\tlet situ_table = situ_at;",
		f"\tif situ_out.len() - situ_at < {local}_offsets.len() * {width} {{",
		"\t\treturn Err(Error::Bounds);", "\t}",
		f"\tfor situ_one in {local}_offsets {{",
		f"\t\tlet situ_entry = u{width * 8}::try_from(*situ_one)"
		".map_err(|_| Error::Constraint)?;",
		f"\t\tsitu_out[situ_at..situ_at + {width}]"
		f".copy_from_slice(&situ_entry.to_{order}_bytes());",
		f"\t\tsitu_at += {width};",
		"\t}",
		"\tlet mut situ_end = situ_at;",
		"\tlet mut situ_taken = 0usize;",
		f"\tfor situ_one in {local}_offsets {{",
		f"\t\tlet situ_need = match {element}::required(&{local}[situ_taken..]) {{",
		"\t\t\tsitu_rt::Framing::Complete(situ_n) if situ_n > 0 => situ_n,",
		"\t\t\t_ => return Err(Error::Constraint),",
		"\t\t};",
		f"\t\tlet situ_to = usize::try_from(*situ_one).map_err(|_| Error::Bounds)? + {base};",
		"\t\tif situ_to < situ_at {",
		"\t\t\treturn Err(Error::Constraint);", "\t\t}",
		"\t\tif situ_to > situ_out.len() || situ_out.len() - situ_to < situ_need {",
		"\t\t\treturn Err(Error::Bounds);", "\t\t}",
		"\t\tsitu_taken += situ_need;",
		"\t\tsitu_end = situ_end.max(situ_to + situ_need);",
		"\t}",
		f"\tif situ_taken != {local}.len() {{",
		"\t\treturn Err(Error::Constraint);", "\t}",
		"\tsitu_out[situ_at..situ_end].fill(0);",
		"\tfor situ_pass in 0..2 {",
		"\t\tlet mut situ_from = 0usize;",
		f"\t\tfor situ_one in {local}_offsets {{",
		f"\t\t\tlet situ_need = match {element}::required(&{local}[situ_from..]) {{",
		"\t\t\t\tsitu_rt::Framing::Complete(situ_n) => situ_n,",
		"\t\t\t\t_ => return Err(Error::Constraint),",
		"\t\t\t};",
		f"\t\t\tlet situ_to = *situ_one as usize + {base};",
		f"\t\t\tlet situ_cell = &{local}[situ_from..situ_from + situ_need];",
		"\t\t\tif situ_pass == 0 {",
		"\t\t\t\tsitu_out[situ_to..situ_to + situ_need].copy_from_slice(situ_cell);",
		"\t\t\t} else if &situ_out[situ_to..situ_to + situ_need] != situ_cell {",
		"\t\t\t\treturn Err(Error::Constraint);",
		"\t\t\t}",
		"\t\t\tsitu_from += situ_need;",
		"\t\t}",
		"\t}",
		"\tsitu_at = situ_end;",
		"\tlet _ = situ_table;",
	]


def _unseal(struct: ResolvedStruct, parts: list[Part]) -> list[str]:
	"""C's `<region>_unseal`: open the region in place through the caller's
	open, then run `then` over the gate, and only if it verified
	(26.1194). The gate has a field private to the reader's module, so it
	is handed to a closure here rather than returned: the reader's
	`open_<region>` makes it, over the bytes once they are plaintext."""
	region = next((one for one in parts if one.role == SEALED), None)
	sealer = next((one for one in parts if one.role == SEALTAG), None)
	if region is None or sealer is None or not region.ranged:
		return []
	held = _pascal(struct.name)
	name = c_name(traverse.local_name(struct, region.placement))
	gate = _pascal(f"{struct.name}_{name}_gate")
	tag = _ident(traverse.local_name(struct, sealer.placement))
	if region.nonce_inside is not None:
		outer, _, inner = (region.placement.sealed_nonce or "").partition(".")
		nonce = [f"\t\tlet situ_inner = situ_view.{_ident(outer)}()?;",
		         f"\t\tlet situ_nonce = situ_inner.{_ident(inner)}();"]
	elif region.nonce is not None:
		nonce = [f"\t\tlet situ_nonce = "
		         f"situ_view.{_ident(region.nonce.placement.name)}();"]
	else:
		nonce = ["\t\tlet situ_nonce = &situ_buf[..0];"]
	key = (f"Some(u64::from(situ_view.{_ident(region.key.placement.name)}()))"
	       if region.key is not None else "None")
	given = _given(region, "&situ_head[situ_nonce_at..situ_nonce_at + "
	                       "situ_nonce_len]")
	return [
		"",
		f"/// Open `{region.placement.name}` in place through `situ_open`, "
		"and run",
		"/// `situ_then` over the gate only once it has verified (26.1194).",
		"///",
		"/// `situ_open` is handed what the builder's seal was: the nonce, the",
		"/// tag's coverage before the region, the ciphertext to decrypt where",
		"/// it lies and the tag to check. `false` is `Error::Tag`, and the",
		"/// region is zeroed so no unauthenticated plaintext is left.",
		f"pub fn unseal_{c_name(struct.name)}_{name}<R>(",
		"\tsitu_buf: &mut [u8],",
		"\tsitu_open: &mut dyn FnMut(&mut situ_rt::Sealing<'_>) -> bool,",
		*[f"\t{_ident(traverse.argument_name(one.placement))}: "
		  f"{_scalar(one.placement)}," for one in parts if one.role == ARG],
		*[f"\t{one}," for one in _held(parts)],
		f"\tsitu_then: impl FnOnce({gate}<'_>) -> R,",
		") -> Result<R> {",
		"\tlet (situ_cover, situ_at, situ_n, situ_nonce_at, situ_nonce_len, "
		"situ_key) = {",
		f"\t\tlet situ_view = {held}::new(&situ_buf[..]{_handed(parts, False)})?;",
		f"\t\tlet (situ_cover, situ_span) = situ_view.{tag}_covered()?;",
		f"\t\tlet (situ_at, situ_n) = situ_view.{_composed(name + '_range')}()?;",
		"\t\tif situ_cover > situ_at || situ_cover + situ_span != "
		"situ_at + situ_n {",
		"\t\t\treturn Err(Error::Bounds);",
		"\t\t}",
		*nonce,
		"\t\t(situ_cover, situ_at, situ_n,",
		"\t\t situ_nonce.as_ptr() as usize - situ_buf.as_ptr() as usize,",
		f"\t\t situ_nonce.len(), {key})",
		"\t};",
		"\tif situ_nonce_at + situ_nonce_len > situ_at",
		f"\t\t|| situ_buf.len() - situ_at - situ_n < {sealer.bytes} {{",
		"\t\treturn Err(Error::Bounds);",
		"\t}",
		"\t{",
		"\t\tlet (situ_head, situ_rest) = situ_buf.split_at_mut(situ_at);",
		"\t\tlet (situ_text, situ_tail) = situ_rest.split_at_mut(situ_n);",
		"\t\tlet mut situ_sealing = situ_rt::Sealing {",
		"\t\t\tkey_id: situ_key,",
		f"\t\t\t{given[0]}",
		f"\t\t\t{given[1]}",
		"\t\t\taad: &situ_head[situ_cover..],",
		"\t\t\ttext: situ_text,",
		f"\t\t\ttag: &mut situ_tail[..{sealer.bytes}],",
		"\t\t};",
		"\t\tif !situ_open(&mut situ_sealing) {",
		"\t\t\tsitu_sealing.text.fill(0);",
		"\t\t\treturn Err(Error::Tag);",
		"\t\t}",
		"\t}",
		f"\tlet situ_view = {held}::new(&situ_buf[..]{_handed(parts, False)})?;",
		f"\tOk(situ_then(situ_view.{_composed('open_' + name)}(true)?))",
		"}",
	]


def _seal(struct: ResolvedStruct, part: Part, parts: list[Part]) -> list[str]:
	"""C's: the tag's slot, then the caller's seal over the region before
	it, the reader asked which bytes are which (26.1192). The reader's
	answers are offsets, taken while it borrows the buffer, so that the
	seal can be handed the region and the tag mutably once it is gone."""
	region = part.region
	held  = _pascal(struct.name)
	tag   = _ident(traverse.local_name(struct, part.placement))
	if region is None:
		# A MAC or a signature: the whole coverage, nothing to encrypt
		# (26.1193).
		wipe = f"\t\tsitu_out[situ_at - {part.bytes}..situ_at].fill(0);"
		return [f"\tif situ_out.len() - situ_at < {part.bytes} {{",
		        "\t\treturn Err(Error::Bounds);", "\t}",
		        f"\tsitu_out[situ_at..situ_at + {part.bytes}].fill(0);",
		        f"\tsitu_at += {part.bytes};",
		        "\tlet situ_found = (|| -> Result<(usize, usize)> {",
		        f"\t\t{held}::new(&situ_out[..situ_at]{_handed(parts)})?.{tag}_covered()",
		        "\t})();",
		        "\tlet (situ_cover, situ_span) = match situ_found {",
		        "\t\tOk((situ_cover, situ_span))",
		        f"\t\t\tif situ_cover + situ_span <= situ_at - {part.bytes} =>",
		        "\t\t\t(situ_cover, situ_span),",
		        "\t\t_ => {",
		        "\t" + wipe,
		        "\t\t\treturn Err(Error::Constraint);",
		        "\t\t}",
		        "\t};",
		        f"\tlet (situ_head, situ_tail) = situ_out.split_at_mut("
		        f"situ_at - {part.bytes});",
		        "\tlet mut situ_sealing = situ_rt::Sealing {",
		        "\t\tkey_id: None,",
		        "\t\tnonce: &[],",
		        "\t\tkey: &[],",
		        "\t\taad: &situ_head[situ_cover..situ_cover + situ_span],",
		        "\t\ttext: &mut [],",
		        f"\t\ttag: &mut situ_tail[..{part.bytes}],",
		        "\t};",
		        "\tif !situ_seal(&mut situ_sealing) {",
		        wipe,
		        "\t\treturn Err(Error::Tag);",
		        "\t}"]
	local = _ident(region.local)
	if region.nonce_inside is not None:
		outer, _, inner = (region.placement.sealed_nonce or "").partition(".")
		nonce = [f"\t\tlet situ_inner = situ_whole.{_ident(outer)}()?;",
		         f"\t\tlet situ_nonce = situ_inner.{_ident(inner)}();"]
	elif region.nonce is not None:
		nonce = [f"\t\tlet situ_nonce = "
		         f"situ_whole.{_ident(region.nonce.placement.name)}();"]
	else:
		nonce = ["\t\tlet situ_nonce = &situ_out[..0];"]
	key = (f"Some(u64::from(situ_whole.{_ident(region.key.placement.name)}()))"
	       if region.key is not None else "None")
	given = _given(region, "&situ_head[situ_nonce_at..situ_nonce_at + "
	                       "situ_nonce_len]")
	wipe = "\t\tsitu_out[situ_sealed_at..situ_at].fill(0);"
	return [f"\tif situ_out.len() - situ_at < {part.bytes} {{",
	        "\t\treturn Err(Error::Bounds);", "\t}",
	        f"\tsitu_out[situ_at..situ_at + {part.bytes}].fill(0);",
	        f"\tsitu_at += {part.bytes};",
	        f"\tlet situ_end = situ_sealed_at + {local}.len();",
	        "\tlet situ_found = (|| -> Result<(usize, usize, usize, usize, "
	        "core::option::Option<u64>)> {",
	        f"\t\tlet situ_whole = {held}::new(&situ_out[..situ_at]{_handed(parts)})?;",
	        f"\t\tlet (situ_cover, situ_span) = situ_whole.{tag}_covered()?;",
	        *nonce,
	        "\t\tOk((situ_cover, situ_span,",
	        "\t\t    situ_nonce.as_ptr() as usize - situ_out.as_ptr() as usize,",
	        f"\t\t    situ_nonce.len(), {key}))",
	        "\t})();",
	        ("\tlet (situ_cover, _, _, situ_key) = "
	         if region.held_nonce is not None else
	         "\tlet (situ_cover, situ_nonce_at, situ_nonce_len, situ_key) = ")
	        + "match situ_found {",
	        "\t\tOk((situ_cover, situ_span, situ_nonce_at, situ_nonce_len, "
	        "situ_key))",
	        "\t\t\tif situ_cover <= situ_sealed_at "
	        "&& situ_cover + situ_span == situ_end",
	        "\t\t\t   && situ_nonce_at + situ_nonce_len <= situ_sealed_at =>",
	        "\t\t\t(situ_cover, situ_nonce_at, situ_nonce_len, situ_key),",
	        "\t\t_ => {",
	        "\t" + wipe,
	        "\t\t\treturn Err(Error::Constraint);",
	        "\t\t}",
	        "\t};",
	        "\tlet (situ_head, situ_rest) = situ_out.split_at_mut(situ_sealed_at);",
	        f"\tlet (situ_text, situ_tail) = situ_rest.split_at_mut({local}.len());",
	        "\tlet mut situ_sealing = situ_rt::Sealing {",
	        "\t\tkey_id: situ_key,",
	        f"\t\t{given[0]}",
	        f"\t\t{given[1]}",
	        "\t\taad: &situ_head[situ_cover..],",
	        "\t\ttext: situ_text,",
	        f"\t\ttag: &mut situ_tail[..{part.bytes}],",
	        "\t};",
	        "\tif !situ_seal(&mut situ_sealing) {",
	        wipe,
	        "\t\treturn Err(Error::Tag);",
	        "\t}"]


def _filled(struct: ResolvedStruct, held: str,
		parts: list[Part]) -> list[str]:
	"""Each tag, computed over what was written, stored, and checked: the
	check is what proves the store. A view at a time, because storing
	needs the buffer the view borrows. Ahead of them each length an
	invariant derives, which a tag may cover (26.2125)."""
	found = [f"\t{held}Mut::new(&mut situ_out[..situ_at]{_handed(parts)})?"
	         f".recompute_{traverse.local_name(struct, part.placement)}"
	         "(&mut situ_rt::Dirty::new());"
	         for part in parts if part.rederived]
	for part in parts:
		name = traverse.local_name(struct, part.placement)
		if part.tagged:
			held_bits = part.placement.scalar
			assert held_bits is not None
			msb = traverse.bit_extractor(held_bits, part.placement) == "msb"
			seen = f"{held}::new(&situ_out[..situ_at]{_handed(parts)})?"
			found.extend([
				f"\tlet situ_tag = {seen}.{name}_compute()?;",
				f"\tsitu_rt::write_bits(&mut situ_out[situ_tag_{part.local}..],"
				f" {part.bit_at}, {part.placement.size_bits},"
				f" {str(msb).lower()}, u64::from(situ_tag));",
				f"\t{seen}.{name}_check()?;"])
			continue
		if part.role != TAG:
			continue
		bits = part.bytes * BITS_PER_BYTE
		at   = f"situ_tag_{part.local}"
		over = f"{part.local}_prefix" if part.opens else ""
		# `covers(before)` sums the message ahead of the tag, and a Rust
		# view holds none, so it is handed one: here the bytes written so
		# far, which begin where the message does (26.1062).
		handed = ""
		if part.placement.tag_before:
			handed, over = "_in", "&situ_out[..situ_at]"
		found.extend([
			f"\tlet situ_tag = {held}::new(&situ_out[..situ_at]{_handed(parts)})?"
			f".{name}_compute{handed}({over})?;",
			f"\tsitu_out[{at}..{at} + {part.bytes}].copy_from_slice("
			f"&(situ_tag as u{bits}).to_{plain_build.tag_order(part)}_bytes());",
			f"\t{held}::new(&situ_out[..situ_at]{_handed(parts)})?"
			f".{name}_check{handed}({over})?;"])
	return found


def _held_to_the_reader(struct: ResolvedStruct,
		parts: list[Part], shape: Shape) -> list[str]:
	"""A `while` run ends where a predicate stops holding, which is the
	reader's to evaluate, so its count is asked rather than reproduced."""
	found: list[str] = []
	for part in parts:
		if part.role == REPEAT and part.value == 1:
			name = traverse.local_name(struct, part.placement)
			found.extend([f"\tif situ_view.{name}_count() != situ_count {{",
			              "\t\treturn Err(Error::Constraint);", "\t}"])
	for part in _every(parts):
		if wide_peek(part):
			assert part.peeked is not None
			got = (f"(situ_view.{traverse.local_name(struct, part.peeked)}()"
			       " as u64)")
			test = (f"{got} != {part.value}" if part.value >= 0 else
			        " || ".join(f"{got} == {v}" for v in part.others)
			        or "false")
			found.extend([f"\tif {test} {{",
			              "\t\treturn Err(Error::Constraint);", "\t}"])
		test = reads_another(
			part, lambda one: shape.chooses(struct, one, "situ_view"),
			str, " && ", " || ",
			lambda _at, one: f"matches!({_ident(part.local)}, "
			f"{_arm_type(struct, part)}::{arm_variant(one.name)}"
			+ ("(..))" if one.part is not None else ")"))
		if test:
			# C's: what is written chooses the arm (26.1987).
			found.extend([f"\tif {test} {{",
			              "\t\treturn Err(Error::Constraint);", "\t}"])
		if part.recounted:
			# C's: as many as the reader counts (26.2056).
			name = traverse.local_name(struct, part.placement)
			found.extend([f"\tif situ_view.{name}_count() != "
			              f"{_ident(part.local)}.len() {{",
			              "\t\treturn Err(Error::Constraint);", "\t}"])
		if part.verify:
			# C's: as long as the reader says, once whole (26.1016).
			name = plain_build.span_of(struct, part)
			found.extend([f"\tif situ_view.{name}().len() != "
			              f"{_ident(part.local)}.len() {{",
			              "\t\treturn Err(Error::Constraint);", "\t}"])
	return found


def _through_new(text: str) -> str:
	"""`text` with each view it makes of its bytes made by `new`.

	The reader writes `S1 { bytes: held, arg_k: 3 }` in the module whose
	fields those are, and here they are private (26.2057). What `new` finds
	too short is refused, as the reader refuses it a line later."""
	while (found := re.search(r"\b([A-Z]\w*) \{ bytes: ", text)) is not None:
		depth, at, parts = 0, found.end(), [found.end()]
		while depth >= 0:
			char = text[at]
			depth += (char in "([{") - (char in ")]}")
			if char == "," and depth == 0:
				parts.append(at + 1)
			at += 1
		held = [text[start:end - 1].strip()
		        for start, end in zip(parts, [*parts[1:], at])]
		handed = [held[0], *(one.partition(": ")[2] for one in held[1:])]
		text = (f"{text[:found.start()]}{found[1]}::new({', '.join(handed)})?"
		        f"{text[at:]}")
	return text


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, shape: Shape | None = None) -> dict[str, str]:
	"""`<basename>_build.rs`, or nothing where no struct qualifies.

	A rung adds files rather than changing them (0032).
	"""
	schema, resolved = described(schema, resolved)
	shape = shape or plain_build.shape(schema, resolved)
	built = plain_build.units(resolved, shape)
	if not built:
		return {}
	from situc.codegen.rust.emit import Emitter
	reader = Emitter(schema, resolved, basename)
	# The view's bytes are its own module's, and are what was written here.
	shape.chooses = lambda struct, variant, view: _through_new(reader._disc(
		struct, variant).replace("self.bytes.len()", "situ_at").replace(
		"self.bytes[", "situ_out[").replace(
		"self.bytes.", "situ_out[..situ_at].").replace(
		"self.bytes", "&situ_out[..situ_at]").replace("self.", f"{view}."))

	lines = [
		f"// Generated by situc {__version__} from {basename}.situ"
		" -- do not edit.",
		"//",
		"// Append-only building: the write half of rung 2. Each member goes",
		"// down in schema order into backing you supply, nothing moves once",
		"// written, and the `&mut` is the compiler saying no view of the",
		"// buffer exists while it is being filled.",
		"//",
		"// A size field is computed from the run it measures rather than",
		"// supplied, so a message cannot disagree with its own schema. A",
		"// layout this cannot write forward has no builder here, and",
		"// `situc build` names it. Nothing allocates; `situ_rt` is no_std.",
		"",
		f"use crate::{basename}::*;",
		"use crate::situ_rt::{self, Error, Result};",
	]

	unsealed: set[str] = set()
	for unit in built:
		struct = unit.struct
		held   = _pascal(struct.name)
		parts  = list(unit.parts)
		name   = _ident(struct.name).removeprefix("r#")
		if unit.suffix:
			name = f"{name}_{_ident(unit.ending).removeprefix('r#')}"
		for part in _every(parts):
			inner = resolved.structs.get(part.placement.type_name or "")
			part.placed_in = inner is not None \
				and reader._reaches_located(inner)
		for part in parts:
			if part.role == CHOSEN:
				lines.extend(_arm_values(struct, part, any(
					one.chooser is part or one.agrees is part
					or one is part and part.agrees is not None
					for one in _every(parts))))
		lines.extend([
			"",
			f"/// Build a {struct.name} into `situ_out` and validate the result.",
			"///",
			"/// Returns its length. `Err(Bounds)` where the slice is short of",
			"/// what the members need, `Err(Constraint)` where a run is longer",
			"/// than its size field can say, and whatever `validate` answers",
			"/// for a result the schema refuses.",
			f"pub fn build_{name}(",
			"\tsitu_out: &mut [u8],",
			*(f"\t{one}," for one in _parameters(struct, parts)),
			") -> Result<usize> {",
			"\tlet mut situ_at = 0usize;",
			"",
		])
		written = [line for part in parts
		           for line in [*_write(struct, part, parts), ""]]
		if not any("situ_at" in line for line in written):
			# Nothing of it is a byte: its one member is an argument.
			lines[lines.index("\tlet mut situ_at = 0usize;",
			                  lines.index(f"pub fn build_{name}("))] = \
				"\tlet situ_at = 0usize;"
		lines.extend(written)
		lines.extend([
			"\t// Over exactly what was written, not over the backing: a longer",
			"\t// slice would hide a struct that came out short.",
			*_filled(struct, held, parts),
			f"\tlet situ_view = {held}::new(&situ_out[..situ_at]{_handed(parts)})?;",
			*_held_to_the_reader(struct, parts, shape),
			# C's: a stated length past a checked span's bytes is met as
			# truncation, which a whole message cannot be (26.1016).
			("\tsitu_view.validate().map_err(|situ_e| match situ_e {"
			 " Error::Bounds => Error::Constraint, other => other })?;"
			 if any(one.verify or one.held or one.recounted
			        for one in _every(parts))
			 else "\tsitu_view.validate()?;"),
			# C's: an arm only the whole message measures, so the message
			# is held to the extent its reader states (26.1189).
			*(["\tif situ_view.extent() != situ_at {",
			   "\t\treturn Err(Error::Constraint);", "\t}"]
			  if any(one.held for one in _every(parts)) else []),
			"\tOk(situ_at)",
			"}",
		])
		# Once per struct, from its first unit that seals: a reader opens
		# the region whatever arm wrote it (26.1194).
		if struct.name not in unsealed:
			opened = _unseal(struct, parts)
			if opened:
				unsealed.add(struct.name)
				lines.extend(opened)

	text = "\n".join(lines) + "\n"
	# `self` only where something here names `situ_rt::`: a builder of
	# nothing but a coded region calls the module's own kernel, and an
	# unused import is an error under `-D warnings` (26.998).
	if "situ_rt::" not in text.replace("use crate::situ_rt::", ""):
		text = text.replace("use crate::situ_rt::{self, Error, Result};",
		                    "use crate::situ_rt::{Error, Result};", 1)
	# Nor `Error`, where nothing built has a byte to be short of (26.2057).
	if not re.search(r"\bError\b", text.replace("{Error, Result}", "")
	                 .replace("{self, Error, Result}", "")):
		text = text.replace("Error, Result};", "Result};", 1)
	text = text.replace("use crate::situ_rt::{Result};",
	                    "use crate::situ_rt::Result;", 1)
	return {f"{basename}_build.rs": clippy_allowed(text)}

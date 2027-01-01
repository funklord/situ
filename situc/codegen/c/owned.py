"""Decode into an owned C struct, for callers that cannot hold a view.

Situ's usual output is a view: a base, a limit, and accessors that are
arithmetic against the buffer. That is the right shape for a parser that
reads a frame and answers questions about it while the bytes are still
there, and it is the wrong shape for a codebase whose callers hold decoded
values on the stack and outlive the buffer entirely:

    fzp_group_show_resp_t v;                  /* on the caller's stack */
    if (fzp_ctrl_decode_group_show_resp(payload, len, &v) != FZP_OK)
            return 1;
    /* payload is gone from here on; v is the data */

A project reporting 225 such call sites evaluated situ and said no, and was
right to: swapping a codec is one change and swapping how every caller reads
is another. What it asked for instead was this -- a fixed-size C type per
struct and a `decode(buf, len, out)` returning an error code, which is what
it already has 225 of, written by hand.

WHAT THIS EMITS, AND WHY IT IS A SEPARATE FILE. A `<name>_owned.h` and
`<name>_owned.c` beside the ordinary output rather than inside it. The two
models have different costs and a caller should have to choose: the owned
struct copies every field out of the buffer, so it cannot alias, cannot
mutate in place, and cannot be zero-copy. Emitting both into one header
would make the expensive one reachable by autocomplete.

WHAT IT REFUSES, AND WHY THAT IS MOST OF THE DESIGN. Only a struct whose
layout is a fixed size gets an owned form. A variable-length member has no
honest fixed-size C field: the choices are a pointer, which reintroduces the
lifetime the caller was trying to escape, or an array of the worst case,
which is a silent decision about memory nobody asked for. Refusing says so
rather than picking (section 17.0). The same goes for a variant, a region,
or a TLV run, each of which is a length the data decides.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from situc import ast
from situc.types import ScalarKind
from situc.codegen.c.names import (
	RUNTIME_GUARD, c_name, header_guard, ident, macro)
from situc.codegen.c.names import keyword_safe as bare_name
from situc.layout import BITS_PER_BYTE, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (RESERVED_OPEN, bit_extractor, own_entries,
                            pinned_runs, reserved_policy, stated_scalar)
from situc import __version__

WORD_WIDTHS = (8, 16, 32, 64)


def order_suffix(endian: ast.Endian | None) -> str:
	"""`emit._order_suffix`, asked rather than answered again (26.857).

	"Little or else big" read and wrote a `native` member big-endian, so on
	a little-endian host the owned form and the builder disagreed with the
	view beside them about every multi-byte native member. Imported here
	because `emit` imports this module.
	"""
	from situc.codegen.c.emit import _order_suffix

	return _order_suffix(endian)


def storage_width(bits: int) -> int:
	for width in WORD_WIDTHS:
		if bits <= width:
			return width
	return 64


def owned_structs(resolved: ResolvedSchema) -> list[ResolvedStruct]:
	"""The structs an owned form can be emitted for.

	Fixed size and nothing else, for the reason in the module docstring. A
	register file is excluded as well: its members are bus transactions
	rather than bytes in a buffer, so there is no buffer to decode from.
	"""
	return [struct for struct in resolved.structs.values()
	        if struct.layout.is_fixed_size
	        and struct.layout.size_bits % BITS_PER_BYTE == 0
	        and struct.layout.register is None
	        and struct.layout.size_bytes > 0
	        and not _takes_arguments(struct)
	        and all(_can_own(entry.placement, resolved)
	                for entry in own_entries(struct))]


def _takes_arguments(struct: ResolvedStruct) -> bool:
	"""Whether the struct reads a `parameter` (0050).

	An owned form is decoded from bytes alone, and an argument is the one
	thing the bytes do not carry: a TIFF directory entry handed its file's
	byte order (26.968) emitted a decode naming the order as a marker it
	has not got, and a `validate` call missing the argument, and did not
	compile. No struct taking one had reached this generator before.
	"""
	return any(entry.placement.parameter for entry in own_entries(struct))


def _can_own(placement: Placement, resolved: ResolvedSchema) -> bool:
	"""Whether one member has an honest fixed-size C field."""
	if placement.kind in ("variant", "region", "tlv", "opaque", "coded",
	                      "sealed", "authenticated"):
		return False
	if placement.delimiters or placement.repeat_while is not None:
		return False
	if placement.sized_by is not None or placement.size_expr is not None:
		return False
	# Nor one the message places: its bytes are not this struct's, and the
	# decode is handed no others (26.1387).
	if placement.located is not None:
		return False

	# `[padded]` reads `0000644` and a NUL and `00000644` as one value, so
	# whichever the encode writes, the other does not come back (26.948).
	# The round trip this mode promises is byte-exact; refusing says so.
	if placement.radix_padded:
		return False

	# A fixed-width hex number's owned spelling is upper case (26.86), and
	# `[minimal]`'s is lower: decode refused every message the reader took
	# with a letter in it, and encode wrote the spelling the reader refuses.
	if placement.radix_rules & 2 and (placement.radix or 10) > 10:
		return False

	# `preserve` and `unknown` say the bits are somebody else's to keep. An
	# owned struct drops them by construction -- it holds fields, not the
	# buffer -- so the round-trip this mode promises cannot be made.
	if placement.kind == "reserved" \
			and _reserved_policy(placement.attrs) in RESERVED_OPEN:
		return False

	# A nested struct is owned only if it is itself ownable, which is the
	# same question one level down and is why this is not a flat check.
	if placement.scalar is None:
		inner = resolved.structs.get(placement.type_name or "")
		return inner is not None and inner.layout.is_fixed_size and not _takes_arguments(inner) \
			and all(_can_own(entry.placement, resolved)
			        for entry in own_entries(inner))

	return True


def _holds_nothing(placement: Placement, resolved: ResolvedSchema) -> bool:
	"""A member of an empty struct, which has no owned form for it to be:
	`struct s0 { }` inside another was declared as one (26.2057)."""
	return resolved.structs[placement.type_name or ""].layout.size_bytes == 0


def refusals(resolved: ResolvedSchema) -> list[tuple[str, str]]:
	"""Every struct that gets no owned form, and the reason.

	Reported rather than silently skipped: a caller who asked for this mode
	and received a header missing the struct they wanted would conclude the
	generator was broken, which is worse than being told the layout does not
	admit one.
	"""
	found = []
	for name, struct in resolved.structs.items():
		if struct.layout.register is not None:
			continue
		if struct.layout.is_fixed_size and struct.layout.size_bytes == 0:
			found.append((name, "it occupies no bytes"))
			continue
		if struct.layout.is_fixed_size \
				and struct.layout.size_bits % BITS_PER_BYTE:
			found.append((name, f"it is {struct.layout.size_bits} bits, not a"
			                    " whole number of bytes, and no reader is"
			                    " emitted for it to decode through"))
			continue
		if _takes_arguments(struct):
			found.append((name, "it takes an argument, which the bytes an "
			                    "owned form decodes from do not carry"))
			continue
		if not struct.layout.is_fixed_size:
			found.append((name, "its size is decided by the data, so an owned "
			                    "struct would need a pointer or a worst-case "
			                    "array; neither is this generator's to choose"))
			continue

		blocked = [entry.placement for entry in own_entries(struct)
		           if not _can_own(entry.placement, resolved)]
		if blocked:
			found.append((name, f"`{blocked[0].name}` is `[padded]`, so a "
			                    "value has several spellings and decode "
			                    "then encode cannot give the bytes back"
			              if blocked[0].radix_padded else
			              f"`{blocked[0].name}` has no fixed-size C "
			              f"field ({blocked[0].kind})"))
	return found


def _ctype(placement: Placement, prefix: str, enums: Mapping[str, object]) -> str:
	"""The C type of one owned field."""
	if placement.type_name in enums:
		return f"{ident(prefix, placement.type_name or '')}_t"

	scalar = placement.scalar
	assert scalar is not None
	if scalar.kind is ScalarKind.FLOAT:
		return {16: "uint16_t", 32: "float", 64: "double"}[scalar.bits]

	width = storage_width(scalar.bits)
	return f"int{width}_t" if scalar.signed else f"uint{width}_t"


def _marker_is_little(struct: ResolvedStruct, placement: Placement,
		prefix: str) -> str | None:
	"""The runtime test for a marker-governed field's order, over `data`.

	`endian = from(marker)` is decided by bytes in the MESSAGE, so neither
	side of this file may pick an order at generation time. It did: both
	`_read` and `_write` fall back to big-endian where `placement.endian`
	is None, which is exactly the marker-governed case, so a little-endian
	TIFF decoded `magic` as 10752 and validated anyway -- `_decode`
	delegating its constraints to the view's `_validate`, which reads the
	marker properly (26.660).

	**The round trip could not see it**, the same wrong order running both
	ways and the two errors cancelling, which is why this needed a
	byte-level test of its own rather than the existing suite.

	The test is the view's, spelled over `data` instead of a view: the
	marker's own bytes are read big-endian, because which order they are
	in is the thing being asked.
	"""
	if placement.marker is None:
		return None
	governing = next((entry.placement for entry in own_entries(struct)
	                  if entry.placement.name == placement.marker), None)
	if governing is None or governing.scalar is None \
			or governing.offset_bits is None:
		return None
	at = governing.offset_bits // BITS_PER_BYTE
	return (f"situ_get_be{governing.scalar.bits}(data + {at}u) == "
	        f"{macro(prefix, struct.name, governing.name)}_LITTLE")


def _read(placement: Placement, prefix: str,
		struct: ResolvedStruct | None = None,
		index: str | None = None) -> str:
	"""The expression that lifts one scalar out of `data`.

	BCD is the one representation where the bits and the value differ by
	more than byte order, and the reason it is handled here rather than by
	the caller is that it was not handled anywhere: this emitted a raw load
	where the view accessor decodes, and its encode dropped the encode to
	match, so the pair was **self-consistent and wrong together**. A
	decode/encode round trip is byte-identical, `decode` returns SITU_OK,
	and the struct holds a different date from the one the bytes spell.
	Measured on `20 17 09 28`: the view read 2017-9-28 and the owned form
	held 8215-9-40, with the month agreeing in both -- which is the same
	coincidence that let the original defect reach a card.

	Reported by openmlx4, whose `--owned` trial found it. The generated
	file's own header states the principle it broke: "Constraints are the
	view's to state and this reuses them rather than restating them: two
	checks of one schema is how they come to disagree." The constraints
	were reused; the representation conversion was restated.
	"""
	scalar = placement.scalar
	assert scalar is not None

	width  = storage_width(scalar.bits)
	little = (_marker_is_little(struct, placement, prefix)
	          if struct is not None else None)

	if _by_bits(placement):
		# The runtime's extractor takes a bit offset and a width, and which
		# of the three reads it is `traverse.bit_extractor`'s to say -- not
		# this file's. It answered `bit_order` for both cases the view splits
		# in two, so a little-endian `u24` was read big-endian here and
		# correctly here alone: the two paths were self-consistent and
		# disagreed with each other (26.285).
		def load(order: str) -> str:
			return (f"situ_bits_get_{order}(data, {_bit_at(placement, index)},"
			        f" {scalar.bits}u)")
		raw = (f"({little} ? {load('lsb')} : {load('msb')})"
		       if little is not None and not scalar.is_bit_packed
		       else load(bit_extractor(scalar, placement)))
		if scalar.signed:
			# No machine word to carry the sign: an `i24` holding -2 was
			# 16777214 here and -2 through the view (26.1387).
			return f"(int{width}_t)situ_sign_extend({raw}, {scalar.bits}u)"
		raw = f"(uint{width}_t){raw}"
	elif scalar.bits == 8:
		raw = f"data[{_byte_at(placement, index)}]"
	else:
		# The order the MARKER says, resolved at runtime, where one
		# governs this field; otherwise the schema's own (26.660).
		at = f"data + {_byte_at(placement, index)}"
		if little is not None:
			raw = (f"({little}"
			       f" ? situ_get_le{scalar.bits}({at})"
			       f" : situ_get_be{scalar.bits}({at}))")
		else:
			end = order_suffix(placement.endian)
			raw = f"situ_get_{end}{scalar.bits}({at})"

	if scalar.is_bcd:
		return f"situ_bcd_decode((uint64_t){raw}, {scalar.digits}u)"
	if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
		# The bits are the value: a cast converted the integer they spell,
		# so 1.5 came back as 1069547520, and `_write` sent it home the same
		# way (26.1387). The view learned this in 26.1349.
		return f"situ_f{scalar.bits}_from_bits({raw})"
	return raw


def _by_bits(placement: Placement) -> bool:
	"""Whether the value is read by the bit extractor: off a byte, or of a
	width no word has."""
	scalar = placement.scalar
	assert scalar is not None and placement.offset_bits is not None
	return bool(placement.offset_bits % BITS_PER_BYTE) \
		or scalar.bits not in WORD_WIDTHS


def _bit_at(placement: Placement, index: str | None) -> str:
	"""Where the value starts, in bits: the member's, or its element's."""
	assert placement.scalar is not None
	at = f"{placement.offset_bits}u"
	return at if index is None else f"{at} + {index} * {placement.scalar.bits}u"


def _byte_at(placement: Placement, index: str | None) -> str:
	"""The same in bytes, for a word."""
	assert placement.scalar is not None and placement.offset_bits is not None
	stride = placement.scalar.bits // BITS_PER_BYTE
	at     = f"{placement.offset_bits // BITS_PER_BYTE}u"
	if index is None:
		return at
	return f"{at} + {index} * {stride}u" if stride > 1 else f"{at} + {index}"


def _write(placement: Placement, prefix: str, value: str,
		struct: ResolvedStruct | None = None,
		index: str | None = None) -> list[str]:
	"""The statements that put one scalar, or one element, into `data`."""
	scalar = placement.scalar
	assert scalar is not None
	offset = _byte_at(placement, index)

	# The other half of `_read`'s conversion, and it has to move with it:
	# dropping only one would turn a pair that is self-consistent and wrong
	# into a round trip that corrupts, which is worse in a different way.
	if scalar.is_bcd:
		value = f"situ_bcd_encode((uint64_t){value}, {scalar.digits}u)"
	if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64) \
			and not value.startswith("(uint64_t)"):
		value = f"situ_f{scalar.bits}_to_bits({value})"

	little = (_marker_is_little(struct, placement, prefix)
	          if struct is not None else None)

	if _by_bits(placement):
		# The other half of the same conversion, and it has to move with it:
		# an encode that packs in the order the decode does not unpack turns
		# a self-consistent misreading into a round trip that corrupts.
		def store(order: str) -> str:
			return (f"situ_bits_set_{order}(data, {_bit_at(placement, index)},"
			        f" {scalar.bits}u, (uint64_t){value});")
		if little is not None and not scalar.is_bit_packed:
			return [f"\tif ({little}) {{", f"\t\t{store('lsb')}",
			        "\t} else {", f"\t\t{store('msb')}", "\t}"]
		return [f"\t{store(bit_extractor(scalar, placement))}"]

	if scalar.bits == 8:
		return [f"\tdata[{offset}] = (uint8_t){value};"]

	# Cast to the writer's own unsigned parameter. A signed field is
	# two's complement on the wire and the runtime takes the unsigned
	# width, so the conversion is exact -- but it is a conversion, and
	# `-Wsign-conversion` is right to want it written down. Four of the
	# twenty-seven examples have a signed field, and all four failed to
	# compile until this cast existed.
	width = storage_width(scalar.bits)
	# The same question on the way out, and it has to answer the same way:
	# an encode that picks an order the decode did not would turn a
	# self-consistent misreading into a round trip that corrupts, which is
	# the hazard the two comments above already name for bit order.
	if little is not None:
		return [f"\tif ({little}) {{",
		        f"\t\tsitu_put_le{scalar.bits}(data + {offset}, "
		        f"(uint{width}_t){value});",
		        "\t} else {",
		        f"\t\tsitu_put_be{scalar.bits}(data + {offset}, "
		        f"(uint{width}_t){value});",
		        "\t}"]

	end = order_suffix(placement.endian)
	return [f"\tsitu_put_{end}{scalar.bits}(data + {offset}, "
	        f"(uint{width}_t){value});"]


def _fields(struct: ResolvedStruct, prefix: str,
		enums: Mapping[str, object], resolved: ResolvedSchema) -> list[str]:
	"""The members of the owned struct, in declaration order.

	`reserved` is not among them, deliberately. Reserved bytes are a
	constraint rather than a value (section 8.8): the decoder checks them and
	the encoder writes them, and a field the caller can set would invite
	setting them to something else.
	"""
	lines = []
	for entry in own_entries(struct):
		placement = entry.placement
		if placement.kind == "reserved":
			continue

		name = bare_name(placement.name)
		if placement.scalar is None:
			if _holds_nothing(placement, resolved):
				continue
			inner = resolved.structs.get(placement.type_name or "")
			assert inner is not None
			many = ("" if placement.array_count is None
			        else f"[{placement.array_count}u]")
			lines.append(f"\t{ident(prefix, inner.name)}_t {name}{many};")
		elif placement.radix is not None:
			# A text number is `array_count` *digits* holding one value, not
			# an array of values. Declaring it an array made the decoder read
			# four bytes per digit and run off the end of the struct -- 24
			# bytes past a cpio header, and the same misreading the walk had
			# (26.84, 26.85).
			lines.append(f"\t{_ctype(placement, prefix, enums)} {name};")
		elif placement.array_count is not None:
			held = _ctype(placement, prefix, enums)
			lines.append(f"\t{held} {name}[{placement.array_count}u];")
		else:
			lines.append(f"\t{_ctype(placement, prefix, enums)} {name};")
	return lines


def _decode_digits(placement: Placement, name: str, prefix: str,
		enums: Mapping[str, object]) -> list[str]:
	"""Parse a text number into the one value it holds (section 8.6.2).

	The same call the view accessor makes, and for the same reason: the
	scalar type gives the value's *domain* rather than its width in the
	buffer, which for a text number depends on the number.

	A spelling this cannot give back is refused rather than accepted. The
	owned form stores a value, fixed width makes the leading zeros
	mandatory, and the only freedom left is case -- so a lower-case hex
	digit is a second encoding of one number, and `encode` would hand back
	the other one. Refusing keeps `decode` then `encode` byte-exact, which
	is what the round-trip test asserts and what `canonical` already claims
	of these fields.
	"""
	assert placement.offset_bits is not None and placement.array_count
	assert placement.radix is not None
	radix  = placement.radix
	offset = placement.offset_bits // BITS_PER_BYTE
	digits = placement.array_count
	held   = _ctype(placement, prefix, enums)
	most   = placement.radix_max

	lines = ["\t{", "\t\tuint64_t held;", ""]
	if radix > 10:
		lines.extend([
			f"\t\tif (situ_digits_canonical(data + {offset}u, {digits}u) == 0) {{",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
		])
	lines.extend([
		f"\t\tif (situ_parse_uint(data + {offset}u, {digits}u, "
		f"{radix}u, {most}u, &held) != 0) {{",
		"\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t}",
		f"\t\tout->{name} = ({held})held;",
		"\t}",
	])
	return lines


def _each_struct(placement: Placement, inner: ResolvedStruct, prefix: str,
		call: Callable[[str, str], str], offset: int) -> list[str]:
	"""A nested struct through its own decode or encode, and every one of a
	fixed run: the first of three was decoded, the other two were nowhere in
	the owned struct, and the encode left their bytes as it found them
	(26.1387). `call` takes where the bytes are and which element."""
	one = [
		"const situ_err_t err = " + call(
			f"{offset}u" if placement.array_count is None
			else f"{offset}u + i * {macro(prefix, inner.name, 'SIZE_FIXED')}",
			"" if placement.array_count is None else "[i]") + ";",
		"",
		"if (err != SITU_OK) {",
		"\treturn err;",
		"}",
	]
	head = ("\t{" if placement.array_count is None else
	        f"\tfor (uint32_t i = 0; i < {placement.array_count}u; ++i) {{")
	return [head, *(f"\t\t{line}" if line else "" for line in one), "\t}"]


def _decode_body(struct: ResolvedStruct, prefix: str,
		enums: Mapping[str, object], resolved: ResolvedSchema) -> list[str]:
	lines = []
	for entry in own_entries(struct):
		placement = entry.placement
		name      = bare_name(placement.name)

		if placement.kind == "reserved":
			continue

		if placement.scalar is None:
			if _holds_nothing(placement, resolved):
				continue
			inner  = resolved.structs.get(placement.type_name or "")
			assert inner is not None and placement.offset_bits is not None
			offset = placement.offset_bits // BITS_PER_BYTE
			lines.extend(_each_struct(
				placement, inner, prefix,
				lambda at, one: f"{ident(prefix, inner.name, 'decode')}("
				f"data + {at}, {macro(prefix, inner.name, 'SIZE_FIXED')}, "
				f"&out->{name}{one})", offset))
			continue

		if placement.radix is not None:
			lines.extend(_decode_digits(placement, name, prefix, enums))
			continue

		if placement.array_count is not None:
			held = _ctype(placement, prefix, enums)
			lines.append(f"\tfor (uint32_t i = 0; i < {placement.array_count}u;"
			             f" ++i) {{")
			lines.append(f"\t\tout->{name}[i] = ({held})"
			             f"({_read(placement, prefix, struct, 'i')});")
			lines.append("\t}")
			continue

		held = _ctype(placement, prefix, enums)
		lines.append(f"\tout->{name} = ({held})"
		             f"({_read(placement, prefix, struct)});")

	return lines


#: One definition, in `traverse`, rather than the third C copy of it.
_reserved_policy = reserved_policy


def _reserved_write(placement: Placement) -> list[str]:
	"""Put a reserved field back, whatever width it is.

	`preserve` and `unknown` are not written: both say the bits belong to
	somebody else, so an owned struct has nothing to put there and the
	round-trip cannot be claimed for them. They are refused at the top of
	this module rather than silently mangled here.
	"""
	assert placement.offset_bits is not None and placement.size_bits

	policy = _reserved_policy(placement.attrs)
	value  = "0u" if policy == "must_be_zero" else \
	         f"{(1 << placement.size_bits) - 1}u"

	if placement.offset_bits % BITS_PER_BYTE \
			or placement.size_bits % BITS_PER_BYTE:
		order = "msb" if placement.bit_order is ast.BitOrder.MSB_FIRST else "lsb"
		return [f"\tsitu_bits_set_{order}(data, {placement.offset_bits}u, "
		        f"{placement.size_bits}u, (uint64_t){value});"]

	offset = placement.offset_bits // BITS_PER_BYTE
	width  = placement.size_bits // BITS_PER_BYTE
	fill   = "0" if policy == "must_be_zero" else "0xFF"
	return [f"\tmemset(data + {offset}u, {fill}, {width}u);"]


def _encode_body(struct: ResolvedStruct, prefix: str,
		enums: Mapping[str, object], resolved: ResolvedSchema) -> list[str]:
	lines = []
	for entry in own_entries(struct):
		placement = entry.placement
		name      = bare_name(placement.name)
		assert placement.offset_bits is not None
		offset = placement.offset_bits // BITS_PER_BYTE

		if placement.kind == "reserved":
			# Written rather than left alone: the caller's buffer is not
			# known to be zeroed, and a reserved field is a value the format
			# fixes rather than one nobody looks at.
			#
			# Including the sub-byte ones, which is where this first went
			# wrong. `reserved u3 [must_be_zero]` is three bits with no whole
			# byte to memset, so an earlier version skipped it, left the
			# caller's buffer showing through, and broke the round-trip on
			# every schema with a bit-packed reserved field. The round-trip
			# test found it on the eighth random draw.
			# A `preamble` is reserved whose content is stated rather than
			# governed by a policy (0052), so writing zeros here put eight
			# of them where PNG's signature belongs -- 26.241's defect one
			# layer out, in the emitter that was never taught the
			# construct. The round-trip test found it the day the example
			# was written.
			pinned = pinned_runs(placement)
			if pinned is not None and len(pinned) == 1:
				body = ", ".join(f"0x{byte:02X}u" for byte in pinned[0])
				lines.extend([
					"\t{",
					f"\t\tstatic const uint8_t want[] = {{ {body} }};",
					"",
					f"\t\tmemcpy(data + {offset}u, want, sizeof want);",
					"\t}",
				])
				continue

			lines.extend(_reserved_write(placement))
			continue

		# A FIELD whose bytes the schema states is written FROM the schema,
		# like the preamble above and like the builder's `LITERAL` role.
		# `pinned_runs` answers for both spellings -- `preamble u8[8] =
		# "..."` and `u8 word[4] [must_eq = "..."]` -- and this asked it
		# only of the reserved one, the question sitting inside the
		# `kind == "reserved"` branch above. So a `must_eq` field copied
		# whatever the caller had put there and checked nothing, and
		# `_encode` could ship a message its own `_decode` refuses:
		# measured, "flse" into a run the schema says is "true", with
		# `SITU_OK` out and `SITU_ERR_CONSTRAINT` back (26.660).
		#
		# One `in->` fewer, so the `(void)in` cast arrives on its own for a
		# struct of nothing but stated bytes: that test reads the emitted
		# text rather than the member kinds, which is why it needs no
		# widening here.
		stated = pinned_runs(placement)
		if placement.kind == "field" and stated is not None \
				and len(stated) == 1:
			body = ", ".join(f"0x{byte:02X}u" for byte in stated[0])
			lines.extend([
				"\t{",
				f"\t\tstatic const uint8_t want[] = {{ {body} }};",
				"",
				f"\t\tmemcpy(data + {offset}u, want, sizeof want);",
				"\t}",
			])
			continue

		# The scalar spelling of the same fact, which had the same defect:
		# `u16 magic [must_eq = 4660]` copied `in->magic`.
		#
		# A marker-governed field was excluded here for one commit, because
		# writing the correct value exposed that this emitter baked ONE
		# byte order -- and `_write` asks the marker now, so the exclusion
		# is gone with its reason. tiff's `magic` is the case: stated, and
		# governed by `byte_order` (26.661).
		if placement.scalar is not None and placement.array_count is None:
			stated_number = stated_scalar(placement, resolved.layout.env)
			if stated_number is not None:
				lines.extend(_write(placement, prefix,
				                    f"(uint64_t){stated_number}u", struct))
				continue

		if placement.scalar is None:
			if _holds_nothing(placement, resolved):
				continue
			inner = resolved.structs.get(placement.type_name or "")
			assert inner is not None
			lines.extend(_each_struct(
				placement, inner, prefix,
				lambda at, one: f"{ident(prefix, inner.name, 'encode')}("
				f"&in->{name}{one}, data + {at}, "
				f"{macro(prefix, inner.name, 'SIZE_FIXED')})", offset))
			continue

		if placement.radix is not None:
			offset = placement.offset_bits // BITS_PER_BYTE
			lines.extend([
				f"\tif (situ_format_uint(data + {offset}u, "
				f"{placement.array_count}u, {placement.radix}u, "
				f"(uint64_t)in->{name}) != 0) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			])
			continue

		if placement.array_count is not None:
			lines.append(f"\tfor (uint32_t i = 0; i < {placement.array_count}u;"
			             f" ++i) {{")
			lines.extend("\t" + one for one in _write(
				placement, prefix, f"in->{name}[i]", struct, "i"))
			lines.append("\t}")
			continue

		lines.extend(_write(placement, prefix, f"in->{name}", struct))

	return lines


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> dict[str, str]:
	"""The owned header and source, or an empty mapping if nothing qualifies."""
	enums   = dict(resolved.layout.env.enums)
	structs = owned_structs(resolved)
	if not structs:
		return {}

	guard = header_guard(prefix, basename, "OWNED_H")
	head  = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * Owned decode: a fixed-size C struct per layout, and a decode that",
		" * copies every field out of the buffer into it. For callers that hold",
		" * the decoded value after the bytes are gone.",
		" *",
		" * This is the expensive model and it is here because it was asked for.",
		" * Every field is copied and byte-swapped on decode, so nothing is",
		" * zero-copy, nothing aliases the buffer, and mutating the struct",
		" * changes no bytes until it is encoded again. Where a caller can hold a",
		" * view instead, the ordinary header costs less.",
		" */",
		"",
		f"#ifndef {guard}",
		f"#define {guard}",
		"",
		"#include <stdint.h>",
		"#include <string.h>",
		"",
		'#include "situ.h"',
		*RUNTIME_GUARD,
		f'#include "{basename}.h"',
		"",
	]

	for struct in structs:
		name  = ident(prefix, struct.name)
		lines = _fields(struct, prefix, enums, resolved)
		head.extend([
			f"/* {struct.name}: {struct.layout.size_bytes} bytes on the wire. */",
			"typedef struct {",
			*(lines or ["\tchar situ_empty;"]),
			f"}} {name}_t;",
			"",
			f"/** Copy every field of a {struct.name} out of `data`.",
			" *",
			" * SITU_OK             decoded; `out` is complete and independent",
			" * SITU_ERR_BOUNDS     `len` is short of the fixed size",
			" * SITU_ERR_CONSTRAINT the bytes are the right length and say",
			" *                     something the schema forbids",
			" */",
			f"situ_err_t {name}_decode(const uint8_t *data, uint32_t len,",
			f"                         {name}_t *out);",
			"",
			f"/** Lay a {struct.name} back out into `data`. */",
			f"situ_err_t {name}_encode(const {name}_t *in, uint8_t *data,",
			f"                         uint32_t len);",
			"",
		])

	head.extend([f"#endif /* {guard} */", ""])

	body = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit. */",
		"",
		f'#include "{basename}_owned.h"',
		"",
	]

	for struct in structs:
		name = ident(prefix, struct.name)
		size = macro(prefix, struct.name, "SIZE_FIXED")
		# A struct whose every member is a `preamble` has no owned fields, so
		# neither `out` nor `in` is touched and `-Werror=unused-parameter`
		# refuses the file. PNG's signature block is the first such struct
		# in the tree; the parameters stay in the signature because the two
		# functions are an interface, and a cast is what says "deliberately
		# nothing to carry".
		decoded = _decode_body(struct, prefix, enums, resolved)
		encoded = _encode_body(struct, prefix, enums, resolved)
		if not any("out->" in line for line in decoded):
			decoded = ["\t(void)out;\t\t/* every member is a preamble */", *decoded]
		if not any("in->" in line for line in encoded):
			encoded = ["\t(void)in;\t\t/* every member is a preamble */", *encoded]

		body.extend([
			f"situ_err_t {name}_decode(const uint8_t *data, uint32_t len,",
			f"                         {name}_t *out)",
			"{",
			f"\tif (len < {size}) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"",
			*decoded,
			"",
			"\t/* Constraints are the view's to state and this reuses them",
			"\t * rather than restating them: two checks of one schema is how",
			"\t * they come to disagree. */",
			"\t{",
			"\t\tsitu_msg_t  msg;",
			"\t\tsitu_view_t view;",
			"",
			"\t\tsitu_msg_init(&msg, (uint8_t *)(uintptr_t)data, len);",
			f"\t\tif ({ident(prefix, struct.name, 'view')}(&msg, 0, &view)"
			" != SITU_OK) {",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			f"\t\treturn {ident(prefix, struct.name, 'validate')}(view);",
			"\t}",
			"}",
			"",
			f"situ_err_t {name}_encode(const {name}_t *in, uint8_t *data,",
			f"                         uint32_t len)",
			"{",
			f"\tif (len < {size}) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"",
			*encoded,
			"",
			"\treturn SITU_OK;",
			"}",
			"",
		])

	return {f"{basename}_owned.h": "\n".join(head),
	        f"{basename}_owned.c": "\n".join(body)}

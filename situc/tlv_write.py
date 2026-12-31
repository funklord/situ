"""Writing one TLV item: the tag's encoder, derived from `tag_decode`.

A schema states how a tag is READ -- `field = tag >> 3, wire = tag & 0x7`
-- and never how one is written. Writing an item from its parts needs the
inverse, and the holder settled on 2026-12-05 that it is derived rather
than stated: a second statement of the same bits is a second thing that
can disagree with the first, and every `tag_decode` in the corpus inverts.

A part is a COMPONENT when its expression takes a contiguous run of the
tag's bits: the tag whole, `tag >> k`, `tag & m`, or `(tag >> k) & m`,
with `m` one less than a power of two. The writer is handed each
component and places it back; a part that is not a component -- CoAP's
`escape`, a sum over both nibbles -- is DERIVED, never handed over, and
recomputed from the written tag as the reader computes it. Every bit of
the tag must be read by exactly one component: a bit no part reads is one
a reader ignores and a writer would have to choose, which the schema does
not state, so it refuses the writer too.

Two components claiming one bit cannot both be honoured, and a region with
no component has nothing to write a tag from, so both refuse the writer
with a reason rather than guessing. A component handed a value wider than
its bits is refused when the item is written: each backend decodes the tag
it composed with the reader's own expressions and compares, so the reader
stays the one authority on what a tag means.

The parts are written, not the identity a region may carry from item to
item: CoAP's option NUMBER is the running sum of the deltas, and an item's
delta is the caller's -- it knows which item went before.
"""

from __future__ import annotations

from dataclasses import dataclass

from situc import ast, tlv_read
from situc.layout import Placement, TlvGrammar, ValueRule
from situc.resolve import ResolvedStruct


@dataclass(frozen=True)
class Component:
	"""One decoded part the writer places back: `bits` wide at `shift`.

	`bits` is None for a part that takes everything above `shift`, whose
	width is the tag's own."""

	name: str
	shift: int
	bits: int | None


def _literal(expr: ast.Expr) -> int | None:
	return expr.value if isinstance(expr, ast.IntLiteral) else None


def _is_tag(expr: ast.Expr) -> bool:
	return isinstance(expr, ast.NameRef) and expr.name == "tag"


def _mask_bits(mask: int | None) -> int | None:
	"""The width of a low mask, or None where `mask` is not one."""
	if mask is None or mask <= 0 or mask & (mask + 1):
		return None
	return mask.bit_length()


def _component(name: str, expr: ast.Expr | None) -> Component | None:
	"""The run of bits a part takes, or None where it is derived."""
	if expr is None:
		return None
	if _is_tag(expr):
		return Component(name, 0, None)
	if not isinstance(expr, ast.Binary):
		return None
	if expr.op == ">>" and _is_tag(expr.left):
		shift = _literal(expr.right)
		return Component(name, shift, None) if shift is not None else None
	if expr.op != "&":
		return None
	bits = _mask_bits(_literal(expr.right))
	if bits is None:
		return None
	if _is_tag(expr.left):
		return Component(name, 0, bits)
	inner = expr.left
	if isinstance(inner, ast.Binary) and inner.op == ">>" \
			and _is_tag(inner.left):
		shift = _literal(inner.right)
		return Component(name, shift, bits) if shift is not None else None
	return None


def tag_bits(placement: Placement, declared: ast.VarintDecl | None) -> int:
	"""How wide the tag is: its scalar's width, or the varint's bound."""
	if placement.tlv_tag_bits is not None:
		return placement.tlv_tag_bits
	if declared is not None and declared.max_bits is not None:
		return declared.max_bits
	return 64


def components(grammar: TlvGrammar,
		width: int) -> tuple[tuple[Component, ...], str | None]:
	"""The parts a writer is handed, or a reason none can be written.

	The simple form (`length_type`, no `tag_decode`) writes the tag whole,
	which is the one component it has."""
	if not grammar.tag_decode:
		return (Component("tag", 0, None),), None
	found = [one for one in (_component(part.name, part.value)
	                         for part in grammar.tag_decode)
	         if one is not None]
	if not found:
		return (), ("no part of `tag_decode` takes a run of the tag's bits, "
		            "so there is nothing to write a tag from")
	taken = 0
	for one in found:
		if one.shift >= width:
			return (), (f"`{one.name}` starts at bit {one.shift}, past the "
			            f"tag's {width}")
		reach = width - one.shift if one.bits is None \
			else min(one.bits, width - one.shift)
		run = ((1 << reach) - 1) << one.shift
		if taken & run:
			return (), (f"`{one.name}` reads bits another part reads, so "
			            "no single tag gives both their values")
		taken |= run
	# Writing needs more than reading here, and the schema does not say it:
	# a reader ignores bits no part takes, so every value there reads back
	# the same, and a writer would have to choose one. Zero was chosen
	# until the holder asked whether reading is not a subset of writing
	# (2026-12-05) -- it is, by exactly this choice, so it is refused
	# rather than made by the compiler.
	free = ((1 << width) - 1) & ~taken
	if free:
		low = (free & -free).bit_length() - 1
		return (), (f"bit {low} of the tag is read by no part, so which "
		            "value a writer puts there is not stated")
	return tuple(found), None


def writer_refusal(placement: Placement, grammar: TlvGrammar | None,
		declared: ast.VarintDecl | None) -> str | None:
	"""Why this region gets no item writer, or None where it gets one."""
	if grammar is None or not grammar.walkable:
		return "the region does not say how long its values are"
	if placement.marker is not None:
		return ("the tag's byte order is read from the message, and a "
		        "writer handed no message cannot know it")
	found, why = components(grammar, tag_bits(placement, declared))
	if why is not None:
		return why
	handed = {one.name for one in found}
	for part, _ in grammar.extend:
		if part not in handed:
			return (f"`{part}` is extended from bytes after the tag but is "
			        "no run of the tag's bits, so no value of it is written")
	return None


@dataclass(frozen=True)
class Extension:
	"""How a writer puts one extended part (26.1262): a value `direct`
	may hold that is no extension's label goes in the tag; any other goes
	as the first case whose range holds it -- the case's label in the
	tag, the value less the bias in `wide` bytes after it, which is what
	the reader adds the bias back to."""

	part: str
	direct: int					# values below this fit the tag's bits
	labels: tuple[int, ...]				# the values the tag reserves
	cases: tuple[tuple[int, int, int], ...]	# (label, bytes, bias), in order


def extensions(grammar: TlvGrammar, found: tuple[Component, ...],
		width: int) -> list[Extension]:
	"""The extended parts a writer handles, in declaration order -- the
	order their bytes follow the tag in."""
	bits = {one.name: (one.bits if one.bits is not None
	                   else width - one.shift) for one in found}
	return [Extension(part, 1 << bits[part],
	                  tuple(label for label, _, _ in cases), cases)
	        for part, cases in grammar.extend]


def named(grammar: TlvGrammar,
		found: tuple[Component, ...]) -> list[tuple[str, tuple[int, ...]]]:
	"""The `known` items a writer can be named for, each with its parts.

	`known` keys an item by its identity, and where it also states the
	`wire` its value takes, that is the selector's value: protobuf's
	`username` is field 2, wire type 2. So an item gets a writer by name
	where every part the general writer is handed is one of those two --
	the identity, or a selector the entry states. CoAP's identity is a
	running sum, which only the caller can turn into a delta, and its
	`length` is neither: no name there. Returned in the order of `found`,
	the general writer's arguments."""
	if grammar.tag_running:
		return []
	identity = grammar.identity
	if grammar.tag_decode and identity is None:
		return []
	result = []
	for tag in grammar.known:
		values: list[int] = []
		for one in found:
			if one.name == "tag" and not grammar.tag_decode \
					or one.name == identity:
				values.append(tag.tag)
			elif one.name == grammar.selector and tag.wire is not None:
				values.append(tag.wire)
			else:
				break
		else:
			result.append((tag.name, tuple(values)))
	return result


@dataclass(frozen=True)
class TypedWrite:
	"""One `known` item written from its value rather than its bytes."""

	#: The value on the item's own wire: one, or a run of them.
	held: tlv_read.TypedRead
	#: The tag, whole.
	tag: int
	#: What a run's length is written in.
	length_type: str


def typed(placement: Placement, schema: ast.Schema,
		structs: dict[str, ResolvedStruct],
		tag_varint: ast.VarintDecl | None) -> list[TypedWrite]:
	"""The items `named` gives a writer whose value has one spelling: the
	other way round of `tlv_read.typed_reads`, on the wire the entry states
	(26.1959).

	A struct is bytes already, whoever built it, and goes through the
	writer that takes bytes. A type of no whole word is left to that one
	too, since a caller's argument would hold more than it does."""
	grammar = placement.tlv_grammar
	if grammar is None or not grammar.walkable \
			or writer_refusal(placement, grammar, tag_varint) is not None:
		return []
	width    = tag_bits(placement, tag_varint)
	found, _ = components(grammar, width)
	parts    = dict(named(grammar, found))
	rules    = {rule.label: rule for rule in grammar.rules}
	result: list[TypedWrite] = []
	for known in grammar.known:
		if known.name not in parts or known.type_name is None:
			continue
		rule: ValueRule | None
		if grammar.selector is None:
			rule = ValueRule(None, "prefixed",
			                 length_type=grammar.length_type)
		elif known.wire is None:
			continue
		else:
			rule = rules.get(known.wire, rules.get(None))
		held = None if rule is None else tlv_read.of_type(
			placement, known, rule, schema, structs, tag_varint)
		if rule is None or held is None or held.element == "struct":
			continue
		scalar = held.scalar
		if scalar is not None and (
				scalar.bits not in (8, 16, 32, 64) or scalar.is_bcd
				or held.element == "number" and scalar.signed):
			continue
		if held.run and (rule.kind != "prefixed"
		                 or extensions(grammar, found, width)):
			continue
		tag = 0
		fits = True
		for one, value in zip(found, parts[known.name]):
			tag |= value << one.shift
			fits = fits and value >> (one.bits or width - one.shift) == 0
		if fits:
			result.append(TypedWrite(held, tag, rule.length_type or "u8"))
	return result

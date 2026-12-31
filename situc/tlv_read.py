"""Reading a `known` item's value as the type the schema gives it.

`find` and the by-name accessors hand back an item: where its value begins
and how long it is. What those bytes are is stated beside the tag -- `type =
f32` on a wire of four bytes, a varint on one that measures itself, a struct
filling a length-prefixed value -- and until 26.1954 a caller read them by
hand, in each language, with the byte order and the encoding the schema
already says.

The plan is made here, once, and the four backends spell it. Two reads:

  * `value`: the item is ONE of its type, and all of it;
  * `next`: the value is a run of them, handed out one at a time. A
    repeated number whose dispatch sizes a value both ways gets this one
    for both, since a reader of protobuf has to take a packed field where
    the schema says an unpacked one, and the other way round.

Where the schema leaves the reading open there is no read: a scalar in a
value of any length is a run of it in one format and one shortened integer
in another (26.1167), and `form` is how a schema says which.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass

from situc import ast
from situc.layout import KnownTag, Placement, ValueRule
from situc.resolve import ResolvedStruct
from situc.types import BITS_PER_BYTE, ScalarKind, ScalarType, lookup


@dataclass(frozen=True)
class TypedRead:
	"""How one `known` tag's value is read."""

	known: KnownTag
	#: "scalar": `width` bytes of it. "varint": as `varint` spells one, and
	#: then narrowed to `scalar` where the type is one. "number": the whole
	#: value as one integer of at most `width` bytes. "struct": a view.
	element: str
	#: Whether the value is a run of them, or exactly one.
	run: bool
	#: The labels of the dispatch whose value this read takes, None where
	#: the region has one way to size a value or the tag names no wire.
	wires: tuple[int, ...] | None	= None
	width: int			= 0
	scalar: ScalarType | None	= None
	enum: str | None		= None
	varint: ast.VarintDecl | None	= None
	#: A struct of varying extent fills its value, `width` its least.
	fills: bool			= False


def _of_type(placement: Placement, known: KnownTag, rule: ValueRule,
		schema: ast.Schema, structs: dict[str, ResolvedStruct],
		tag_varint: ast.VarintDecl | None) -> TypedRead | None:
	"""What a value sized by `rule` is, or None where the schema leaves it
	open or the type does not fit."""
	name     = known.type_name or ""
	declared = next((one for one in schema.varints() if one.name == name),
	                None)
	enum     = next((one for one in schema.enums() if one.name == name), None)
	scalar   = lookup(known.backing or name)
	any_long = rule.kind in ("prefixed", "computed")

	if declared is not None:
		if rule.kind == "self_delimiting" or any_long:
			return TypedRead(known, "varint", run=any_long, varint=declared)
		return None

	if scalar is not None:
		if scalar.bits % BITS_PER_BYTE or scalar.is_fixed_point:
			return None
		width = scalar.bits // BITS_PER_BYTE
		held  = enum.name if enum is not None else None
		whole = scalar.kind in (ScalarKind.UINT, ScalarKind.SINT)
		if rule.kind == "self_delimiting":
			if not whole or tag_varint is None:
				return None
			return TypedRead(known, "varint", run=False, width=width,
			                 scalar=scalar, enum=held, varint=tag_varint)
		if any_long and known.form == "number":
			return TypedRead(known, "number", run=False, width=width,
			                 scalar=scalar, enum=held) \
				if whole and placement.marker is None else None
		if rule.kind == "fixed" and rule.size == width:
			return TypedRead(known, "scalar", run=False, width=width,
			                 scalar=scalar, enum=held)
		# A run of bytes is the value as it stands.
		if width == 1 and enum is None or not (known.form == "run" if any_long
		                      else rule.kind == "fixed" and rule.size
		                      and rule.size % width == 0):
			return None
		return TypedRead(known, "scalar", run=True, width=width,
		                 scalar=scalar, enum=held)

	inner = structs.get(name)
	if inner is None or not (any_long or rule.kind == "fixed") \
			or any(entry.placement.parameter for entry in inner.entries):
		return None
	least = inner.layout.size_bytes
	if not inner.layout.is_fixed_size:
		return TypedRead(known, "struct", run=False, width=least, fills=True)
	if least == 0:
		return None
	if rule.kind == "fixed" and (rule.size or 0) % least:
		return None
	return TypedRead(known, "struct", width=least,
	                 run=any_long or rule.size != least)


def typed_reads(placement: Placement, schema: ast.Schema,
		structs: dict[str, ResolvedStruct],
		tag_varint: ast.VarintDecl | None) -> tuple[TypedRead, ...]:
	"""One read per `known` tag whose type says how its value is read."""
	grammar = placement.tlv_grammar
	if grammar is None or not grammar.walkable:
		return ()
	rules = {rule.label: rule for rule in grammar.rules}
	found: list[TypedRead] = []
	for known in grammar.known:
		if known.type_name is None:
			continue
		def read(rule: ValueRule) -> TypedRead | None:
			return _of_type(placement, known, rule, schema, structs,
			                tag_varint)

		if grammar.selector is None:
			held = read(ValueRule(None, "prefixed"))
		elif known.wire is None:
			# No wire named: read where every rule that sizes a value reads
			# it alike.
			each = {read(rule) for rule in grammar.rules
			        if rule.kind != "error"}
			held = each.pop() if len(each) == 1 else None
		else:
			rule = rules.get(known.wire, rules.get(None))
			held = read(rule) if rule is not None else None
			if held is not None:
				held = _with_the_other_forms(held, grammar.rules, read)
		if held is not None:
			found.append(held)
	return tuple(found)


def _with_the_other_forms(held: TypedRead, rules: tuple[ValueRule, ...],
		read: Callable[[ValueRule], TypedRead | None]) -> TypedRead:
	"""The wires `held` takes: the tag's own, and for a repeated number any
	whose value is of the same elements."""
	assert held.known.wire is not None
	wires = {held.known.wire}
	run   = held.run
	if held.known.repeated and held.element in ("varint", "scalar"):
		for rule in rules:
			# Eight fixed bytes are no run of a repeated `f32`: only a value
			# of any length is, or one that is exactly one.
			if rule.label is None:
				continue
			other = read(rule)
			if other is not None and other.element == held.element \
					and other.varint == held.varint \
					and (rule.kind != "fixed" or not other.run):
				wires.add(rule.label)
				run = run or other.run
	return dataclasses.replace(held, run=run, wires=tuple(sorted(wires)))


def element_placement(placement: Placement, held: TypedRead) -> Placement:
	"""The region's placement as one element's, in its byte order: what each
	backend's own load is asked with."""
	return dataclasses.replace(
		placement, type_name=held.enum or (held.scalar.name if held.scalar
		                                   else ""),
		offset_bits=0)

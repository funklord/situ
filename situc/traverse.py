"""Walking a resolved struct, once, for every backend and artifact.

Five places had grown their own copy of the same two rules -- which entries are
a struct's own members, and which bytes a placement occupies -- and the copies
were starting to matter. The `authenticated` exclusion below is a bug fix: a
region names bytes its members already account for, so counting both doubled
every offset after it. That fix had to be made in each copy, and the next such
fix would have to be found in all of them.

With backends planned for C++, Rust and Python (section 20.1), this is the
moment to have one copy rather than the moment to make four more. Nothing here
knows about any target language: it is the shape of the data, which every
backend reads the same way.
"""

from __future__ import annotations

import re

from collections.abc import Callable, Container, Iterable, Iterator, Mapping, Sequence
import dataclasses
import functools
from dataclasses import dataclass
from enum import Enum
from typing import TypeVar, cast

from situc import ast
from situc import kernels
from situc.ast import Schema
from situc.diagnostics import error
from situc.types import (ScalarKind, ScalarType, literal_bytes, lookup,
                         pinned_shown)
from math import lcm

from situc.expr import (Env, Interval, comparison_order, let_field_intervals,
                        looked_up,
                        path_text, signed_formula, signed_operation)
from situc.names import EACH_TOKEN, elements_named, parsed, with_elements
from situc.layout import (BITS_PER_BYTE, Arm, KnownTag, Placement, TlvGrammar,
                          expansion_is_closed_form, regions_covered_by,
                          transform_covers)
from situc.propagate import Resolved
from situc.versions import HELD
from situc.resolve import ResolvedSchema, ResolvedStruct

#: Entry kinds that are not a member in their own right.
#:
#: `element` describes every element of an array at once, so it has no bytes of
#: its own to place. `authenticated` names bytes its members already own -- it
#: consumes none itself -- and a walk that counts it as well places everything
#: after it one region too far along.
NOT_A_MEMBER = frozenset({"element", "authenticated"})


def local_name(struct: ResolvedStruct, placement: Placement) -> str:
	"""The member's name within its struct, without the struct's own prefix."""
	return placement.path[len(struct.name) + 1:]


_Fact = TypeVar("_Fact")


def once(derive: Callable[[ResolvedStruct], _Fact]) \
		-> Callable[[ResolvedStruct], _Fact]:
	"""A question about a struct alone, answered once and kept with it.

	The answer is shared by everyone who asks, so a function under this hands
	back something nobody writes to.
	"""
	@functools.wraps(derive)
	def ask(struct: ResolvedStruct) -> _Fact:
		if derive.__name__ not in struct.facts:
			struct.facts[derive.__name__] = derive(struct)
		answer: _Fact = struct.facts[derive.__name__]
		return answer
	return ask


@once
def by_local_name(struct: ResolvedStruct) -> Mapping[str, Placement]:
	"""Every entry of the struct under its name within it.

	Built per question, it made listing a struct's names cost the square of
	its size, and radiotap seven times as long to build (26.1405).
	"""
	return {local_name(struct, entry.placement): entry.placement
	        for entry in struct.entries}


def a_struct_behind_the_gate(placement: Placement) -> bool:
	"""A struct member of no fixed size inside a sealed region, which no
	backend measures through the gate: what follows it in the region has no
	start (26.1454). Not a varint or a text number, which have no scalar
	either and are measured there."""
	return placement.sealed_by is not None and placement.kind == "field" \
		and not placement.is_fixed_size and placement.scalar is None \
		and placement.varint is None and placement.radix is None \
		and not placement.delimiters


def a_variant_chosen_inside(struct: ResolvedStruct,
		placement: Placement) -> bool:
	"""A variant in a sealed region whose choice is not a field of the struct
	outside it. An offset is worked out over the struct's own fields, so how
	long the arm is cannot be said there, and what follows the variant has no
	place but on the interior's own view, `inside()` (26.1834). So is one
	whose stated size such a field gives (26.1840)."""
	if placement.kind != "variant" or placement.sealed_by is None \
			or placement.is_fixed_size or placement.discriminant is None:
		return False
	source = placement.size_expr or placement.sized_by \
		or placement.discriminant
	parent = placement.path.rsplit(".", 1)[0]
	return any(_names_a_field(source,
	                          entry.placement.path[len(parent) + 1:])
	           for entry in struct.entries
	           if entry.placement.path.startswith(parent + ".")
	           and entry.placement.sealed_by == placement.sealed_by)


def behind_the_gate(placement: Placement) -> bool:
	"""Whether `validate` leaves this member alone: inside a sealed region,
	whose interior is ciphertext until its tag verifies (26.564), and not
	declared readable before that (`unverified_ok`)."""
	return placement.sealed_by is not None and not placement.unverified_ok


def is_signed(placement: Placement) -> bool:
	"""Whether what a read of this number hands back may be below zero. A
	varint's sign is its encoding's, not its scalar's (26.1997)."""
	return placement.varint_signed \
		or (placement.scalar is not None and placement.scalar.signed)


@once
def readable_by_name(struct: ResolvedStruct) -> Mapping[str, Placement]:
	"""`readable_names`, each under the name an expression gives it."""
	return {local_name(struct, placement): placement
	        for placement in _readable(struct)}


def inside_a_nested_member(struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct], placement: Placement) -> bool:
	"""Whether this field lies inside a nested struct MEMBER of `struct`,
	rather than inside a transparent region of it.

	The distinction decides who can address it, which is why four backends
	and the differ all need it (26.818, 26.820, 26.821). A region --
	`sealed`, `coded`, `authenticated`, `positional` -- holds the struct's
	own members, so the struct emits their offset functions and addresses
	them itself. A nested MEMBER holds its TYPE's members, emitted against
	a sub-view, so the parent can reach into one only where the interior
	sits at a static offset it can write as a constant.

	Asked of the struct's own entries rather than of the path's text: a
	path component is a MEMBER name and the thing to test is that member's
	TYPE, so `au.e.block` has to find `au.e` and ask whether `entry` is a
	struct. Testing the component against `structs` finds nothing, because
	`e` is not a type name -- written that way first, in the differ.

	Here rather than in a backend because it was written three times
	before it was written once: C, the differ, and then C++, Rust and
	Python all asking the same question of the same placement. That is the
	fault this whole family of records is about.

	**True only where the parent cannot address the interior, which is
	narrower than "is nested" and took two tries.** The parent has an
	offset function for a nested MEMBER of its own, dynamic or not. What
	it cannot do is find a field INSIDE one whose size varies, because
	then the interior's offset within the child is not a constant either.
	So the test is one thing: is every intermediate's TYPE fixed size.

	**Not the field's own `offset_bits`, which is FRAME-relative and so
	says nothing about the parent.** `blocked_arg.one.carried.marker.tag`
	has `offset_bits=8` while its byte moves with `payload[block]` four
	levels up, and the first version of this helper let it through to a
	setter that wrote byte 2 where the field sits at 5.

	**Nor the intermediate's `offset_bits`, which was the second try and
	was too wide.** It excluded `covered_tail.head.seq` -- `head` is a
	`beacon`, three bytes, sitting after `pad[n]` -- and that one the
	parent addresses perfectly well: a dynamic offset for `head` plus a
	constant inside it. Adding that disjunct removed two working setters,
	measured by counting the exclusions over the corpus and finding ten
	where the claim said eight (26.821).

	**And a member of a run's ELEMENT, whatever the element's size.**
	There is one such member per element, so it has no offset the parent
	could name, and its own `offset_bits` is the element's. The prefixes
	below end in `fields[]`, which names no member, so it got through:
	VPD's `vpd_large_body.data.fields[].keyword` came out as
	`set_data_fields_keyword` in Python, C++ and Rust, writing two bytes at
	offset 0 -- over `length` (openmlx4, inbox 20261122T1432Z, 26.1155). C
	skips an element's member in its own emitter and emitted none.
	"""
	if "[]" in placement.path:
		return True
	parts = placement.path.split(".")
	for cut in range(2, len(parts)):
		prefix = ".".join(parts[:cut])
		for entry in struct.entries:
			above = entry.placement
			if above.path != prefix:
				continue
			if above.located is not None or above.from_end is not None:
				return True		# where the message says (26.1812)
			if above.kind != "field" or above.type_name not in structs:
				continue
			if not structs[above.type_name].layout.is_fixed_size:
				return True
	return False


def a_codecs_output(placement: Placement) -> bool:
	"""Whether a member stands in a `coded` region, so that the message holds
	it transformed: a setter stored the field over the codec's output, and
	what was read back was another message or none (26.1870). A sealed one is
	written through its gate, once that has opened it."""
	return placement.codec is not None and placement.sealed_by is None


def not_written_from_here(struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct], placement: Placement) -> bool:
	"""Whether `struct` has no offset to write this covered member at: it is
	placed by `at` or from the end, or it is inside a nested member the
	struct cannot reach into, whose view writes it; or its bytes here are a
	codec's output."""
	return (placement.located is not None or placement.from_end is not None
	        or a_codecs_output(placement)
	        or inside_a_nested_member(struct, structs, placement))


def counted_digits_within(struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct],
		placement: Placement) -> tuple[Placement, ...] | None:
	"""The nested structs on the way to a number whose digits a field counts,
	outermost first; None where it is no such number, or is the struct's own.

	How many digits there are is said by a field of the nested struct, so its
	own view reads the number and `u8 x[one.d]` asks that. C++, Rust and
	Python named a reader of the outer struct nobody wrote (26.1844)."""
	if placement.radix is None or placement.scalar is None \
			or placement.array_count is not None or placement.delimiters:
		return None
	parts = placement.path[len(struct.name) + 1:].split(".")
	steps = []
	for cut in range(1, len(parts)):
		path  = f"{struct.name}." + ".".join(parts[:cut])
		above = next((entry.placement for entry in struct.entries
		              if entry.placement.path == path), None)
		if above is None or above.kind != "field" \
				or above.type_name not in structs \
				or above.array_count is not None or above.sized_by \
				or data_sized(above) or above.delimiters \
				or above.repeat_while is not None \
				or above.located is not None or above.from_end is not None:
			return None
		steps.append(above)
	return tuple(steps) or None


def out_of_the_parents_reach(struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct], placement: Placement) -> bool:
	"""Whether only a nested struct's own view can say where this is.

	Its place is the message's to decide, inside the nested struct or
	because that struct's own is. Asked for such a member's offset, a
	backend looks for its path among the parent's members, finds none, and
	adds every one of them up: `outer.held_t_value()` parsed the digits
	past the parent's last member in Rust and C++ (26.1393).
	"""
	return measured_from_a_moving_base(placement) or (
		placement.offset_bits is None
		and inside_a_nested_member(struct, structs, placement))


def is_own_member(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether this placement is one of the struct's own members.

	A nested struct's fields appear in the parent's entries too, under a dotted
	path; they belong to the nested struct's own walk, not this one. A sealed
	region's interior is the exception the callers handle themselves, because
	its accessors take the gated view type and so belong to the parent.
	"""
	return (placement.kind not in NOT_A_MEMBER
	        and "." not in local_name(struct, placement))


def driver_of(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> Resolved | None:
	"""The member a `sized_by` names, looked for where the member is.

	From the struct's root first, which is where nearly every count lives.
	A `sealed` or `coded` region is a namespace of its own, though, and
	`u8 n; item items[n];` inside one names `body.n`: asked from the root
	alone it found nothing, and the count fell back to a constant 0 -- a
	run that always read empty (26.1467).
	"""
	name = placement.sized_by
	if name is None:
		return None
	held = resolved.find(f"{struct.name}.{name}")
	if held is not None:
		return held
	parent = placement.path.rsplit(".", 1)[0]
	while parent != struct.name and "." in parent:
		owner = resolved.find(parent)
		if owner is not None and owner.placement.kind in ("sealed", "coded"):
			return resolved.find(f"{parent}.{name}")
		parent = parent.rsplit(".", 1)[0]
	return None


def located_floor(structs: Mapping[str, ResolvedStruct],
		placement: Placement) -> int:
	"""`size_floor` for a struct placed by `at` and measured there: at the
	message's end the extent of nothing is 0, and it came back as a view of
	no bytes (26.1868). 0 for a run, and for a struct of one size."""
	held = structs.get(placement.type_name or "")
	if held is None or held.layout.is_fixed_size \
			or placement.array_count is not None or data_sized(placement) \
			or placement.repeat_while is not None or placement.delimiters:
		return 0
	return size_floor(structs, held.name)


def size_floor(structs: Mapping[str, ResolvedStruct], name: str | None) -> int:
	"""The fewest bytes one `name` can take, where that is a floor a view
	may be held to (26.1466) -- and 0 where it is not.

	A struct that takes a `parameter` is measured with its arguments, and
	its layout's minimum is not one: edges' `negotiated` with `block = 0`
	is shorter than its `size_bytes`, so a floor there refused a whole one.
	What no argument moves is still there: all of a struct of one size, and
	every fixed member of another, which its getters read without asking. A
	floor of nothing handed five bytes out in a view of one, and C read past
	the message (26.1595).
	"""
	held = structs.get(name or "")
	if held is None:
		return 0
	if held.layout.is_fixed_size \
			or not any(one.parameter for one in held.layout.placements):
		return held.layout.size_bytes
	whole = dict(structs)
	parts = extent_parts(whole, held)
	if parts is None:
		return 0
	later = sum(one.size_bits for one in own_members(held)
	            if one.since and occupies_fixed_bytes(one))
	return max(0, parts[0] - later // BITS_PER_BYTE)


def region_of(struct: ResolvedStruct, placement: Placement) -> Placement | None:
	"""The sealed region this member sits in directly, if one does.

	Such a member is dotted -- `pkt.body.kind` -- and `is_own_member` says
	no, but no type of its own checks it either: a nested struct's member is
	its struct's to validate, a region's member has nobody but the struct
	that declares the region. So a constraint on one was enforced by no
	backend, opened or waived (26.1465). A variant is left out, its
	discriminant being named inside the region, which the struct's own
	expressions do not resolve; a member that is a struct, which one
	backend flattens there and another delegates; and a delimited one or a
	text number, whose scan and whose digits no gate reads (26.1840). The
	region's interior as a struct of its own reads and checks those.
	"""
	rest = placement.path[len(struct.name) + 1:].split(".")
	if len(rest) != 2 or placement.kind in NOT_A_MEMBER \
			or placement.kind == "variant" or placement.scalar is None \
			or placement.delimiters or placement.radix is not None:
		return None
	for entry in struct.entries:
		if entry.placement.path == f"{struct.name}.{rest[0]}":
			return entry.placement if entry.placement.kind == "sealed" else None
	return None


def own_entries(struct: ResolvedStruct) -> list[Resolved]:
	"""The struct's own members, in declaration order, with their vectors."""
	return list(_own_entries(struct))


@once
def _own_entries(struct: ResolvedStruct) -> tuple[Resolved, ...]:
	return tuple(entry for entry in struct.entries
	             if is_own_member(struct, entry.placement))


def own_members(struct: ResolvedStruct) -> list[Placement]:
	"""The struct's own members, in order, partitioning its bytes exactly."""
	return [entry.placement for entry in _own_entries(struct)]


class Member(Enum):
	"""What a backend has to emit for one member, and nothing about how.

	The *order* these are tested in is the whole point of this enum. Three
	backends shipped the same two bugs before it existed, because the walk in
	this module handed them the members without saying which question to ask
	first:

	  * `VARIABLE` has to be decided before `UNPLACED`. A member sized by the
	    data usually has a dynamic offset too, so a backend that bails on the
	    offset first silently skips every variable-length member it has.
	  * `NESTED` has to be decided after `ARRAY`. An array of structs names a
	    struct type, and treating it as a nested one emits an accessor that
	    takes no index and a validate call to a method that does not exist.

	`classify` below is that order, written once.
	"""

	#: No accessor; `validate` holds it to the declared pattern.
	RESERVED  = "reserved"
	#: `x at expr` -- reached from the start of the message rather than from
	#: this frame, so none of the offset machinery applies (9.8).
	LOCATED   = "located"
	#: A `coded` region: bytes on the wire that mean something else, and the
	#: transform between them (13.5).
	CODED     = "coded"
	#: A `tlv` region: a run of self-describing items, walked as the region's
	#: own item grammar says (9.5).
	TLV       = "tlv"
	#: An `indexed` region: an offset table, then the elements it reaches
	#: (9.3).
	INDEXED   = "indexed"
	#: A byte-order marker: the value that says how the rest of the frame is
	#: read (8.3).
	MARKER    = "marker"
	#: A `tag` or `checksum`: bytes covering other bytes, with a dirty bit
	#: (14.2).
	TAG       = "tag"
	#: An `opaque` region: a size and no interior schema (9.4).
	OPAQUE    = "opaque"
	#: A tag, a checksum, a sealed or authenticated region, a marker, a
	#: variant, an opaque span. Each needs its own machinery.
	REGION    = "region"
	#: Ends at a delimiter: `x[] until "D"`, and a text number, which is a
	#: delimited run read as digits.
	DELIMITED = "delimited"
	#: A run of records ending where a terminator stands in for one:
	#: `T x[] until "D"` with T a struct.
	RECORD_RUN = "record_run"
	#: A run ending after the element that fails a predicate:
	#: `T x[] while (cond)`.
	REPEAT_WHILE = "repeat_while"
	#: Extent decided by the data: `x[n]` or `x[remaining]`.
	VARIABLE  = "variable"
	#: A counted array, of scalars or of structs.
	ARRAY     = "array"
	#: A number written as digits in a fixed width: `decimal u16 code[3]`
	#: (8.6.2). The scalar names the value's domain, not its width in the
	#: buffer, which the array bracket gives.
	TEXT_NUMBER = "text_number"
	#: One struct, at a fixed offset.
	NESTED    = "nested"
	#: A field that is none of the above and has no offset either: nothing a
	#: backend can place. Note that a *scalar* at a dynamic offset is `SCALAR`,
	#: not this -- whether the offset can be resolved is the backend's business.
	UNPLACED  = "unplaced"
	#: A variable-length integer (8.1.1): one value, whose width is in its own
	#: bytes rather than in the schema.
	VARINT    = "varint"
	#: One value.
	SCALAR    = "scalar"
	#: Nothing to emit.
	NOTHING   = "nothing"


def readable_names(struct: ResolvedStruct) -> list[Placement]:
	"""Which fields an expression written in this struct may name.

	Its own scalars, and the scalars of the structs nested inside it: BMP's
	pixel array sits `at file.pixel_offset`, where `file` is a nested header,
	and every backend's name list stopped at the dot. The path was emitted
	verbatim into the generated code, which in C is `file.pixel_offset` as an
	identifier and does not compile.

	A nested member is only readable where its offset is a constant in *this*
	struct's frame -- which is what a nested member's offset is, since a
	struct at a dynamic offset contributes nothing an expression can name at
	compile time.

	A varint has no scalar and is readable all the same: `v n; u16 d[n + 1]`
	names one, and every backend left it as a bare identifier -- generated C,
	C++ and Rust that do not compile, and a Python `NameError`. The count form
	`d[n]` beside it has known about varint drivers since they were added; the
	arithmetic form was never told.

	Its own varints only. A nested struct's varint has no accessor on this
	struct and no `_value` helper either, and claiming it is readable would
	trade a bare identifier for a call to a function nobody emits.

	The constant-offset rule is the *nested* one's, and it was applied to a
	struct's own fields too -- so a discriminant behind a delimited member was
	not a name an expression could use, and `over_fields` passes through what
	it does not recognise (invariant 60). The generated C read `if (which !=
	17u)` with no `which` in scope. A field of this struct has an accessor
	wherever it sits, and every backend has emitted one for a dynamic offset
	since 26.27; the constant is only needed where the read is a load at a
	fixed displacement, which is what a nested member's is.
	"""
	return list(_readable(struct))


@once
def _readable(struct: ResolvedStruct) -> tuple[Placement, ...]:
	return tuple(entry.placement for entry in struct.entries
	             if _is_readable(struct, entry.placement))


def _is_readable(struct: ResolvedStruct, placement: Placement) -> bool:
	"""One member's answer to `readable_names`, whose docstring is the rule."""
	if placement.scalar is None and placement.varint is None:
		return False
	return ("." not in local_name(struct, placement)
	        or read_through_its_struct(struct, placement) is not None
	        or (placement.offset_bits is not None
	            and placement.scalar is not None))


def read_through_its_struct(struct: ResolvedStruct,
		placement: Placement) -> Placement | None:
	"""The nested struct a read of this member goes through, if one is needed.

	`u8 tail[h.n]`, with `n` a varint of `h`. It is read by `h`'s own `_value`
	over a view from where `h` starts, which has the decoder and knows where
	`n` is however much of `h` stands in front of it. By `h`'s offset and not
	by `h`'s accessor, whose offset can be the pass this read is part of, and
	an offset is what that pass rewrites to its mark (26.920).

	And any other member the parent has no place for (26.1393): one behind
	variable bytes of `h` itself, `header { u8 n; u8 name[n]; u16 size; }`,
	one that ends at a delimiter, and one more than a level down where the
	message places the first. Below the first level a nested struct is found
	by the accessor of the view in hand, which is no part of this pass.
	"""
	local = local_name(struct, placement)
	if "." not in local or "[" in local or is_varint_run(placement):
		return None
	# A run is no number, though another struct names a number so: `one.m` of
	# each struct that has a `one` with an `m` got a reader (26.1872).
	if placement.varint is None and placement.radix is None \
			and (placement.array_count is not None or data_sized(placement)
			     or placement.delimiters
			     or placement.repeat_while is not None):
		return None
	# At a constant offset its bytes are read in place.
	if placement.varint is None and placement.offset_bits is not None \
			and not (placement.radix is not None and placement.delimiters):
		nest = nest_of(struct, local)
		if nest is None or (placement.radix is None and nest[1] == 1):
			return None
	if not plain_steps(struct, placement, handed=True):
		return None
	first = f"{struct.name}.{local.split('.')[0]}"
	return next(entry.placement for entry in struct.entries
	            if entry.placement.path == first)


def placed_from_outside(
		structs: dict[str, ResolvedStruct]) -> dict[str, set[str]]:
	"""Per struct, the members a located member of ANOTHER reads to find
	itself, and which only this struct can say are in the frame.

	`x at held.t` refuses where the frame does not reach `held.t` (26.654),
	and where `t` is `held`'s to place that is a question for `held`.
	"""
	found: dict[str, set[str]] = {}
	for struct in structs.values():
		for entry in struct.entries:
			for named in fields_placing(struct, entry.placement):
				if not out_of_the_parents_reach(struct, structs, named) \
						or not plain_steps(struct, named, handed=True):
					continue
				owner, name = last_step(struct, structs, named)
				found.setdefault(owner.name, set()).add(name)
	return found


def stepped_from_outside(schema: object,
		structs: dict[str, ResolvedStruct]) -> set[tuple[str, str]]:
	"""Each struct and its member, itself a struct, that a read from outside
	goes through on the way to one field: `nests` and `i`, for the `h.i.n` of
	a struct that holds a `nests h` (26.2036)."""
	# However much stands before it: `a.h.i.n`, where `a` is a side of a
	# relation or an element.
	named = {".".join(steps[at:]) for path in dotted_names(schema)
	         for steps in [path.split(".")] for at in range(len(steps) - 2)}
	found: set[tuple[str, str]] = set()
	for struct in structs.values():
		for entry in struct.entries:
			held  = entry.placement
			steps = local_name(struct, held).split(".")
			if len(steps) < 3 or ".".join(steps) not in named \
					or not plain_steps(struct, held, handed=True) \
					or read_through_its_struct(struct, held) is None \
					and not out_of_the_parents_reach(struct, structs, held):
				continue
			owner = struct
			for at, step in enumerate(steps[:-1]):
				if at:
					found.add((owner.name, step))
				owner = structs[next(
					one.placement.type_name or "" for one in owner.entries
					if local_name(owner, one.placement) == step)]
	return found


def last_step(struct: ResolvedStruct, structs: dict[str, ResolvedStruct],
		placement: Placement) -> tuple[ResolvedStruct, str]:
	"""The struct a nested member belongs to, and its name there, for one
	`plain_steps` can reach."""
	steps = local_name(struct, placement).split(".")
	for step in steps[:-1]:
		held = next(entry.placement for entry in struct.entries
		            if local_name(struct, entry.placement) == step)
		struct = structs[held.type_name or ""]
	return struct, steps[-1]


def least_bytes(structs: dict[str, ResolvedStruct],
		placement: Placement) -> int:
	"""What a nested struct's view has to hold before its accessors may read.

	They trust the acquisition that checked its minimum, so a read that makes
	the view itself checks it too: `held`'s own `n`, read over the two bytes
	a short frame left, was past the buffer in C and C++ (26.1395).
	"""
	return structs[placement.type_name or ""].layout.size_bytes or 0


def plain_steps(struct: ResolvedStruct, placement: Placement,
		handed: bool = False) -> bool:
	"""Whether each step on the way to a nested member is one struct, there
	in every message and handed no argument, so that its view is enough.

	`handed` lets a step take arguments, for a caller that hands them over with
	the view it makes (26.1863) at each step (26.1942)."""
	by_local = by_local_name(struct)
	parts = local_name(struct, placement).split(".")
	for length in range(1, len(parts)):
		held = by_local.get(".".join(parts[:length]))
		if held is None or not plain_step(held) \
				or (held.arguments and not handed):
			return False
	return True


def plain_step(held: Placement) -> bool:
	"""Whether a member is one struct, there in every message."""
	return not (held.kind != "field" or held.type_name is None
	            or held.array_count is not None or data_sized(held)
	            or held.repeat_while is not None or held.delimiters
	            or held.since is not None)


def dotted_names(schema: object) -> set[str]:
	"""Every path with a dot in it that a schema writes, as it is written,
	and as the struct or the element it opens with has it.

	Over the tree rather than per kind of clause: a name can drive a length,
	a condition, a rule or an offset, and a list of those goes stale.
	"""
	found: set[str] = set()
	todo: list[object] = [schema]
	while todo:
		held = todo.pop()
		if isinstance(held, str):
			if "." in held:
				found.add(held)
		elif isinstance(held, (list, tuple, set, frozenset)):
			todo.extend(held)
		elif isinstance(held, dict):
			todo.extend(held.values())
		elif isinstance(held, ast.Access):
			steps: list[str] = []
			base: ast.Expr = held
			while isinstance(base, ast.Access):
				steps.append(base.name)
				base = base.base
			if isinstance(base, ast.NameRef):
				found.add(".".join([base.name, *reversed(steps)]))
				# A rule opens with its struct or its element, `s.head.len`,
				# and what it reads is that one's `head.len` (26.2012).
				if len(steps) > 1:
					found.add(".".join(reversed(steps)))
			todo.append(base)
		elif dataclasses.is_dataclass(held) and not isinstance(held, type):
			todo.extend(getattr(held, one.name)
			            for one in dataclasses.fields(held))
	return found


def holds_one_number(placement: Placement) -> bool:
	"""Whether a bound may name this member: a scalar or a varint, and no
	run of either (26.1860)."""
	if placement.varint is not None:
		return not is_varint_run(placement)
	return placement.scalar is not None and placement.array_count is None


def bounds_from_inside(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether a bound may read this member of a nested struct, as a length
	reads one: `[max = head.most]` (26.1864)."""
	return (not is_own_member(struct, placement)
	        and "[" not in placement.path
	        and not placement.parameter and placement.since is None
	        and not is_float(placement)
	        and plain_steps(struct, placement, handed=True))


def is_varint_run(placement: Placement) -> bool:
	"""Whether this member is a RUN of varints rather than one of them.

	One question, asked once, because this is precisely the spelling the
	backends have twice parted on: `uvar v[n]` is sized by the data,
	`uvar v[3]` carries a literal count, and `uvar v[(n + 1) * 2]` carries
	arithmetic. All three are runs, and a bare `uvar v` is not.

	A delimited run is not this: it ends where the bytes say rather than
	after a count, and `classify` answers DELIMITED for it above.
	"""
	if placement.varint is None:
		return False
	return (placement.array_count is not None
	        or placement.sized_by is not None
	        or placement.size_expr is not None)


def data_sized(placement: Placement) -> bool:
	"""Whether this member's extent comes from an expression over the data.

	The one question, asked once. It was asked in three places and answered
	differently in each: `classify` learned that `size_expr` counts as well as
	`sized_by` -- a length written as arithmetic over a field, which is about
	as common as a length gets -- and the other two did not.

	`classify_check` therefore called such a member a scalar, so `reserved u8
	[align_up(n, 4) - n]` reached a load at a static offset and crashed the
	compiler in three backends. And `declares_its_own_length` said no, so the
	length check of invariant 41 was never emitted for one: `u8 data[(len + 1)
	* 8 - 2]` could claim two kilobytes inside a forty-byte frame and
	`validate` returned OK, in all four backends, for the shape
	`example/ipv6ext` is built out of.

	`array_count` is the honest question for "did the schema decide this":
	`sized_by` also names a compile-time constant, and `x[remaining]` sets it
	to a word rather than to a path.
	"""
	# A variant stating its size (26.1040) is not a run: its bytes are an
	# arm's, reached through the arm's own accessors, and asking for the
	# `_len` and `_ptr` of a run named two functions nothing emits.
	return (placement.array_count is None
	        and placement.kind != "variant"
	        and (placement.sized_by is not None
	             or placement.size_expr is not None))


def classify(struct: ResolvedStruct, placement: Placement,
		structs: Container[str]) -> Member:
	"""Which kind of member this is, asked in the order that is safe.

	`structs` is whatever the backend uses to recognise a struct type -- a set
	of names, usually. Passed in rather than reached for, so this stays a
	function of the data.
	"""
	if placement.kind == "reserved":
		return Member.RESERVED

	# Before everything else. A located member may also be an array, or sized
	# by a field, or a run -- and none of that changes the first thing a
	# backend has to know about it, which is that it is not in this frame.
	# Asking later means every branch below needs its own guard.
	if placement.located is not None:
		return Member.LOCATED

	# Before the region check, and only for the two region kinds that can
	# carry one. A `coded` or `sealed` region that ends at a delimiter is
	# framed exactly like any other delimited member -- the scan is over the
	# encoded bytes either way, which is the order SMTP's dot-stuffing
	# specifies (13.6). What the codec does inside is a separate question and
	# a separate note.
	#
	# C reaches `_delimited` for anything with a delimiter and does not use
	# this function, so it has always emitted the scan accessors for one. The
	# other three asked here, got `REGION`, and emitted nothing -- so a
	# dot-stuffed body was unreachable in three backends out of four.
	if placement.kind in ("coded", "sealed") \
			and placement.delimiters:
		return Member.DELIMITED

	# ...and one without a delimiter is still a region of bytes with a
	# transform over them. It answered `REGION` and three backends emitted
	# nothing, so the bytes on the wire were unreachable -- which C, not
	# asking here, has never been.
	if placement.kind == "coded":
		return Member.CODED

	# Before the region check, like the two coded cases above and for the same
	# reason: a tlv region answered REGION, and three backends emitted nothing
	# for the one construct section 9.7 makes the conformance gate. C does not
	# ask here, which is why it was the only one that could walk one.
	if placement.kind == "tlv":
		return Member.TLV

	# Same reason as the two above: it answered REGION, and three backends
	# emitted their fallthrough note for the last construct none of them
	# reached into. C does not ask here, which is why it was the only one that
	# could walk a table.
	if placement.kind == "indexed":
		return Member.INDEXED

	# Before the region check, for the reason the others are: a marker
	# answered REGION, and three backends emitted "not in the static subset
	# yet" for it -- and then read every field it governs big-endian anyway.
	if placement.kind == "marker":
		return Member.MARKER

	# Before the region check, like the rest: a tag answered REGION and three
	# backends emitted their fallthrough note for it, while emitting the dirty
	# bit it sets and the setters that mark it.
	#
	# A sub-byte checksum stays TAG, and the reason is worth keeping: the
	# ACCESSOR wants the scalar shape, and the dirty bit, the covered span
	# and the codec helpers around it are the tag's. Answering SCALAR here
	# handed the accessor to the right emitter and took the rest away with
	# it -- C++'s driver asked for `crc_is_dirty` and the header no longer
	# had one. So each `_tag` chooses the accessor's shape with
	# `bit_addressed_tag` and keeps everything else (26.371).
	if placement.kind in ("tag", "checksum"):
		return Member.TAG

	# Treat-as-bytes, which is the whole of what the construct supports -- and
	# three backends supported none of it, the fallthrough note claiming a
	# language limit where C hands back a pointer and a length.
	if placement.kind == "opaque":
		return Member.OPAQUE

	if placement.kind != "field":
		return Member.REGION

	# Before everything below. A delimited member answers no to every question
	# after this one -- it has no count, no `sized_by`, and a scalar element
	# type -- so without this it comes out SCALAR, and a backend reads the
	# delimiter's own width at a static offset and calls it the field.
	#
	# It used to come out ARRAY instead, because the solver recorded
	# `array_count = 1` for the empty bracket form. That lie is gone; the
	# check stays, because the answer without it is wrong either way.
	# Before the delimiter, though the two cannot both be set -- wellformed
	# refuses a member that says twice where its run ends, and the order here
	# is what makes that refusal the only place it has to be said.
	if placement.repeat_while is not None:
		return Member.REPEAT_WHILE

	if placement.delimiters:
		return (Member.RECORD_RUN if placement.type_name in structs
		        else Member.DELIMITED)

	# Before UNPLACED: a member sized by the data usually has a dynamic offset
	# as well, and asking about the offset first loses it.
	#
	# `size_expr` as well as `sized_by`. The first holds a field path and is
	# None for `d[(len + 1) * 8 - 2]`, so a member sized by arithmetic over a
	# field fell past this to SCALAR -- and three backends handed back one
	# byte and called it the field. C escaped only because it does not use
	# this function, which is invariant 20 pointing the other way for once.
	# ...and only where the *data* decides. `sized_by` also names a
	# compile-time constant -- `u8 id[DEVICE_ID_BYTES]` sets it -- and then
	# the count is known, the frame was sized around it, and the accessors
	# are the fixed-array ones. Three backends looked for a field of that
	# name, found none, and dropped the member with a note saying they could
	# not resolve it. `array_count` is the honest question, and is now never
	# a guess.
	#
	# The same conflation `gen-fuzz` had, found the same way: a member the
	# schema sizes is not a member the message sizes.
	# A RUN OF VARINTS is a varint construct and not a byte region. It is
	# sized by the data, so `data_sized` claimed it and three backends
	# emitted `bytes v()` -- the run's bytes with no way to read an element
	# -- while C, which does not ask this function, dispatched on `varint`
	# and emitted the SINGLE varint's accessors. Neither placed the member
	# after the run correctly: bbq-predictor read 3 bytes where 5 were
	# there. `project.md` has documented the construct all along -- "`access`
	# of an array of varints is `Sequential`, never `Random`" -- and no
	# backend implemented it (26.683).
	if is_varint_run(placement):
		return Member.VARINT

	if placement.radix is not None and not placement.delimiters:
		return Member.TEXT_NUMBER

	if data_sized(placement):
		return Member.VARIABLE

	# Before ARRAY, which it looks exactly like: `decimal u16 code[3]` is one
	# number in three digits, not three numbers. Three backends read the
	# bracket as a count and reported "element type u16 has no fixed size" --
	# about a type that plainly has one -- because the array branch was the
	# only one that could have it. The delimited form of the same construct
	# is caught above by its delimiter.
	# Before NESTED: an array of structs names a struct type and is not one.
	if placement.array_count is not None:
		# A literal count of elements with NO SINGLE SIZE is a counted run:
		# there is no stride to multiply, so element N is reached by walking.
		# `is_counted_run` has always said so and this said ARRAY, and the
		# two shared predicates parted on exactly that spelling -- `T x[n]`
		# reaches the walk through `data_sized` above, `T x[2]` fell here and
		# was handed a stride (26.267).
		#
		# Asked with `element_bits`, which the placement already carries and
		# is None exactly when the element has no fixed width. `structs` is a
		# Container of names by contract -- "passed in rather than reached
		# for, so this stays a function of the data" -- so the element's size
		# cannot be looked up here, and does not need to be.
		if placement.element_bits is None and placement.type_name in structs:
			return Member.VARIABLE
		return Member.ARRAY

	if placement.type_name in structs:
		return Member.NESTED

	# Before SCALAR, which it is not -- a varint has no `scalar` and so fell
	# past every branch to NOTHING, and three backends emitted nothing at all
	# for it: not an accessor, and not the note saying why. A member that
	# simply vanishes is the one shape a reader cannot ask about.
	if placement.varint is not None:
		return Member.VARINT

	# A scalar is a scalar whatever its offset. Whether the backend can
	# *resolve* a dynamic one is the backend's business -- classifying it as
	# unplaced here dropped every field after a variable member, which is a
	# third way to get this wrong and was found the same way as the first two.
	if placement.scalar is not None:
		return Member.SCALAR
	if placement.offset_bits is None:
		return Member.UNPLACED
	return Member.NOTHING


class Check(Enum):
	"""What `validate` has to check for one member.

	A separate order from `Member`, and separate for a reason: an array of
	structs is not one nested struct, so `REPEATED` comes before `NESTED`
	here too, but means something different from `ARRAY` above. Its
	elements are validated by the run's own walk in each backend's
	`_element_validation`, not through `NESTED` (26.789).
	"""

	#: Its own `validate`, called through.
	NESTED     = "nested"
	#: An array or a data-sized run: encoding, termination, reserved bytes.
	REPEATED   = "repeated"
	#: A reserved field, held to `must_be_zero` or `must_be_one`.
	RESERVED   = "reserved"
	#: `must_eq`, `min`, `max`, and enum membership.
	CONSTRAINED = "constrained"
	#: A fixed-width text number: the digits parse in its radix and fit the
	#: scalar's domain, `[minimal]` where declared, and whatever `CONSTRAINED`
	#: would have asked of it -- which is the part it was losing.
	TEXT_NUMBER = "text_number"
	#: The delimiter is there, and for a text number, that the digits parse.
	DELIMITED  = "delimited"
	#: The discriminant selects an arm that exists (`default: error`).
	DISCRIMINANT = "discriminant"
	#: An `endian_marker` states one of its two literals (26.964).
	MARKER     = "marker"
	#: Nothing to check.
	NOTHING    = "nothing"


#: The attributes that state something about a member's VALUE, as opposed to
#: its shape or its bytes. A varint carries no others that mean anything, so
#: this is what decides whether one needs checking at all (26.426).
_VALUE_ATTRS = frozenset({"must_eq", "min", "max"})


def _value_attrs(placement: Placement) -> bool:
	"""Whether this member states a bound on its value."""
	return any(attr.name in _VALUE_ATTRS for attr in placement.attrs)


def classify_check(struct: ResolvedStruct, placement: Placement,
		structs: Container[str]) -> Check:
	"""What to validate for this member, in the order that is safe."""
	# A parameter is the caller's argument, which the message does not
	# carry: its bound is the solver's, and `validate` reads the message
	# (26.805). The four readers emitted nothing for one and the walkers
	# refused an argument outside it, ext4's `size [min = 32]` (26.1584).
	if placement.parameter:
		return Check.NOTHING
	# A delimited member's check is that its delimiter is there, and a run's
	# is nothing -- the walk that finds the terminator is the check. Neither
	# is `REPEATED`, which would validate an encoding over a length that has
	# not been established yet.
	# A run's own check is the walk that ends it; validating each element is
	# the caller's choice, as with any other array of structs.
	if placement.repeat_while is not None:
		return Check.NOTHING

	# `default: error` is the whole of what section 14.5 says a variant does
	# with a discriminant it does not recognise, and no backend emitted it:
	# `SITU_ERR_VERSION` was defined, commented "unknown version or variant
	# discriminant", and returned by nothing. It stayed invisible while a
	# variant's extent was unknowable, because nothing walked one. It stopped
	# being invisible the moment the extent became a switch on the
	# discriminant, which for an unrecognised one selects nothing and reports
	# a length no arm justifies.
	if placement.kind == "variant":
		return (Check.NOTHING if unmatched_values_pass(placement)
		        and not refused_cases(placement) else Check.DISCRIMINANT)

	if placement.delimiters:
		return (Check.NOTHING if placement.type_name in structs
		        else Check.DELIMITED)

	# Before REPEATED, and for the reason `classify` states one function up:
	# `decimal u16 code[3]` is one number in three digits, not three numbers.
	# The *accessor* classifier learned that -- three backends had read the
	# bracket as a count and said "element type u16 has no fixed size" about a
	# type that plainly has one -- and this one did not. So a text number's
	# check was an array's, which is an encoding and a terminator it has
	# neither of, and its digits were parsed by nothing: cpio's magic is
	# `decimal u32 magic[6] [min = 70701, max = 70702]` and `07070x` validated
	# clean in all four backends. Two classifiers, one fact, learned once.
	if placement.radix is not None and not placement.delimiters:
		return Check.TEXT_NUMBER

	# Before NESTED: an array of structs is not a nested struct, and calling
	# `self.recs().validate()` on one names a method that takes an index.
	if placement.array_count is not None or data_sized(placement):
		return Check.REPEATED if placement.scalar is not None else Check.NOTHING

	if placement.scalar is None:
		# A VARINT HAS NO SCALAR AND STILL HAS A VALUE (26.426). Its width
		# is in the bytes rather than in the type, so `scalar` is None and
		# its `type_name` is the varint TYPE's name rather than a struct's
		# -- which sent every varint out of this function as `NOTHING`,
		# and `NOTHING` here means checked by NOBODY: not the four
		# generated backends, not the packed image, and therefore not
		# either walker.
		#
		# So `vl n [max = 100]` compiled without a diagnostic and the
		# literal reached none of the five generated files, while the
		# generated header promised "Check every constraint this schema
		# states". Swept by type with a distinct bound each, every other
		# type carried its own: u8, u16, an enum, a decimal text number, a
		# bit field. It was all three value attributes on a varint and
		# nothing else.
		#
		# Six descriptions agreed because ONE decision was wrong, which is
		# the shape a shared decision layer fails in: the differential
		# compares backends against each other and the two-walker sweep
		# compares walkers, and a decision taken before either runs makes
		# them all agree. Only this function could be asked.
		if placement.varint is not None and _value_attrs(placement):
			return Check.CONSTRAINED
		return (Check.NESTED if placement.type_name in structs
		        else Check.NOTHING)

	# The offset is deliberately not consulted. What kind of check a member
	# needs is a fact about the schema; whether a backend can emit it is a fact
	# about the backend, and conflating them made this module state one
	# backend's limit as if it were the language's. Every backend validates a
	# constrained field at a dynamic offset now -- C always did, and the gap in
	# the other three was found by asking this module the wrong question.
	if placement.kind == "reserved":
		return Check.RESERVED
	# Before the `field` test, which a marker is not. A marker that states
	# neither literal was read as big-endian by every reader -- the walkers
	# and the backends all ask "is it the little one?" and nothing else --
	# so a header naming no order at all read as one (26.964).
	if placement.kind == "marker":
		return Check.MARKER
	if placement.kind != "field":
		return Check.NOTHING
	return Check.CONSTRAINED


@dataclass(frozen=True)
class Obligation:
	"""Something that must be recomputed after a write, and its dirty bit.

	Section 11.1 calls the `auth` axis "which obligation covers these bytes"
	rather than "which tag", and there are two kinds: a tag over a region
	(14.2), and an invariant that derives a field from other fields (16.1).
	They differ only in the arithmetic behind them, so they share a dirty word
	and this type.

	The distinction that matters to a backend is `label` versus `name`.
	`label` is what `Placement.covered_by` holds and what a diagnostic prints
	-- "invariant total" reads correctly in a sentence. `name` is an
	identifier. Emitting the label where an identifier belongs produced
	`SITU_S_INVARIANT TOTAL_DIRTY`, a macro with a space in it, in generated C
	that no compiler would accept: the two had been the same string for as
	long as tags were the only obligation.
	"""

	#: "tag" or "invariant".
	kind:  str
	#: An identifier: the tag's member name, or the derived field's.
	name:  str
	#: What `covered_by` holds, and what a human reads.
	label: str
	#: Which bit of the message's dirty word, `dirty_bits` below.
	bit:   int
	#: The member's path within this struct, dotted. The same as `name` for
	#: an obligation the struct owns, and `piece.part_sig` for one carried
	#: by a nested member -- which is what a BACKEND has to name, because
	#: the accessor is `situ_<struct>_piece_part_sig_finalize` while the
	#: macro is `SITU_<STRUCT>_PART_SIG_DIRTY`. The two genuinely differ,
	#: and a generator that read `name` for both emitted calls to functions
	#: nothing declares (26.464).
	local: str

	@property
	def suffix(self) -> str:
		"""What a backend appends when naming the bit.

		A tag is dirty; a derived field is stale. Different words for the same
		bit, because they are different sentences: a tag no longer matches the
		bytes, and a field no longer equals what it is defined to equal.
		"""
		return "DIRTY" if self.kind == "tag" else "STALE"


@dataclass(frozen=True)
class RegionExtent:
	"""How a `coded` or `sealed` region's byte count is computed (13.5).

	Its interior extent put through the codec's expansion, which is the same
	rule the solver applies and the only one available: the region's bytes are
	the transform's output, so nothing in them can be read to find out how many
	there are.

	`constant` is the interior's fixed bytes and `variable` the members whose
	length is a runtime expression -- what that expression *is* stays each
	backend's. The rest is the expansion, resolved to numbers here so that four
	backends do not each reimplement `ratio_padded`'s rounding.
	"""

	constant: int
	variable: tuple[Placement, ...]
	#: "preserving", "add", "ratio" or "padded".
	kind: str
	add: int		= 0
	out: int		= 0
	into: int		= 0
	#: For "padded", in bytes: a partial group still costs a whole one.
	group_in: int		= 0
	group_out: int		= 0
	#: The version field, where the interior ends in `[since]` members,
	#: and one `(since, bytes)` per version that adds to it: `constant`
	#: is the oldest version's, and a message of version `since` or later
	#: carries `bytes` more (26.774).
	version: Placement | None			= None
	steps: tuple[tuple[int, int], ...]	= ()


def unmeasurable_inside(structs: dict[str, "ResolvedStruct"],
		member: Placement) -> bool:
	"""Whether this member's extent cannot be had from outside its region.

	Two shapes, and the one question `region_extent` refuses on and the differ
	declines to ask about:

	  * a *walk* -- a delimited run, a `while` run, a counted run of variable
	    records. It reads each element's own length off the wire, and inside a
	    region the wire is the codec's output: stuffed bytes for a stuffing
	    codec, ciphertext for an AEAD;
	  * `[remaining]`, which means "to the end of the frame" and inside a
	    region has nothing to mean. Where the region ends is the question the
	    extent is being asked, so an interior sized by the rest of it is
	    circular. Unless a tail was taken off it: then the frame says where
	    it stops, no byte of the region is read to find out, and the tag
	    after the region has somewhere to be (26.894).

	A length driven by a field *outside* the region is neither, and is the
	shape 26.35 wrote the extent rule for.
	"""
	return (bool(member.delimiters)
	        or member.repeat_while is not None
	        or (member.sized_by == "remaining" and not member.tail_bytes
	            and member.tail_source is None)
	        or is_counted_run(structs, member))


def length_read_inside(struct: "ResolvedStruct", region: Placement,
		member: Placement, structs: dict[str, "ResolvedStruct"]) -> bool:
	"""Whether this interior member's length is read from inside the region.

	From outside a coded region its bytes are the codec's output: stuffed
	for a stuffing codec, ciphertext for an AEAD. So a length read there is
	not a length of anything (26.440), and nothing after the region can be
	placed by arithmetic over it. `unmeasurable_inside` is the walks; these
	are the reads:

	  * a count or a size expression naming a member of the region --
	    `u8 n; u16 vals[n]`, both inside;
	  * a variant whose discriminant is a member of the region. Every
	    backend rendered its arm lengths over that name, found nothing to
	    read it with, and raised `UnknownName` out of the generator;
	  * a nested struct of no single size, whose extent is in its own
	    bytes. Three backends placed the member after the region by
	    reading the nested struct's length field out of the encoded bytes,
	    and C named an extent function it never emitted (26.759).

	A length driven by a field OUTSIDE the region is none of these, and is
	the shape 26.35 wrote the extent rule for.
	"""
	prefix = region.path + "."
	# Its own members, a nested one's field being named through it: `p.a` was
	# compared with `p` and with `a`, so neither was it, and a field of the
	# struct called `a` was (26.1833).
	names  = [entry.placement.name for entry in struct.entries
	          if entry.placement.path.startswith(prefix)
	          and "." not in entry.placement.path[len(prefix):]]

	def names_one(source: str | None) -> bool:
		return source is not None and any(
			re.search(rf"\b{re.escape(name)}\b", source) for name in names)

	if member.sized_by is not None \
			and member.sized_by.partition(".")[0] in names:
		return True
	if names_one(member.size_expr):
		return True
	if member.kind == "variant" and names_one(member.discriminant):
		return True
	nested = structs.get(member.type_name or "")
	return (member.kind == "field" and nested is not None
	        and member.array_count is None and member.sized_by is None
	        and member.size_expr is None and not member.delimiters
	        and not nested.layout.is_fixed_size)


def stated_size(placement: Placement) -> "ast.Expr | None":
	"""A coded region's `[size]`, as written (26.1498): `size_ast` holds no
	bare path and `sized_by` no expression, and a size program, an accessor
	and `[size = remaining]` each want the expression itself."""
	return next((attr.value for attr in placement.attrs
	             if attr.name == "size" and isinstance(attr.value, ast.Expr)),
	            None)


def decoded_struct(struct: "ResolvedStruct", region: Placement,
		structs: dict[str, "ResolvedStruct"]) -> "ResolvedStruct | None":
	"""The struct a coded region's interior is, where it is exactly one
	struct member taking no arguments: what the decode validates over the
	bytes it produced (26.1509, plan E for a coded region) -- they are
	the attacker's as much as the message is. None for any other
	interior, which the decode hands back unchecked as before."""
	depth = region.path.count(".") + 1
	inside = [one for one in struct.layout.placements
	          if one.path.startswith(region.path + ".")
	          and one.path.count(".") == depth]
	if len(inside) != 1 or inside[0].arguments \
			or inside[0].array_count is not None \
			or inside[0].sized_by is not None:
		return None
	return structs.get(inside[0].type_name or "")


def stated_maximum(region: Placement, env: object) -> int | None:
	"""A coded region's `[max]`: the most bytes decoding may give, where
	no field states how many it must (26.1503). `layout` has held it to a
	constant, so evaluating it cannot fail here."""
	from situc.expr import evaluate
	bound = next((attr.value for attr in region.attrs
	              if attr.name == "max" and attr.value is not None), None)
	if region.kind != "coded" or bound is None:
		return None
	most = evaluate(bound, env)  # type: ignore[arg-type]
	return most if isinstance(most, int) else None


def stated_region(region: Placement) -> Placement | None:
	"""A coded region whose encoded size the message states, `[size =
	n]` (26.1498), as the byte run that size measures -- or None. The
	run is the region's bytes on the wire; its interior is what decoding
	them must give."""
	from situc.types import lookup
	if region.kind != "coded" \
			or (region.size_expr is None and region.sized_by is None):
		return None
	return dataclasses.replace(
		region, kind = "field", type_name = "u8",
		scalar = lookup("u8"), element_bits = 8, codec = None)


def decoded_extent(struct: "ResolvedStruct", region: Placement,
		codec: object,
		structs: dict[str, "ResolvedStruct"] | None = None
		) -> RegionExtent | None:
	"""How many bytes decoding a stated region must give (26.1498): its
	interior's own extent, measured as a length-preserving codec's region
	would be -- from fields outside it, never by reading what the codec has
	not yet produced -- or None where the interior cannot say."""
	if stated_region(region) is None or codec is None:
		return None
	preserving = dataclasses.replace(
		codec, expansion = ast.Expansion.PRESERVING)  # type: ignore[type-var]
	plain = dataclasses.replace(region, size_expr = None, sized_by = None)
	return region_extent(struct, plain, preserving, structs)


def decoded_max(struct: "ResolvedStruct", region: Placement) -> int | None:
	"""The most bytes a stated region's interior can hold, for the buffer a
	caller sizes (26.1498): its direct members' maxima summed, or None
	where one has none or the sum fits no 32-bit length."""
	prefix = region.path + "."
	total = 0
	for entry in struct.entries:
		held = entry.placement
		if not held.path.startswith(prefix) \
				or "." in held.path[len(prefix):] or held.kind == "element":
			continue
		if held.size_max_bits is None:
			return None
		total += held.size_max_bits
	bound = -(-total // BITS_PER_BYTE)
	return None if bound >= 1 << 32 else bound


def region_extent(struct: "ResolvedStruct", region: Placement,
		codec: object,
		structs: dict[str, "ResolvedStruct"] | None = None) -> RegionExtent | None:
	"""The extent rule for a coded region, or None where there is none.

	None where the expansion has no closed form -- a bounded ratio or an
	unbounded one -- because the length genuinely is not computable without
	decoding, and a wrong number would silently misplace every member after it.

	And None where measuring the interior would mean *reading* it. The rule
	26.35 established is that a region's extent is its interior's extent put
	through the codec's expansion, and that holds while the interior's extent
	comes from fields outside the region -- `u8 content[n]` with `n` declared
	before it, which is the shape it was written for. A *run* inside a region
	is not that: how far it reaches is a walk, and a walk reads each element's
	own length off the wire, where the bytes are the codec's output. For a
	stuffing codec they are stuffed and for an AEAD they are ciphertext, so
	the number that comes back is not a length of anything.

	Four backends named a span for such a run and none of them emitted one, so
	this arrived as a header that would not compile -- which is the good
	failure, and it hid the real answer: the extent is not computable, and
	every member after the region has to say so.
	"""
	if codec is None:
		return None

	# A size the message states for the encoded bytes (26.1498): the
	# region measures as a run of that many bytes, which every backend
	# already reads, whatever the codec's expansion.
	stated = stated_region(region)
	if stated is not None:
		return RegionExtent(0, (stated,), "preserving")

	# One authority for "the expansion has no closed form", because the
	# diagnostic for everything AFTER such a region asks the same question
	# and the two must not drift: `layout` names the codec as the cause of a
	# later member's offset exactly where this declines to measure the
	# region. The branches below still decline for their own reasons -- a
	# `fixed_add` of a number of bits no byte holds, an interior that would
	# have to be walked -- so this is a necessary condition and not the only
	# one.
	if not expansion_is_closed_form(codec):
		return None

	prefix   = region.path + "."
	interior = [entry.placement for entry in struct.entries
	            if entry.placement.path.startswith(prefix)
	            and "." not in entry.placement.path[len(prefix):]
	            and entry.placement.kind != "element"]

	# A `[since]` tail is the message's version's (26.774): counted in
	# `constant`, a version-1 message carrying none of it was told its
	# region held it. Only where it is a tail of fixed members and the
	# version is read at a constant byte offset; any other versioned
	# interior declines rather than counting what may not be there.
	versioned = [member for member in interior if member.since]
	version: Placement | None = None
	steps: tuple[tuple[int, int], ...] = ()
	if versioned:
		first = interior.index(versioned[0])
		field = next((entry.placement for entry in struct.entries
		              if entry.placement.name == versioned[0].version_field
		              and not entry.placement.since
		              and entry.placement.scalar is not None
		              and "." not in entry.placement.path[len(struct.name) + 1:]),
		             None)
		if any(not member.since or not member.is_fixed_size
		       or member.size_bits % BITS_PER_BYTE
		       for member in interior[first:]) \
				or field is None or field.offset_bits is None \
				or field.offset_bits % BITS_PER_BYTE \
				or field.size_bits % BITS_PER_BYTE:
			return None
		version = field
		steps   = tuple(
			(since, sum(member.size_bits for member in versioned
			            if member.since == since) // BITS_PER_BYTE)
			for since in sorted({member.since or 0 for member in versioned}))
		interior = interior[:first]

	# In bits, as the offset cache counts (26.929): `u4 a; u4 b;` inside a
	# region summed as no bytes, so a doubled region of two measured two and
	# the member after it was read from inside it, in all four.
	fixed    = 0
	variable = []
	for member in interior:
		if member.is_fixed_size:
			fixed += member.size_bits
			continue
		if unmeasurable_inside(structs or {}, member):
			return None		# a walk over the codec's output
		if length_read_inside(struct, region, member, structs or {}):
			return None		# a length the plain view cannot read
		if member.type_name in (structs or {}):
			return None		# its own bytes say, and those are the codec's
		variable.append(member)
	if fixed % BITS_PER_BYTE:
		return None		# an interior no whole bytes hold
	constant = fixed // BITS_PER_BYTE

	expansion = getattr(codec, "expansion", None)
	ratio     = getattr(codec, "ratio", None)

	# By the enum, not its spelling. These compared `expansion.value` with
	# strings, and `+N` is spelt "add" there while this asked for
	# "fixed_add" -- so from d633a094 on every `expansion = +N` region was
	# one with no closed form, in all four backends: no accessor for the
	# region, and none for anything after it whose offset it decided. The
	# "add" branch each backend carries had never run (26.962).
	if expansion is ast.Expansion.PRESERVING:
		return RegionExtent(constant, tuple(variable), "preserving",
		                    version=version, steps=steps)
	if expansion is ast.Expansion.FIXED_ADD:
		# A region's size program is BYTE-valued: `pack.py` emits this as a
		# `PUSH` of a byte count and both walkers evaluate it that way. So a
		# code that grows by a number of bits no byte holds has no closed
		# form here and defers, which is the path a region with no
		# computable extent already takes (0046).
		#
		# `expansion_add` is bits since 0046 -- a five-bit CRC adds five,
		# where `width // 8` made it zero -- and this is the one place the
		# unit has to come back to bytes, because it is the boundary the
		# image lies on.
		bits = getattr(codec, "expansion_add", 0) or 0
		if bits % BITS_PER_BYTE:
			return None
		return RegionExtent(constant, tuple(variable), "add",
		                    add=bits // BITS_PER_BYTE,
		                    version=version, steps=steps)
	if expansion is ast.Expansion.RATIO_EXACT and ratio is not None:
		return RegionExtent(constant, tuple(variable), "ratio",
		                    out=ratio[0], into=ratio[1],
		                    version=version, steps=steps)
	if expansion is ast.Expansion.RATIO_PADDED and ratio is not None:
		out, into = ratio
		group_in  = lcm(BITS_PER_BYTE, into)
		return RegionExtent(constant, tuple(variable), "padded",
		                    out=out, into=into,
		                    group_in=group_in // BITS_PER_BYTE,
		                    group_out=group_in // into * out // BITS_PER_BYTE,
		                    version=version, steps=steps)

	return None


@dataclass(frozen=True)
class OffsetStep:
	"""One step of resolving every dynamic offset in a struct, in order.

	`kind` is "record" -- this member's offset is the running total -- or
	"advance", which moves the total on by `size` bytes where that is a
	constant and by `placement`'s own length where it is not, or "align",
	which moves it to the next multiple of `size` (0043).
	"""

	kind: str
	placement: Placement | None	= None
	size: int			= 0


def members_in_scope(struct: "ResolvedStruct") -> list[Placement]:
	"""The members whose lengths this struct's own fields can state: its own,
	and those its variants' arms and its regions hold, at any depth.

	Not a nested struct's, which reads its own fields and what it is handed.
	"""
	opens = {local_name(struct, placement): placement.kind
	         for placement in (entry.placement for entry in struct.entries)
	         if placement.kind in ("variant", "sealed", "coded")}
	found = []
	for entry in struct.entries:
		if entry.placement.kind in NOT_A_MEMBER:
			continue
		holder = local_name(struct, entry.placement).rpartition(".")[0]
		while holder in opens:
			holder = holder.rpartition(".")[0]
		if not holder:
			found.append(entry.placement)
	return found


def _holds_the_continuation(members: list[Placement],
		index: int) -> Placement | None:
	"""The field ahead of a `lebprefix` integer that says whether it goes on.

	The first byte's top bit does, and where fields share that byte the bit
	is one of theirs: git's `more`, whose write makes the size after it one
	byte or several (26.1747).
	"""
	left = members[index].varint_continued_by
	for held in reversed(members[:index]):
		if left <= 0 or not held.is_fixed_size:
			return None
		left -= held.size_bits
		if left <= 0:
			return held if held.kind != "reserved" else None
	return None


#: The structs last asked about, and what `invalidating_members` said of them.
_invalidated: tuple[tuple[tuple[str, "ResolvedStruct", frozenset[str]], ...],
                    dict[str, set[str]]] = ((), {})


def invalidating_members(
		structs: dict[str, "ResolvedStruct"]) -> dict[str, set[str]]:
	"""Per struct, the local names whose WRITE can move a later member.

	Section 12.3's invalidation rule needs exactly this and no more. A
	message carries a generation, a view records the one it was taken at,
	and every access compares them -- so a setter has to bump the generation
	when, and only when, a view could now be looking at the wrong bytes.

	C bumped it on every setter, which is safe and inaccurate: a write that
	moves nothing invalidated every view of the message. Python and C++
	bumped it on none, which is neither -- `Message.touch()` had no caller
	in either, so the check ran on every access and could not fire, and a
	sub-view held across a length-changing write read the bytes that used to
	be there with no error (26.306). Rust needs none of it: `&mut self` on
	the setter means the borrow checker has already refused the other view.

	The sources are the ones a length or an offset can READ, which is what
	`_over_fields` substitutes into in every backend -- so this is as
	accurate as the code the backends emit rather than a second opinion
	about it:

	  * an array length, whether a named field (`sized_by`) or arithmetic
	    over several (`size_expr`) -- `u8 body[n]` and `u8 data[len - 8]`
	    move what follows them equally;
	  * a located member's offset, which reads a field outright;
	  * a variant's discriminant, where the arms are not all one size, since
	    the member after the variant starts wherever the selected arm ends;
	  * the field a `while` condition reads, which ends the run it is in or
	    lets it go on, and is the element's own (26.1747).

	**Schema-wide, because a struct does not know its callers.** BMP's pixel
	array sits `at file.pixel_offset`, and `pixel_offset` is a member of the
	nested header rather than of the struct that reads it -- so writing it
	through the header's own setter moves a member of a struct the header
	has never heard of. A per-struct answer cannot see that; this pass
	walks every struct's expressions and marks the member wherever it lives.

	Section 10's no-forward-reference rule is what makes the within-struct
	half answerable: a size expression may only name a field declared before
	it, so the members a write can move are always the ones after it. Across
	structs there is no such order, and a nested member that anybody reads
	is marked outright.

	A version field moves nothing in its own struct where what it brings is a
	fixed tail: the struct is append-only (19.4), and the accessor for an
	absent member refuses on its own. Where another struct holds this one it
	says how long this one is, and what stands behind it moves (26.1790).

	The last schema's answer is kept: a check generator asks once a member,
	and each asking walks every struct.
	"""
	global _invalidated
	asked = tuple((name, struct, struct.measured_regions)
	              for name, struct in structs.items())
	if len(asked) == len(_invalidated[0]) and all(
			one[1] is two[1] and one[0] == two[0] and one[2] == two[2]
			for one, two in zip(asked, _invalidated[0])):
		return _invalidated[1]
	found = _invalidating_members(structs)
	_invalidated = (asked, found)
	return found


def _invalidating_members(
		structs: dict[str, "ResolvedStruct"]) -> dict[str, set[str]]:
	"""`invalidating_members`, worked out."""
	found: dict[str, set[str]] = {name: set() for name in structs}

	#: member name -> the struct it holds, per struct, so a dotted path read
	#: in one struct can be marked in the struct that owns the member.
	nested: dict[str, dict[str, str]] = {}
	for name, struct in structs.items():
		nested[name] = {
			local_name(struct, placement): placement.type_name
			for placement in members_in_scope(struct)
			if placement.type_name is not None
			and placement.type_name in structs}

	held = {inner for holds in nested.values() for inner in holds.values()}
	for name, struct in structs.items():
		if name in held:
			found[name].update(
				entry.placement.version_field for entry in struct.entries
				if entry.placement.since and entry.placement.version_field
				and own_version(struct, entry.placement))
		members = members_in_scope(struct)
		locals_ = [local_name(struct, placement) for placement in members]
		regions = [f"{local}." for local, held in zip(locals_, members)
		           if held.kind in ("sealed", "coded")]

		for index, other in enumerate(members):
			# Inside a region a sibling is named without the region's name
			# (26.1467), so an earlier member answers to both spellings.
			inside = [region for region in regions
			          if locals_[index].startswith(region)]
			# An argument the parent hands a child (0068) is read where
			# the child's extent is: a write to the field it names can
			# move every member after the child, as a length can. All of
			# them, not only `[stream]` ones -- a meaning-only argument
			# moves nothing, and invalidating on it is the safe side.
			sources = [other.size_expr, other.located,
			           *(source for _, source in other.arguments)]
			named   = ({other.sized_by} if other.sized_by
			           and other.sized_by != "remaining" else set())
			# Whether the arms' MAXIMA differ is not the question: two arms
			# of text have none, and two of one maximum still end where
			# their own bytes say (26.1747). A variant sized in bytes ends
			# where it did, and is named where its arms differ because a
			# view of the arm that was is a view of the wrong member.
			if other.discriminant and not other.is_fixed_size \
					and (len(other.arm_widths) > 1
					     or not (other.sized_by or other.size_expr)):
				if re.fullmatch(r"[\w.]+", other.discriminant):
					named.add(other.discriminant)
				else:				# an expression's fields (26.1882)
					sources.append(other.discriminant)
			# Whether the run goes on is asked of each element, so the
			# field the condition reads belongs to the element's setters.
			element = structs.get(other.type_name or "")
			if other.repeat_while is not None and element is not None:
				found[element.name].update(
					leaf for leaf in (local_name(element, deep)
					                  for deep in own_members(element))
					if leaf and _names_a_field(str(other.repeat_while), leaf))

			shared = _holds_the_continuation(members, index)
			if shared is not None:
				named.add(local_name(struct, shared))
			# What a member of an arm says is there by what chooses the arm.
			arms_read = {one.name: one for one in members[:index]
			             if one.kind == "variant"} \
				if any("[" in source for source in sources if source) else {}
			sources += [arms_read[run].discriminant for run in sorted({
				run for source in sources
				for run, _ in elements_named(source or "")})
				if run in arms_read]

			for source in [*sources, *(sorted(named) if inside else ())]:
				if not source:
					continue
				for local in locals_[:index]:
					spelled = [local, *(local[len(region):]
					                    for region in inside
					                    if local.startswith(region))]
					if any(one and _names_a_field(source, one)
					       for one in spelled):
						named.add(local)
				# A dotted path reaches into a nested struct, and the
				# member it names belongs to that struct's own setters.
				# Inside a region it is named without the region (26.1833).
				for holder, inner in nested[name].items():
					spelled = [holder, *(holder[len(region):]
					                     for region in inside
					                     if holder.startswith(region))]
					for deep in own_members(structs[inner]):
						leaf = local_name(structs[inner], deep)
						if leaf and any(_names_a_field(source, f"{one}.{leaf}")
						                for one in spelled):
							found[inner].add(leaf)
				# An element's field is set through the element's own view,
				# each struct on the way to it having a setter (26.1895).
				for run, path in elements_named(source):
					at = nested[name].get(run) or next(
						(nested[name][f"{one}{run}"] for one in inside
						 if f"{one}{run}" in nested[name]), None)
					arm = arms_read.get(run)
					if "." in run:
						# A nested struct's, `h.table[k].len` (26.1939).
						at = name
						*above, run = run.split(".")
						for step in above:
							at = nested[at][step]
						arm = next((one for one in members_in_scope(structs[at])
						            if one.kind == "variant"
						            and one.path == f"{at}.{run}"), None)
						if arm is None and not path:
							found[at].add(run)
						holds = at
						at    = nested[at].get(run)
					else:
						holds = name
					if arm is not None:
						# A number in an arm has no setter in any language;
						# a field of a struct there is that one's to set
						# (26.1896).
						step, _, path = path.partition(".")
						at = next((one.type_name for one
						           in structs[holds].layout.placements
						           if one.path == f"{arm.path}.{step}"
						           and one.type_name in structs), None)
					while at is not None and path:
						found[at].add(path)
						step, _, path = path.partition(".")
						at = nested[at].get(step)

			for local in named:
				if local in locals_[:index]:
					found[name].add(local)
					continue
				if "." not in local:
					continue
				# A dotted driver is marked in BOTH structs, and the pair is
				# not redundant. The member belongs to the nested struct, so
				# its own setter is the one that has to invalidate -- and
				# the ENCLOSING struct emits a setter for it too, reached
				# through the outer view (`situ_message_hdr_length_set`),
				# which would otherwise have vanished when this stopped
				# reading `sized_by`'s dotted path. Removing an accessor is
				# not what a fix to 12.3 is for.
				found[name].add(local)
				holder, _, leaf = local.partition(".")
				owner = nested[name].get(holder)
				if owner is not None:
					found[owner].add(leaf)
	return found


def fields_named(struct: ResolvedStruct, source: str) -> list[Placement]:
	"""The fields an expression written in this struct reads.

	The same question `_over_fields` answers when it substitutes a field
	into an emitted expression, answered once here because four backends
	now need the LIST rather than the rendering: a located member's
	accessor has to refuse where the frame does not reach the field its
	offset is computed from, and each backend spells that bounds test its
	own way (26.654).

	Set by the copyright holder after `Probe.LOCATED` found the four
	answering `ok=1` over a frame that cannot reach the offset field --
	serving two real bytes from offset 0, because the unreadable field
	read as zero.

	"""
	named: dict[str, tuple[Placement, ...]] \
		= struct.facts.setdefault("fields_named", {})
	if source not in named:
		named[source] = tuple(
			placement for placement in _readable(struct)
			if local_name(struct, placement) in source
			and _names_a_field(source, local_name(struct, placement)))
	return list(named[source])


def fields_placing(struct: ResolvedStruct,
		placement: Placement) -> list[Placement]:
	"""The fields a member placed by `at` is found from, which the frame has
	to hold: 26.654's question. Not what it reads of a run's element or of an
	arm, which is 0 where it is not there (26.1895) and so a place whatever
	the frame holds; asking room for a first element, an empty table as the
	last of a frame placed nothing (26.1947). What picks the element counts.
	"""
	def asked(source: str) -> str:
		indexes: list[str] = []

		def read(_: str, index: str) -> str:
			indexes.append(asked(index))
			return ""

		return " ".join([with_elements(source, read)[0], *indexes])

	return fields_named(struct, asked(placement.located or ""))


@once
def _at_each_depth(struct: ResolvedStruct
		) -> Mapping[str, tuple[Placement, ...]]:
	held: dict[str, list[Placement]] = {}
	for entry in struct.entries:
		held.setdefault(entry.placement.path.rpartition(".")[0],
		                []).append(entry.placement)
	return {path: tuple(members) for path, members in held.items()}


def directly_under(struct: ResolvedStruct,
		member: Placement) -> list[Placement]:
	"""The entries one step below a member: a variant's arms, for one."""
	return list(_at_each_depth(struct).get(member.path, ()))


#: Functions a size expression may call that read nothing but their
#: arguments, so a length built from them is readable once its fields are.
#: `sum` and `popcount` are absent on purpose: each reads a run.
_PURE_CALLS = frozenset({"min", "max", "align_up", ast.LOOKUP})


def length_readable_from(struct: ResolvedStruct, placement: Placement,
		structs: Container[str], counted: bool = False,
		constants: Container[str] = ()) -> int | None:
	"""How many bytes `required` needs before it can read this member's
	length, where that is fewer than the bytes before the member.

	26.693 asked whether `required` should read every length that is
	readable, so that the first answer is the last; the copyright holder
	answered yes (26.946). Before, each backend read a length only once
	every byte before the member had arrived -- `udp_header.payload`'s
	length ends at offset 6 and was read from 8, so a six-byte prefix was
	told 8 and the next ask learned 65535.

	Answered only where the answer is certain: a plain sized member, whose
	expression names fields at static offsets and calls nothing that reads
	a run. Anything else -- a varint, a delimiter, a nested struct, a
	variant, a run walked element by element, a field placed by the data,
	a constant or an argument this cannot see the bytes of -- answers
	None, and the backend keeps the guard it had.

	`counted` asks the same of a counted run of records, whose COUNT is
	the expression: the walk then credits each element it has not reached
	with its floor, from the moment the count is readable rather than from
	the run's base (dnsname's four counts sit in its twelve-byte header).
	"""
	# `sized_by` alone where the length is a bare field: `u8 d[n]` carries
	# no `size_expr`, and missed arp's four address runs until it was read.
	source = placement.size_expr or placement.sized_by
	if placement.kind in ("coded", "sealed") and not placement.delimiters:
		return _region_readable_from(struct, placement, structs, constants)
	if not source or placement.varint is not None or placement.delimiters \
			or placement.kind == "variant" \
			or (placement.type_name in structs and not counted):
		return None
	return fields_end(struct, str(source), constants)


def _region_readable_from(struct: ResolvedStruct, region: Placement,
		structs: Container[str], constants: Container[str]) -> int | None:
	"""The same of a region, whose length is its interior's through a codec:
	once every field that sizes the interior is in. A DTLS record's `length`
	ends at thirteen bytes and its sealed body begins at twenty-one, and a
	reader was told thirty-seven until then (26.1384)."""
	prefix = region.path + "."
	ready  = 0
	for held in struct.layout.placements:
		if not held.path.startswith(prefix) or held.kind == "element" \
				or "." in held.path[len(prefix):]:
			continue
		if held.since is not None:
			return None
		if held.is_fixed_size:
			continue
		reach = length_readable_from(struct, held, structs,
		                             constants=constants)
		if reach is None:
			return None
		ready = max(ready, reach)
	return ready or None


def sized_arm_readable(struct: ResolvedStruct, member: Placement,
		structs: Container[str], chosen: int | None,
		constants: Container[str] = ()) -> bool:
	"""Whether a variant's framing may measure this arm by its length.

	A byte run the data or the caller sizes, beside arms that frame
	themselves (26.1182): its length is read once the discriminant is, so
	it may read only bytes the discriminant's guard has established -- none
	at all, or none past `chosen`. C's and C++'s reads in `required` are
	not bounds-checked, and Rust holds to the same so the three agree. A run
	of records of one size is measured as readily, by its count.

	Where the guard knows no number it stands where the variant begins, with
	all there is to read in front of it. Declined there, `u8 d[b]` beside a
	list that had not met its delimiter was the variant's extent again, and
	the message was whole in three of four (26.2107).
	"""
	if chosen is None:
		return True
	readable = length_readable_from(struct, member, structs,
	                                counted=member.type_name in structs,
	                                constants=constants)
	if readable is None:
		return False
	return readable == 0 or (chosen is not None and readable <= chosen)


def discriminant_is_placed(struct: ResolvedStruct,
		variant: Placement) -> bool:
	"""Whether a variant's discriminant reads a member of no static offset.

	Such a getter measures what is in front of it and guards its own read,
	so a check holds it once (26.1211) and asking it before each arm's
	accessor costs nothing; at a static offset it is one more read for the
	arm that is present, which C++'s and Rust's HPACK blocks paid (26.1215).
	"""
	names = set(re.findall(r"[A-Za-z_]\w*", variant.discriminant or ""))
	return any(one.path == f"{struct.name}.{one.name}"
	           and one.name in names and one.offset_bits is None
	           for one in struct.layout.placements)


def discriminant_readable_from(struct: ResolvedStruct, placement: Placement,
		constants: Container[str] = ()) -> int | None:
	"""How many bytes `required` needs before it can choose a variant's arm.

	`length_readable_from` for what chooses and measures the arm (26.946):
	ID3's `id3_tag` chooses its extended header by a flag ending at byte 6,
	and was told nothing about the arm until the header began at 10.
	"""
	if placement.kind != "variant" or not placement.discriminant:
		return None
	# A variant that states its size is measured by that size alone,
	# whichever arm it holds: PNG's `body[length]` is `length` bytes, and
	# guarding on `kind` made `required` answer 12 for seven bytes and
	# then twelve plus the length for eight, a need it could have stated
	# once `length` arrived (26.1492).
	if placement.size_expr is not None:
		return fields_end(struct, placement.size_expr, constants)
	# Every expression measuring the variant, not the discriminant alone:
	# flac's arms are sized by `length`, which ends three bytes past the
	# type, and guarding on the type let the arm's framing read `length`
	# from a one-byte buffer -- ASan's heap-buffer-overflow, on the first
	# run of the sweep.
	end = 0
	for source in _sources_read(struct, placement):
		reach = fields_end(struct, source, constants)
		if reach is None:
			return None
		end = max(end, reach)
	return end


def peeked_at_the_cursor(struct: ResolvedStruct,
		placement: Placement) -> int | None:
	"""The bytes a variant's discriminant reads where framing's cursor
	stands, when `discriminant_readable_from` cannot say where it ends.

	`peek u8 kind skip;` straight before its variant: the lead puts the
	discriminant at a scanned offset, and the peek spans nothing, so it is
	the variant's first byte -- at the cursor. `required` guarded the
	variant with `have < pos` and so read a discriminant that had not
	arrived as zero; with `default: error` no arm matched, and an empty
	buffer, or one of whitespace alone, was a whole message in all four
	backends (found 2026-11-24, fixed 2026-11-26).
	"""
	if placement.kind != "variant" or not placement.discriminant:
		return None
	members = own_members(struct)
	at = next((index for index, held in enumerate(members)
	           if held.path == placement.path), None)
	if not at:
		return None
	held = members[at - 1]
	if not held.peek or held.offset_bits is not None \
			or held.scalar is None or held.varint is not None \
			or local_name(struct, held) != placement.discriminant.strip():
		return None
	return -(-held.scalar.bits // BITS_PER_BYTE)


def names_written(source: str) -> list[str]:
	"""The names in an expression's text, in which `0x7f` is a number: read
	as the name `x7f`, it was one nothing knows, and a discriminant masked
	with it was taken for one that cannot be read ahead (26.2030)."""
	return re.findall(r"(?<![\w.])[A-Za-z_][\w.]*", source)


def fields_end(struct: ResolvedStruct, source: str,
		constants: Container[str]) -> int | None:
	"""Where the last byte an expression reads ends, if it reads only
	scalars at static offsets and calls nothing that reads a run.

	A named constant reads no bytes -- `kv.alpha + n` must guard where
	`17 + n` does, or the generated code depends on how a constant was
	spelled, which `test_an_enum_member_folds_like_the_literal_it_is`
	refuses. A field of the same spelling still wins, as in the renderers.
	"""
	named = fields_named(struct, source)
	if not named or "[" in source:	# an element of a run (26.1895)
		return None
	allowed = {local_name(struct, field) for field in named} | _PURE_CALLS
	for token in names_written(source):
		if token not in allowed and token not in constants:
			return None
	end = 0
	for field in named:
		# A parameter is the caller's, and in hand before any byte is:
		# HTTP/2's prioritized field block is five fixed bytes and the rest
		# of the length its parent hands it, and `required` waited for the
		# five before reading a length that needed none of them (26.1182).
		if field.parameter:
			continue
		if field.offset_bits is None or field.frame_relative \
				or field.scalar is None or field.varint is not None \
				or field.located is not None or field.since is not None \
				or field.radix:
			return None
		bits = field.offset_bits + field.size_bits
		end = max(end, -(-bits // BITS_PER_BYTE))
	return end


def version_readable_from(field: Placement) -> int | None:
	"""Where a `[version]` field's own bytes end (26.950).

	`required` framed a versioned struct behind a guard on every member the
	versions share, so `edges.versioned` -- `u8 ver; u16 length;` -- was
	told 3 with its version in hand, and 9 a byte later. The version is
	readable once its own bytes are, which is what each backend guards on
	now; while it is short the answer is still the shared members. A version
	handed down (26.1793) is no byte of the struct's, and known from the start.
	None for one the data places: every member before the first versioned one
	is here by then, and that is the total `required` has (26.1795).
	"""
	if field.parameter:
		return 0
	if field.offset_bits is None:
		return None
	return -(-(field.offset_bits + field.size_bits) // BITS_PER_BYTE)


def located_value(placement: Placement) -> bool:
	"""Whether a member placed by `at` gets a value getter beside its bytes.

	A scalar placed by `at` was exposed by every backend as one byte run of
	the message and never as the number its type declares (26.959). The
	getter reads through the byte accessor, so the bounds check stays in one
	place. It is emitted for one plain integer of 8, 16, 32 or 64 bits, big
	or little, whose whole size is that scalar's -- `u8 blob[h.count] at
	h.where` is a run of them, not a value -- which one load reads in every
	backend; an
	enum-typed one, a text number, a float, a bit field and a native-order
	one keep their bytes alone.
	"""
	scalar = placement.scalar
	return (placement.located is not None and scalar is not None
	        and placement.type_name == scalar.name
	        and placement.radix is None and placement.array_count is None
	        and placement.sized_by is None and not placement.size_expr
	        and placement.is_fixed_size and placement.size_bits == scalar.bits
	        and not placement.delimiters and placement.marker is None
	        and (scalar.bits == BITS_PER_BYTE
	             or placement.endian in (ast.Endian.BIG, ast.Endian.LITTLE))
	        and not scalar.is_bit_packed and scalar.bits in (8, 16, 32, 64)
	        and scalar.kind in (ScalarKind.UINT, ScalarKind.SINT))


def located_raw(placement: Placement) -> bool:
	"""Whether `validate` can read a member placed by `at` as one integer.

	`located_value`'s shape with an enum type allowed: an enum has no
	public `_value` getter, each backend typing one its own way (26.959),
	but its bytes are one plain integer of its backing width, and
	`validate` has to read it to refuse a value the enum does not name --
	which both walkers do and no backend did (26.971).

	Any whole number of bytes, in any order and packed decimal too, since
	26.1385: a `u24 w at n [max = 9]` had its bound in the schema, in the
	map and in both walkers, and no backend asked it.
	"""
	scalar = placement.scalar
	return (placement.located is not None and scalar is not None
	        and placement.radix is None and placement.array_count is None
	        and placement.sized_by is None and not placement.size_expr
	        and placement.is_fixed_size and placement.size_bits == scalar.bits
	        and not placement.delimiters and not scalar.is_bit_packed
	        and scalar.bits % BITS_PER_BYTE == 0
	        and (scalar.is_bcd
	             or scalar.kind in (ScalarKind.UINT, ScalarKind.SINT)))


def placed_checks(structs: dict[str, ResolvedStruct],
		tokens: Mapping[str, ast.TokensDecl], struct: ResolvedStruct,
		placement: Placement) -> tuple[str, ...]:
	"""What `validate` asks of a member placed by `at` that `located_raw`
	does not cover, in the order it asks: a run's "pinned" bytes, "digits",
	"text" (an encoding, a terminator), "token", "chars", "matches" and
	"ascending", and a float's bounds, "number" (26.1842).

	Decided here so that each backend fetches the bytes once, through the
	member's own accessor, and hands them to the checks it makes of a run in
	the frame. The message has to hold a member with any of these but
	"digits", which its type says and nobody states: `placed_held`.
	"""
	from situc import chars, grammar

	scalar = placement.scalar
	if placement.located is None or placement.since is not None \
			or scalar is None or placement.kind != "field" \
			or not is_own_member(struct, placement) \
			or placement.type_name in structs or scalar.is_bit_packed \
			or scalar.bits % BITS_PER_BYTE:
		return ()
	named = {attr.name for attr in placement.attrs}
	if placement.array_count is None and not data_sized(placement):
		return ("number",) if scalar.kind is ScalarKind.FLOAT \
			and named & {"must_eq", "min", "max"} else ()
	token = tokens.get(placement.type_name or "")
	asked = (
		("pinned", pinned_runs(placement) is not None),
		("digits", scalar.is_bcd),
		("text", bool(named & {"encoding", "nul_terminated"})),
		("token", token is not None
		 and token.effective_default is ast.EnumDefault.ERROR),
		("chars", chars.of(placement.attrs) is not None),
		("matches", "matches" in named),
		("ascending", isinstance(run_ordering(structs, placement),
		                         RunOrdering)),
	)
	return tuple(kind for kind, there in asked if there)


def placed_held(checks: tuple[str, ...]) -> bool:
	"""Whether a message that does not hold the placed member these are
	asked of is refused: not for the digits of a packed-decimal run alone,
	which nobody states and which its accessor refuses (26.1842)."""
	return checks != ("digits",)


def member_named(struct: ResolvedStruct, name: str) -> Placement:
	"""The struct's own member of that name, which `situ_tally_x` counts."""
	return next(entry.placement for entry in struct.entries
	            if entry.placement.path == f"{struct.name}.{name}")


def summed_width(placement: Placement) -> int:
	"""How many bytes each element `sum(run)` adds is (26.896, 26.949).

	A text number's elements are its characters -- 8.6.2's "a width is
	digits, not elements" -- so `sum(mode)` over `octal u32 mode[8]` adds
	eight bytes. Reading the scalar's width instead added eight `u32`s, 32
	bytes from an 8-byte field, which is how a `when` over ustar's header
	checksum came out wrong in every backend.
	"""
	if placement.radix is not None:
		return 1
	return (placement.element_bits or BITS_PER_BYTE) // BITS_PER_BYTE


def nested_floor(structs: dict[str, ResolvedStruct],
		placement: Placement) -> int:
	"""What a single nested struct member adds to `required`'s answer
	before any of its bytes have arrived.

	The guard before a variable member answered `at`, which counts the
	fixed members and none of the variable ones, so `record { u8 kind;
	stamp taken; str name; }` was told 7 for six bytes and 9 for seven:
	`str`'s own two bytes were knowable without reading anything, and
	26.946's sweep found that in six structs. The figure is
	`framing_floor`, which is never above what the nested struct's own
	`required` answers for an empty buffer -- so the answer after the
	guard, which adds that, cannot fall below this one.

	A `while` run of records owes one element's floor the same way: its
	condition is asked of an element already read, so the run holds at
	least one, and its walk asks for that element's floor the moment the
	run's base arrives. netlink's `attrs` was told 16 at fifteen bytes and
	20 at sixteen whatever the sixteenth byte held.

	Zero for everything else: a counted run is credited by its walk, a
	terminated run may hold no element at all, a variant and a sized
	member have their own branches, a plain run's floor is zero, and a
	struct that may be empty owes nothing.
	"""
	if placement.repeat_while is not None \
			and placement.type_name in structs:
		return framing_floor(structs, structs[placement.type_name])
	if placement.kind == "variant" or placement.array_count is not None \
			or placement.size_expr or placement.sized_by \
			or placement.type_name not in structs \
			or is_run(placement, structs) \
			or is_counted_run(structs, placement):
		return 0
	# One that no fixed byte opens is credited with one only where it cannot
	# be none: `number(bytes = 0)`, a variant over its argument whose arm is
	# empty, is no byte of the message, and crediting it had `required` ask
	# for bytes past a whole one (26.1775). One that peeks at its first byte
	# has it, whatever its arms are: a JSON value.
	held = structs[placement.type_name]
	if held.layout.size_bytes or any(
			one.peek and one.from_end is None for one in own_members(held)):
		return framing_floor(structs, held)
	return 0


def _names_a_field(source: str, local: str) -> bool:
	"""Whether an expression's source reads the field called `local`.

	The same match every backend makes when it substitutes a field into an
	emitted length, bounded to whole identifiers so that `n` does not match
	`nlattr` and `len` does not match `length`.
	"""
	return re.search(rf"(?<![A-Za-z0-9_.]){re.escape(local)}"
	                 rf"(?![A-Za-z0-9_])", source) is not None


def occupies_fixed_bytes(placement: Placement) -> bool:
	"""Whether this member contributes a CONSTANT to an offset chain.

	Not the same question as `is_fixed_size`, and `skip` is what separated
	them. A member's SIZE is how many bytes its value occupies; its SPAN is
	how far the next member is from where this one started. Those were one
	number until a lead could precede a member: `u8 kind skip` is one byte
	of value at every offset it ever lands on, and the whitespace in front
	of it is part of what the member occupies.

	So the accessors go on asking `is_fixed_size` -- they read one byte --
	and everything that ADDS UP members asks this. Three shared functions
	do that (`preceding_parts`, `offset_plan`, `extent_parts`) and four
	backends read all three, which is why the fix is one predicate here
	rather than a condition in twelve places.
	"""
	return placement.is_fixed_size and not placement.skip


def has_a_versioned_arm(struct: "ResolvedStruct", placement: Placement
		) -> bool:
	"""Whether a variant has an arm a message's version can predate.

	Such an arm is ABSENT in a message whose version predates it, and
	frames as no bytes (26.947) -- the copyright holder's answer to the
	versioned arm, which every reader framed as present: `versioned_arm`
	with `rev = 1` and `pick = 2` was told 3 bytes by `required` while
	`view` and `validate` both accepted 2. So the variant is not a fixed
	span however equal its arms are, and is measured through
	`_variant_length`, which gates the arm on the version.
	"""
	return placement.kind == "variant" and any(
		member is not None and member.since is not None
		for _, member in arm_members(struct, placement))


def spans_a_constant(struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether a walk may step over this member by a number: of one size,
	and there whatever the message's version. A walk counting a variant of
	equal arms, one of them `[since]`, stood past the end of an older
	message (26.1790)."""
	return occupies_fixed_bytes(placement) \
		and not has_a_versioned_arm(struct, placement)


def in_an_own_arm(struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether it IS an arm of one of the struct's own variants."""
	return any(member is not None and member.path == placement.path
	           for held in own_members(struct) if held.kind == "variant"
	           for _, member in arm_members(struct, held))


def carried_arm(struct: "ResolvedStruct", placement: Placement
		) -> Placement | None:
	"""The arm of a variant `versions.carry` made, which is the `[since]`
	member the author wrote; None for every other placement."""
	if placement.kind != "variant":
		return None
	return next((member for _, member in arm_members(struct, placement)
	             if member is not None and member.name.startswith(HELD)), None)


def as_a_member(struct: "ResolvedStruct", placement: Placement) -> Placement:
	"""A carried member's arm as the member of the struct it was written as,
	at its variant's place and with no version of its own (26.1792); any
	other placement as it is.

	What a backend emits for a member of that shape is right for this one
	wherever the message has it, so a caller emits that and asks the version
	in front of it, once, rather than teaching each shape a second time.
	"""
	if not placement.name.startswith(HELD):
		return placement
	variant = next(held for held in struct.layout.placements
	               if placement.path == f"{held.path}.{placement.name}")
	return dataclasses.replace(
		placement, name=variant.name, path=variant.path, since=None,
		attrs=tuple(attr for attr in placement.attrs if attr.name != "since"))


def brought_at_once(struct: "ResolvedStruct",
		tail: tuple[Placement, int, tuple[tuple[int, int], ...]] | None,
		fixed: Mapping[int, int],
		) -> tuple[Placement, int, tuple[tuple[int, int], ...]] | None:
	"""`versioned_tail`, with the bytes of the carried members whose size the
	schema says put in: `fixed`, by the version that brings them.

	`required` owes them all as soon as the version says so, and before it
	reads a length: `u8 n [since = 2]; u8 d[n] [since = 2];` asked of one byte
	owed that byte and no more, and a caller was told to read none (26.1790).
	"""
	if not fixed:
		return tail
	field = tail[0] if tail else next(
		held for held in struct.layout.placements
		if any(held.path == f"{struct.name}.{arm.version_field}"
		       for arm in (carried_arm(struct, one)
		                   for one in struct.layout.placements) if arm))
	steps = dict(fixed)
	for since, added in tail[2] if tail else ():
		steps[since] = steps.get(since, 0) + added
	return field, tail[1] if tail else 0, tuple(sorted(steps.items()))


@once
def _holders(struct: "ResolvedStruct") -> frozenset[str]:
	"""The paths of the members, arms and runs that are a struct each. A
	variant is none: its arms are this struct's own, and a `[since]` run is
	carried as the arm of one (26.1876)."""
	return frozenset(entry.placement.path for entry in struct.entries
	                 if entry.placement.type_name is not None
	                 and entry.placement.kind != "variant")


def of_a_struct_inside(struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether a placement is a member of a struct this one holds, whose own
	version says what is there. By the path and not by the version's name,
	which the two may share."""
	holders = _holders(struct)
	parts   = placement.path.split(".")
	return any(".".join(parts[:upto]) in holders
	           for upto in range(2, len(parts)))


def own_version(struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether the version a `[since]` member asks is this struct's own field,
	and not one of a struct inside it."""
	return not of_a_struct_inside(struct, placement) \
		and any(held.path == f"{struct.name}.{placement.version_field}"
		        for held in struct.layout.placements)


def keeps_its_accessors(structs: "Mapping[str, ResolvedStruct]",
		placement: Placement) -> bool:
	"""Whether a carried arm is of a shape no arm has accessors for, and so
	has its member's own: a run of structs, a varint or a run of them, a
	number written as text."""
	return placement.name.startswith(HELD) \
		and (placement.varint is not None
		     or placement.radix is not None
		     or placement.type_name in structs
		     and (placement.array_count is not None
		          or placement.sized_by is not None
		          or bool(placement.size_expr)
		          or placement.repeat_while is not None
		          or bool(placement.delimiters)))


#: Stands for the `_count` a caller asks while the text is being written, so
#: that `counts_apart` can tell it from the one the walks read.
ASKED_COUNT = "\x00count"


def counts_apart(text: str, stems: "Iterable[str]") -> str:
	"""Generated text with each versioned run's own count as `_elements`.

	Its member's accessors and walks read `<stem>_count` with no way to be
	refused, and the name belongs to the accessor a caller asks, which
	refuses an older message (26.1792). Told apart here, over the text,
	rather than at each of the places that spell one.
	"""
	for stem in stems:
		text = re.sub(rf"(?<!\w){re.escape(stem)}_count\b",
		              f"{stem}_elements", text)
	return text.replace(ASKED_COUNT, "_count")


def checked_as(structs: "Mapping[str, ResolvedStruct]",
		struct: "ResolvedStruct", entry: Resolved
		) -> tuple[Resolved | None, Placement | None]:
	"""The entry whose checks `validate` writes for this one, and the arm
	whose version they are asked under, or None for every version.

	A carried member that keeps its accessors is checked as the member, once
	and where its variant stands; its arm says nothing more.
	"""
	arm = carried_arm(struct, entry.placement)
	if arm is not None and keeps_its_accessors(structs, arm):
		held = next(one for one in struct.entries if one.placement is arm
		            or one.placement.path == arm.path)
		return dataclasses.replace(
			held, placement=as_a_member(struct, arm)), arm
	if keeps_its_accessors(structs, entry.placement):
		return None, None
	return entry, None


def carried_end(member: Placement) -> int | None:
	"""Where a carried member of one size at one place ends, for `validate`
	to ask of the frame, or None where its own checks ask.

	The struct's minimum covers any other member at a constant offset, and so
	none of their checks looks; a version's member is not in it (26.1853).
	"""
	if member.offset_bits is None or not member.is_fixed_size:
		return None
	return -(-(member.offset_bits + member.size_bits) // BITS_PER_BYTE)


def one_group_each(groups: list[tuple[str, list[str]]]
		) -> list[tuple[str, list[str]]]:
	"""A refusal's groups, each name once: a carried member's variant and
	its arm are both the member (26.1792), and a member has one id."""
	kept: list[tuple[str, list[str]]] = []
	where: dict[str, int] = {}
	for name, lines in groups:
		at = where.get(name) if name else None
		if at is None:
			where[name] = len(kept)
			kept.append((name, lines))
			continue
		for gone, _ in kept[at + 1:]:
			where.pop(gone, None)
		joined = [line for _, held in kept[at:] for line in held]
		kept[at:] = [(name, joined + lines)]
	return kept


def peek_floor(struct: "ResolvedStruct") -> int:
	"""The bytes this struct's own peeks read, which framing has to see first.

	A peek spans nothing, so the running total framing checks against stays at
	zero: `required` over no bytes read the first byte to choose an arm.
	"""
	return max((-(-(held.offset_bits + held.size_bits) // BITS_PER_BYTE)
	            for held in own_members(struct)
	            if held.peek and held.offset_bits is not None
	            and held.from_end is None), default = 0)


def recursion_is_not_in_the_minimum(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> bool:
	"""Whether a nested member closes a cycle, so the minimum leaves it out.

	A struct of CBOR's `tagged` needs its content, and the solver counts a cycle
	as nothing, so a buffer of the minimum holds no message to break.
	"""
	return any(held.kind == "field" and held.array_count is None
	           and held.type_name in structs
	           and descends(structs, struct, held.type_name)
	           for held in own_members(struct))


def selected_by_a_peek(struct: "ResolvedStruct",
		placement: Placement) -> bool:
	"""Whether a peeked member reads this member's own bits.

	Then a value this does not admit is a value of another arm and no refusal:
	HPACK's `size_update.pattern` is the top of the kind its arm was chosen by,
	and breaking it makes a valid literal. The struct holding the member says
	what a pin means, where no arm stands between it and the bytes.
	"""
	start = placement.offset_bits
	if start is None:
		return False
	return any(held.peek and held.offset_bits is not None
	           and held.path != placement.path
	           and held.offset_bits < start + placement.size_bits
	           and start < held.offset_bits + held.size_bits
	           for held in struct.layout.placements)


def must_end(placement: "Placement") -> bool:
	"""Whether `validate` requires a run to have ended by its own rule.

	A frame that stops first cut the run short (26.926), and `| end` says it
	may stop one, as netlink's attributes run to the end of their message
	(26.927).
	"""
	if placement.repeat_while is not None:
		return not placement.repeat_or_end
	return must_be_terminated(placement)


def capped_tests(lines: list[str], placement: "Placement", frame: str,
		run: str) -> list[str]:
	"""What a walk over a run of records `until D max N` asks of the frame, asked
	of the run's own end where it has a cap: whether another element may
	start, a terminator stands and an element fits. An element is still
	given the frame to be measured in."""
	if placement.delimiter_cap is None or not placement.delimiters:
		return lines
	return [line.replace(frame, run) if "size > " in line
	        or line.lstrip("\t").startswith("while ")
	        or f"<= {frame}" in line else line for line in lines]


def capped_walk(lines: list[str], placement: "Placement", starts: str,
		declared: str, frame: str, run: str) -> list[str]:
	"""A walk over a run of records `until D max N`, which ends within N bytes,
	terminator and all, as a scan does (26.2048).

	After the line that `starts` the walk comes the run's own end, as
	`declared`, CAP being N; and what follows asks for the `run`'s where it
	asked for the `frame`'s. Each walk of the run is put through this, so its
	count, its span and whether it ended are one answer: `SITU_X_SIZE_MAX`
	was short of messages all six readers took.
	"""
	if placement.delimiter_cap is None or not placement.delimiters:
		return lines
	made: list[str] = []
	for line in lines:
		made.append(line)
		bare = line.lstrip("\t")
		if bare.startswith(starts):
			made.append(line[:len(line) - len(bare)] + declared.replace(
				"CAP", str(placement.delimiter_cap)))
	assert len(made) == len(lines) + 1, (placement.path, lines)
	return capped_tests(made, placement, frame, run)


@dataclass(frozen=True)
class CappedFraming:
	"""How `required` frames a run of records `until D max N` (26.2053).

	The run ends N bytes on whatever arrives, so a message with no terminator
	in them is complete, and refused, and not waited for. `open_end` is one
	that may end there and be right: what it still needs is then no more than
	the members behind it and a byte more than is here.
	"""
	cap: int
	width: int
	open_end: bool

	@property
	def simple(self) -> bool:
		"""Whether the run ends where its terminator has no room."""
		return not self.open_end or self.width == 1


def capped_framing(placement: "Placement") -> CappedFraming | None:
	"""That, or None for a run that states no `max`."""
	if placement.delimiter_cap is None or placement.delimiter is None:
		return None
	return CappedFraming(placement.delimiter_cap, len(placement.delimiter),
	                     placement.delimiter_or_end)


def capped_scan(placement: "Placement", cursor: str | None) -> int | None:
	"""The bytes a scan looks at before `required` stops waiting for its
	terminator, where the scan starts at the `cursor` they count from."""
	return placement.delimiter_cap if cursor is not None else None


def unspent(placement: "Placement") -> int | None:
	"""How many of the bytes a scan has passed may be its terminator's, where
	that is left to what follows; None where it is the member's own.

	`before D` does not take D, so the bytes of it are the next member's and
	already in the total (26.2053)."""
	return None if placement.delimiter_consumed or not placement.delimiters \
		else max(map(len, placement.delimiters)) - 1


def asks_its_end(placement: "Placement") -> bool:
	"""Whether `validate` asks how a run ended: by its own rule, or -- for
	`| end` -- by that or at exactly the frame's end.

	`| end` lets the frame end a run (26.927), and nothing else: a run that
	stopped at an element it could not read, bytes after it, ended
	nowhere, and all six readers passed it with those bytes unread (fuzznet
	at its permit grammar, `grant grants[] while (1) | end`).
	"""
	return must_end(placement) or (placement.repeat_while is not None
	                               and placement.repeat_or_end)


def never_empty(structs: dict[str, "ResolvedStruct"],
		placement: Placement) -> bool:
	"""Whether one element of this run has bytes whatever the message says.

	A walk steps by an element's extent, and a varint the frame cuts short
	measures zero. A zero read as the end of the walk passed `01 ff` under
	`{ u8 n; e es[n]; u8 last; }` with `e { uvar v; }`, in all six readers, so
	a zero means the frame fell short unless the element can really be empty.
	"""
	element = structs.get(placement.type_name or "")
	return element is not None and not may_be_empty(structs, element.name)


def may_be_empty(structs: dict[str, "ResolvedStruct"], name: str,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Whether a message can hold this struct in no bytes at all.

	Not `layout.size_bits == 0`: a struct holding the recursion is given a
	minimum of zero, so CBOR's `pair` has one although each of its two
	`item`s is at least a byte. A map declaring two pairs over a key the
	frame cut short measured its first pair at zero and took it for an
	empty one -- `a2 19` validated in all six readers (26.1196). So the
	members are asked: a fixed byte, a nested struct that cannot be empty,
	or a variant none of whose arms can (`default: error` selecting no
	message, and so no size) makes the struct never empty. Where this cannot
	tell -- the struct reached again, a run that may hold nothing -- it says
	yes, the answer that leaves the walk as it was.
	"""
	back = leading_back(structs, name, seen) if name in structs else seen
	return _remembered(structs, "empty", name, False,
	                   lambda: _may_be_empty(structs, name, back), back)


def _may_be_empty(structs: dict[str, "ResolvedStruct"], name: str,
		seen: frozenset[str]) -> bool:
	"""`may_be_empty`, asked afresh."""
	struct = structs.get(name)
	if struct is None or name in seen:
		return True
	if struct.layout.size_bits > 0:
		return False
	seen = seen | {name}
	paths = {entry.placement.path: entry.placement for entry in struct.entries}
	for member in own_members(struct):
		if member.located is not None:
			continue		# elsewhere in the message, none of this one's
		if fixed_span_bits(member) > 0:
			return False
		if member.arm_cases:
			arms = [arm for arm in member.arm_cases
			        if arm.member is not None or arm.opaque]
			if arms and not any(
					arm.opaque or arm.member not in paths
					or may_be_empty(structs, paths[arm.member].type_name or "",
					                seen)
					for arm in arms):
				return False
			continue
		if classify(struct, member, structs) is Member.NESTED \
				and not may_be_empty(structs, member.type_name or "", seen):
			return False
	return True


#: The most bytes a short view is copied into for its extent (26.1449): a
#: stack buffer, so bounded. Past it the extent answers its prefix, as before.
PADDED_MOST = 256


def nested_reach(schema: ast.Schema, struct: "ResolvedStruct") -> int:
	"""How many bytes the numbers a struct's own lengths read through a
	nested one reach: `h one; u8 d[one.n];` reads `one.n` where the header is,
	with no check of its own, and an extent's guard covered only what the
	struct holds itself -- nothing at all here, `one` being of no one size
	(26.2015)."""
	written = next((one for one in schema.structs()
	                if one.name == struct.name), None)
	if written is None:
		return 0
	named = dotted_names(written)
	own   = f"{struct.name}."
	return max((-(-(one.offset_bits + max(one.scalar.bits, fixed_span_bits(one)))
	              // 8)
	            for one in struct.layout.placements
	            if one.offset_bits is not None and one.scalar is not None
	            and one.located is None and not one.parameter
	            and one.path.startswith(own)
	            and one.path[len(own):] in named), default = 0)


def padded_reach(struct: "ResolvedStruct", reach: int) -> int | None:
	"""How many bytes a short view is copied into, zero past its frame, so
	that C and C++ measure its extent as Rust and Python do -- or None,
	where the copy could not stand in for the view (26.1449).

	Every field of the struct's own at a static offset, peeks included: the
	extent and the offsets it calls read those without a bounds check, which
	the guard in front of it was there for (26.322). A field at a dynamic
	offset is read through a bounds check against the view's limit, which
	the copy keeps, and a nested struct guards its own. None where the
	struct takes an argument, which a copy of the bytes does not carry, and
	past `PADDED_MOST`."""
	own = f"{struct.name}."
	size = reach
	for placement in struct.layout.placements:
		if not placement.path.startswith(own) \
				or "." in placement.path[len(own):]:
			continue		# one a member takes is read here
		if placement.parameter:
			return None
		if placement.offset_bits is None or placement.size_bits is None:
			continue
		width = placement.size_bits
		if placement.scalar is not None:
			width = max(width, placement.scalar.bits,
			            fixed_span_bits(placement))
		size = max(size, -(-(placement.offset_bits + width) // 8))
	return size if size <= PADDED_MOST else None


def fixed_span_bits(placement: Placement) -> int:
	"""How many bits this member adds to an offset chain.

	The companion to `occupies_fixed_bytes`, and the same distinction one
	construct further on. That predicate exists because a lead separated a
	member SIZE from its SPAN; `peek` separates them again and in the other
	direction -- a peeked member's size is its scalar's and its span is
	nothing, because it is read at the cursor and not spent (0057).

	So the three functions that add members up ask this rather than reading
	`size_bits`, for the reason the predicate above gives: four backends
	read all three, and a rule stated at two of them is a member placed on
	top of another with nothing to report it.

	A `parameter` is the same separation taken all the way (0050): its size
	is its scalar's, because that is what bounds the argument's value, and
	its span is nothing, because it is not in the buffer at all. Stated
	here rather than in each backend for this function's own reason -- and
	it was found by running one: every offset chain counted the argument's
	width, so the member after a `parameter u8` was read one byte late in
	generated Python that was otherwise correct.
	"""
	return 0 if placement.peek or placement.parameter or placement.shares_byte \
		else placement.size_bits


def offset_plan(struct: "ResolvedStruct", members: Sequence[Placement],
		has_length: "Callable[[Placement], bool]") -> list[OffsetStep] | None:
	"""How to resolve every dynamic offset in one pass, or None.

	`_offset` resolves one member by summing what precedes it, so reading
	three members of an HTTP request line rescans the target twice. This is
	that sum once, for all of them -- the other half of what
	`access = Sequential` costs.

	None where some member's length cannot be computed: the offsets after it
	cannot be resolved in one pass any more than one at a time.

	The order and the arithmetic are shared; what a length expression *is*
	stays each backend's, being the one part that differs. A running constant
	is flushed where it belongs rather than summed up front -- a fixed member
	after a variable one is not part of the offsets before it, and totalling
	first put every recorded offset ahead of itself by the width of everything
	that followed.
	"""
	dynamic = {held.path for held in members
	           if held.offset_bits is None and held.located is None}
	if not dynamic:
		return []		# every offset is already a constant

	steps: list[OffsetStep] = []
	# In bits, flushed as bytes: a run of `bit` members is fixed and each
	# is under a byte, so a total kept in bytes summed radiotap's 32 present
	# bits as nothing and placed every member after them 4 bytes early.
	pending = 0

	def flush() -> None:
		nonlocal pending
		if pending:
			steps.append(OffsetStep("advance",
			                        size=-(-pending // BITS_PER_BYTE)))
			pending = 0

	for held in members:
		# One placed by `at` stands elsewhere and takes no room here: its
		# length was added to every offset behind it (26.1416).
		if held.located is not None:
			continue
		if held.path in dynamic:
			flush()
			steps.append(OffsetStep("record", held))
		pad = pad_alignment(held)
		if pad is not None:
			# A pad advances the running total to the next multiple, not by a
			# fixed size (0043). A *static* pad has a fixed `size_bits` and
			# takes the constant path below; only a dynamic one aligns.
			if held.offset_bits is not None:
				pending += held.size_bits
				continue
			flush()
			steps.append(OffsetStep("align", held, size=pad))
			continue
		if occupies_fixed_bytes(held):
			pending += fixed_span_bits(held)
			continue
		if not has_length(held):
			return None
		flush()
		steps.append(OffsetStep("advance", held))

	# Trailing advances move a total nobody reads again. Harmless in C and an
	# `unused_assignments` error in Rust, which builds under `-D warnings` --
	# and dead arithmetic either way.
	while steps and steps[-1].kind == "advance":
		steps.pop()

	return steps


def region_decodes(placement: Placement) -> bool:
	"""Whether a region's transform reaches a decode helper in a backend.

	A `coded` region always does. A `sealed` one does only when it is
	DELIMITED, because that is the path that reaches the scan-then-decode
	emitter of 13.6; a seal with no delimiter hands its bytes to the gate
	and calls nothing, which is what 26.514 settled for an extern impl.

	Here because C++ and Rust each declare the extern symbols they call,
	and each asked `kind == "coded"` -- a population that stopped matching
	the emitters the day `sealed ... until` became expressible. The header
	then called `my_sealed_stuffing_decode` and declared no such symbol
	(26.535).
	"""
	return bool(placement.codec) and (
		placement.kind == "coded"
		or (placement.kind == "sealed" and bool(placement.delimiters)))


def frame_cap(struct: "ResolvedStruct") -> Placement | None:
	"""The member whose declared `max` bounds this struct's whole frame.

	`u8 content[remaining] max 470` says the run reaches no further than
	470 elements, and such a run is the last member of its frame -- so the
	cap bounds the frame itself, and a view longer than it holds a run
	longer than the schema allows (0059).

	Here rather than in each backend because four of them plus both
	walkers must agree on when a longer frame is refused, and because the
	condition is easy to get one step wrong: a struct that merely HAS a
	maximum is still read out of a longer buffer quite legitimately. What
	licenses the refusal is that the bound was written down, which is what
	`remaining_cap` records and `size_max_bits` does not.
	"""
	for entry in own_entries(struct):
		if entry.placement.remaining_cap is not None:
			return entry.placement
	return None


def cap_count(structs: dict[str, "ResolvedStruct"],
		placement: Placement) -> int | None:
	"""The `N` of a `[remaining] max N` run whose elements differ in size.

	No number of bytes is N of them: `struct rec { u8 n; u8 d[n]; }` with
	`max 2` over five zero bytes is five elements, and every reader took them
	(26.1802). So `validate` walks at most N and refuses a frame with bytes
	left. None for elements of one size, and for `max 0`, both of which
	`cap_bytes` answers.
	"""
	if not placement.remaining_cap or placement.sized_by != "remaining":
		return None
	element = structs.get(placement.type_name or "")
	if placement.varint is not None \
			or element is not None and not element.layout.is_fixed_size:
		return placement.remaining_cap
	return None


def counts_a_cap(structs: dict[str, "ResolvedStruct"], name: str,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Whether a message of `name` can be within its largest size and past
	the `max` of a run in it: one of elements that differ in size, or one in
	an arm smaller than another arm. A buffer of the largest size, all zero,
	is then not a message of it (26.1802)."""
	struct = structs.get(name)
	if struct is None or name in seen:
		return False
	members = own_members(struct)
	arms    = [arm for member in members if member.kind == "variant"
	           for _, arm in arm_members(struct, member) if arm is not None]
	return any(cap_count(structs, one) is not None for one in members) \
		or any(one.remaining_cap is not None for one in arms) \
		or any(counts_a_cap(structs, one.type_name or "", seen | {name})
		       for one in (*members, *arms))


def cap_bytes(structs: dict[str, "ResolvedStruct"],
		placement: Placement) -> int | None:
	"""How many bytes a `[remaining] max N` run may take, or None.

	The cap counts ELEMENTS (0059), so this is the run's own maximum in
	bytes, which the walkers compare a frame against: a palette of `max
	256` three-byte entries is 768 bytes, and the four backends compared
	the 256 itself, refusing every PNG palette of more than 85 colours
	(26.1469). None where no cap was declared, or where the elements are of
	no one size, which are counted instead (`cap_count`).
	"""
	if placement.remaining_cap == 0 and placement.sized_by == "remaining":
		return 0
	if placement.remaining_cap is None or placement.sized_by != "remaining" \
			or placement.size_max_bits is None \
			or cap_count(structs, placement) is not None:
		return None
	return (placement.size_max_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE


#: The longest frame generated code can describe. Every length in the C and
#: C++ APIs is a `uint32_t` -- `view.limit`, the `have` a framer passes, the
#: `*need` it gets back -- so this is not a budget anybody chose but the
#: ceiling of what those types express.
FRAME_LENGTH_MAX = 0xFFFFFFFF


def enforceable_max(struct: "ResolvedStruct") -> int | None:
	"""This struct's maximum, where a frame length can hold it.

	`[max]` on every count and string gives a tree a computable maximum, and
	nothing says it is a 32-bit number: a `u32` count of structs each bounded
	at a megabyte reaches about 10^12 bytes, which is honest arithmetic and
	is 233 times what `view.limit` can hold.

	`raidcfgd` reported the constant -- `RCS_SNAPSHOT_SIZE_MAX
	9758327360018u`, which their consumer assigned to a `uint32_t` and
	truncated in silence (26.558). The arithmetic was right and emitting it
	beside a 32-bit API was not.

	Here rather than in each backend for `frame_cap`'s own reason: four of
	them ask it, and the answer decides both whether a constant may be
	published and whether a comparison against it can ever fire. GCC and
	clang refuse the second under `-Wtype-limits`, which `-Wextra` turns on
	and this project's own flags make an error -- so a schema in this state
	generated C that situc's own gate would not compile.
	"""
	most = struct.layout.size_max_bytes
	return most if most is not None and most <= FRAME_LENGTH_MAX else None


def bit_addressed_tag(placement: Placement) -> bool:
	"""A `tag` or `checksum` whose value is not a whole number of bytes.

	0046 let a checksum be a sub-byte scalar so that USB's token packet has
	a layout -- a five-bit CRC over eleven bits -- and no backend addresses
	one yet: reading five bits at bit 11 needs the bit-addressed form that
	record still owes. Until then the field places, the map describes it,
	and every generator that would hand out its bytes says so.

	Here rather than in each of them because seven asked the question and
	each answered it in its own words: four emitters, the check generator,
	the differential driver and the fuzz harness. C's `_count` divided by
	the element's byte width and gcc refused the header outright; the
	driver and the harness named accessors nothing had emitted. One
	predicate is what keeps the eighth from finding out the same way
	(26.371).
	"""
	return (placement.kind in ("tag", "checksum")
	        and placement.scalar is not None
	        and placement.scalar.is_bit_packed)


def covered_regions(struct: "ResolvedStruct", tag: Placement) -> list[Placement]:
	"""The regions one tag authenticates, in declaration order.

	`tag_covers` holds BARE region names, so the match is scoped to the
	tag's own struct -- the `(owner, region name)` key `layout` uses for
	coverage and `pack` for region ownership. Without the scope a struct
	that declares its own `authenticated body` while also holding a
	member whose type declares one gathered both, and `struct.entries`
	carries the nested one under a dotted path.

	That reached emitted code, which is why this is one function now
	rather than the same comprehension in two. `covered_run` returned
	`outer.body..outer.first.body` for a tag covering `outer.body`
	alone, and all four backends wrote the span it gave them:

	    static inline situ_err_t situ_outer_osig_covered(...)
	    {
	            uint32_t start = 0u;
	            uint32_t end   = 4u;      /* outer.body is 2 bytes */

	So the checksum ran over twice the bytes the schema declares. Every
	backend derives from here, so all four agreed with each other and
	the differential harness could not see it -- only the schema says
	otherwise (26.527).
	"""
	return regions_covered_by((entry.placement for entry in struct.entries),
	                          tag)


def covered_run(struct: "ResolvedStruct",
		tag: Placement) -> tuple[Placement, Placement] | None:
	"""The first and last region a tag authenticates, if they are contiguous.

	Only a contiguous run has a single byte range. Nested coverage is
	contiguous by construction and disjoint coverage of adjacent regions
	usually is, but nothing guarantees it -- so a gap is reported as no run
	rather than papered over with a range covering bytes the tag does not.

	Structural, so it is asked once: which regions, in what order, and whether
	each ends where the next begins. What the two endpoints are *called* is the
	backend's, because `view.limit` and `self.bytes.len()` are the same fact
	spelled four ways.
	"""
	run, _ = _covered_run(struct, tag)
	return run


def case_label(value: object) -> str:
	"""An arm's value as C and C++ compare one: unsigned where it can be.

	`-1u` is 4294967295, which an `i16` converts to and an `i64` does not:
	`case -1` over one was never chosen (26.1404). A negative label is a
	signed number, beside a discriminant `signed_discriminant` widens."""
	if isinstance(value, int) and value < 0:
		return ("(-9223372036854775807 - 1)" if value == -(1 << 63)
		        else str(value))
	return f"{value}u"


class Numbered(str):
	"""A rendered discriminant that is the number of an arm (26.2029), with
	what makes it each number beside it. Whoever asks for one arm asks that
	arm's own comparisons, where the number is all of them; whoever joins
	this into other text has the number, which says the same."""

	parts: dict[int, tuple[str, str]]


def numbered(variant: Placement, text: str,
		render: Callable[[str], str]) -> str:
	"""`text` with its parts, where a `case` of the variant has several
	values, each rendered as the whole was."""
	if variant.discriminant_written is None or not variant.discriminant:
		return text
	held = Numbered(text)
	held.parts = {number: (render(source), joins) for number, source, joins
	              in _numbered_parts(variant.discriminant)}
	return held


@functools.lru_cache(maxsize=1024)
def _numbered_parts(source: str) -> tuple[tuple[int, str, str], ...]:
	"""Each number of `(a) * 1 + (b) * 2`, what it is times, and the
	operator of that."""
	from situc.unparse import expr_to_source

	found = []
	terms = [parsed(source)]
	while terms:
		one = terms.pop()
		assert isinstance(one, ast.Binary)
		if one.op == "+":
			terms += [one.left, one.right]
			continue
		assert one.op == "*" and isinstance(one.right, ast.IntLiteral)
		assert isinstance(one.left, ast.Binary)
		found.append((one.right.value, expr_to_source(one.left, explicit=True),
		              one.left.op))
	return tuple(found)


def selects(held: str, value: int | None, label: Callable[[int], str] = str,
		deny: str | None = None, unlike: str = "!=") -> str:
	"""That the discriminant `held` is the case `value`; with `deny`, the
	language's `not`, that it is not."""
	assert value is not None
	part = held.parts.get(value) if isinstance(held, Numbered) else None
	if part is None:
		return f"{held} {'==' if deny is None else unlike} {label(value)}"
	text, joins = part
	while text[:1] == "(" and text[-1:] == ")" and _closes(text):
		text = text[1:-1]
	if joins in ("&&", "||"):
		return f"({text})" if deny is None else f"{deny}({text})"
	if deny is None:
		return text
	# The last of them: what it compares may compare too, and the number it is
	# compared with does not (26.2043).
	left, _, number = text.rpartition(f" {joins} ")
	return left + {"==": " != ", "<=": " > ", ">=": " < "}[joins] + number


def _closes(text: str) -> bool:
	"""Whether the first parenthesis is closed by the last."""
	depth = 0
	for at, one in enumerate(text):
		depth += (one == "(") - (one == ")")
		if depth == 0:
			return at == len(text) - 1
	return False


@dataclass(frozen=True)
class Followed:
	"""A `follow` as a backend renders it (26.1475): the run, its element,
	the condition and the offset as source over the element, the bounds."""

	run: Placement
	element: ResolvedStruct
	condition: str
	offset: str
	hops: int
	total: int
	#: The two as expressions, for the packer's programs.
	condition_expr: "ast.Expr | None" = None
	offset_expr: "ast.Expr | None" = None


def follow_of(schema: Schema, structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> Followed | None:
	"""The `follow` on a run of `struct`'s own, or None."""
	from situc.invariant import paths_in
	from situc.unparse import expr_to_source

	for held in schema.follows():
		path = paths_in(held.run)[0]
		owner, _, name = path.partition(".")
		if owner != struct.name:
			continue
		run = next((entry.placement for entry in struct.entries
		            if entry.placement.path == path), None)
		element = structs.get(run.type_name or "") if run is not None else None
		if run is None or element is None:
			return None
		bounds = {attr.name: getattr(attr.value, "value", 0)
		          for attr in held.attrs}
		return Followed(run, element,
		                expr_to_source(held.condition, explicit=True),
		                expr_to_source(held.offset, explicit=True),
		                int(bounds["hops"]), int(bounds["total"]),
		                held.condition, held.offset)
	return None


@dataclasses.dataclass(frozen=True)
class Joined:
	"""A `join` as a backend renders it (26.1508): the run, its element,
	the condition over the element, the byte run each selected element
	gives, and the bound on the joined bytes."""

	run: Placement
	element: ResolvedStruct
	condition: "ast.Expr"
	take: Placement
	most: int


def join_of(schema: Schema, structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> list[Joined]:
	"""The `join`s over runs of `struct`'s own. A join that names no run
	of structs, takes no byte run of the element, or states no `[max]` is
	refused here, by name: a join a backend cannot make is not one any of
	them may silently leave out."""
	from situc.diagnostics import error
	from situc.invariant import paths_in

	found: list[Joined] = []
	for held in schema.joins():
		path = paths_in(held.run)[0]
		owner = path.partition(".")[0]
		if owner != struct.name:
			continue
		run = next((entry.placement for entry in struct.entries
		            if entry.placement.path == path), None)
		element = structs.get(run.type_name or "") if run is not None else None
		if run is None or element is None:
			raise error("a `join` reads a run of structs", held.span,
			            label = f"`{path}` is not one")
		taken = f"{element.name}.{'.'.join(paths_in(held.take)[0].split('.'))}"
		take = next((one for one in element.layout.placements
		             if one.path == taken), None)
		if take is None or take.scalar is None or take.scalar.bits != 8 \
				or take.element_bits != 8 or take.type_name != "u8":
			raise error("a `join` takes a byte run of each element", held.span,
			            label = f"`{taken}` is not one")
		most = next((getattr(attr.value, "value", None)
		             for attr in held.attrs if attr.name == "max"), None)
		if not isinstance(most, int) or not 0 < most <= 0xFFFFFFFF:
			raise error("a `join` states the most bytes it may join",
			            held.span, label = "`[max = N]`, a constant",
			            notes = ["the caller sizes the buffer by it; a bound "
			                     "the message chose is the attacker's (26.1508)"])
		found.append(Joined(run, element, held.condition, take, most))
	return found


def past_the_minimum(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether a member at a constant offset ends past its struct's
	minimum, so a view of the struct is not known to hold it: an arm's
	member, wherever the arm is longer than the struct's shortest message.
	A setter writing it has to ask the frame first (26.1472)."""
	if placement.offset_bits is None:
		return False
	return placement.offset_bits + placement.size_bits \
		> struct.layout.size_bits


def run_word(byte_enums: Mapping[str, Mapping[str, bytes]],
		placement: Placement) -> int | None:
	"""The width in bytes of a byte-run enum field a variant may switch on.

	Such a field has no number (0052), so each backend reads it for a
	discriminant as a `_word`: the run folded first byte most
	significant, which is how the solver folds each case (26.1468).
	None for anything else, and for a run wider than a 64-bit word.
	"""
	arms = byte_enums.get(placement.type_name or "")
	if arms is None or placement.scalar is None \
			or placement.scalar.bits != 8:
		return None
	width = len(next(iter(arms.values()), b""))
	if width == 0 or width > 8 or placement.array_count != width:
		return None
	return width


def run_word_placement(byte_enums: Mapping[str, Mapping[str, bytes]],
		placement: Placement) -> Placement | None:
	"""`placement` as the scalar its `run_word` is: unsigned, big-endian,
	as wide as the run, so a backend that reads a field inline reads the
	whole run where it would have read its first byte (26.1468)."""
	from situc.types import lookup

	width = run_word(byte_enums, placement)
	if width is None:
		return None
	word = f"u{width * BITS_PER_BYTE}"
	return dataclasses.replace(
		placement, scalar=lookup(word), endian=ast.Endian.BIG,
		array_count=None, type_name=word)


def signed_discriminant(struct: "ResolvedStruct",
		variant: Placement) -> bool:
	"""Whether a variant is switched on a number that can be negative."""
	return any(_is_signed(one)
	           for one in fields_named(struct, variant.discriminant or ""))


def is_case(name: str, value: int, placement: Placement,
		signed: str = "{}", plain: str = "{} == {}u") -> str:
	"""Whether a builder's value is one of a variant's cases, in C or a
	language like it. `-1u` is no `i8`, and `-1 as u64` no Rust: a claimed
	negative case was let through in C and did not compile in the other two
	(26.1415). `signed` is how the language widens one."""
	return f"{signed.format(name)} == {value}" if _is_signed(placement) \
		else plain.format(name, value)


def _is_signed(placement: Placement) -> bool:
	return placement.varint_signed or (
		placement.scalar is not None and placement.scalar.signed)


def arm_paths(struct: "ResolvedStruct") -> frozenset[str]:
	"""Paths that belong to a variant's arms rather than to the struct.

	An arm is not bytes of its own: exactly one is present in any message,
	they all start where the variant starts, and the variant's placement
	already spans whichever is chosen. So an arm adds no bytes a span does
	not have, and only its POSITION in a placement table is misleading.

	`arm.member` and not `arm.path`: the field is spelled `member` on
	`Arm`, and `getattr(arm, "path", None)` returns None for every arm in
	the corpus. Written the other way once, it excluded nothing while the
	code read as though it did.
	"""
	# EVERY ENTRY, not `own_members`. A variant is in `NOT_A_MEMBER`, so
	# reading own_members finds no `arm_cases` at all and this returned the
	# empty set for every struct in the corpus -- a guard that cannot fire.
	# It passed the packer's own proof anyway, because in declaration order
	# an arm sits at the variant's position rather than last, so the first
	# and last covered member were unchanged. Right for a reason the guard
	# was not supplying, which is the shape worth refusing.
	heads = [arm.member for entry in struct.entries
	         for arm in entry.placement.arm_cases
	         if isinstance(arm.member, str)]
	return frozenset(
		entry.placement.path for entry in struct.entries
		for head in heads
		if entry.placement.path == head
		or entry.placement.path.startswith(head + "."))


def covered_members(struct: "ResolvedStruct",
		tag: Placement) -> list[Placement]:
	"""The members a tag's coverage spans, in byte order (26.609).

	`covers(summed)` names REGIONS, and an `authenticated` region has no
	placement of its own, so what a reader can locate is the first and last
	MEMBER inside the covered regions -- having every member's offset and
	size already.

	This lived in `pack.py` as a closure over the packer's own row table,
	and the builder of 0032's rung 2 is a second consumer of the same
	question: does a tag cover bytes written after itself? Two copies of
	that would be two answers, which is the fault this module's own header
	says it was created to stop -- five places had grown their own copy of
	one rule.

	Arms are excluded, and that exclusion is the expensive half. All six of
	ICMP's arms sit at the variant's own offset, after `rest` in the
	placement table and before it in the message, so taking the highest
	index gave a span of 8 bytes where RFC 792 sums 21: the checksum came
	out `e5ca` against a correct `3b5a` (26.579).
	"""
	if not tag.tag_covers:
		return []
	# EVERY ENTRY AND NOT `own_members`, which is the correction the proof
	# forced. `is_own_member` excludes a sealed region's interior on
	# purpose -- its accessors take the gated view type, so it belongs to
	# the parent and its callers handle it themselves. But the interior is
	# exactly what a tag covers: for `dtls.record` the covered member is
	# `record.sealed.sequence`, and the region placement beside it is
	# `kind="sealed"` which the field filter drops. Reading `own_members`
	# here returned an empty span for dtls and keystore, and the packer's
	# images changed under a refactor that was meant to change nothing.
	skip = arm_paths(struct)
	# Nor a member of an element, which is at no place of this struct's: the
	# run is covered as one. A `minimal` varint in one was asked for by a
	# name no reader has, and C++ and Rust did not compile (26.1991).
	inside = tag.path.count("[]")
	return [entry.placement for entry in struct.entries
	        if set(entry.placement.regions) & set(tag.tag_covers)
	        and entry.placement.kind == "field"
	        and entry.placement.path.count("[]") == inside
	        and entry.placement.path not in skip]


def float_bits(placement: Placement) -> int:
	"""32 or 64 for a member whose accessor answers an IEEE 754 value, else 0:
	a check compares such a one by its bits. `f16` is its bits already."""
	scalar = placement.scalar
	return scalar.bits if scalar is not None \
		and scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64) else 0


def covered_variants(struct: "ResolvedStruct",
		tag: Placement) -> list[Placement]:
	"""The variants a tag's coverage holds, each asked to fit the frame.

	`covered_members` takes fields, and arms not at all, so a declared size
	nothing else asks was never held to the frame: PNG's chunk claiming
	1.4 GB in a 776-byte buffer had its CRC summed over the bytes there,
	where `u8 data[length]` before it was refused by every backend
	(26.1489). Taken then only where the message declares the size,
	`variant body[length]`, which left the arm a variant sized by its arms
	selects asked by nobody: openmlx4's `gph_section` declaring more dwords
	than the frame holds was summed where both walkers refused it
	(26.1680)."""
	if not tag.tag_covers:
		return []
	skip = arm_paths(struct)
	return [entry.placement for entry in struct.entries
	        if set(entry.placement.regions) & set(tag.tag_covers)
	        and entry.placement.kind == "variant"
	        and entry.placement.path not in skip]


def covered_ends(struct: "ResolvedStruct", tag: Placement) -> list[Placement]:
	"""The members a tag's coverage runs between, of any kind.

	What an image carries, from which a walker measures the span. Taken from
	the fields alone, a region that begins or ends with reserved bytes, a pad,
	a byte-order marker or a variant was summed without them (26.1419)."""
	if not tag.tag_covers:
		return []
	skip = arm_paths(struct)
	return [entry.placement for entry in struct.entries
	        if set(entry.placement.regions) & set(tag.tag_covers)
	        and entry.placement.kind not in ("authenticated", "sealed", "coded")
	        and entry.placement.path not in skip]


def rereads(struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether a member is a second reading of the struct's own bytes:
	`at` a constant from the struct (26.1600), wholly inside what every
	message of it holds. A writer writes those bytes through the members
	they belong to, so this one is nothing to write (26.1600)."""
	if not placement.located_from_self or placement.size_bits is None \
			or not isinstance(placement.located_ast, ast.IntLiteral):
		return False
	# The layout's size is the fewest bits any message of it holds.
	return placement.located_ast.value * BITS_PER_BYTE \
		+ placement.size_bits <= struct.layout.size_bits


def late_position_refusals(struct: "ResolvedStruct") -> list[str]:
	"""Why a member's POSITION is not one a forward writer can know.

	0032 row 2 says `edit` is *build or resize a message whose extent is
	not fixed*, and its permission is "may it allocate?". A builder that
	appends into caller-supplied backing needs exactly that and nothing
	above it: it invalidates nothing, because no view into the buffer
	exists while it is being filled. That is why building is not blocked
	on 12.3's invalidation model, which is about moving bytes under views
	somebody already holds.

	Three things were taken as breaking that in 26.610, each a value
	computed from bytes written later:

	  - a member `located` by an expression, which may land anywhere;
	  - an index table, whose entries are offsets of elements after it;
	  - a tag or checksum covering members that follow it.

	**Two of them survive, and the third did not (26.629.)** What the
	first two have in common is a POSITION the writer cannot know: no
	later knowledge repairs them, because the bytes in between are
	already down. A tag is a late VALUE at a position the schema fixes,
	and the argument above covers it exactly as it covers a trailing one
	-- there is no view to invalidate at offset ten either. So a writer
	that fills tags once the message is whole has it, and
	`tags_covering_later` answers that question separately.
	"""
	bad: list[str] = []
	members = own_members(struct)
	for held in members:
		# Except the struct's LAST member, a byte run (26.1015): BMP's
		# pixels at `file.pixel_offset`. Every byte before it is down when
		# the writer reaches it, so the offset is READ, not predicted -- a
		# writer refuses one behind its cursor and fills any gap before it.
		if held.located and held is members[-1] \
				and held.element_bits == 8 and held.scalar is not None:
			continue
		# And members placed at the END in order, every one after it
		# located too: ELF's program and section tables. Every byte
		# before each is down when the writer reaches it, so the same
		# argument holds; what each may be is the writer's question
		# (26.1190).
		if held.located and all(one.located
		                        for one in members[members.index(held):]):
			continue
		# And an index table ending the struct, its entries the caller's
		# to state: SQLite fills a page from its end, so the offsets are
		# the sender's choice and are READ back, not predicted (26.1195).
		if held.index_table is not None and held is members[-1]:
			continue
		if rereads(struct, held):
			continue
		if held.located:
			bad.append(f"`{local_name(struct, held)}` is located by an "
			           f"expression, so where it lands is not where the "
			           f"writer had reached")
		if held.index_table is not None:
			bad.append(f"`{local_name(struct, held)}` is an index table, "
			           f"whose entries are the offsets of elements after it")
	return bad


def tags_covering_later(struct: "ResolvedStruct"
		) -> list[tuple[Placement, Placement]]:
	"""Each tag that sums bytes after its own offset, with the first one.

	Positional, which is the whole point: a TRAILING tag is append-only
	-- write the content, then compute it, which is what PNG's CRC is --
	while IPv4's header checksum sits inside the region it sums. The four
	internet checksums are all of this kind, and for them a zero field is
	what the algorithm sums over anyway.

	A covered member the struct does not own is inside a region, and a
	region's own placement carries the position, so what decides is
	whether the tag comes after everything it sums.
	"""
	found: list[tuple[Placement, Placement]] = []
	order = {held.path: i for i, held in enumerate(own_members(struct))}
	for i, held in enumerate(own_members(struct)):
		if not held.tag_covers:
			continue
		for member in covered_members(struct, held):
			at = order.get(member.path)
			if at is None or at < i:
				continue
			found.append((held, member))
			break
	return found


def covered_bit_span(struct: "ResolvedStruct",
		tag: Placement) -> tuple[int, int] | None:
	"""What a tag covers, in BITS, where a byte range cannot say it.

	`covered_run` answers in whole bytes and refuses a span that starts or
	ends inside one, because every backend derives byte expressions from it
	and the arithmetic truncates (26.367). USB's token is eleven bits, and
	that refusal is why its checksum had no `compute` at all.

	`None` where the span is not statically placed or not fixed: a bit
	offset the message decides is a sum this does not compute, and the
	byte-valued path has the machinery for dynamic ends. So this answers
	exactly the case the other one cannot -- a static, contiguous, sub-byte
	span -- and the two do not overlap (26.374).
	"""
	regions = covered_regions(struct, tag)
	if not regions:
		return None

	ordered = sorted(regions, key=lambda p: struct.layout.placements.index(p))
	for earlier, later in zip(ordered, ordered[1:]):
		if (earlier.offset_bits is None or later.offset_bits is None
				or not earlier.is_fixed_size
				or earlier.offset_bits + earlier.size_bits != later.offset_bits):
			return None

	first, last = ordered[0], ordered[-1]
	if first.offset_bits is None or last.offset_bits is None \
			or not last.is_fixed_size:
		return None

	# And only where the algorithm can count bits. A polynomial code
	# consumes one bit at a time by definition and every backend emits a
	# `_bits` entry point for one (26.373); a one's-complement sum adds
	# sixteen-bit words and has no meaning over eleven bits. Emitting the
	# accessor anyway made `compute` call `situ_ic_bits`, which nothing
	# writes (26.374).
	if tag.tag_codec is not None and not tag.tag_codec_counts_bits:
		return None

	start = first.offset_bits
	end   = last.offset_bits + last.size_bits
	if start % BITS_PER_BYTE == 0 and end % BITS_PER_BYTE == 0:
		return None			# the byte-valued accessor says it

	return start, end - start


def covered_run_refusal(struct: "ResolvedStruct", tag: Placement) -> str | None:
	"""Why there is no single range, in words a backend can put in a comment.

	`None` where there is one. It is here rather than in the backend that
	prints it because the reason is a property of the layout, and a comment
	naming the wrong one of two causes sends a reader to check something
	that is not the fault.
	"""
	_, reason = _covered_run(struct, tag)
	return reason


def _follows(struct: "ResolvedStruct", earlier: Placement,
		later: Placement) -> bool:
	"""Whether `later` begins at the byte `earlier` ends at, by order alone.

	No offset says it where a length comes out of the message: a header with
	a connection ID in it under the additional data, and the sealed region
	after it, had no coverage any backend would state (26.1542). The next
	member starts where the one before it ends, so two regions touch where
	no member stands between the last of one and the first of the other.
	"""
	# Only what is in sequence: a member placed by `at` or from the end, or
	# an argument, takes no bytes between them (26.1556).
	members = [held for held in own_members(struct)
	           if held.located is None and held.from_end is None
	           and not held.parameter]

	def within(region: Placement) -> list[int]:
		return [i for i, held in enumerate(members)
		        if held.path == region.path or region.name in held.regions]

	before, after = within(earlier), within(later)
	if not before or not after or before[-1] + 1 != after[0]:
		return False
	# A peek reads where the next member starts, and keeps no order.
	return not any(members[i].peek
	               for i in range(before[0], after[-1] + 1))


def _covered_run(struct: "ResolvedStruct", tag: Placement
		) -> tuple[tuple[Placement, Placement] | None, str | None]:
	"""The run and the reason there is not one, decided together."""
	regions = covered_regions(struct, tag)
	if not regions:
		return None, "it covers no region this struct places"

	ordered = sorted(regions, key=lambda p: struct.layout.placements.index(p))

	for earlier, later in zip(ordered, ordered[1:]):
		if (earlier.offset_bits is None or later.offset_bits is None
				or not earlier.is_fixed_size):
			touch = _follows(struct, earlier, later)
		else:
			touch = earlier.offset_bits + earlier.size_bits \
				== later.offset_bits
		if not touch:
			return None, ("the regions it covers are not contiguous in this "
			              "struct")

	first, last = ordered[0], ordered[-1]

	# A BYTE range needs byte ends, and every backend derives its expressions
	# from this one answer by integer division -- which truncates in silence.
	# An eleven-bit authenticated region came back as `start = 0, end = 1`,
	# so three bits of it were never handed to the algorithm, and a checksum
	# computed over the short span agrees with itself on both sides of every
	# differential this tree has: the generator wrote both (26.367).
	#
	# The coverage 0046 needs is bit-valued, and until that is emitted this
	# is a refusal rather than a wrong number.
	# `offset_bits is None` is NOT this condition: it means the offset is not
	# statically known, and a region behind a variable-length member has a
	# perfectly good byte start that the backend writes as a call. Refusing
	# on it withdrew a working accessor from every tag over a dynamic region
	# -- one condition standing for two causes, written into the fix that
	# was about exactly that (26.367).
	if first.offset_bits is not None and first.offset_bits % BITS_PER_BYTE:
		return None, "it starts inside a byte, so there is no byte to start at"

	if (last.is_fixed_size and last.offset_bits is not None
			and (last.offset_bits + last.size_bits) % BITS_PER_BYTE):
		return None, "it ends inside a byte, so a byte range would be short"

	return (first, last), None


def coded_spans(struct: "ResolvedStruct",
		region: Placement) -> list[tuple[Placement, Placement]] | None:
	"""The runs of bytes a `coded` region's transform covers (13.2b).

	The region itself plus everything its `covers` clause names, in offset
	order, with adjacent members merged into one run. Each run is a first and
	last placement, exactly as `covered_run` reports one. `None` where a
	covered span's offset is not statically known, which is the one shape the
	scattered ABI still cannot express -- a span list has to be built before
	the codec is called, and an offset nobody can compute is not a span.

	Without a `covers` clause the answer is the region alone, which is what
	makes the ordinary contiguous case fall out of the same function.

	Merging matters. A clause naming a member that happens to sit against the
	region produces one run rather than two, so the contiguous case reaches
	the codec as a single span and the count a caller sees is the number of
	*separated* pieces rather than the number of names written down.

	Structural, and here rather than in a backend, for `covered_run`'s reason:
	which spans, in what order, and where each one ends is one question with
	one answer, and four backends disagreeing about it would be four dialects
	of the language.
	"""
	if not region.coded_covers:
		return [(region, region)]

	# The struct's own members only. A nested struct's fields appear in these
	# entries too, under a dotted path, and share their bare names -- so an
	# unrestricted search could bind `covers(flags)` to `sub.flags` while
	# `wellformed` validated the clause against the top-level namespace, and
	# the two would disagree about which bytes the transform ran over.
	#
	# NOT `is_own_member`: that also excludes a region by kind, and a
	# region is exactly what `covers(first)` names in the case this clause
	# exists for. Filtering by it emitted the ordinary accessor for a
	# coverage that should have been refused -- the clause silently
	# ignored, which is the failure this whole feature guards.
	#
	# `transform_covers` is the same question `resolve` was asking a
	# module away, in its own words: this one tested the local name for a
	# dot and that one tested the owner. They agree over the language --
	# a `covers` clause resolves against the top level -- so one function
	# now, before they stop agreeing (26.532).
	ordered = sorted(transform_covers(
	                     (entry.placement for entry in struct.entries), region),
	                 key=lambda p: struct.layout.placements.index(p))

	if any(one.offset_bits is None for one in ordered):
		return None

	runs: list[tuple[Placement, Placement]] = []
	first = last = ordered[0]
	for later in ordered[1:]:
		assert last.offset_bits is not None
		assert later.offset_bits is not None
		if (last.is_fixed_size
				and last.offset_bits + last.size_bits == later.offset_bits):
			last = later
			continue
		runs.append((first, last))
		first = last = later
	runs.append((first, last))

	return runs


def containment_order(structs: dict[str, "ResolvedStruct"],
		roots: Sequence[str], insides: Mapping[str, str] = {}) -> list[str]:
	"""Struct names, each placed after every struct it names.

	Three backends need this and each had its own answer. A C++ class has to be
	complete before another names it by value; a Python class body names its
	members at definition time; and a C accessor that narrows to an element
	calls that element's `extent`, which is `static inline` and has to be
	defined above the call.

	C had no copy at all: it emitted in the solver's insertion order, on the
	argument that the solver resolves dependencies before their dependents. That
	held while the only dependency was containment -- an inner struct has to be
	laid out before the outer one that contains it. An `indexed` region's
	element is not a layout dependency, because the region's extent does not
	depend on it, so the first schema declaring its element type after its
	container emitted a header that did not compile.

	Every entry rather than `own_entries`: a variant's arms are nested by path
	and are not the struct's own members, but a backend emits an accessor
	handing one back and needs its type first. Both copies of this walked the
	own members only, so an arm type came out in the right place by alphabet --
	`sorted` roots, `A` and `B` before `S` -- and would not have for a schema
	that named them the other way round.

	`roots` is the caller's own top-level order, kept because it is visible in
	the output and each backend had already chosen one. `insides` is the
	struct a gate hands out, by its region's path, which no placement names.
	"""
	order: list[str] = []
	seen: set[str]   = set()

	def visit(name: str) -> None:
		if name in seen or name not in structs:
			return
		seen.add(name)
		for path, held in insides.items():
			if path.startswith(f"{name}."):
				visit(held)
		for entry in structs[name].entries:
			named = entry.placement.type_name
			if named is not None and named != name:
				visit(named)
			visit(holds_of(entry.placement) or "")
			# A `tlv` region's known types: a value held to its struct
			# (26.1167) calls that struct's `validate`, and C++ named a class
			# not yet declared -- found by edges' `typed_tlv`, whose element
			# type sorts after it.
			grammar = entry.placement.tlv_grammar
			for known in grammar.known if grammar is not None else ():
				visit(known.type_name or "")
		order.append(name)

	for name in roots:
		visit(name)
	return order


def obligations(schema: Schema, struct: ResolvedStruct) -> list[Obligation]:
	"""Every obligation over this struct's bytes, in dirty-bit order.

	Tags first, then invariants, because tags were numbered first and renaming
	a bit would change what an already-generated header means. Backends must
	not number these themselves -- C and Python each did, from different
	lists, and a struct carrying both a tag and an invariant gave the two
	backends different answers for the same schema.
	"""
	# `label` is the PATH, matching what `covered_by` records: two nested
	# members can both hold a tag called `sig`, and on the leaf they are
	# one label that resolves to whichever came first (26.467). `name`
	# stays the leaf, being what a human says out loud.
	found = [Obligation("tag", entry.placement.name,
	                    entry.placement.path[len(struct.name) + 1:],
	                    bit, entry.placement.path[len(struct.name) + 1:])
	         for bit, entry in enumerate(entry for entry in struct.entries
	                                     if entry.placement.kind in ("tag", "checksum"))]

	for decl in schema.invariants():
		holder, _, field = decl.derived.partition(".")
		if holder == struct.name:
			found.append(Obligation("invariant", field, f"invariant {field}",
			                        len(found), field))
	return [dataclasses.replace(one, bit = bit)
	        for one, bit in zip(found, struct.dirty_bits)] \
		if struct.dirty_bits else found


#: The bits of a message's dirty word, which the runtimes hold in 32.
DIRTY_BITS = 32


def dirty_mask(held: Sequence[Obligation]) -> int:
	"""Every bit these obligations mark."""
	mask = 0
	for one in held:
		mask |= 1 << one.bit
	return mask


def dirty_bits(schema: Schema, structs: dict[str, "ResolvedStruct"]) -> None:
	"""Which bit each obligation of each struct marks: their order, past any
	that a struct held inside marks for something else.

	A message has one dirty word, and a struct read through a view of its own
	marks the bits of its own numbering in it. Counted from 0 in each, a tag
	of the struct held and one of its holder were one bit, so finalizing the
	holder's said that the message may be sent with the other still to be
	computed (26.2133). Two of one struct in a message are one bit as before:
	what tells them apart is where they stand, and a bit cannot.

	Where the word has no bit left that is nobody's, one is shared.
	"""
	decided: dict[str, dict[str, int]] = {}
	asked:   set[str] = set()

	def below(struct: "ResolvedStruct") -> set[int]:
		return {bit for one in reached(structs, struct) if one is not struct
		        for bit in decide(one.name).values()}

	def decide(name: str) -> dict[str, int]:
		if name in decided or name in asked:
			return decided.get(name, {})		# one that holds itself
		asked.add(name)
		struct = structs[name]
		held   = obligations(schema, struct)
		if not held:
			return decided.setdefault(name, {})
		if len(held) > DIRTY_BITS:
			decl = next(one for one in schema.structs() if one.name == name)
			raise error(
				f"`{name}` has {len(held)} tags and derived fields, and a "
				f"message remembers {DIRTY_BITS}",
				decl.span,
				label = "more than a message can say are stale",
				notes = ["a tag a nested struct carries counts here too; put "
				         "some of them in a struct of their own"])
		taken: dict[str, int] = {}
		inner = below(struct)
		types = {entry.placement.path[len(name) + 1:]:
		         entry.placement.type_name or "" for entry in struct.entries}
		for one in held:
			# A tag of a struct held here is the bit that struct's own view
			# marks, where nothing before it is.
			steps = one.local.split(".")
			own   = next((decide(types[above]).get(".".join(steps[cut:]))
			              for cut in range(1, len(steps))
			              if types.get(above := ".".join(steps[:cut]))
			              in structs), None)
			used  = set(taken.values())
			free  = [bit for bit in range(DIRTY_BITS) if bit not in used]
			taken[one.local] = own if own is not None and own in free else \
				next((bit for bit in free if bit not in inner), free[0])
		struct.dirty_bits = tuple(taken[one.local] for one in held)
		return decided.setdefault(name, taken)

	for name in structs:
		decide(name)


def parameters(schema: Schema) -> list[tuple[str, ast.Field]]:
	"""Every `parameter` a view carries, as `(struct, member)` (0050).

	A byte run the caller holds is not one (26.887): nothing reads it.

	Here rather than in a backend because what asks is not one backend: each
	of the four refuses to generate for a schema carrying one, and so does
	the packer, until the argument reaches a view. Five copies of "does this
	schema have one" is five things to be wrong.
	"""
	found: list[tuple[str, ast.Field]] = []
	for struct in schema.structs():
		for member in struct.members:
			if isinstance(member, ast.Field) and member.argument:
				found.append((struct.name, member))
	return found


def messages(schema: Schema, struct_name: str) -> list[ast.When]:
	"""Every `when` this struct owns, in declaration order (0051).

	Here rather than in a backend because five descriptions are about to ask
	it and the answer must be one answer: the id a `messages` sibling emits,
	the expert info a dissector registers and the record an image packs are
	the same message, and they are keyed on its position in this list.
	`obligations` above exists for exactly that reason -- two backends
	numbered dirty bits from different lists and disagreed about one schema.

	A `when` is a predicate over ONE message, which `wellformed.check_whens`
	holds it to, so the owner is whichever struct its paths name and there
	is exactly one. A predicate over two structs is a relation and 0030 owns
	that.
	"""
	return list(_owned_whens(schema).get(struct_name, ()))


@dataclass(frozen=True)
class SharedWalk:
	"""The rules over one run of one struct that a backend asks in one walk
	of it (26.1570), each answer by its place here."""

	run: Placement
	element: ResolvedStruct
	rules: "tuple[tuple[ast.When, RunRule], ...]"

	@property
	def helper(self) -> str:
		"""The walk's name, from its first rule's, which nothing else has."""
		return f"{self.rules[0][1].helper}_walk"

	@property
	def said(self) -> str:
		"""What a caller holds the answers in: a rule's name in a namespace
		is the block's, `ns::rule`, and this is an identifier."""
		return f"{self.rules[0][1].helper}_said".replace("::", "_")


def shared_walks(schema: Schema, struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct]) -> list[SharedWalk]:
	"""The walks `struct`'s `when`s share: one for each run two rules or
	more are over. What refuses a message is apart from what is only said of
	it, since `validate` asks the first alone; `unique` keeps its own walk,
	which is one over pairs."""
	groups: dict[tuple[str, bool], list[tuple[ast.When, RunRule]]] = {}
	for when in messages(schema, struct.name):
		_, held = run_equalities(when.expr, struct, structs, when.name)
		for rule in held.values():
			if isinstance(rule, RunRule) and rule.kind != "unique":
				groups.setdefault(
					(rule.run.path, when.severity is ast.Severity.REFUSE),
					[]).append((when, rule))
	return [SharedWalk(held[0][1].run, held[0][1].element, tuple(held))
	        for held in groups.values() if len(held) > 1]


def walk_of(walks: list[SharedWalk], rule: RunRule
		) -> tuple[SharedWalk, int] | None:
	"""The shared walk that asks `rule`, and which of its answers is the
	rule's, or None where the rule walks alone."""
	return next(((walk, at) for walk in walks
	             for at, (_, one) in enumerate(walk.rules)
	             if one.helper == rule.helper), None)


#: The last schema `messages` was asked about: its declarations as they
#: stood, and each struct's rules. Every backend asks per struct, so
#: deriving the rules each time was quadratic in the schema -- 45 of an
#: 81-second build of nRF52's 1708 imported registers (26.1266). A copy
#: of the declaration list, compared by identity, catches a pass that
#: changes `decls` in place.
_OWNED: list[tuple[Schema, list[ast.Decl], dict[str, list[ast.When]]]] = []


def _owned_whens(schema: Schema) -> dict[str, list[ast.When]]:
	from situc.invariant import paths_in

	if _OWNED:
		held, decls, owned = _OWNED[0]
		if held is schema and decls == schema.decls:
			return owned
	owned = {}
	for when in schema.whens():
		for owner in sorted({path.partition(".")[0]
		                     for path in paths_in(when.expr)}):
			owned.setdefault(owner, []).append(when)
	_OWNED[:] = [(schema, list(schema.decls), owned)]
	return owned


#: The name a byte comparison stands under in a rendered `when` (26.1128).
#: Two underscores, which no schema name in the corpus carries.
SAME = "situ__same"


@dataclass(frozen=True)
class RunEquality:
	"""`a == b` or `a != b` between two byte runs of one struct (26.1128).

	`wellformed.check_when_runs` admits exactly this shape, so a renderer
	given one knows both are this struct's own fixed byte runs of `length`
	bytes, and writes the comparison its language has for bytes.
	"""

	equal: bool
	left: Placement
	right: Placement
	length: int


@dataclass(frozen=True)
class RunMatches:
	"""`matches(s.f, g)` in a `when`, lifted for a renderer (26.1493): the
	run's bytes are a word of grammar `g`, as `[matches = g]` holds a run
	always and this only where the rest of the predicate asks. 1 or 0."""

	run: Placement
	grammar: str
	call: ast.Expr


@dataclass(frozen=True)
class RunLength:
	"""`count(s.key)` of a run of bytes, lifted for a renderer (26.1171).

	Its bytes, a terminator not among them: `size` counts a delimiter that
	is there and not one that is not, so 64 digits and a space measure as
	65 digits at the end, and no `size` rule tells them apart. Every
	backend already has the run's content length (`_len`); this names it.
	`call` is the `count(...)` it stood for, which an image carries as
	its own `COUNT` and so takes back.
	"""

	run: Placement
	call: ast.Expr


@dataclass(frozen=True)
class RunRule:
	"""`any(r in s.rules: r.kind == 3)`, lifted for a renderer (rules over
	lists, 2026-11-24).

	`body` is over the ELEMENT, its `r.` taken off, so a backend renders it
	with the element's own struct and view as it renders any `when` of
	that struct; `helper` is the stable suffix of the function each
	backend emits for it, the same at the definition and the call.
	`count(s.rules)` alone is a `count` whose body is 1.
	"""

	kind: str
	run: Placement
	element: ResolvedStruct
	body: ast.Expr
	helper: str
	#: `unique`'s key: the element member compared between every pair.
	key: Placement | None = None
	#: `at`'s element: `run[i].m == v` is the body asked of element `i`
	#: alone, false where the run is shorter (26.1484).
	index: int | None = None
	#: What the body reads of the struct the run is in, `s.limit`: each
	#: read once over the enclosing view before the walk, and named
	#: `situ_outer<k>` in `body` (26.1487).
	outer: tuple[ast.Expr, ...] = ()
	#: What it reads through an arm of the element in hand, `p.v.arm.m`
	#: (26.1548): `situ_inner<k>` in `body`, and `situ_there<k>` whether
	#: that arm is the one there.
	inner: "tuple[Positional, ...]" = ()
	#: `after`'s predicates, joined in `body` (26.1569).
	parts: int = 1
	#: What the body reads of the element before the one in hand (26.1571),
	#: `situ_prior<k>` in it: the first element is asked nothing, having none.
	prior: tuple[Placement, ...] = ()

	def most_elements(self) -> int:
		"""The most elements any message has room for."""
		least = max(self.element.layout.size_bits // BITS_PER_BYTE, 1)
		most  = 0xFFFFFFFF // least
		return most if self.run.array_count is None \
			else min(most, self.run.array_count)

	def stages(self) -> list[ast.Expr]:
		"""What each element is asked, earliest first: an `after` is one walk
		that asks one predicate until an element meets it, then the next of
		the elements behind that one. Any other rule has one stage."""
		return ast.stages(self.body, self.parts)[::-1]


#: The most elements `unique` compares pairwise: half of this squared is
#: what a hostile message may ask of `validate` at worst.
UNIQUE_MOST = 4096


def unique_key_fault(structs: dict[str, ResolvedStruct], run: Placement,
		body: ast.Expr) -> tuple[Placement | None, str | None]:
	"""`unique`'s key, or why it cannot be one: one member of the element,
	a scalar or a run of bytes, over a run whose elements are bounded."""
	element = structs.get(run.type_name or "")
	if element is None:
		return None, "its elements are not structs"
	if not isinstance(body, ast.NameRef):
		return None, "`unique` compares one member of each element: `r.name`"
	key = next((entry.placement for entry in element.entries
	            if entry.placement.path == f"{element.name}.{body.name}"),
	           None)
	if key is None:
		return None, f"`{element.name}` has no member `{body.name}`"
	if key.scalar is None or (key.array_count is None and not key.delimiters
	                          and key.sized_by is None
	                          and key.size_expr is None
	                          and not key.is_fixed_size):
		return None, f"`{key.path}` is neither a number nor a run of bytes"
	if key.radix is not None:
		# C compared the digits, Python as many zeros as the number, C++ and
		# Rust did not compile: and "01" is "1" or it is not (26.2047).
		return None, (f"`{key.path}` is a number written in digits, which may "
		              "be one number and not the same bytes")
	if (key.array_count is not None or key.delimiters or key.sized_by
	        or key.size_expr is not None) and key.scalar.bits != BITS_PER_BYTE:
		return None, f"`{key.path}` is a run of something other than bytes"
	least = max(element.layout.size_bits, BITS_PER_BYTE)
	# A `max N` bounds the elements whatever they measure, as `validate`
	# counts them (26.1805).
	if run.remaining_cap is not None:
		most = run.remaining_cap
	elif run.size_max_bits is None:
		return None, ("the run has no largest size, so every pair is a "
		              "number of comparisons the message chooses: bound it")
	else:
		most = run.size_max_bits // least
	if most > UNIQUE_MOST:
		return None, (f"the run may hold {most} elements, and `unique` "
		              f"compares every pair of at most {UNIQUE_MOST}: bound "
		              "it tighter")
	return key, None


#: The name an outer read takes in a rule's body (26.1487).
OUTER = "situ_outer"


@dataclass(frozen=True)
class Positional:
	"""An outer read of one element's member by position (26.1488):
	`s.run[N].member`, or through a struct arm, `s.run[N].v.arm.member`.
	Absent where the run is shorter or the arm is not the one selected."""

	run: Placement
	index: int
	element: ResolvedStruct
	#: The arm's placement in the element, None for the element's own.
	arm: Placement | None
	#: The struct the member is in: the arm's, or the element.
	holder: ResolvedStruct
	member: Placement

	@property
	def framed(self) -> bool:
		"""Whether `arm` is no arm but a run of bytes that `[holds]` the
		struct, which its view opens where they are enough for it (26.2009)."""
		return self.arm is not None and holds_of(self.arm) is not None


def positional(read: ast.Expr, struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct]) -> Positional | None:
	"""`read` as a positional outer read of `struct`, or None for a plain
	scalar of it."""
	steps: list[str] = []
	node: ast.Expr = read
	while isinstance(node, ast.Access):
		steps.insert(0, node.name)
		node = node.base
	if not isinstance(node, ast.Index) or not isinstance(node.index,
	                                                     ast.IntLiteral) \
			or not isinstance(node.base, ast.Access):
		return None
	run = next((one for one in struct.layout.placements
	            if one.path == f"{struct.name}.{node.base.name}"), None)
	element = structs.get(run.type_name or "") if run is not None else None
	if run is None or element is None:
		return None
	arm = None
	holder = element
	if len(steps) == 3:
		arm = next((one for one in element.layout.placements
		            if one.name == steps[1] and one.type_name in structs
		            and one.path.rsplit(".", 2)[-2:] == steps[:2]), None)
		if arm is None:
			return None
		holder = structs[arm.type_name or ""]
	member = next((one for one in holder.layout.placements
	               if one.path == f"{holder.name}.{steps[-1]}"), None)
	if member is None or len(steps) not in (1, 3):
		return None
	return Positional(run, node.index.value, element, arm, holder, member)


def outer_path(read: ast.Expr) -> str:
	"""Where an outer read is in the struct the run is in: `width`, or
	`screen.width` through a nested struct (26.1577)."""
	from situc.invariant import paths_in
	return paths_in(read)[0].partition(".")[2]


def lets_named(schema: "ast.Schema", struct: str,
		source: str) -> list["ast.Let"]:
	"""The `let`s of a struct that an expression names (26.2027)."""
	return [let for decl in schema.structs() if decl.name == struct
	        for let in decl.lets
	        if re.search(rf"(?<![.\w]){re.escape(let.name)}(?![.\w(])", source)]


def outer_names(rule: "RunRule") -> dict[str, str]:
	"""Each outer read's name as itself, for a renderer's map of the names
	a body may hold beside its element's members (26.1487), and each read
	through the element's own arm (26.1548)."""
	names = [f"{OUTER}{at}" for at in range(len(rule.outer))]
	for at in range(len(rule.inner)):
		names += [f"{INNER}{at}", f"{THERE}{at}"]
	names += [f"{PRIOR}{at}" for at in range(len(rule.prior))]
	return {one: one for one in names}


@dataclass(frozen=True)
class ArmRead:
	"""What a `when` reads through its struct's own variant, `s.v.arm.m`
	(26.1551): the value, 0 where another arm is there, or whether it is."""

	found: Positional
	there: bool
	helper: str


#: A read through an arm of the element a rule asks, and whether the arm is
#: there (26.1548).
INNER = "situ_inner"
THERE = "situ_there"

#: A member of the element before (26.1571).
PRIOR = "situ_prior"

#: The names a rule's part of a walk uses, which a shared one tells apart.
#: Not a member's of the same name, `element.stage()`.
_WALK_NAMES = re.compile(rf"(?<![.\w])(?:(?:{OUTER}|{INNER}|{THERE}|{PRIOR})\w*"
                         r"|present\b|stage\b|hits\b)")


def apart(lines: list[str], at: int) -> list[str]:
	"""A rule's lines with the names that are its own marked as rule `at`'s,
	so that several stand in one walk."""
	return [_WALK_NAMES.sub(lambda found: f"r{at}_{found[0]}", line)
	        for line in lines]
#: And of the struct a `when` is over (26.1551).
OWN     = "situ_own"
OWN_HAS = "situ_has"


def following(members: "Sequence[Placement]", index: int) -> Placement | None:
	"""The member after `members[index]` that starts where it ends: not one
	placed by `at` or from the end, nor an argument, which are elsewhere or
	nowhere. A region ended where such a member was, which in C did not
	compile and in the other three gave a tag the wrong span (26.1556)."""
	return next((held for held in members[index + 1:]
	             if held.located is None and held.from_end is None
	             and not held.parameter), None)


def through_an_arm(node: ast.Expr, var: str, run: Placement,
		element: ResolvedStruct,
		structs: dict[str, ResolvedStruct]) -> Positional | None:
	"""`var.variant.arm.member`, or `var.run.member` of what a run of bytes
	`[holds]` (26.2009), as what it reads, or None."""
	steps: list[str] = []
	while isinstance(node, ast.Access):
		steps.insert(0, node.name)
		node = node.base
	if not isinstance(node, ast.NameRef) or node.name != var:
		return None
	if len(steps) == 2:
		held = next((one for one in own_members(element)
		             if one.path == f"{element.name}.{steps[0]}"), None)
		child = structs.get(holds_of(held) or "") if held is not None else None
		if held is None or child is None:
			return None
		asked = next((one for one in child.layout.placements
		              if one.path == f"{child.name}.{steps[1]}"), None)
		return None if asked is None else \
			Positional(run, -1, element, held, child, asked)
	if len(steps) != 3:
		return None
	# By the whole path: a struct this one holds may have a variant and an arm
	# of the same names, and its arm was read (26.2047).
	arm = next((one for one in element.layout.placements
	            if one.type_name in structs and one.path
	            == ".".join([element.name, *steps[:2]])), None)
	# `s.i.h.kind` through two nested structs has as many steps.
	if arm is None or not any(
			one.kind == "variant" and one.path == arm.path.rsplit(".", 1)[0]
			for one in element.layout.placements):
		return None
	holder = structs[arm.type_name or ""]
	member = next((one for one in holder.layout.placements
	               if one.path == f"{holder.name}.{steps[2]}"), None)
	return None if member is None \
		or member.scalar is None and member.varint is None \
		else Positional(run, -1, element, arm, holder, member)


def _inner_reads(body: ast.Expr, inner: list[Positional],
		found: "Callable[[ast.Expr], Positional | None]",
		names: tuple[str, str] = (INNER, THERE),
		amount: bool = False) -> ast.Expr:
	"""`body` with each read through an arm named `situ_inner<k>`, and each
	comparison holding one true only where every such arm is there.

	So `p.kind != fctl || p.body.fctl.x < w` asks the second half of the
	elements it is about, and an element that is another arm is no fault:
	the comparison is what cannot be answered, not the body."""
	if isinstance(body, ast.Binary) and body.op in ("&&", "||"):
		return dataclasses.replace(
			body, left = _inner_reads(body.left, inner, found, names),
			right = _inner_reads(body.right, inner, found, names))
	if isinstance(body, ast.Unary) and body.op == "!":
		return dataclasses.replace(
			body, operand = _inner_reads(body.operand, inner, found, names))
	used: list[int] = []

	def named(node: ast.Expr) -> ast.Expr:
		got = found(node)
		if got is not None:
			at = next((k for k, one in enumerate(inner)
			           if one.arm is got.arm and one.member is got.member),
			          None)
			if at is None:
				at = len(inner)
				inner.append(got)
			if at not in used:
				used.append(at)
			return ast.NameRef(node.span, f"{names[0]}{at}")
		if isinstance(node, ast.Binary):
			return dataclasses.replace(node, left = named(node.left),
			                           right = named(node.right))
		if isinstance(node, ast.Unary):
			return dataclasses.replace(node, operand = named(node.operand))
		if isinstance(node, ast.Call):
			return dataclasses.replace(
				node, args = tuple(named(arg) for arg in node.args))
		return node

	# What a `sum` adds through an arm is the member, nothing where another
	# arm is: only a comparison under it is a truth (26.1571).
	if amount and not (isinstance(body, ast.Binary)
	                   and body.op in ("==", "!=", "<", "<=", ">", ">=")):
		if isinstance(body, ast.Binary):
			return dataclasses.replace(
				body, left = _inner_reads(body.left, inner, found, names, True),
				right = _inner_reads(body.right, inner, found, names, True))
		if isinstance(body, ast.Unary):
			return dataclasses.replace(body, operand = _inner_reads(
				body.operand, inner, found, names, True))
		if isinstance(body, ast.Call):
			return dataclasses.replace(body, args = tuple(
				_inner_reads(arg, inner, found, names, True)
				for arg in body.args))
		return named(body)
	held = named(body)
	if not used:
		return body
	zero = ast.IntLiteral(body.span, 0, "0")
	if not (isinstance(held, ast.Binary)
	        and held.op in ("==", "!=", "<", "<=", ">", ">=")):
		held = ast.Binary(body.span, "!=", held, zero)
	for at in reversed(used):
		held = ast.Binary(body.span, "&&", ast.Binary(
			body.span, "!=", ast.NameRef(body.span, f"{names[1]}{at}"), zero),
			held)
	return held


def _outer_reads(body: ast.Expr, owner: str,
		outer: list[ast.Expr]) -> ast.Expr:
	"""`body` with each `owner.member` it reads named `situ_outer<k>`, and
	the reads themselves appended to `outer`, one per distinct path."""
	from situc.invariant import paths_in
	root: ast.Expr = body
	while isinstance(root, (ast.Access, ast.Index)):
		root = root.base
	if isinstance(body, ast.Access) and isinstance(root, ast.NameRef) \
			and root.name == owner:
		spelled = [paths_in(one) for one in outer]
		at = next((k for k, one in enumerate(spelled)
		           if one == paths_in(body)), None)
		if at is None:
			at = len(outer)
			outer.append(body)
		return ast.NameRef(body.span, f"{OUTER}{at}")
	if isinstance(body, ast.Binary):
		return dataclasses.replace(
			body, left = _outer_reads(body.left, owner, outer),
			right = _outer_reads(body.right, owner, outer))
	if isinstance(body, ast.Unary):
		return dataclasses.replace(
			body, operand = _outer_reads(body.operand, owner, outer))
	if isinstance(body, ast.Call):
		return dataclasses.replace(body, args = tuple(
			_outer_reads(arg, owner, outer) for arg in body.args))
	return body


def _prior_reads(body: ast.Expr, var: str, element: ResolvedStruct,
		prior: list[Placement]) -> ast.Expr:
	"""`body` with each `var.member` of the element before named
	`situ_prior<k>`, and those members in `prior` (26.1571)."""
	if isinstance(body, ast.Access) and isinstance(body.base, ast.NameRef) \
			and body.base.name == var:
		held = next(one for one in element.layout.placements
		            if one.path == f"{element.name}.{body.name}")
		if held not in prior:
			prior.append(held)
		return ast.NameRef(body.span, f"{PRIOR}{prior.index(held)}")
	if isinstance(body, ast.Binary):
		return dataclasses.replace(
			body, left = _prior_reads(body.left, var, element, prior),
			right = _prior_reads(body.right, var, element, prior))
	if isinstance(body, ast.Unary):
		return dataclasses.replace(
			body, operand = _prior_reads(body.operand, var, element, prior))
	if isinstance(body, ast.Call):
		return dataclasses.replace(body, args = tuple(
			_prior_reads(arg, var, element, prior) for arg in body.args))
	return body


def _over_element(body: ast.Expr, var: str) -> ast.Expr:
	"""`body` with `var.` taken off each path, so `r.kind` reads `kind` of
	the element's own view."""
	if isinstance(body, ast.Access):
		if isinstance(body.base, ast.NameRef) and body.base.name == var:
			return ast.NameRef(body.span, body.name)
		return dataclasses.replace(body, base = _over_element(body.base, var))
	if isinstance(body, ast.Binary):
		return dataclasses.replace(body, left = _over_element(body.left, var),
		                           right = _over_element(body.right, var))
	if isinstance(body, ast.Unary):
		return dataclasses.replace(body,
		                           operand = _over_element(body.operand, var))
	if isinstance(body, ast.Call):
		return dataclasses.replace(body, args = tuple(
			_over_element(arg, var) for arg in body.args))
	return body


def rule_run_fault(structs: dict[str, ResolvedStruct],
		placement: Placement | None) -> str | None:
	"""Why a rule cannot walk this run, or None where it can: a counted
	run or a `while` run of structs whose element measures itself."""
	if placement is None:
		return "it is not a member of the struct"
	element = structs.get(placement.type_name or "")
	if element is None:
		return "its elements are not structs"
	if not placement.delimiters and not is_struct_run(structs, placement):
		return "it is not a run"
	if element.layout.is_fixed_size:
		return None
	if not has_computable_extent(structs, element):
		return f"`{element.name}` does not measure itself"
	return None


def _nodes(expr: ast.Expr) -> Iterator[ast.Expr]:
	"""An expression and all it is made of, a rule over a run not entered:
	what its body reads is the rule's."""
	yield expr
	if isinstance(expr, ast.Binary):
		yield from _nodes(expr.left)
		yield from _nodes(expr.right)
	elif isinstance(expr, ast.Unary):
		yield from _nodes(expr.operand)
	elif isinstance(expr, ast.Call):
		for arg in expr.args:
			yield from _nodes(arg)


def _totals(expr: ast.Expr) -> bool:
	"""Whether a rule over a run, or a call that walks one, is part of it."""
	return any(isinstance(node, ast.Quantified) or isinstance(node, ast.Call)
	           and node.name in ("count", "matches", "sum")
	           for node in _nodes(expr))


def beside_a_total(expr: ast.Expr) -> bool:
	"""Whether one comparison reads an element by its position and a total
	over a run: the element is asked in a walk of its own, which holds no
	other walk's answer (26.1587)."""
	if isinstance(expr, ast.Binary) and expr.op in ("&&", "||"):
		return beside_a_total(expr.left) or beside_a_total(expr.right)
	if isinstance(expr, ast.Unary) and expr.op == "!":
		return beside_a_total(expr.operand)
	return _totals(expr) and any(
		isinstance(node, ast.Access) and isinstance(node.base, ast.Index)
		for node in _nodes(expr))


def run_equalities(expr: ast.Expr, struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct] | None = None,
		named: str = "rule") -> tuple[ast.Expr,
		                              dict[str, "RunEquality | RunRule | RunLength | RunMatches | ArmRead"]]:
	"""`expr` with each byte-run comparison replaced by a name (26.1128).

	Every renderer reads a `when` by unparsing it and rewriting each name
	to a read; a run has no read that is a number, so the comparison is
	taken out whole and handed back keyed by the name standing for it,
	for the renderer to supply as one of its `extra` reads.
	"""
	from situc.invariant import paths_in

	by_path = {entry.placement.path: entry.placement
	           for entry in struct.entries}
	found: dict[str, RunEquality | RunRule | RunLength | RunMatches | ArmRead] = {}
	rules = 0

	def lifted(kind: str, run: ast.Expr, var: str, body: ast.Expr,
			span: object, parts: int = 1,
			before: str = "") -> ast.Expr | None:
		nonlocal rules
		if structs is None:
			return None
		paths = paths_in(run)
		held = by_path.get(paths[0]) if len(paths) == 1 else None
		if held is None or rule_run_fault(structs, held) is not None:
			return None
		name = f"{SAME}rule{len(found)}"
		outer: list[ast.Expr] = []
		element = structs[held.type_name or ""]
		inner: list[Positional] = []
		prior: list[Placement] = []
		if before:
			body = _prior_reads(body, before, element, prior)
		local = _over_element(_inner_reads(
			_outer_reads(body, struct.name, outer), inner,
			lambda node: through_an_arm(node, var, held, element, structs),
			amount = kind == "sum"),
			var)
		key = (unique_key_fault(structs, held, local)[0]
		       if kind == "unique" else None)
		if kind == "unique" and key is None:
			return None
		found[name] = RunRule(kind, held, structs[held.type_name or ""],
		                      local, f"{named}_rule{rules}", key,
		                      outer = tuple(outer), inner = tuple(inner),
		                      parts = parts, prior = tuple(prior))
		rules += 1
		held_name = ast.NameRef(span, name)  # type: ignore[arg-type]
		if kind in ("count", "sum"):
			return held_name
		# A truth compared with zero, as a byte-run comparison is: Rust's
		# `&&` takes nothing but a `bool`.
		return ast.Binary(span, "!=", held_name,  # type: ignore[arg-type]
		                  ast.IntLiteral(span, 0, "0"))  # type: ignore[arg-type]

	def run(operand: ast.Expr) -> Placement | None:
		if not isinstance(operand, (ast.NameRef, ast.Access)):
			return None
		paths = paths_in(operand)
		held  = by_path.get(paths[0]) if len(paths) == 1 else None
		if held is None or held.array_count is None \
				or held.scalar is None or held.scalar.bits != 8 \
				or held.size_max_bits != held.size_bits \
				or held.radix is not None:	# a number, in digits (26.2012)
			return None
		return held

	def byte_run(operand: ast.Expr) -> Placement | None:
		"""A run of bytes this struct holds: counted, sized or delimited."""
		if not isinstance(operand, (ast.NameRef, ast.Access)):
			return None
		paths = paths_in(operand)
		held  = by_path.get(paths[0]) if len(paths) == 1 else None
		if held is None or held.kind != "field" \
				or held.scalar is None or held.scalar.bits != 8 \
				or held.radix is not None or held.repeat_while is not None:
			return None
		if held.array_count is None and not held.delimiters \
				and held.sized_by is None and held.size_expr is None:
			return None
		return held

	def element_at(node: ast.Expr) -> tuple[ast.Expr, int, str] | None:
		"""`s.run[i].m`: the run, `i` and `m`, where `node` is one."""
		if isinstance(node, ast.Access) and isinstance(node.base, ast.Index) \
				and isinstance(node.base.index, ast.IntLiteral):
			return node.base.base, node.base.index.value, node.name
		return None

	def indexed(node: ast.Expr) -> ast.Expr | None:
		"""A comparison reading an element of a run by its position (26.1484):
		lifted whole as a rule of kind `at`, its body the same comparison over
		that element. What else it reads -- a member, another position, of
		this run or the next -- is read before the walk, as a rule's body
		reads its struct (26.1487), and a position not there makes the
		comparison false (26.1587). A number standing alone is asked whether
		it is zero, as a truth is."""
		first = next((got for got in map(element_at, _nodes(node))
		              if got is not None), None)
		if first is None or _totals(node):
			return None
		if not (isinstance(node, ast.Binary) and node.op in (
				"==", "!=", "<", "<=", ">", ">=")):
			node = ast.Binary(node.span, "!=", node,
			                  ast.IntLiteral(node.span, 0, "0"))
		run_expr, position, _ = first

		def local(one: ast.Expr) -> ast.Expr:
			got = element_at(one)
			if got is not None and got[1] == position \
					and paths_in(got[0]) == paths_in(run_expr):
				return ast.NameRef(one.span, got[2])
			if isinstance(one, ast.Binary):
				return dataclasses.replace(one, left = local(one.left),
				                           right = local(one.right))
			if isinstance(one, ast.Unary):
				return dataclasses.replace(one, operand = local(one.operand))
			if isinstance(one, ast.Call):
				return dataclasses.replace(
					one, args = tuple(local(arg) for arg in one.args))
			return one

		got = lifted("at", run_expr, "situ_element", local(node), node.span)
		if got is None:
			return None
		name = got.left.name if isinstance(got, ast.Binary) \
			and isinstance(got.left, ast.NameRef) else None
		rule = found.get(name or "")
		if name is not None and isinstance(rule, RunRule):
			found[name] = dataclasses.replace(rule, index=int(position))
		return got

	def own_arms(node: ast.Expr) -> ast.Expr:
		"""`s.variant.arm.member` read through the struct's own variant."""
		if structs is None:
			return node
		inner: list[Positional] = []

		def one(read: ast.Expr) -> Positional | None:
			got = through_an_arm(read, struct.name, struct.layout.placements[0],
			                     struct, structs) \
				if isinstance(read, ast.Access) else None
			return got
		got = _inner_reads(node, inner, one, (OWN, OWN_HAS))
		for at, held in enumerate(inner):
			found[f"{OWN}{at}"] = ArmRead(held, False, f"{named}_arm{at}")
			found[f"{OWN_HAS}{at}"] = ArmRead(held, True, f"{named}_has{at}")
		return got

	def rewrite(node: ast.Expr) -> ast.Expr:
		if isinstance(node, ast.Quantified):
			got = lifted(node.kind, node.run, node.var, node.body, node.span,
			             node.parts, node.prior)
			return got if got is not None else node
		# A run of bytes against a grammar (26.1493), compared with zero as
		# a byte-run equality is, for Rust's `bool`.
		if isinstance(node, ast.Call) and node.name == "matches" \
				and len(node.args) == 2 \
				and isinstance(node.args[1], ast.NameRef):
			matched_run = byte_run(node.args[0])
			if matched_run is not None:
				name = f"{SAME}{len(found)}"
				found[name] = RunMatches(matched_run, node.args[1].name, node)
				return ast.Binary(node.span, "!=",
				                  ast.NameRef(node.span, name),
				                  ast.IntLiteral(node.span, 0, "0"))
		if isinstance(node, ast.Call) and node.name == "count" \
				and len(node.args) == 1:
			bytes_run = byte_run(node.args[0])
			if bytes_run is not None:
				name = f"{SAME}{len(found)}"
				found[name] = RunLength(bytes_run, node)
				return ast.NameRef(node.span, name)
			got = lifted("count", node.args[0], "situ_element",
			             ast.IntLiteral(node.span, 1, "1"), node.span)
			return got if got is not None else node
		if not (isinstance(node, ast.Binary) and node.op in ("&&", "||")
		        or isinstance(node, ast.Unary) and node.op == "!"):
			at = indexed(node)
			if at is not None:
				return at
		if isinstance(node, ast.Binary):
			left, right = run(node.left), run(node.right)
			if node.op in ("==", "!=") and left is not None \
					and right is not None:
				name = f"{SAME}{len(found)}"
				found[name] = RunEquality(node.op == "==", left, right,
				                          left.size_bits // BITS_PER_BYTE)
				# Compared with zero rather than standing alone: Rust casts
				# every read to the rule's integer width, and `if` there
				# takes nothing but a `bool`.
				return ast.Binary(node.span, "!=", ast.NameRef(node.span, name),
				                  ast.IntLiteral(node.span, 0, "0"))
			return dataclasses.replace(node, left = rewrite(node.left),
			                           right = rewrite(node.right))
		if isinstance(node, ast.Unary):
			return dataclasses.replace(node, operand = rewrite(node.operand))
		return node

	return own_arms(rewrite(expr)), found


def obligation(schema: Schema, struct: ResolvedStruct,
		label: str) -> Obligation | None:
	"""The obligation a `covered_by` entry names, or None if it names none."""
	return next((held for held in obligations(schema, struct)
	             if held.label == label), None)


def derived_from(schema: Schema, structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, decl: "ast.Invariant"
		) -> tuple[ast.Expr, "dict[str, RunEquality | RunRule | RunLength | RunMatches | ArmRead]"]:
	"""An invariant's right side, and what its counts ask: the walks of the
	refusal it implies, so that what is stored is what is checked (26.2128)."""
	named  = ast.refusal_named(decl)
	asked  = next((when for when in messages(schema, struct.name)
	               if when.name == named), None)
	if asked is None or not isinstance(asked.expr, ast.Binary):
		return decl.expr, {}
	return run_equalities(asked.expr.right, struct, structs, named)


def obligations_of(schema: Schema, structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, placement: Placement
		) -> list[tuple[ResolvedStruct, Obligation]]:
	"""Every obligation a write of this field leaves, with the struct whose it
	is: `struct`'s own, and the invariants of a nested struct on the way to
	the field, which that struct's own recompute discharges.

	A setter on the outer struct asked for its own alone. C named a macro
	nobody defined, and the others marked nothing, so the message said it may
	be sent with a derived field gone stale (26.2127)."""
	found = [(struct, held) for label in placement.covered_by
	         if (held := obligation(schema, struct, label)) is not None]
	steps = placement.path[len(struct.name) + 1:].split(".")
	for cut in range(1, len(steps)):
		above  = f"{struct.name}." + ".".join(steps[:cut])
		holder = next((structs.get(one.placement.type_name or "")
		               for one in struct.entries
		               if one.placement.path == above), None)
		if holder is None:
			continue
		inner = next((one.placement for one in holder.entries
		              if one.placement.path
		              == f"{holder.name}." + ".".join(steps[cut:])), None)
		found += [(holder, held) for label in (
		              inner.covered_by if inner is not None else ())
		          if (held := obligation(schema, holder, label)) is not None
		          and held.kind == "invariant"]
	return found


def byte_span(placement: Placement) -> tuple[int, int] | None:
	"""The bytes a placement touches, as (first, count).

	This is the unit every backend reads in, and it is not the placement's own
	width: a four-bit field is zero bytes wide if you divide, and a thirteen-bit
	field three bits into a byte spans two. Both of those were bugs in emitted
	code before this was one function.

	`None` where the placement has no fixed extent to speak of.
	"""
	if placement.offset_bits is None or not placement.size_bits:
		return None

	# A delimited member has no fixed extent either, and `size_bits` is its
	# *delimiter's* width -- an honest lower bound, and the one number that is
	# not the answer to this question. Returning it made a variable-length
	# text field come out as a two-byte span, and the dissector declared
	# `ProtoField.uint8` for an HTTP header name: Wireshark would show it as a
	# single decimal number.
	#
	# This is the `array_count` lesson one level down (invariant 25). The
	# count was flatly false and this is a true number answering a different
	# question, which is the harder kind to notice.
	if placement.delimiters:
		return None

	first = placement.offset_bits // BITS_PER_BYTE
	last  = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	return first, last - first + 1


def element_bytes(placement: Placement) -> int:
	"""How wide one element of this member is, in bytes.

	`T name[N]` counts elements and never bytes -- the solver has always read
	it that way, and `sized_by` renders as `count * width` in every backend.
	The `size_expr` branch beside it did not: `u32 d[n + 1]` advanced `n + 1`
	bytes where the layout said `(n + 1) * 4`, so the compiler disagreed with
	its own accessors by a factor of the element width, and every member after
	such an array was read out of its bytes.

	It went unseen because the shape that found `size_expr` in the first place
	was `u8 d[(len + 1) * 8 - 2]`, where the factor is one.

	One byte where there are no elements to count: an `opaque` region's size
	expression is already a byte count.
	"""
	bits = placement.element_bits
	return (BITS_PER_BYTE if bits is None else bits) // BITS_PER_BYTE


def bit_run(placement: Placement) -> bool:
	"""Whether this member is a run of values that are no whole number of
	bytes: `u4 digit[8]`, `u1 flag[n]` (26.1837).

	Such a run has no stride in bytes, so nothing may multiply or divide by
	`element_bytes` of one. Element i is `element_bits` wide and starts at bit
	`offset_bits + i * element_bits`, in the member's bit order.
	"""
	return (placement.scalar is not None
	        and placement.scalar.is_bit_packed
	        and placement.radix is None
	        and (placement.array_count is not None or data_sized(placement)))


def run_bytes(placement: Placement, count: str, divide: str = "/") -> str:
	"""`count` elements as bytes, as an expression every backend can parse.

	Whole-byte elements are a product. A bit run's are rounded up to the byte
	it ends in. `divide` is the language's integer division.
	"""
	if bit_run(placement):
		assert placement.scalar is not None
		return (f"(({count}) * {placement.scalar.bits} + {BITS_PER_BYTE - 1})"
		        f" {divide} {BITS_PER_BYTE}")
	each = element_bytes(placement)
	if each == 0:
		return "0"		# of a struct with no members (26.2043)
	return count if each == 1 else f"({count}) * {each}"


def fixed_run_bytes(placement: Placement) -> int:
	"""How many bytes the elements of a run of a stated number touch."""
	assert placement.array_count is not None and placement.scalar is not None
	lead = (placement.offset_bits or 0) % BITS_PER_BYTE \
	       if placement.scalar.is_bit_packed else 0
	return (lead + placement.array_count * placement.scalar.bits
	        + BITS_PER_BYTE - 1) // BITS_PER_BYTE


def dynamic_frame_owner(struct: "ResolvedStruct",
		placement: Placement) -> Placement | None:
	"""The member whose frame a dotted placement's offset is measured in.

	`s.head.seq` is a member of `inner` seen from `s`, and its `offset_bits`
	answers two different questions depending on where `head` sits. Where the
	nested struct has a constant offset the copy carries an absolute one --
	`frame_relative` is False -- and the parent can address it directly. Where
	the nested struct sits behind a variable-length member the copy is
	*frame-relative*: the offset is measured from `head`, and reaching it from
	the parent means adding wherever `head` turned out to be.

	Every backend addressed it directly regardless, so the flattened setter for
	a tag-covered field wrote at the parent's base plus a frame-relative
	offset -- over the top of whatever is actually there. C emitted that from
	the start; the other three crashed before they got far enough to emit it,
	which is the only reason it was not four.

	None where the question does not arise, or where the owner is not a member
	of this struct.
	"""
	if not (placement.frame_relative and placement.frame_base_dynamic):
		return None
	local = placement.path[len(struct.name) + 1:]
	if "." not in local:
		return None
	owner = f"{struct.name}.{local.split('.', 1)[0]}"
	for candidate in own_members(struct):
		if candidate.path == owner:
			return candidate
	return None


def indexed_elements(placement: Placement) -> bool:
	"""Whether this member's values are reached by index rather than as bytes.

	An element wider than a byte is `ValueConverted`: the bytes on the wire are
	not the values, so a span of them is not the member. Every backend states
	that rule for `u16 x[4]` -- three of them in a comment in the generated
	code, saying "bytes handed back whole would not be the values" -- and every
	backend broke it for `u16 x[n]`, which is the same array with its count in
	the message rather than in the schema. Python handed back a `memoryview`,
	C++ a `bytes`, Rust a `&[u8]`; a caller who cast any of them got host byte
	order for a schema that names its own.

	C did emit the indexed getter for `x[n]` and not for `x[n + 1]`, where a
	member sized by arithmetic reached the *scalar* branch and got one getter
	returning the first element: no index, no count, and the rest of the array
	unreachable in the only backend that decoded it at all.

	Not the element width alone, because another construct wears the same
	bracket: a text number is one value written as digits (`decimal u16
	code[3]`, invariant 57). Packed decimal was held out beside it, and a
	`bcd4` is one value, but a `bcd4 x[n]` is a run of them: C decoded each
	and three backends handed the nibbles back (26.1379).
	"""
	scalar = placement.scalar
	return (scalar is not None
	        and placement.radix is None
	        and (bit_run(placement)
	             or scalar.bits > BITS_PER_BYTE
	             and scalar.bits % BITS_PER_BYTE == 0))


def index_entry_bytes(placement: Placement) -> int | None:
	"""How wide one entry of an `indexed` region's offset table is.

	The number every backend needs and none of them had. An `indexed` region's
	`count` counts *entries*, and an entry is an `offset_type` wide -- so the
	bytes the region declares are `count * entry`, and `count` alone is the
	same number in the wrong unit.

	It cost differently in each backend, which is what a fact spelled four
	times does. C multiplied by one, so a page declaring 11786 cells in a
	38-byte frame passed the check that exists to catch exactly that; the
	other three asked their element for a width, found a `table_leaf_cell`
	that has no fixed one, and emitted no check at all. Four answers, and the
	question is the layout's.

	`None` for anything that is not an `indexed` region.
	"""
	table = placement.index_table
	if placement.kind != "indexed" or table is None:
		return None
	return table.entry_bits // BITS_PER_BYTE or None


def span_bits(placement: Placement) -> int | None:
	"""How many bits of whole bytes the placement sits inside.

	A bit-packed field is read through the bytes it lives in and masked, so
	this is the width its mask is computed against.
	"""
	span = byte_span(placement)
	return None if span is None else span[1] * BITS_PER_BYTE


def container_bits(placement: Placement, widths: tuple[int, ...]) -> int | None:
	"""The smallest of `widths` that covers the placement's bytes.

	The widths are the backend's, not situ's: Wireshark has a 24-bit field type
	and C does not, so C routes a three-byte scalar through the bit path while
	the dissector reads it whole. Hardcoding one list here silently gave the
	dissector the C answer.
	"""
	bits = span_bits(placement)
	if bits is None:
		return None

	for width in widths:
		if bits <= width:
			return width
	return None


def must_be_terminated(placement: "Placement") -> bool:
	"""Whether `validate` requires the delimiter to be there.

	It does for `until`: the delimiter belongs to the member, so a member
	without it was cut short and the frame stops early. It does NOT for
	`before`: the delimiter belongs to whatever comes next, and whether
	there is a next is the enclosing structure's business rather than this
	member's. A JSON number at the end of a document has no separator after
	it and is not malformed. Nor for `until "\\n" | end`, which says the last
	one may stop at the end of the frame instead (26.895).

	One decision, five readers -- four backends and the packer -- because
	each of them emits or records this check, and five answers to it is how
	they come apart.
	"""
	return (bool(placement.delimiters) and placement.delimiter_consumed
	        and not placement.delimiter_or_end)


#: Answers about one resolved schema, for the questions below that recurse
#: through every struct a member reaches. Asked again for each member of each
#: struct, they enumerated every path: cbor's items reach each other through
#: four arms, and its C header took 114 s, nearly all of it here. An inner
#: question's answer depends on the path that reached it, so it is kept by
#: the part of that path it can lead back to (`leading_back`): none, outside
#: a cycle. And only for the table last asked about, so a language server
#: re-resolving on every edit holds one.
_Answer = TypeVar("_Answer")
_answers: dict[str, object] = {"structs": None, "count": -1}
_answered: dict[tuple[str, str, bool, frozenset[str]], object] = {}


def leading_back(structs: dict[str, ResolvedStruct], name: str,
		seen: frozenset[str]) -> frozenset[str]:
	"""The structs of `seen` that `name` can reach, itself among them.

	`seen` cuts a cycle, and a struct that cannot be reached from here cuts
	nothing. With the whole path kept in it, one struct reached by two paths
	was two questions, and a schema whose every level holds the next one twice
	asked 2 ** depth of them (26.1410).
	"""
	return seen & (_reaches(structs, name) | {name}) if seen else seen


def _remembered(structs: dict[str, ResolvedStruct], question: str,
		name: str, always: bool, ask: "Callable[[], _Answer]",
		seen: frozenset[str] = frozenset()) -> _Answer:
	"""`ask()`, once per struct and question while `structs` is unchanged."""
	if _answers["structs"] is not structs or _answers["count"] != len(structs):
		_answers["structs"] = structs
		_answers["count"]   = len(structs)
		_answered.clear()
	key = (question, name, always, seen)
	if key not in _answered:
		_answered[key] = ask()
	return cast("_Answer", _answered[key])


def ends_in_the_frame(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, seen: frozenset[str] = frozenset(),
		always: bool = False) -> bool:
	"""Whether one instance runs to the end of whatever view it is handed.

	Directly, through a `[remaining]` member or a `tlv` region, or through a
	nested member or an arm that does. Such a struct is measured by the view, so it can be a
	parent's last member and it has no length of its own: not an element of a
	run, where the first would take the rest, and not a thing a prefix of a
	stream can be asked about (26.907).

	`always` asks it of every arm and not of any: then the view IS the extent,
	and a walked sum would stop short at a cut element and hide it.
	"""
	if structs.get(struct.name) is struct:
		back = leading_back(structs, struct.name, seen)
		return _remembered(structs, "ends", struct.name, always,
		                   lambda: _ends_in_the_frame(structs, struct,
		                                              back, always), back)
	return _ends_in_the_frame(structs, struct, seen, always)


def _ends_in_the_frame(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, seen: frozenset[str], always: bool) -> bool:
	"""`ends_in_the_frame`, asked afresh."""
	if struct.name in seen:
		return False
	seen = seen | {struct.name}

	def reaches(one: Placement) -> bool:
		if one.sized_by == "remaining" or one.kind == "tlv":
			return True
		# A region whose interior does, short of the tail taken off it
		# (26.894): the frame says where it stops.
		if one.kind in ("coded", "sealed") and not one.delimiters:
			return any(held.sized_by == "remaining"
			           for held in struct.layout.placements
			           if held.path.startswith(one.path + "."))
		inner = structs.get(one.type_name or "")
		return inner is not None and nests_one_struct(structs, one) \
			and ends_in_the_frame(structs, inner, seen, always)

	for placement in own_members(struct):
		if placement.located is not None:
			continue		# its end is the message's, not this frame's
		if placement.kind != "variant":
			if reaches(placement):
				return True
			continue
		# A variant stating its size bounds its arms (26.1040): one that
		# runs to `remaining` runs to the variant's end, not the view's.
		if placement.size_expr is not None:
			continue
		arms = [rest_as_a_run(placement) if member is None else member
		        for arm, member in arm_members(struct, placement)
		        if member is not None or arm.opaque]
		if arms and (all if always else any)(reaches(one) for one in arms):
			return True
	return False


def has_computable_extent(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Whether one instance of `struct` can be measured from its own bytes.

	A fact about the layout rather than about any target, and both the C
	backend and `gen-checks` need it: the first to decide whether to emit an
	extent function and a sub-view, the second to decide whether a check may
	call one. They had it separately, so a struct the emitter declined to
	measure still got a check calling the accessor it had declined to write --
	and the generated suite failing to build is the same class of wrong as the
	header failing to.

	False where any member's own length is unknown. A `[remaining]` member's
	is the view's rather than the struct's, so an instance of the struct is
	exactly whatever view it was handed: known, and known to be the rest, which
	is what a parent's last member or arm needs (26.907). This answered no, so
	MQTT's PUBLISH body had no view at all.

	A `variant` is measurable when every arm is. This read "never" at first,
	on the reasoning that a variant's extent is whichever arm the discriminant
	selects and the arms differ in length -- which is true, and is an argument
	that the extent is a *switch* rather than that there is none. Getting it
	wrong cost the DNS example its point: a compressed name is a run of labels
	and a label is a variant on its top two bits, so refusing variants refused
	the run, and the schema described a name nothing could walk.

	**A struct already on the path is measurable by assumption**, which is
	what `seen` carries and what `element is struct` had been doing for the
	direct case alone. It is not an optimisation: without it a mutual cycle
	recurses until Python's own limit stops it, which is exactly the
	"non-terminating" section 2 meant -- met here rather than in the solver,
	which had its own guard and terminated fine. The assumption is the same
	one `[depth]` licenses: the recursion has to be able to stop in the data,
	so an element of the cycle measures whatever the cycle measures.
	"""
	if structs.get(struct.name) is struct:
		back = leading_back(structs, struct.name, seen)
		return _remembered(structs, "extent", struct.name, False,
		                   lambda: _has_computable_extent(structs, struct,
		                                                  back), back)
	return _has_computable_extent(structs, struct, seen)


def _has_computable_extent(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, seen: frozenset[str]) -> bool:
	"""`has_computable_extent`, asked afresh."""
	for placement in own_members(struct):
		# One placed by `at` is no part of the sum (26.1592).
		if placement.is_fixed_size or placement.located is not None:
			continue
		if placement.sized_by == "remaining":
			continue
		if placement.kind in ("coded", "sealed") and not placement.delimiters:
			# The interior's length through the codec's expansion, where that
			# has a closed form: it places the member behind the region, and
			# a record holding one was still no element of a run (26.1384).
			# Or the frame's, where the interior runs to its end.
			if placement.path not in struct.measured_regions \
					and not any(held.sized_by == "remaining"
					            for held in struct.layout.placements
					            if held.path.startswith(placement.path + ".")):
				return False
			continue

		if placement.kind == "variant":
			# A variant with a length of its own is that long whatever its
			# arms hold: `variant payload[hdr.size]` choosing between raw
			# bytes and an xz stream, whose expansion nothing can predict, is
			# `hdr.size` bytes either way. Asked of the arms first, it was
			# unmeasurable, so its parent had no extent and every member
			# after it no place -- openmlx4's MFA lost the CRC32 that
			# follows, in all four backends and `verify` alike (26.1096).
			if placement.sized_by is not None or placement.size_expr is not None:
				continue
			if not _variant_is_measurable(structs, struct, placement, seen):
				return False
			continue

		element = structs.get(placement.type_name or "")
		if element is None or element is struct or element.name in seen:
			continue		# a scalar run, sized by a field or a delimiter

		# A run or a nested struct is only as measurable as its element.
		if not element.layout.is_fixed_size \
				and not has_computable_extent(structs, element,
				                          seen | {struct.name}):
			return False
	return True


def placed_from_the_message(structs: dict[str, ResolvedStruct]
		) -> list[tuple[str, int, str, int | None]]:
	"""Each member `at` a constant in a struct another one holds away from
	the message's start: the place, its bytes, the member holding it and at
	what offset (None where that is not one number). `at` counts from the
	MESSAGE (9.8), so behind a 14-byte link header IPv4's `tos at 1` reads
	the link header's byte (26.1599). One of no bytes reads nobody's, which is
	how an import writes a value it computes (26.1944)."""
	found: list[tuple[str, int, str, int | None]] = []
	for inner in structs.values():
		placed = [one for one in own_members(inner)
		          if one.located is not None and one.located_bytes is not None
		          and not ((held := structs.get(one.type_name)) is not None
		                   and one.array_count is None
		                   and held.layout.is_fixed_size
		                   and held.layout.size_bits == 0)]
		if not placed:
			continue
		for outer in structs.values():
			for holder in own_members(outer):
				if holder.type_name != inner.name or holder.kind != "field":
					continue
				where = holder.offset_bits // BITS_PER_BYTE \
					if holder.offset_bits is not None \
					and not is_struct_run(structs, holder) else None
				if where == 0 and holder.located is None:
					continue
				for one in placed:
					found.append((one.path, one.located_bytes or 0,
					              holder.path, where))
	return found


def tables_nothing_stands_behind(structs: dict[str, ResolvedStruct]
		) -> list[tuple[str, str]]:
	"""Each `indexed` region ending its struct, and a member that holds that
	struct with no more bytes than its own: the elements stand behind the
	table, and nothing does there, so `validate` refuses any message whose
	table has an entry. One counting from the message reaches past
	(26.1917)."""
	found: list[tuple[str, str]] = []
	for inner in structs.values():
		held = own_members(inner)
		if not held or held[-1].index_table is None \
				or held[-1].index_table.base == "message":
			continue
		for outer in structs.values():
			for member in own_members(outer):
				if member.kind == "variant":
					if not states_its_size(member) and any(
							one is not None and one.type_name == inner.name
							for _arm, one in arm_members(outer, member)):
						found.append((held[-1].path, member.path))
				elif member.kind == "field" \
						and member.type_name == inner.name:
					found.append((held[-1].path, member.path))
	return found


def taken_to_the_end(structs: dict[str, ResolvedStruct]
		) -> list[tuple[str, str, str, str]]:
	"""Each `opaque` arm that takes what stands behind its struct: the
	variant, its case, the member that holds the struct, and the one behind
	it that has no bytes wherever the arm is chosen. Beside the variant such
	a member is refused; here another arm may leave it its bytes (26.2089)."""
	def taker(name: str, seen: tuple[str, ...] = ()
			) -> tuple[str, str] | None:
		held = [one for one in own_members(structs[name])
		        if one.located is None and one.from_end is None]
		if not held or name in seen:
			return None
		last = held[-1]
		if last.kind == "variant" and not states_its_size(last):
			for arm in last.arm_cases:
				if arm.opaque:
					return last.path, arm.source or "default"
			inside = [one for _arm, one in arm_members(structs[name], last)
			          if one is not None]
		else:
			inside = [last]
		for one in inside:
			if one.kind == "field" and one.type_name in structs:
				found = taker(one.type_name, (*seen, name))
				if found is not None:
					return found
		return None

	said = []
	for outer in structs.values():
		members = [one for one in own_members(outer)
		           if one.located is None and one.from_end is None
		           and not one.peek]
		for index, member in enumerate(members):
			if member.kind != "field" or member.type_name not in structs:
				continue
			behind = next((one for one in members[index + 1:]
			               if one.size_bits), None)
			found  = None if behind is None else taker(member.type_name)
			if behind is not None and found is not None:
				said.append((*found, member.path, behind.path))
	return said


def unwalked_runs(structs: dict[str, ResolvedStruct]
		) -> list[tuple[str, str]]:
	"""Each run no `validate` looks into, and its element: a struct whose
	codec states no length, so that no reader knows where the next one
	starts (26.1382). Said when the code is built, since `validate` answers
	OK over one it has not read (26.1598)."""
	return [(member.path, member.type_name or "")
	        for struct in structs.values() for member in own_members(struct)
	        if member.kind == "field" and is_struct_run(structs, member)
	        and not has_computable_extent(structs,
	                                      structs[member.type_name or ""])]


def unmatched_values_pass(variant: Placement) -> bool:
	"""Whether some arm accepts a discriminant no `case` names.

	True for a `default` arm that selects a member, or an `opaque` one that
	swallows the rest. False for `default: error` and for a variant with no
	default at all, which mean the same thing.
	"""
	# The opaque half was in this docstring and not in the test, so a bare
	# `default: opaque;` -- which selects no member -- read as `error`: all
	# four backends and both walkers answered VERSION for a discriminant the
	# arm exists to take, agreeing with each other the whole time (26.1100).
	return any(arm.value is None and (arm.member is not None or arm.opaque)
	           for arm in variant.arm_cases)


def takes_what_remains(variant: Placement) -> bool:
	"""Whether an arm that is `error` takes what is left of the frame, where
	another takes nothing: it is by what is left that the arm is chosen, and a
	struct that is a member is read in a frame of its own length. With none of
	it taken the member saw 0 left, and chose by that (26.2040)."""
	return variant.discriminant == "remaining"


def matched_values(variant: Placement) -> tuple[Arm, ...]:
	"""The arms with a discriminant value of their own, in schema order."""
	return tuple(arm for arm in variant.arm_cases if arm.value is not None)


def refused_cases(variant: Placement) -> tuple[Arm, ...]:
	"""The `case X: error;` arms: a value the schema names to refuse it,
	which is `default: error` for that one value (26.1911)."""
	return tuple(arm for arm in matched_values(variant)
	             if arm.member is None and not arm.opaque)


def discriminant_refused(variant: Placement, held: str, both: str, either: str,
		label: Callable[[int], str],
		deny: str = "!", unlike: str = "!=") -> tuple[str, str] | None:
	"""When `validate` refuses the discriminant `held` is spelled as, and what
	a comment says of it; None where no arm takes any value, or all do.

	`both` and `either` join two comparisons in the language asked for,
	`label` spells a case's value and `deny` is that language's `not`,
	`unlike` its sign for two numbers that differ."""
	def spell(arms: tuple[Arm, ...], deny: str | None, joined: str) -> str:
		return joined.join(selects(held, arm.value, label, deny, unlike)
		                   for arm in arms)

	refused = refused_cases(variant)
	if unmatched_values_pass(variant):
		return (spell(refused, None, either),
		        f"`error` for {_named(refused)}.") if refused else None
	taken = tuple(arm for arm in matched_values(variant) if arm not in refused)
	return (spell(taken, deny, both), f"an arm for {_named(taken)}, and"
	        " `default: error` for the rest.") if taken else None


def _named(arms: tuple[Arm, ...]) -> str:
	return ", ".join(arm.source or str(arm.value) for arm in arms)


@once
def _by_path(struct: ResolvedStruct) -> Mapping[str, Placement]:
	return {held.path: held for held in struct.layout.placements}


def arm_members(struct: ResolvedStruct,
		variant: Placement) -> list[tuple[Arm, Placement | None]]:
	"""Each arm of `variant`, against the member it selects."""
	by_path = _by_path(struct)
	return [(arm, None if arm.member is None else by_path.get(arm.member))
	        for arm in variant.arm_cases]


def cut_short_ahead(struct: ResolvedStruct,
		placement: Placement) -> list[Placement]:
	"""The single varints ahead of `placement` that leave it unplaced if cut.

	A varint the frame ends inside has no length (`_len` answers zero, the
	26.778 test), so whatever follows it is placed at the varint's own start.
	The nesting probe descended there anyway: a lone CBOR `d9` is a tag
	whose head wants two more bytes, its `content` landed back on the same
	byte, read as another tag, and so on to the cap -- all four backends
	called a one-byte message "nests deeper than the format allows" where
	the walker said BOUNDS, which is what `validate` reaches once the probe
	stops pretending the bytes are there (26.1135).

	`placement` may be an arm's member, and then it is ahead of the
	variant. A `[since]` member is asked about only where its version
	carries it, as `validate` asks, and one placed by `at` is not in this
	frame's sequence, so neither is named here; nor is anything ahead of a
	member placed by `at`, which is reached from the message.
	"""
	if placement.located is not None:
		return []
	found: list[Placement] = []
	for member in own_members(struct):
		if member is placement or (member.kind == "variant" and any(
				held is placement
				for _, held in arm_members(struct, member))):
			return found
		if member.varint is not None and not is_varint_run(member) \
				and not member.since and member.located is None:
			found.append(member)
	return []


def arm_alignments(struct: ResolvedStruct,
		variant: Placement) -> list[tuple[Arm, int]] | None:
	"""Each arm's alignment, where a variant at a run-time offset only pads.

	`variant p switch (f) { case 1: pad_to(8); case 0: nothing none; ... }`
	has a length that depends on where it starts, so it is not a term to add.
	It is a term to align by, and an arm of no bytes aligns by one. Rendered
	as one number chosen by the discriminant and handed to `align_up`, the
	running offset appears once. A conditional around the offset would repeat
	it, and twenty radiotap fields would double the text twenty times (26.889).

	None for anything else, a variant at a constant offset included: there
	every pad is a constant and the arm's length is an ordinary one.
	"""
	if variant.kind != "variant" or variant.offset_bits is not None:
		return None
	found: list[tuple[Arm, int]] = []
	for arm, member in arm_members(struct, variant):
		if member is None:
			continue		# `default: error`: no such message
		pad = pad_alignment(member)
		if pad is None and not (member.is_fixed_size and member.size_bits == 0):
			return None
		found.append((arm, 1 if pad is None else pad))
	return found if any(unit > 1 for _, unit in found) else None


def _variant_is_measurable(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, variant: Placement,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Every arm measurable, and none of them unbounded.

	An `opaque` default consumes whatever is left, so a variant carrying one
	is exactly as long as the view it was handed -- `[remaining]` by another
	spelling, and measured as one (26.1593).

	**Asked of the arm, not of the variant's maximum.** This read
	`variant.size_max_bits is None`, which is true of an `opaque` arm and
	equally true of an arm that IS the recursion -- two causes wearing one
	signal, and the second one is bounded by `[depth]` rather than
	unbounded. So a schema recursing through a variant arm was called
	unmeasurable, `extent_parts` returned None, and the C backend emitted a
	prototype for an extent it then declined to define: a header that does
	not compile, which is how `check_no_recursive_types` came to refuse the
	shape outright. `Arm.opaque` answers the question the proxy was
	standing in for.

	A recursive arm is measurable for the same reason a recursive run is:
	the recursion has to terminate in the data, and how deep it may go is
	what the schema declares.
	"""
	# A pad arm at a run-time offset is as long as where it starts says, and
	# framing measures a member by itself. Four backends declining together
	# is the answer here until framing carries the cursor in (26.889).
	if arm_alignments(struct, variant) is not None:
		return False
	return _arms_are_measurable(structs, struct, variant, seen)


def rest_as_a_run(variant: Placement) -> Placement:
	"""What a bare `opaque` arm holds, as the run of bytes it is: `u8
	rest[remaining]` where the variant starts, declared by no name (26.1593)."""
	return dataclasses.replace(
		variant, kind = "field", type_name = "u8", sized_by = "remaining",
		size_expr = None, arm_cases = (), discriminant = None)


def opaque_as_bytes(placement: Placement) -> Placement:
	"""An `opaque` arm as the run of bytes it is read as, and any other arm
	as it stands (26.1835). `default: opaque rest[n - 16];` had no accessor
	in any language, where `default: u8 rest[n - 16];` has one."""
	if placement.kind != "opaque" or placement.size_bits % BITS_PER_BYTE:
		return placement
	return dataclasses.replace(
		placement, kind = "field", type_name = "u8", scalar = lookup("u8"),
		element_bits = BITS_PER_BYTE,
		array_count = (placement.size_bits // BITS_PER_BYTE
		               if placement.is_fixed_size else None))


def _arms_are_measurable(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, variant: Placement,
		seen: frozenset[str] = frozenset()) -> bool:
	"""What placing the member behind a variant asks: it knows where the
	variant starts, so an arm's pad is no obstacle as it is to framing."""
	for arm, member in arm_members(struct, variant):
		if member is None:
			# `default: error` selects nothing, so there is no length to
			# know; a bare `opaque` selects everything left, which is
			# `[remaining]` under another name and as measurable (26.1593).
			continue
		if member.is_fixed_size:
			continue
		if member.sized_by == "remaining":
			continue

		element = structs.get(member.type_name or "")
		if element is not None and element.name not in seen \
				and element is not struct \
				and not element.layout.is_fixed_size \
				and not has_computable_extent(structs, element,
				                          seen | {struct.name}):
			return False
	return True


def extent_parts(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct
		) -> tuple[int, list[Placement]] | None:
	"""What one instance of `struct` measures: constant bytes, plus members.

	None where it cannot be measured at all. Otherwise the caller renders a
	length expression for each returned placement in its own language and adds
	them to the constant -- which is the only part of this that differs
	between backends, the arithmetic being arithmetic.

	The constant is accumulated in *bits* and divided once at the end. Divided
	per member it truncates, and a `u2` and a `u6` are one byte together and
	zero apart: a struct opening with a packed pair came out short by exactly
	the byte its discriminant lives in, and a run over those walks the same
	element until it hits `max`. All four backends had this separately.
	"""
	if struct.layout.is_fixed_size or not struct.layout.is_byte_sized:
		return None
	if not has_computable_extent(structs, struct):
		return None

	return _summed(struct, own_members(struct))


def _summed(struct: ResolvedStruct, members: Iterable[Placement]
		) -> tuple[int, list[Placement]] | None:
	"""What `members` of `struct` take together, as `extent_parts` says it."""
	constant_bits = 0
	variable: list[Placement] = []

	for placement in members:
		# A located member sits where a field says, measured from the start
		# of the message, so none of its bytes are this instance's: the
		# layout's minimum already leaves it out, and summing it here made
		# a recursive chain `chain following at head.next` call an extent
		# for itself the backends never emit (openmlx4's FS2).
		if placement.located is not None:
			continue
		if occupies_fixed_bytes(placement) \
				and not has_a_versioned_arm(struct, placement):
			constant_bits += fixed_span_bits(placement)
		else:
			variable.append(placement)

	if constant_bits % BITS_PER_BYTE:
		return None		# not a whole number of bytes; nothing to walk by
	return constant_bits // BITS_PER_BYTE, variable


def before_the_rest(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> tuple[int, list[Placement]]:
	"""What has to fit in front of the tail of a struct that always ends in
	its frame: constant bytes, plus members, as `extent_parts` says them.

	Such a struct is as long as its view, and was said to be so when the view
	did not hold it: a parent handed back one a fixed getter read past, and
	one whose count ran over its frame, where the same struct without the
	tail was refused (26.1374). So its extent is this or the view, whichever
	is more, and behind that the tail its version carries, which is no part
	of what this counts (26.1950). Only its minimum where it recurses or has
	a length nobody can sum."""
	least = struct.layout.size_bytes
	parts = extent_parts(structs, struct)
	if parts is None or is_recursive(structs, struct.name) or any(held.kind == "pad" or held.pad_to for held in parts[1]):
		return least, []
	held = [one for one in parts[1]
	        if one.sized_by != "remaining" and one.kind != "tlv"]
	tail = versioned_tail(structs, struct)
	return (parts[0] - (tail[1] if tail else 0), held) if held else (least, [])


def measured_extent(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> tuple[int, list[Placement]] | None:
	"""`size(s)` in a `when`: the struct's own bytes, as `extent_parts` says
	them, with a fixed struct as its size and nothing to add (26.981).

	None where no reader can measure it, which `resolve` refuses before any
	backend is asked to render it.
	"""
	if struct.layout.is_fixed_size:
		return ((struct.layout.size_bytes, [])
		        if struct.layout.is_byte_sized else None)
	return extent_parts(structs, struct)


def region_extent_parts(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, region: Placement
		) -> tuple[int, list[Placement]] | None:
	"""`size(s.r)` of a covered region: the members that stand in it, which
	no length of its own says (26.2093). None where `extent_parts` is."""
	if not struct.layout.is_byte_sized \
			or not has_computable_extent(structs, struct):
		return None
	return _summed(struct, (one for one in own_members(struct)
	                        if region.name in one.regions
	                        and one.path != region.path))


#: What `offset(s)` of a `when`'s own struct becomes before a backend renders
#: the rest, which it then binds like `remaining`: a name no schema can
#: spell, since every one starts `situ_` here only.
HERE = "situ_here_"


def with_offset_self(source: str, struct_name: str) -> tuple[str, bool]:
	"""`offset(s)` replaced by `HERE` in a `when` on `s` (26.1045).

	Where this struct sits in the message: zero for the one a reader was
	handed, and the link's own address down a chain, which is what FS2's
	"the list must go forward" compares `next` against. The second element
	says whether there was one, so a backend binds `HERE` only where read.
	"""
	pattern = rf"\boffset\(\s*{re.escape(struct_name)}\s*\)"
	replaced, count = re.subn(pattern, HERE, source)
	return replaced, count > 0


def size_term(resolved: ResolvedSchema, struct: ResolvedStruct, path: str,
		size: Callable[[ResolvedStruct, Placement], str | None]
		) -> str | None:
	"""`size(member)` in an expression, or `size(s)` of the struct itself,
	rendered through a backend's own `Terms.size` (26.897, 26.981).

	One copy rather than four: the four backends each carried this function
	verbatim, and the struct's own extent is the same sum in every one of
	them -- a constant and the variable members' sizes, in a syntax all four
	share.
	"""
	region = resolved.find(
		f"{struct.name}.{path.removeprefix(struct.name + '.')}")
	if path == struct.name or region is not None \
			and region.placement.kind == "authenticated" \
			and not region.placement.is_fixed_size:
		held = measured_extent(resolved.structs, struct) \
			if path == struct.name or region is None else \
			region_extent_parts(resolved.structs, struct, region.placement)
		if held is None:
			return None
		constant, variable = held
		parts = [size(struct, one) for one in variable]
		if any(part is None for part in parts):
			return None
		whole = " + ".join([str(constant), *(f"({part})" for part in parts)])
		# In brackets: `10 - size(s)` was 10 less the constant, and then the
		# rest added (26.2093).
		return f"({whole})" if parts else whole
	# Another struct, as the solver reads `size(X)` (`layout.lookup` takes
	# the head as a struct's name first): its one size, a constant. C raised
	# on it, uncaught, and the other three left the member that named it
	# without an accessor -- `u8 ext[h.len - size(hdr)]`, a header that
	# counts itself, which a dozen formats in Kaitai Struct's gallery state
	# (26.1317). A struct with no one size never gets here: the solver
	# refuses it first.
	other = resolved.structs.get(path)
	if other is not None and other.layout.is_fixed_size \
			and other.layout.is_byte_sized:
		return str(other.layout.size_bytes)
	found = resolved.find(f"{struct.name}.{path.removeprefix(struct.name + '.')}")
	return None if found is None else size(struct, found.placement)


@dataclass(frozen=True)
class RunOrdering:
	"""How a run's elements are held to ascend (26.985).

	`stride` is one element's bytes and `key_at` where its key sits inside
	it, both constant; `key` is the key's placement, a byte-aligned scalar
	compared as a number, or None for a run of bytes compared byte by byte
	-- `key_bytes` wide either way. For a run of scalars the key is the
	element itself.
	"""
	stride: int
	key_at: int
	key_bytes: int
	key: Placement | None


def _unorderable(placement: Placement) -> str | None:
	"""Why a scalar cannot be an ordering key, or None (26.985).

	An integer of one, two, four or eight bytes in a stated byte order: what
	every backend reads at a computed offset with a getter it already has.
	"""
	scalar = placement.scalar
	if scalar is None or placement.varint is not None \
			or placement.radix is not None \
			or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
		return "is not an integer to compare"
	if scalar.bits not in (8, 16, 32, 64):
		return "is not an integer of 1, 2, 4 or 8 bytes"
	if scalar.bits > BITS_PER_BYTE and (
			placement.marker is not None
			or placement.endian not in (ast.Endian.BIG, ast.Endian.LITTLE)):
		return "has no byte order of its own to compare in"
	return None


def run_ordering(structs: dict[str, ResolvedStruct],
		placement: Placement) -> RunOrdering | str | None:
	"""`[ascending]` on a run: how it is held, or why it cannot be (26.985).

	None where the member asks for no order. A string is the refusal
	`resolve` raises: the first version holds a COUNTED run of FIXED-SIZE
	elements, the shape a sorted index takes -- one stride, and the key at
	one place in each element -- and says so for any other.
	"""
	attr = next((one for one in placement.attrs if one.name == "ascending"),
	            None)
	if attr is None:
		return None
	counted = (placement.array_count is not None
	           or (placement.sized_by is not None
	               and placement.sized_by != "remaining")
	           or placement.size_expr is not None)
	if not counted or placement.repeat_while is not None \
			or placement.delimiters or placement.element_bits is None \
			or placement.element_bits % BITS_PER_BYTE \
			or is_counted_run(structs, placement):
		return ("an ordered run is a counted run of elements of one size: "
		        "each key is compared with the one a stride before it")
	stride = placement.element_bits // BITS_PER_BYTE
	element = structs.get(placement.type_name or "")

	if element is None:
		if attr.value is not None:
			return ("a run of scalars is ordered by its elements: "
			        "`[ascending]` names no key")
		fault = _unorderable(placement)
		if fault is not None:
			return f"its elements: {fault}"
		return RunOrdering(stride, 0, stride, placement)

	# A key of several members, `(capability, grantee)`: compared member by
	# member, first first -- which, for runs of bytes that follow one
	# another in the element, is one byte key over their whole extent, and
	# every reader already compares one. fuzznet's manifest orders its
	# pairs so, by capability and then grantee (its `chain/manifest.c`,
	# 2026-11-24). Members of any other kind, or with bytes between them,
	# are refused: the comparison would need a reader that walks a tuple.
	if isinstance(attr.value, ast.Call) and attr.value.name == "tuple":
		held: list[Placement] = []
		for part in attr.value.args:
			if not isinstance(part, ast.NameRef):
				return "a key of several members names each of them"
			found = next((entry.placement for entry in element.entries
			              if entry.placement.path
			              == f"{element.name}.{part.name}"), None)
			if found is None:
				return f"`{element.name}` has no member `{part.name}`"
			held.append(found)
		at = None
		for one in held:
			if one.offset_bits is None or one.offset_bits % BITS_PER_BYTE \
					or not one.is_fixed_size \
					or one.scalar is None \
					or one.scalar.bits != BITS_PER_BYTE \
					or one.scalar.signed or one.array_count is None:
				return (f"`{one.path}` is not a run of bytes at one place, "
				        "which a key of several members is")
			if at is not None and one.offset_bits != at:
				return (f"`{one.path}` does not follow the member before it "
				        "in the key, so the key is not one run of bytes")
			at = one.offset_bits + one.size_bits
		first = (held[0].offset_bits or 0) // BITS_PER_BYTE
		return RunOrdering(stride, first, (at or 0) // BITS_PER_BYTE - first,
		                   None)
	if attr.value is None or not isinstance(attr.value, ast.NameRef):
		return ("a run of structs is ordered by one of its members: "
		        "`[ascending = key]`, or several, `[ascending = (a, b)]`")
	key = next((entry.placement for entry in element.entries
	            if entry.placement.path == f"{element.name}.{attr.value.name}"),
	           None)
	if key is None:
		return f"`{element.name}` has no member `{attr.value.name}`"
	if key.offset_bits is None or key.offset_bits % BITS_PER_BYTE \
			or not key.is_fixed_size or key.size_bits % BITS_PER_BYTE:
		return (f"`{key.path}` is not whole bytes at one place in every "
		        "element")
	width = key.size_bits // BITS_PER_BYTE
	if key.scalar is not None and key.array_count is None:
		fault = _unorderable(key)
		if fault is not None:
			return f"`{key.path}` {fault}"
		return RunOrdering(stride, key.offset_bits // BITS_PER_BYTE, width,
		                   key)
	if key.scalar is not None and key.scalar.bits == BITS_PER_BYTE \
			and not key.scalar.signed and key.array_count is not None:
		return RunOrdering(stride, key.offset_bits // BITS_PER_BYTE, width,
		                   None)
	return (f"`{key.path}` is neither an integer nor a run of bytes, so it "
	        "has no order")


def element_lead(structs: dict[str, ResolvedStruct],
		placement: Placement) -> tuple[int, ...]:
	"""The whitespace an element of this terminator-ended run would skip
	before its own bytes, or () where it skips none (26.995).

	The holder's answer to 26.606's first finding: a run ends where its
	terminator would be an element, and an element's bytes begin past its
	lead -- so `(a )` is one item, the space before `)` being the lead of
	an element that turned out to be the terminator. A lead that is the
	element's first member's `skip` is the only one the run can see from
	outside; a nested one is the element's own business.
	"""
	if not placement.delimiters:
		return ()
	element = structs.get(placement.type_name or "")
	if element is None:
		return ()
	members = own_members(element)
	return tuple(members[0].skip) if members else ()


def nests_one_struct(structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""Whether a placement is ONE nested struct, framed by its own
	`required`, rather than many or something else.

	`required` delegates to a nested struct's own framing rather than
	adding its extent, because an extent walk stops early when the bytes
	run out and the quantity it adds therefore shrinks as the message
	gets shorter -- `outer { u8 h; col c; }` answered complete at two
	bytes of five, which is 26.684.

	**It must be ONE, and that is what this adds.** The four emitters each
	carried the same four conditions -- not delimited, not a `while` run,
	not a run that ends where the bytes decide, not a counted run of
	variable-size elements -- and all four were missing the fifth: an
	ARRAY of fixed-size structs is none of those four and is not one
	struct either. `is_counted_run` excludes a fixed-size element on
	purpose, because such a run has a stride to multiply and wants
	arithmetic rather than a walk, so `ent months[count]` fell past every
	guard and was framed as a single `ent`.

	Reported by bbq-predictor 2026-10-29 against their `index_body`,
	whose `index_entry months[count]` is 42 bytes an element: a 104-byte
	message with `count = 2` was reported COMPLETE at 62 -- the fixed
	prefix and ONE entry -- and held that answer to the last byte. A
	caller trusting it stops reading 42 bytes early, which is the
	one-sided safety property. Reproduced here in nine lines, 86 bytes
	answered as 44 (26.734).

	Asked in one place because it was answered in four, which is the
	third time this week that was the fix (26.728, 26.729, 26.733).
	"""
	name = placement.type_name
	if name is None or name not in structs:
		return False
	if placement.delimiters or placement.repeat_while is not None:
		return False
	if is_run(placement, structs) or is_counted_run(structs, placement):
		return False
	# MANY, however the count is spelled: a literal `ent e[4]`, a field
	# `ent e[count]`, or an expression over one. A single nested member
	# declares none of the three.
	#
	# The comment named all three and the condition tested two: `rec
	# run[a + 1]` carries its count in `size_expr`, so it was framed as
	# ONE `rec` in all four backends, and an eleven-byte message of two
	# records was called complete at eight. All four ask this, so the
	# corpus differential saw four agreeing answers; it surfaced while
	# probing `required` over counts written as arithmetic (26.744).
	return (placement.array_count is None and placement.sized_by is None
	        and placement.size_expr is None)


def a_run_of_fixed_structs(structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""Whether a placement is a sized run of structs of one size, whose length
	is arithmetic: not one struct for `nests_one_struct`, nor a walk."""
	return placement.type_name in structs \
		and not nests_one_struct(structs, placement) \
		and not placement.delimiters and placement.repeat_while is None \
		and not is_run(placement, structs) \
		and not is_counted_run(structs, placement)


def holds_of(placement: Placement) -> str | None:
	"""The struct a run of bytes holds, or None (26.898).

	`u8 exts[total] [holds = ext_list];` is a run of bytes in every way a
	parent measures it, and the struct it names is framed by those bytes:
	`[remaining]` inside it ends where the run ends.
	"""
	held = next((attr.value for attr in placement.attrs
	             if attr.name == "holds"), None)
	return held.name if isinstance(held, ast.NameRef) else None


def held_here(struct: ResolvedStruct, placement: Placement) -> str | None:
	"""`holds_of`, for a member of this struct's own frame.

	`entries` is flattened, so `boxes` carries `boxes.all[].body`, which is the
	element's to answer for and has no accessor here.
	"""
	local = local_name(struct, placement)
	return None if "." in local or "[" in local else holds_of(placement)


def walks_to_the_frame_end(placement: Placement) -> bool:
	"""Whether a run of varints is counted by walking to the frame's end.

	True for exactly one arrangement: `uvar v[remaining]`. The frame says
	how many BYTES the run holds and varints have no stride to divide them
	by, so the count is the number of whole varints from the run's start
	to the end of the view, and an element cut short by the frame is not
	one of them -- `check` refuses that frame instead (26.742).

	Every other run has a count to read: a literal, a field, or for a
	fixed-size element `limit - base` divided by its width.

	Until 26.742 this was `elements_are_countable`, False for the same
	arrangement, and all four backends declined the member: C had emitted
	a count returning the constant `0u` (26.733), and declining was the
	honest answer while nothing walked. It is asked by the four emitters,
	by `gen-checks` and by the differ, which is why it is here: three
	conditions in three places is how 26.733 happened.
	"""
	return (placement.array_count is None
	        and placement.sized_by == "remaining"
	        and placement.varint is not None)


def reads_an_element(resolved: ResolvedSchema) -> bool:
	"""Whether anything here is sized, placed or handed by one element of a
	run (26.1895), or a named value reads one (26.1948)."""
	return any(struct.layout.let_sources
	           for struct in resolved.structs.values()) or any("[" in source for struct in resolved.structs.values()
	           for one in struct.layout.placements
	           for source in sources_read(one))


def reads_a_table(schema: ast.Schema) -> bool:
	"""Whether anything here reads a number out of a table (26.2038)."""
	todo: list[object] = list(schema.decls)
	while todo:
		held = todo.pop()
		if isinstance(held, ast.Call) and held.name == ast.LOOKUP:
			return True
		if isinstance(held, tuple):
			todo.extend(held)
		elif dataclasses.is_dataclass(held):
			todo.extend(getattr(held, one.name)
			            for one in dataclasses.fields(held)
			            if one.name != "span")
	return False


def sources_read(member: Placement) -> tuple[str, ...]:
	"""The expressions that size or place a member, or that it hands on."""
	return (member.size_expr or "", member.located or "",
	        *(text for _, text in member.arguments))


def stays_whole(struct: ResolvedStruct, source: str) -> bool:
	"""Whether a size stays within 64 bits with its fields read whole.

	Where `required` asks, such a size is said whole: a bounded leaf would
	tell a caller to bring two gigabytes of a message stating three (26.651,
	26.1355). One field does, held at its type's maximum, and so do sums and
	quotients of fields no wider than 32 bits. Anything that multiplies has
	its leaves held to `LEAF_MAX` there too, or `n * 65536` leaves 64 bits
	and wraps to a size the frame holds (26.1536).
	"""
	if re.fullmatch(r"\(*[A-Za-z_][\w.]*\)*", source.strip()):
		return True
	if re.search(r"\*|<<|\[|\bsum\(|\bsize\(|\boffset\(", source):
		return False
	return all(one.scalar is not None and one.scalar.bits <= 32
	           and one.varint is None and one.radix is None
	           for one in fields_named(struct, source))


def arm_remaining_strides(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, variant: Placement
		) -> list[tuple["Arm", int]]:
	"""Each arm of a variant holding a `[remaining]` run of fixed elements
	wider than a byte, with the element's width.

	The arm's frame is the variant's size, or what the struct's leaves, and
	26.736's rule is the same there: a size no multiple of the element
	leaves bytes no element accounts for. As a struct's own member such a run refused a stray byte
	in all four backends and both walkers; in a sized arm all six accepted
	it, `body[3]` over one two-byte pair and a byte (openmlx4, inbox
	20261122T1445Z, 26.1164) -- and where the variant states none, went on
	accepting it until PNG's `sPLT` was typed (26.1534).
	"""
	if variant.kind != "variant":
		return []
	found = []
	for arm, member in arm_members(struct, variant):
		if member is None:
			continue
		stride = remaining_stride(structs, member)
		if stride is not None:
			found.append((arm, stride))
	return found


def arm_caps(structs: dict[str, ResolvedStruct], struct: ResolvedStruct,
		variant: Placement) -> list[tuple["Arm", Placement, int]]:
	"""Each arm that is a `[remaining] max N` run of elements of one size,
	with the bytes N of them take. No reader asked an arm its cap: `case 1:
	u16 all[remaining] max 2` took any number (26.1803). An arm of elements
	of differing size is held to its count by its own walk (`cap_count`)."""
	found = []
	for arm, member in arm_members(struct, variant):
		most = None if member is None else cap_bytes(structs, member)
		if member is not None and most is not None:
			found.append((arm, member, most))
	return found


def arms_in_a_window(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, variant: Placement
		) -> "list[tuple[Arm, Placement, int | None]]":
	"""Each arm of a variant that states its size whose own size is not that
	one: how many bytes it takes, or None where the data says (26.1573).

	The variant's size is the arm's window, and a struct arm was held to it
	(26.1466) where a number or a run was held only to the frame: `body[1]`
	under a `u32` arm read three bytes of what follows the variant, in every
	reader, and `validate` had nothing to say. So is a counted run of records
	of one size: its walk stopped where the variant did, and `rec two[2]` in
	the bytes of one was taken (26.1916)."""
	if variant.kind != "variant" or not states_its_size(variant):
		return []
	found: list[tuple[Arm, Placement, int | None]] = []
	for arm, member in arm_members(struct, variant):
		element = None if member is None \
			else structs.get(member.type_name or "")
		if member is None or member.since is not None \
				or element is not None and not (
					element.layout.is_fixed_size
					and element.layout.is_byte_sized
					and (member.array_count is not None
					     or data_sized(member))) \
				or member.pad_to is not None \
				or member.located is not None or member.delimiters \
				or member.repeat_while is not None \
				or member.varint is not None or member.codec is not None \
				or member.sized_by == "remaining" \
				or member.kind not in ("field", "reserved"):
			continue
		if member.sized_by is not None or member.size_expr is not None:
			if member.kind == "field" and (member.scalar is not None
			                               or element is not None):
				found.append((arm, member, None))
		elif member.size_bits and member.size_max_bits == member.size_bits \
				and member.size_bits % BITS_PER_BYTE == 0 \
				and not (variant.is_fixed_size
				         and member.size_bits <= variant.size_bits):
			found.append((arm, member, member.size_bits // BITS_PER_BYTE))
	return found


def states_its_size(variant: Placement) -> bool:
	"""Whether a variant says how long it is, `body[length] switch (...)`."""
	return variant.sized_by is not None or variant.size_expr is not None \
		or variant.size_ast is not None


def remaining_stride(structs: dict[str, ResolvedStruct],
		placement: Placement) -> int | None:
	"""The width of one element of a `[remaining]` run, where it is fixed
	and wider than a byte; None for every other member.

	The frame decides how many bytes such a run holds, and the count is
	those bytes divided by this. A remainder is bytes no element accounts
	for, and every reader divided and dropped it: `u16 v[remaining]` over
	three bytes was one element and a clean `validate` (26.736). `check`
	holds the frame to a multiple of this, in all four backends and both
	walkers.

	None for a byte-wide element, which divides anything, and for an
	element with no single size -- that run is walked, and `_fits` answers
	for it instead.
	"""
	if placement.sized_by != "remaining" or placement.array_count is not None:
		return None
	element = structs.get(placement.type_name or "")
	if element is not None:
		if not element.layout.is_fixed_size:
			return None
		bits = element.layout.size_bits
	elif placement.varint is not None or placement.element_bits is None:
		return None
	else:
		bits = placement.element_bits
	if bits % BITS_PER_BYTE or bits <= BITS_PER_BYTE:
		return None
	return bits // BITS_PER_BYTE


def tlv_admitted_tags(placement: Placement) -> tuple[int, ...] | None:
	"""The tags a `tlv` region admits, where it refuses every other; None
	where it admits any.

	`unknown = error` is the default (14.5), and nothing enforced it: an item
	tagged outside `known` validated clean in all four backends (26.738).
	`validate` refuses one now, matched on the part decision 0023 names.

	**Only where `known` names something.** A region that declares no tags
	says nothing about which exist, so none of its items is unknown -- read
	the other way, `unknown = error` would refuse every item of every such
	region, CoAP's options among them, which no schema means. `skip` and
	`preserve` admit what they do not know, by definition.
	"""
	grammar = placement.tlv_grammar
	if grammar is None or not grammar.known:
		return None
	if placement.tlv_unknown not in (None, "error"):
		return None
	return tuple(sorted({known.tag for known in grammar.known}))


def tlv_wide_parts(grammar: TlvGrammar, varint: "ast.VarintDecl | None",
		tag_bits: int | None) -> frozenset[str]:
	"""The parts of a `tlv` tag that can exceed the 32 bits a reader holds
	one in, and are held to the largest of them (26.1955).

	Cut to 32 bits, protobuf's field 4294967297 was field 1 to C and C++ and
	no known field to the rest: a value read from an item that is not its.
	`varint` is the tag's declaration, `tag_bits` a scalar tag's width.
	"""
	most = (1 << (varint.max_bits if varint is not None
	              else tag_bits or 32)) - 1

	def reach(expr: ast.Expr) -> int:
		"""The largest value `expr` takes over a tag of at most `most`."""
		if isinstance(expr, ast.IntLiteral):
			return expr.value
		if isinstance(expr, ast.Binary):
			left, right = reach(expr.left), reach(expr.right)
			if expr.op == "&":
				return min(left, right)
			if expr.op == ">>" and isinstance(expr.right, ast.IntLiteral):
				return left >> right
			if expr.op in ("/", "%") and isinstance(expr.right, ast.IntLiteral) \
					and right > 0:
				return left // right if expr.op == "/" else right - 1
		return most

	return frozenset(part.name for part in grammar.tag_decode
	                 if part.value is not None
	                 and most > 0xFFFFFFFF and reach(part.value) > 0xFFFFFFFF)


def tlv_single_tags(placement: Placement) -> tuple[int, ...]:
	"""The tags a `tlv` region admits once at most; empty where it limits
	none.

	`duplicate_tags = error` is the default (14.5), and nothing enforced it:
	two items tagged 1 validated clean in all four backends (26.740).
	`validate` refuses the second now, matched on decision 0023's part as
	`find` and `tlv_admitted_tags` match.

	**Only tags `known` names, and not those it marks repeated** -- the same
	reading `tlv_admitted_tags` takes and for the same reason. A region that
	names no tags says nothing about which may repeat, and the literal
	reading would refuse CoAP's repeatable options; a tag declared
	`type = u8[]` is one the schema says comes more than once.
	`duplicate_tags = allowed` limits nothing.
	"""
	grammar = placement.tlv_grammar
	if grammar is None or placement.tlv_duplicates not in (None, "error"):
		return ()
	return tuple(sorted({known.tag for known in grammar.known
	                     if not known.repeated}))


def spelling_check(placement: Placement) -> tuple[str, int | None] | None:
	"""A text number's spelling check (26.1166): the runtime function's
	stem and the rules it takes, or None where nothing is refused.

	`digits_minimal` wherever the rules are `[minimal]`'s -- no leading
	zero, and lower case above radix ten -- so a schema written before
	the rules came apart generates what it generated; `digits_spelled`,
	with its rules, for any other combination."""
	rules = placement.radix_rules
	if not rules:
		return None
	if placement.is_bytes:
		return ("signed_bytes_minimal" if placement.scalar is not None
		        and placement.scalar.signed else "bytes_minimal"), None
	radix = placement.radix or 10
	if rules == 3 or (radix <= 10 and rules == 1):
		return "digits_minimal", None
	return "digits_spelled", rules


@dataclass(frozen=True)
class TypedTag:
	"""A `known` tag whose value is a run of one type (26.1167)."""

	tag: int
	#: How wide one element is; the value is a whole number of them.
	element_bytes: int
	#: The struct each element is, whose own checks hold of it; None for
	#: a scalar, whose width is the whole of what it states.
	struct: str | None
	#: `form = number`: the value is one integer of at most this many
	#: bytes, and not a run.
	most: int | None = None
	#: One struct over the whole value, however long it is: a message in a
	#: message (26.1956). `element_bytes` is then 0.
	fills: bool = False
	#: The dispatch's label an item has to have to be this one, where the
	#: entry names a wire: a `fills` value is not looked into on another.
	wire: int | None = None
	#: Where the struct can come round to the region's own again: how many
	#: messages deep one is followed, and whether a deeper one is malformed
	#: (`[depth]`) or more than this build follows (`[limit]`).
	bound: int | None = None
	malformed: bool = False


def known_cycle(structs: dict[str, ResolvedStruct],
		name: str) -> tuple[str, ...]:
	"""The structs `name` nests with through `known` values alone, itself
	included, in schema order: a protobuf message that can hold itself.
	Empty where it is in no such cycle, and where a member closes one too:
	that is `recursion_cycle`'s, measured before anything is read."""
	peers = tuple(other for other in structs
	              if name in _known_reaches(structs, other)
	              and other in _known_reaches(structs, name))
	if any(peer in _reaches(structs, other)
	       for other in peers for peer in peers):
		return ()
	return peers


def known_bound(schema: "ast.Schema", structs: dict[str, ResolvedStruct],
		name: str) -> tuple[int, bool] | None:
	"""How deep `validate` follows `known_cycle`, and whether past it the
	message is malformed; None where the structs do not say (26.1957)."""
	if not known_cycle(structs, name):
		return None
	limit = _stated(schema, name, "limit")
	depth = _stated(schema, name, "depth")
	if limit is None and depth is None:
		return None
	return depth_limit(schema, name), limit is None


def follows_itself(schema: "ast.Schema", structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""Whether checking this region counts how deep it is."""
	return any(typed.bound is not None
	           for typed in tlv_typed_tags(schema, placement, structs))


def _known_reaches(structs: dict[str, ResolvedStruct],
		name: str) -> frozenset[str]:
	"""Every struct reachable from `name`, `known` values' types included:
	what validating one can come to call."""
	def afresh() -> frozenset[str]:
		found: set[str]  = set()
		queue: list[str] = [name]
		while queue:
			struct = structs.get(queue.pop())
			if struct is None:
				continue
			for entry in struct.entries:
				held    = entry.placement
				targets = {held.type_name or "", holds_of(held) or ""}
				if held.tlv_grammar is not None:
					targets |= {known.type_name or ""
					            for known in held.tlv_grammar.known}
				new = {one for one in targets if one in structs} - found
				found |= new
				queue += sorted(new)
		return frozenset(found)
	return _remembered(structs, "known_reaches", name, False, afresh)


def tlv_typed_tags(schema: "ast.Schema", placement: Placement,
		structs: dict[str, ResolvedStruct]) -> tuple[TypedTag, ...]:
	"""The `known` tags whose value is held to its `type`.

	`type = T` is the element type filling the item's length -- protobuf's
	`username` is `type = u8` over a length-delimited string, and `T[]`
	says the TAG repeats (`tlv_single_tags`). Nothing held a value to it:
	openmlx4 (inbox 20261123T1138Z) measured an 8-byte struct verifying in
	a 3-byte value, `type = u32` in 2 or 10 bytes, and a date whose BCD
	year the struct refuses verifying inside the region.

	A struct of varying extent is one, over the whole value: protobuf's
	message in a message, each looked into by its own `validate`
	(26.1956). One that can hold the region's own struct is followed as
	deep as its `[limit]` or `[depth]` says (26.1957), and **not looked
	into where neither is stated**: it nests as deep as the bytes say.

	A scalar's `type` is read two ways by the corpus -- a run of it, or
	one integer of at most its width -- so it is held to neither; a varint
	sizes itself.
	"""
	from situc.types import lookup
	grammar = placement.tlv_grammar
	if grammar is None:
		return ()
	found: list[TypedTag] = []
	for known in grammar.known:
		if known.type_name is None:
			continue
		# A scalar's `type` has two readings in the corpus, and they
		# disagree: CoAP's `content_format` is `type = u16` over a uint of
		# 0 to 2 bytes (RFC 7252 3.2), where openmlx4's HwDevsId is `type
		# = u32` over a run of u32. Neither can be refused on the other's
		# account, so a scalar is held to nothing here; gate g35 found the
		# first reading's refusal in CoAP's committed vectors.
		scalar = lookup(known.backing or known.type_name)
		if scalar is not None:
			# Held only where the schema says which reading it means
			# (`form`), and then exactly to that one.
			width = scalar.bits // BITS_PER_BYTE
			if known.form is None or scalar.bits % BITS_PER_BYTE \
					or width == 0:
				continue
			if known.form == "number":
				found.append(TypedTag(known.tag, width, None, most=width))
			elif width > 1:
				found.append(TypedTag(known.tag, width, None))
			continue
		inner = structs.get(known.type_name)
		if inner is not None and inner.layout.is_fixed_size \
				and inner.layout.size_bytes > 0 \
				and not any(entry.placement.parameter
				            for entry in inner.entries):
			found.append(TypedTag(known.tag, inner.layout.size_bytes,
			                      known.type_name))
		elif inner is not None and not inner.layout.is_fixed_size \
				and _sizes_a_struct(grammar, known) \
				and not any(entry.placement.parameter
				            for entry in inner.entries):
			owner = placement.path.split(".")[0]
			bound: tuple[int, bool] | None = None
			if owner in (known.type_name,
			             *_known_reaches(structs, known.type_name)):
				bound = known_bound(schema, structs, owner)
				if bound is None:
					continue
			found.append(TypedTag(
				known.tag, 0, known.type_name, fills=True,
				wire=known.wire if grammar.selector is not None else None,
				bound=bound[0] if bound else None,
				malformed=bool(bound and bound[1])))
	return tuple(found)


def _sizes_a_struct(grammar: TlvGrammar, known: KnownTag) -> bool:
	"""Whether every value this entry can have is bytes a struct fills,
	rather than a varint that measures itself."""
	if grammar.selector is None:
		return True
	rules = ([grammar.rule_for(known.wire)] if known.wire is not None
	         else [one for one in grammar.rules if one.kind != "error"])
	return bool(rules) and all(
		one is not None and one.kind in ("prefixed", "computed", "fixed")
		for one in rules)


def owed_floor(structs: dict[str, ResolvedStruct], placement: Placement,
		struct: ResolvedStruct) -> int:
	"""What `required` counts for each element of a run it has not reached:
	nothing where one may have no bytes and not end the run (26.1897)."""
	return 0 if passes_empty(structs, placement) \
		else framing_floor(structs, struct)


def framing_floor(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> int:
	"""The fewest bytes a COMPLETE `struct` can occupy, constraints ignored.

	Not `layout.size_bytes`, which is what every backend's `SIZE_MIN` is
	and which is derived from the DECLARED CONSTRAINTS: `u8 len [min = 1]`
	makes the run it sizes at least one byte, so

	    struct item { u8 len [min = 1, max = 32]; u8 id[len]; }

	has a `size_bytes` of two. Structurally a complete one is ONE byte --
	framing precedes validation, and a `len` of zero is bytes that arrived.

	**This is 26.693's rule in the one place that still broke it.** That
	rule is that a framing function may not mix a bound derived from
	constraints with a total computed from unvalidated data, and the floor
	it removed from `required` was only the first instance. The second is
	the counted-run walk, which credits every element it has NOT reached
	with a per-element minimum: quoting `SIZE_MIN` there made the total
	FALL as bytes arrived, because the element ahead completes and is
	re-counted at its own honest bound, which is lower than the constraint
	says. Measured on the shape above with `count = 2`, a 2-byte and a
	3-byte element, all four backends agreeing:

	    have=10 need=13   have=11 need=14   have=12 need=13   <-- FELL

	That is situ's second stated framing property broken in a CONFORMANT
	schema, where 26.693's two cases needed one violating a `[min]`.

	The figure has to be the one each unreached element will itself report
	once reached, and this is it by construction: every backend's
	`required` opens `at` at exactly the constant `extent_parts` returns,
	so the tail credits an element with what its own `required` answers for
	zero bytes. The total is then monotone because a completing element
	adds at least what the tail stops crediting it (26.724).

	A fixed-size struct falls back to `size_bytes`, which is its real size
	rather than a minimum and carries no constraint.

	**One, not zero, where nothing is fixed in front.** A struct whose first
	member is variable has a constant of zero -- `one { uvar v; }` is the
	case -- and zero would be sound and useless: it is what makes a caller
	fetch a run of varints one byte per round trip. A frameable run element
	cannot be zero bytes, because every backend refuses a struct a complete
	one of which can be (*"a complete one can be zero bytes, so every buffer
	already holds one"*), so one byte is both honest and the figure
	`size_bytes` already carried for that shape. The defect was never the
	varint's byte; it was a `[min]` on a length counted as though the bytes
	had been validated.

	**What this rests on, and it is measured rather than argued.** The
	monotonicity it buys needs this figure to be no larger than the smallest
	answer the element's own `required` can give, which is its answer for
	zero bytes. `test_the_framing_floor_is_never_above_what_an_empty_buffer
	_is_told` asks that of every struct in the corpus: 95 report a number,
	none is below this, and it is EXACT for 93 -- `dnsname.question`
	answering five where this says four and `mqtt.will_message` two where
	this says one are the only two it is strictly below.

	**A versioned tail is not in it** (26.768). `required` opens without
	the `[since]` members a variable struct ends in, and the floor is the
	same figure: crediting `u8 n; u8 d[n]; u16 x [since = 2];` with `x`
	told a run of version-1 elements it needed two bytes each more than
	they report, and the total fell as each one arrived. A fixed one's
	`size_bytes` is already its oldest version's.
	"""
	parts = extent_parts(structs, struct)
	if parts is None:
		return int(struct.layout.size_bytes)
	constant, _ = parts
	tail = versioned_tail(structs, struct)
	return max(constant - (tail[1] if tail else 0), 1)


def framing_gaps(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> list[int] | None:
	"""The fixed bytes before each variable member, in order.

	`extent_parts` splits a struct into a constant and the variable
	members, which is what a length expression needs. This says WHERE
	each of those members sits, which `required` needs and could only get
	by calling an offset accessor -- a function emitted later in the
	header than `required` is, and for some members not emitted at all
	(26.684).

	`gaps[i]` is the fixed bytes between variable member `i - 1`'s end
	and member `i`'s base, so member `i` begins at `gaps[0] + len(0) +
	gaps[1] + ... + gaps[i]` and a caller that already accumulates the
	lengths has the offset for nothing.

	None where a single gap is not a whole number of bytes.
	`extent_parts` asks that of the constant as a whole, which is not the
	same question: a `u2` and a `u6` are one byte together and zero
	apart, so a pair split by a variable member would put the arithmetic
	a bit out even though the total is whole. The layout solver refuses a
	bit-packed field at a dynamic offset, so this should not arise -- and
	is checked rather than assumed, because the cost of being wrong is a
	framing function that reads at the wrong place.
	"""
	parts = extent_parts(structs, struct)
	if parts is None:
		return None
	constant, _variable = parts

	gaps: list[int] = []
	run_bits = 0
	for placement in own_members(struct):
		# A located member is where the message puts it and no part of this
		# sum, as `extent_parts` says. Counted here, a fixed one failed the
		# proof below and a measured one shifted every gap after it, and
		# C's `required` looked for a delimiter in the wrong place (26.1589).
		if placement.located is not None:
			continue
		if occupies_fixed_bytes(placement) \
				and not has_a_versioned_arm(struct, placement):
			run_bits += fixed_span_bits(placement)
			continue
		if run_bits % BITS_PER_BYTE:
			return None
		gaps.append(run_bits // BITS_PER_BYTE)
		run_bits = 0

	# The proof a mechanical change carries: these gaps and the bytes
	# after the last variable member are the constant, exactly. If they
	# are not, the walk above and `extent_parts` disagree about which
	# members are fixed, and every offset derived from them is wrong.
	if run_bits % BITS_PER_BYTE:
		return None
	if sum(gaps) + run_bits // BITS_PER_BYTE != constant:
		return None
	return gaps


def walk_order(struct: ResolvedStruct,
		placement: Placement) -> list[Placement]:
	"""The members to step over when placing `placement`, in order.

	Its own struct's, normally. For a member inside a sealed region, the
	members before the region and then the region's interior -- the region
	itself contributes no bytes beyond that interior, and what follows the
	region does not precede anything inside it.

	And the same for a member inside a variant arm, where each arm starts at
	the variant's own base: what precedes it is what precedes the variant,
	and then whatever else its *own* arm declares. The other arms do not
	precede it -- they are the alternatives to it.

	The two are one function because they are one question -- where does a
	member that is not the struct's own begin -- and answering it twice is how
	a sealed interior came to be placed seventeen bytes late while an arm
	member named an offset function nobody emitted.
	"""
	members = own_members(struct)
	# Whatever kind it is: a `reserved` run in a region was looked for among
	# the struct's own, summed past the lot of them, and checked there, which
	# may be outside the message (26.1834).
	if placement.kind in NOT_A_MEMBER:
		return members

	container: Placement | None = None
	interior: list[Placement] = []

	if placement.sealed_by is not None:
		container = next((held for held in members
		                  if held.name == placement.sealed_by), None)
		if container is not None and container.path != placement.path:
			interior = [entry.placement for entry in struct.entries
			            if entry.placement.sealed_by == container.name
			            and entry.placement.kind == "field"
			            and entry.placement.path != container.path]
			# A member of the region itself is preceded by the region's
			# members, not by theirs: a nested struct's interior is sealed
			# by the region too, and listed beside the struct it was summed
			# twice, through span functions no backend emits under a gate
			# (26.1454).
			#
			# All of them, a variant, a `reserved` and a pad as well: only
			# its fields were summed, so what stood behind one of those was
			# read that much too early by every backend (26.1834).
			depth = container.path.count(".") + 1
			if placement.path.count(".") == depth:
				interior = [entry.placement for entry in struct.entries
				            if entry.placement.sealed_by == container.name
				            and entry.placement.path.startswith(
				                container.path + ".")
				            and entry.placement.path.count(".") == depth
				            and "[" not in entry.placement.path
				            and entry.placement.kind not in NOT_A_MEMBER]
	else:
		found = arm_of(struct, placement)
		if found is not None:
			container = found[0]
			interior  = [held for arm, held in arm_members(struct, container)
			             if held is not None and arm is found[1]]

	if container is None:
		return members

	before: list[Placement] = []
	for held in members:
		if held.path == container.path:
			break
		before.append(held)
	return before + interior


def leading_bytes(struct: ResolvedStruct, parts: list[int | Placement]
		) -> tuple[int, list[int | Placement]]:
	"""The fixed bytes that sum in front, and the walk left to do.

	A length commutes with a byte count and a pad does not, so every count
	before the first pad is one constant: `advance(2, n)` and not
	`advance(advance(1, n), 1)`. A count after a pad has to arrive after the
	alignment, in its place (26.889). A count of nothing is no term at all.
	"""
	first = next((at for at, part in enumerate(parts)
	              if not isinstance(part, int)
	              and (pad_alignment(part) is not None
	                   or arm_alignments(struct, part) is not None)),
	             len(parts))
	leading = sum(part for part in parts[:first] if isinstance(part, int))
	return leading, [
		*(part for part in parts[:first] if not isinstance(part, int)),
		*(part for part in parts[first:] if part != 0)]


def leads_past_the_minimum(struct: ResolvedStruct, leading: int) -> bool:
	"""Whether the fixed bytes in front of a member are more than every
	message holds: some are of a member only later versions have, so the
	place they lead to may be past the frame's end (26.1790)."""
	return leading * BITS_PER_BYTE > struct.layout.size_bits


def preceding_parts(struct: ResolvedStruct,
		placement: Placement) -> list[int | Placement] | None:
	"""What lies before `placement` in its struct: runs of fixed bytes, and
	the variable members between them, in order.

	Alternating and always starting and ending with a byte count, so a caller
	either sums the whole thing or emits it term by term.

	The counts are accumulated in *bits* and divided once per run, which is
	the same rule `extent_parts` states and for the same reason: a `u4` and a
	`u4` are one byte together and zero apart. Every backend accumulated this
	one per member and truncated, so a struct opening with a packed pair
	placed everything after its first variable-length member one byte early --
	reading the last byte of the run and the first of whatever follows. All
	four had it, separately, and it is the second time this exact arithmetic
	has been got wrong in this file's neighbourhood.

	None where a run of fixed members is not a whole number of bytes at the
	point a variable one begins, which the solver already refuses.
	"""
	parts: list[int | Placement] = []
	bits  = 0

	# A member *inside* a sealed region is not one of the struct's own, so the
	# walk below never met it and never stopped: it summed every member of the
	# struct, the region it is in and the tag that follows the region, and C --
	# the one backend that emits an accessor for such a member -- read it 17
	# bytes past where it is. What precedes it is what precedes the region,
	# then the region's own earlier members.
	for other in walk_order(struct, placement):
		if other.path == placement.path:
			break
		# A LOCATED member occupies nothing here. `at off` puts its bytes
		# where the message says, not after the member before it, so it
		# contributes no extent to the running sum -- which is what the
		# STATIC placement path has always done, and why a struct whose
		# members are all static reports the located one as adding zero.
		#
		# This path added its declared size, so the two disagreed and the
		# dynamic one was wrong: `u8 payload[5] at off` behind a
		# variable-length member put every later member five bytes late, in
		# all four backends at once, while the walker read them correctly
		# (26.445). Four agreeing backends are what made it invisible.
		if other.located is not None:
			continue
		if occupies_fixed_bytes(other):
			bits += fixed_span_bits(other)
			continue
		# A struct of no fixed size inside a sealed region: no backend
		# measures one through the gate, so nothing after it in the region
		# has a start (26.1454).
		if a_struct_behind_the_gate(other) \
				or a_variant_chosen_inside(struct, other):
			return None
		if bits % BITS_PER_BYTE:
			return None
		parts.append(bits // BITS_PER_BYTE)
		parts.append(other)
		bits = 0

	if bits % BITS_PER_BYTE:
		return None
	parts.append(bits // BITS_PER_BYTE)
	return parts


def nest_of(struct: ResolvedStruct,
		local: str) -> tuple[Placement, int] | None:
	"""The struct a dynamic offset sets `local` inside, and how deep it is.

	`h.len` with `h` behind a variable member is frame-relative (section 12.2):
	its `offset_bits` counts from `h`, which is what this names. None for a
	member whose offset means what it says. Every struct entry and not only
	the readable ones, or `h` itself is not found (26.916).
	"""
	by_local = by_local_name(struct)
	held = by_local.get(local)
	if held is None or "." not in local or "[" in local \
			or held.offset_bits is None \
			or not (held.frame_relative and held.frame_base_dynamic):
		return None

	parts = local.split(".")
	for length in range(len(parts) - 1, 0, -1):
		outer = by_local.get(".".join(parts[:length]))
		if outer is not None and outer.offset_bits is None:
			return outer, length
	return None


def behind_a_length(struct: ResolvedStruct,
		local: str) -> tuple[Placement, int] | None:
	"""Where a read of `local` has to start, for a backend about to read it.

	The struct, and how many bytes into it. Every backend took `offset_bits`
	as a place in the message, so the wrong bytes sized a run and all four
	agreed (26.916). Refused where no read is built, since a wrong one is
	worse than none: a text number and a varint have no plain load here, and
	a struct placed by the data inside another has no offset expression.
	"""
	held = next((entry.placement for entry in struct.entries
	             if local_name(struct, entry.placement) == local), None)
	if held is None or read_through_its_struct(struct, held) is not None:
		return None
	nest = nest_of(struct, local)
	if nest is None:
		return None

	outer, depth = nest
	if depth > 1 or held.scalar is None or held.radix is not None:
		raise error(
			f"`{local}` cannot be read here: `{local_name(struct, outer)}` is "
			"at an offset the message decides",
			held.span,
			label = "read by an expression",
			notes = ["a struct the data places inside another has no read "
			         "yet, and a wrong read is worse than none (26.916)",
			         "put the value in a whole-byte field of a struct nested "
			         "directly in this one"])
	assert held.offset_bits is not None
	return outer, held.offset_bits // BITS_PER_BYTE


def bytes_of_a_read(placement: Placement, scalar: ScalarType) -> int:
	"""How many bytes a read of this scalar touches from its first byte.

	A bit field crossing a byte reaches one further than its width says.
	"""
	assert placement.offset_bits is not None
	return (placement.offset_bits % BITS_PER_BYTE + scalar.bits
	        + BITS_PER_BYTE - 1) // BITS_PER_BYTE


def only_the_gate_reads(placement: Placement) -> bool:
	"""Whether this number is a sealed region's, at a place the message decides.

	The view has no accessor for one, and three backends named it all the same
	for a run it counts: `w_m()` where the class has none (26.1833). A length
	written over it is declined, as the arithmetic `m + 1` was already, and
	`inside()` reads both. At a constant offset it is loaded where it stands.
	"""
	return placement.offset_bits is None and placement.sealed_by is not None \
		and not placement.unverified_ok


def is_behind_a_length(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether a read of this has to go by the expression, not by a load.

	`behind_a_length`, asked of a placement rather than a name, and a varint
	read through its struct, which has no load at all.
	"""
	return read_through_its_struct(struct, placement) is not None \
		or behind_a_length(struct, local_name(struct, placement)) is not None


def is_bcd_run(placement: Placement) -> bool:
	"""A run of packed-decimal numbers in the frame, each of whose nibbles
	`validate` holds to a digit (26.1379)."""
	return placement.scalar is not None and placement.scalar.is_bcd \
		and placement.since is None and placement.located is None \
		and (placement.array_count is not None or data_sized(placement))


def arm_elements(enums: "Mapping[str, ast.EnumDecl]",
		placement: Placement) -> str | None:
	"""What `validate` holds every element of an arm to (26.1790): "enum",
	a run of one that rejects unknown values, "digits", packed decimal of
	whole bytes, one value or a run, or "zeros" and "ones", reserved bytes the
	message counts (26.1843). None where an arm has none of them."""
	scalar = placement.scalar
	if scalar is None or placement.located is not None \
			or placement.delimiters or scalar.bits % BITS_PER_BYTE:
		return None
	run = placement.array_count is not None \
		or placement.sized_by is not None or data_sized(placement)
	if scalar.is_bcd:
		return "digits" if scalar.digits * 4 == scalar.bits else None
	if placement.kind == "reserved":
		return ({"must_be_zero": "zeros", "must_be_one": "ones"}.get(
			reserved_constraint(placement.attrs) or "")
			if data_sized(placement) else None)
	enum = enums.get(placement.type_name or "")
	if run and enum is not None and enum.width is None \
			and enum.effective_default is ast.EnumDefault.ERROR:
		return "enum"
	return None


def steps_over(structs: dict[str, ResolvedStruct], placement: Placement,
		element: ResolvedStruct) -> bool:
	"""Whether a run of `element` can be walked one at a time.

	Where an element has a length, whatever ends the run. One that takes the
	rest of the frame has (26.907), and is the run's last: a second a count
	declares does not fit (26.1376), and the terminator or the condition that
	ends the run does not come, which `validate` refuses. With no element in
	it the run is over where it starts, and what stands behind it is read.
	Declined where a rule ended the run until 26.1413, and the members behind
	it were declined by some of what is emitted for them.
	"""
	return has_computable_extent(structs, element)


def is_counted_run(structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""`T x[n]` where `T` is a struct with no single size.

	The count says how many and each element says how long it is: there is no
	stride to multiply, so the run is walked, and how far it reaches is the
	sum of what the walk stepped over.

	Only the C backend had a name for this shape, and only for deciding what
	to emit -- the length question fell through to the counted-array branch,
	which multiplied the count by an element width of one. The other three
	had no name for it at all and declined every member after such a run.

	Not an `indexed` region, which also carries a count and a variable
	element and is not walked at all: its elements are reached through an
	offset table, and `index_entry_bytes` is what says how long *it* is.
	`example/sqlite` is that shape, and calling it a counted run asked for a
	span function the indexed path does not emit.

	`T x[n + 1]` too. The count is a count however it is written, and asking
	only about `sized_by` left the arithmetic spelling to fall through to the
	nested-struct branch -- which names an `_extent` helper, emitted for one
	struct rather than for a run of them. The member after such a run called a
	function nobody defines. The docstring on `data_sized` lists the places
	that have asked this question and answered it for one spelling; this is
	another.
	"""
	if placement.kind == "indexed" or placement.type_name not in structs:
		return False
	if placement.array_count is None and not data_sized(placement):
		return False
	inner = structs.get(placement.type_name or "")
	return inner is not None and not inner.layout.is_fixed_size


def is_struct_run(structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""`T x[n]` where `T` is a struct, of one size or not.

	A variant arm's accessor family reaches one struct and never a run of
	them, and C++, Rust and Python each took a run for its first element:
	`body_pts` handed back one `pt` under the run's name (26.779). C asks
	nothing narrower, so the four decline the same set.

	A run that a condition or a delimiter ends is one too. Neither sets a
	count, so `pt recs[] while (x != 0)` and `kv recs[] until "\\n"` read
	as one struct, and all four -- C as well, through `_view` -- handed
	back the first record (26.781).
	"""
	return (placement.kind != "indexed"
	        and placement.type_name in structs
	        and (placement.array_count is not None or data_sized(placement)
	             or placement.repeat_while is not None
	             or bool(placement.delimiters)))


def is_unmeasured_run(structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""A run of records whose length is a walk rather than a product.

	A counted run of variable records, or a run of any records that a
	condition or a delimiter ends. In a variant arm none of the four has a
	length for one -- the arm family emits no span -- so the variant has
	none either, and `frameable` and each backend's arm length ask this
	one question rather than four versions of it (26.781).
	"""
	# A carried `[since]` member has its span: it keeps the accessors of the
	# member it was written as (26.1792).
	if placement.name.startswith(HELD):
		return False
	return (is_counted_run(structs, placement)
	        or (is_struct_run(structs, placement)
	            and (placement.repeat_while is not None
	                 or bool(placement.delimiters))))


def own_variant_of(struct: ResolvedStruct,
		placement: Placement) -> Placement | None:
	"""The variant `placement` is an arm of, where that is a member of the
	struct's own: not one in a sealed or coded region, which its gate reads."""
	found = arm_of(struct, placement)
	return found[0] if found is not None and is_own_member(struct, found[0]) \
		else None


def one_stride(structs: dict[str, ResolvedStruct],
		run: Placement) -> int | None:
	"""The bytes of each record of `run`, where they are of one size and a
	count or the end of the frame ends it: its records are found by their
	number (26.2064)."""
	element = structs.get(run.type_name or "")
	if element is None or not element.layout.is_fixed_size \
			or not element.layout.size_bytes or run.delimiters \
			or run.repeat_while is not None or run.remaining_cap is not None:
		return None
	return element.layout.size_bytes


def arm_runs_to_measure(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) -> list[Placement]:
	"""The runs in `struct`'s arms that are walked to say how long the arm is
	(26.1788, 26.1877): for the struct's extent, and for where a member behind
	the variant starts.

	`is_unmeasured_run` in an arm the variant does not size, of an element
	that says its own length. A `[remaining]` run takes what is left and needs
	no walk.
	"""
	return [member for variant in own_members(struct)
	        if variant.kind == "variant"
	        for member in _runs_of_an_arm(structs, struct, variant)
	        if member.sized_by != "remaining"]


def _runs_of_an_arm(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, variant: Placement) -> list[Placement]:
	"""The runs of records in `variant`'s arms whose length can be said."""
	if variant.sized_by is not None or variant.size_expr is not None:
		return []
	return [member for _arm, member in arm_members(struct, variant)
	        if member is not None and member.located is None
	        and is_unmeasured_run(structs, member)
	        and (structs[member.type_name].layout.is_fixed_size
	             or has_computable_extent(structs,
	                                      structs[member.type_name]))]


def measures_an_arms_run(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, variant: Placement, member: Placement) -> bool:
	"""Whether `member`, a run of records in an arm of `variant`, has a length
	a backend can write: a walk, or the rest of the frame (26.1877).

	Not one inside a sealed or coded region, whose variant is no member of the
	struct's own: the walk would read through a view that has no gate.
	"""
	return is_own_member(struct, variant) and any(
		one.path == member.path
		for one in _runs_of_an_arm(structs, struct, variant))


def a_rule_measures_an_arms_run(schema: Schema,
		structs: dict[str, ResolvedStruct], struct: ResolvedStruct) -> bool:
	"""Whether a `when` on `struct` asks its `size`, or its variant's, where
	that walks a run in an arm: the extent is written only where something
	else walks to the struct's end (26.1869)."""
	return any(_asks_a_size(when.expr)
	           for when in messages(schema, struct.name)) \
		and bool(arm_runs_to_measure(structs, struct))


def _asks_a_size(expr: object) -> bool:
	"""Whether `size(...)` is anywhere in an expression."""
	if isinstance(expr, ast.Call) and expr.name == "size":
		return True
	if isinstance(expr, (tuple, list)):
		return any(map(_asks_a_size, expr))
	return dataclasses.is_dataclass(expr) and not isinstance(expr, type) \
		and any(_asks_a_size(getattr(expr, held.name))
		        for held in dataclasses.fields(expr) if held.name != "span")


def found_by_walking(structs: dict[str, ResolvedStruct], struct: ResolvedStruct,
		member: Placement, inside: frozenset[str] = frozenset()) -> str | None:
	"""How the end of a member is found where no arithmetic says it: "scan"
	for a delimiter searched for, "walk" for elements stepped over one by
	one, and None where the lengths already read add up to it.

	Asked through a struct and through a variant's arms, since a delimited
	member two structs down is searched for all the same (26.1746). A
	recursive struct is a walk: its depth is in the message.
	"""
	if member.located is not None or member.is_fixed_size:
		return None
	if member.delimiters:
		return "scan"
	if one_size(structs, member):
		return None		# the first one's size times how many (26.1990)
	if is_unmeasured_run(structs, member) or is_varint_run(member) \
			or is_counted_run(structs, member) \
			or member.repeat_while is not None:
		return "walk"
	if member.kind == "variant":
		if member.size_expr:
			return None
		found = {found_by_walking(structs, struct, held, inside)
		         for _arm, held in arm_members(struct, member)
		         if held is not None}
	elif member.type_name in structs and not is_struct_run(structs, member):
		if member.type_name in inside:
			return "walk"
		held_struct = structs[member.type_name]
		found = {found_by_walking(structs, held_struct, held,
		                          inside | {member.type_name})
		         for held in own_members(held_struct)}
	else:
		return None
	return "scan" if "scan" in found else "walk" if "walk" in found else None


def fixed_tail_bytes(struct: ResolvedStruct, placement: Placement) -> int | None:
	"""How many bytes the members after `placement` take, or None.

	Only where every one is fixed-size and the total is whole bytes. A
	variant no backend can measure leaves those members unplaceable, so
	nothing else holds them to the frame: `validate` asks it of each arm
	instead, as the arm's length plus this (26.779).
	"""
	members = own_members(struct)
	paths   = [member.path for member in members]
	if placement.path not in paths:
		return None
	bits = 0
	for member in members[paths.index(placement.path) + 1:]:
		if not member.is_fixed_size:
			return None
		bits += member.size_bits
	if bits % BITS_PER_BYTE:
		return None
	return bits // BITS_PER_BYTE


def offset_unresolvable(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether nothing can compute where this member starts.

	Not "this backend declines it": the three blockers below are facts about
	the layout, so all four decline and whatever else reads the layout has to
	know too -- the differential's driver generator named accessors nobody
	emits and four drivers stopped compiling. A backend's own `_has_length`
	asks a strictly wider question, because it also knows what its accessor
	family can write.

	The three:

	- a coded region whose expansion publishes a worst case rather than a
	  length, which the layout has already named on this member as
	  `dynamic_cause_codec`. `edges.situ`'s `stuffed_opaque_tail`;
	- a counted run of variable-length elements, whose reach is the sum of
	  what a walk stepped over;
	- a variant with an arm holding such a run. One whose element can be
	  measured is walked, wherever the run ends (26.1877), unless the
	  variant is inside a region: `edges.situ`'s `unwalkable_arm`, which
	  is called what it was then.

	`test_nothing_claimed_unplaceable_gets_an_accessor` holds this against
	what the backends actually emit, over every corpus schema: a member this
	calls unplaceable must be one all four decline. The first version was
	wrong in that direction, naming six members all four emit.
	"""
	if placement.offset_bits is not None:
		return False
	if placement.dynamic_cause_codec is not None:
		return True

	for other in walk_order(struct, placement):
		if other.path == placement.path:
			return False
		if other.is_fixed_size:
			continue
		# A counted run blocks only where its ELEMENT cannot be measured
		# from its own bytes: a run of `piece { u8 len; u8 body[len]; }` is
		# walked and every backend places what follows it, which is what
		# `pieces.after` and `segments.after` are. Claiming otherwise made
		# this predicate name six members all four backends emit.
		if is_counted_run(structs, other):
			element = structs.get(other.type_name or "")
			if element is None or not has_computable_extent(structs, element):
				return True
		# In an ARM the same, asked of every run of records that is walked,
		# since one a condition or a delimiter ends was missed here once
		# (26.785). It blocked whatever the element was until each backend
		# wrote the walk for whoever asks where the variant ends (26.1877).
		# ...but not the variant that HOLDS this member. Its arms' walks
		# decide where the member after the variant sits, not where one
		# inside an arm does: `hands_on_arms.body.one.trailer` was called
		# unplaceable because a SIBLING arm is a counted run, while all four
		# backends place it through `one`'s own view (26.810).
		if other.kind == "variant" \
				and other.size_expr is None and other.sized_by is None \
				and not placement.path.startswith(other.path + ".") \
				and any(member is not None and member.located is None
				        and is_unmeasured_run(structs, member)
				        and not measures_an_arms_run(structs, struct, other,
				                                     member)
				        for _arm, member in arm_members(struct, other)):
			return True
		# And one struct, or a variant with an arm, that has no length of its
		# own: `default: opaque` takes what is left (26.1415).
		if other.kind == "variant" and other.size_expr is None \
				and other.sized_by is None \
				and not placement.path.startswith(other.path + ".") \
				and not _arms_are_measurable(structs, struct, other):
			return True
		held = structs.get(other.type_name or "")
		if held is not None and other.kind == "field" \
				and not placement.path.startswith(other.path + ".") \
				and not has_computable_extent(structs, held):
			return True
	return False


def handed_version(struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether the version a `[since]` member asks is a `parameter`, which
	what holds the struct hands down (26.1793): it has no accessor."""
	return any(held.path == f"{struct.name}.{placement.version_field}"
	           and held.parameter for held in struct.layout.placements)


def stated_version(struct: "ResolvedStruct",
		held: Placement | None) -> Placement | None:
	"""The field a version is read from in a message of `struct`: itself, or
	what the member it is an argument of hands down (26.1793). None where
	what holds `struct` hands it, or an expression does."""
	places = {entry.placement.path: entry.placement
	          for entry in struct.entries}
	while held is not None and held.parameter:
		holder = held.path.rpartition(".")[0]
		source = dict(places[holder].arguments).get(held.name) \
			if holder in places else None
		held = places.get(f"{holder.rpartition('.')[0]}.{source}")
	return held


def reserved_from_a_version(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether `placement` is reserved bytes of the struct's own that only a
	message from some version on carries."""
	return placement.kind == "reserved" and placement.since is not None \
		and placement.version_field is not None \
		and is_own_member(struct, placement)


def version_steps(struct: ResolvedStruct) \
		-> tuple[Placement, int, tuple[tuple[int, int], ...]] | None:
	"""How long a message of this struct is at each version, or None.

	19.4: "the struct's extent is a range -- v1 is three bytes, v3 is
	nine". Every reader answered the newest version's size whatever the
	message's own version said, so a stream of version-1 messages was
	framed nine bytes at a time and every message after the first was read
	from the middle of another (26.766).

	Returned as the version field, the end of the members every version
	carries, and one `(since, end)` step per version that adds members --
	`end` being where a message of that version or later stops. Only where
	that is the whole answer: every own member at a static offset and of
	one size, the versioned ones a tail with nothing unversioned after
	them, each version's end on a byte, and no `[since]` anywhere but on an
	own member. Anything else is None, and the caller answers as it did
	before. A member of bits in front was asked for a byte of its own, and
	the dissector took every version for the newest (26.2078); so it did of
	one placed by `at` and of an argument, which take no bytes here.
	"""
	placed  = {held.path for held in own_members(struct)
	           if held.located is not None or held.parameter}
	members = [held for held in own_members(struct)
	           if held.path not in placed]
	if not members or any(held.offset_bits is None or not held.is_fixed_size
	                      for held in members):
		return None
	own = {held.path for held in members} | placed
	if any(entry.placement.since and entry.placement.path not in own
	       and not of_a_struct_inside(struct, entry.placement)
	       for entry in struct.entries):
		return None
	versioned = [held for held in members if held.since]
	if not versioned or not versioned[0].version_field:
		return None
	field = next((held for held in members
	              if held.name == versioned[0].version_field
	              and not held.since and held.scalar is not None), None)
	if field is None:
		return None
	first = min(held.offset_bits or 0 for held in versioned)
	# One of no bytes may stand where the tail begins (26.2098).
	if any(not held.since and held.size_bits
	       and (held.offset_bits or 0) >= first for held in members):
		return None

	def end(held: Placement) -> int:
		return (held.offset_bits or 0) + held.size_bits

	base  = max((end(held) for held in members if not held.since), default=0)
	steps = []
	for since in sorted({held.since or 0 for held in versioned}):
		steps.append((since, max(base, *(end(held) for held in versioned
		                                 if (held.since or 0) <= since))))
	if any(bits % BITS_PER_BYTE for bits in (base, *(at for _, at in steps))):
		return None
	return field, base // BITS_PER_BYTE, tuple(
		(since, at // BITS_PER_BYTE) for since, at in steps)


def versioned_tail(structs: dict[str, ResolvedStruct],
		struct: ResolvedStruct) \
		-> tuple[Placement, int, tuple[tuple[int, int], ...]] | None:
	"""The `[since]` tail of a struct `extent_parts` measures, or None.

	`version_steps` is the same question for a struct whose every member is
	at a static offset. Where a member in front of the tail is variable --
	`u8 n; u8 d[n]; u16 x [since = 2];` -- the constant `extent_parts`
	returns counts `x` whatever the message's version, so a version-1
	message was framed two bytes long and a member after a nested one read
	from the wrong place (26.768). The walkers skip an absent tail member
	wherever it sits, which is the answer the four now give.

	Returned as the version field, the bytes the constant counts for the
	tail, and one `(since, bytes)` per version that adds members -- the
	bytes that version and every later one carries on top of the last.
	Only where the version field is whole bytes and every step ends on one;
	anything else is None, and the caller answers as it did before. One
	behind a variable member was such, and `required` and the extent took
	the newest version's length for every message (26.1795).
	"""
	if extent_parts(structs, struct) is None:
		return None
	members   = own_members(struct)
	versioned = [held for held in members if held.since]
	if not versioned or not versioned[0].version_field:
		return None
	# A variant with an arm some versions lack is no part of the constant:
	# its own length asks the version (26.947), wherever it stands.
	members   = [held for held in members
	             if not has_a_versioned_arm(struct, held)]
	own = {held.path for held in members}
	if any(entry.placement.since and entry.placement.path not in own
	       and not in_an_own_arm(struct, entry.placement)
	       and not of_a_struct_inside(struct, entry.placement)
	       for entry in struct.entries):
		return None
	if any(not held.since or not occupies_fixed_bytes(held)
	       for held in members[members.index(versioned[0]):]):
		return None
	field = next((held for held in members
	              if held.name == versioned[0].version_field
	              and not held.since and held.scalar is not None), None)
	if field is None or not field.parameter and (
			(field.offset_bits or 0) % BITS_PER_BYTE
			or field.size_bits % BITS_PER_BYTE):
		return None
	steps = []
	for since in sorted({held.since or 0 for held in versioned}):
		bits = sum(fixed_span_bits(held) for held in versioned
		           if held.since == since)
		if bits % BITS_PER_BYTE:
			return None
		steps.append((since, bits // BITS_PER_BYTE))
	return field, sum(added for _, added in steps), tuple(steps)


def versioned_region(struct: ResolvedStruct, region: Placement) \
		-> tuple[Placement, int, tuple[tuple[int, int], ...]] | None:
	"""How long a fixed-size region holding `[since]` members is, by
	version, or None.

	A region's placement is its newest version's size, so a tag over
	`authenticated part { u8 a; u16 b [since = 2]; }` covered three bytes
	of a version-1 message that holds one, and every backend refused to
	say what the tag covers of a whole version-1 message (26.771).

	Returned as the version field, the region's bytes at the oldest
	version, and one `(since, bytes)` per version that adds members to it
	-- the region's whole size from that version on. Only where the
	version field is read at a static byte offset and every step ends on
	a byte.
	"""
	if not region.is_fixed_size or region.size_bits % BITS_PER_BYTE:
		return None
	inside = [entry.placement for entry in struct.entries
	          if region.name in entry.placement.regions
	          and entry.placement.since and entry.placement.version_field
	          and not of_a_struct_inside(struct, entry.placement)]
	if not inside or any(not held.is_fixed_size for held in inside):
		return None
	field = next((entry.placement for entry in struct.entries
	              if entry.placement.name == inside[0].version_field
	              and not entry.placement.since
	              and entry.placement.scalar is not None
	              and "." not in entry.placement.path[len(struct.name) + 1:]),
	             None)
	if field is None or not field.parameter and (
			field.offset_bits is None
			or field.offset_bits % BITS_PER_BYTE
			or field.size_bits % BITS_PER_BYTE):
		return None
	steps = []
	for since in sorted({held.since or 0 for held in inside}):
		absent = sum(held.size_bits for held in inside
		             if (held.since or 0) > since)
		if absent % BITS_PER_BYTE:
			return None
		steps.append((since, (region.size_bits - absent) // BITS_PER_BYTE))
	oldest = sum(held.size_bits for held in inside)
	if oldest % BITS_PER_BYTE:
		return None
	return field, (region.size_bits - oldest) // BITS_PER_BYTE, tuple(steps)


def counts_records(structs: dict[str, ResolvedStruct],
		placement: Placement) -> bool:
	"""`T x[n]` whatever `T` measures: what `required` can owe as soon as `n`
	is here. Records of one size were asked for only where the run starts, so
	`u8 n; u8 b[n]; row rows[n];` was told of its bytes and, once those had
	come, of its rows (26.1796)."""
	return is_counted_run(structs, placement) or (
		placement.kind != "indexed" and placement.type_name in structs
		and data_sized(placement))


def is_run(placement: Placement, structs: Container[str]) -> bool:
	"""A run of elements rather than a run of bytes.

	Both spellings end somewhere the bytes decide -- `T x[] until "D"` at a
	terminator, `T x[] while (c)` after the element failing `c` -- and both
	are walked one element at a time. What separates them from a delimited
	byte array is that the element is a struct, which is what makes framing a
	question about the element rather than about a scan.
	"""
	return bool(placement.repeat_while is not None
	        or (placement.delimiters
	            and placement.type_name in structs))


#: `remaining` as a name in a schema expression, which no field can be.
_READS_REMAINING = re.compile(r"\bremaining\b")


def frameable(structs: dict[str, ResolvedStruct], struct: ResolvedStruct,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Whether a whole one can be recognised in a prefix of a stream (20.3).

	Framing a run means framing its elements: a walk over what has arrived
	stops as readily at the end of the bytes as at the end of the run, and
	those are opposite answers. Asking the element's own `required` is what
	tells them apart, so a run is frameable exactly when its element is.

	`seen` cuts the recursion where a struct holds a run of itself. Such a
	schema has no finite frame anyway -- the terminator is the only thing that
	could end it, and asking about it recursively is how a compiler hangs
	rather than how it answers.

	Both the emitters and `gen-checks` need this, and the four backends had
	the record-run half of it written out four times.
	"""
	if structs.get(struct.name) is struct:
		back = leading_back(structs, struct.name, seen)
		return _remembered(structs, "frameable", struct.name, False,
		                   lambda: _frameable(structs, struct, back), back)
	return _frameable(structs, struct, seen)


def _open_arms(struct: ResolvedStruct,
		placement: Placement) -> tuple[Placement, ...]:
	"""The arms of a variant whose own length is its arm's; none for one that
	states its size, and none for any other member."""
	if placement.kind != "variant" or placement.size_expr is not None:
		return ()
	return tuple(member for _arm, member in arm_members(struct, placement)
	             if member is not None)


def _frameable(structs: dict[str, ResolvedStruct], struct: ResolvedStruct,
		seen: frozenset[str]) -> bool:
	"""`frameable`, asked afresh."""
	if struct.layout.register is not None:
		return False
	if struct.name in seen:
		return False
	if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
		return True
	if ends_in_the_frame(structs, struct):
		return False
	# And one whose member is handed how much of the frame is left: that is
	# not known until the whole has arrived. C read what had, and Rust and
	# Python did not generate (26.1801).
	# An arm's is its variant's where that states its bytes (26.1770).
	sized = tuple(f"{member.path}." for member in own_members(struct)
	              if member.kind == "variant" and member.sized_by != "remaining"
	              and (member.sized_by or member.size_expr
	                   or member.array_count is not None))
	if any(re.search(r"\bremaining\b", source)
	       for member in members_in_scope(struct)
	       if not member.path.startswith(sized)
	       for _name, source in member.arguments):
		return False

	parts = extent_parts(structs, struct)
	if parts is None:
		return False

	constant, variable = parts
	if constant == 0 and not variable:
		# Nothing to frame: every buffer, including an empty one, already
		# holds a complete message.
		return False

	for placement in variable:
		placement = as_a_member(struct,
		                        carried_arm(struct, placement) or placement)
		# An `indexed` region's elements are reached through offsets the table
		# holds, and an offset may point anywhere the base allows -- so the
		# region reaches wherever its furthest element ends, which is not a sum
		# over what precedes it. The table is a lower bound and reporting it as
		# the total says a whole message has arrived when the header and the
		# table have.
		#
		# Three backends refused this for the wrong reason and stopped being
		# wrong for it when the table gained a length; C answered all along,
		# and answered with the bound (26.35).
		if placement.kind == "indexed":
			return False
		# A TLV REGION, for the same reason and with a worse symptom.
		# `tlv` is schema-free by construction -- items arrive tagged and
		# the region holds whatever was sent -- so how far it reaches is
		# not a sum over what precedes it either. `extent_parts` puts it
		# in `variable` and C's length expression for it is the literal
		# `(uint32_t)0u`, so C framed all three of the corpus's such
		# structs at the length of their FIXED members and the other
		# three backends declined them (26.729).
		#
		# `proto_message` is the one that shows what that costs. Its
		# constant is zero, so `situ_proto_message_required` answered
		# `SITU_OK` with `*need = 0` for every input including an empty
		# buffer -- and the generated Reader does `advance` (which
		# returns at once for `ready == 0`), then `required`, then sets
		# `ready = need`. A caller doing what the header tells it to,
		# "call `next` until it answers SITU_ERR_TRUNCATED", loops for
		# ever handing back zero-length views. That is the hazard
		# `framed_structs` excludes a zero-byte struct to prevent, by a
		# route its `is_fixed_size` test cannot see.
		#
		# `coap` and `edges.tagged_options` are the same fault in the
		# harmless direction: four bytes and one, so a Reader frames the
		# header and splits the options off the message rather than
		# looping.
		if placement.kind == "tlv":
			return False
		# A LENGTH OR A CONDITION THAT READS THE FRAME'S END. `remaining`
		# is how far the frame reaches, and in a stream that is the very
		# thing `required` is being asked; a prefix has none to give it.
		# `hop step[] while (remaining > 4); u16 trail; u16 mark;` ends its
		# run four bytes before the frame does, so on a prefix the run
		# stopped four bytes before the PREFIX ended, and all four
		# backends called the message complete at 8 where the walker
		# measured 12 -- four bytes short, which is the direction a
		# caller then parses past the end of. Found by holding `required`
		# against the walker's extent over valid buffers (26.745).
		#
		# And an arm CHOSEN by how far the frame reaches: NTP's datagram was
		# complete at 48 bytes with its authenticator still on the way, PNG's
		# background at none (26.1541).
		if any(source is not None and _READS_REMAINING.search(source)
		       for source in (placement.repeat_while, placement.size_expr,
		                      placement.discriminant)):
			return False
		# And a member HANDED how far the frame reaches, or an arm that is
		# (26.1770): Rust and Python died on the argument, naming nothing a
		# prefix has, and C measured it to the end of the prefix.
		if any(_READS_REMAINING.search(source)
		       for member in (placement, *_open_arms(struct, placement))
		       for _name, source in member.arguments):
			return False
		# A VARIANT THAT STATES ITS SIZE is that long whichever arm is
		# there, so no arm needs a length of its own: MQTT's PUBLISH ends
		# its payload at `remaining`, which is the variant's end (26.1040).
		if placement.kind == "variant" and placement.size_expr is not None:
			continue
		# AN ARM HOLDING A COUNTED RUN, which `required` does not walk. The
		# walk that places what follows such a variant stops where the bytes
		# do and says how far it got (26.1877), and of a prefix that is no
		# length: `required` steps over a member's run by each record's own
		# `required`, and has that for no arm. This function did not say so
		# once, so all four `frame.py` layers emitted a
		# Reader calling a `required` the same file declines to define.
		# C's frame layer is the only one a test compiles and that is how
		# it was caught -- the same shape as slip's, one blocker over
		# (26.689).
		#
		# And an arm holding a run that a condition or a delimiter ends,
		# which C's `_required` declines for the same reason while this
		# said yes: the driver called `arms_required` and C did not
		# compile (26.781).
		if placement.kind == "variant" \
				and any(member is not None
				        and is_unmeasured_run(structs, member)
				        for _arm, member in arm_members(struct, placement)):
			return False
		# And an arm that is one struct no prefix can frame: matroska's
		# `wide_cluster` chose `open_cluster`, whose run ends before an ID
		# that may not have arrived, and answered complete at 110 bytes of
		# 191 (26.930). Not an arm that leads back here: that is the
		# cycle's own question, and `seen` answers it no from one entry and
		# yes from another, so sexpr framed `list` and not itself.
		if placement.kind == "variant" and any(
				member is not None and member.type_name in structs
				and member.type_name not in seen | {struct.name}
				and struct.name not in _reaches(structs, member.type_name)
				and nests_one_struct(structs, member)
				and not frameable(structs, structs[member.type_name],
				                  seen | {struct.name})
				for _arm, member in arm_members(struct, placement)):
			return False
		# And a nested struct that is one: measured by its extent where it
		# has no `required`, so an index table in it was framed at its
		# table, and a message called whole before what the table points at
		# had come (26.1381). Not one that leads back here, for the arm's
		# reason above.
		if placement.kind == "field" and placement.type_name in structs \
				and placement.type_name not in seen | {struct.name} \
				and nests_one_struct(structs, placement) \
				and struct.name not in _reaches(structs, placement.type_name) \
				and not frameable(structs, structs[placement.type_name],
				                  seen | {struct.name}):
			return False
		# A RUN OF RECORDS ENDING BEFORE ITS TERMINATOR, or at one of
		# several: on a prefix, whether a run ended turns on bytes that may
		# not have arrived -- the next member's opening, or the rest of a
		# longer alternative -- and `required` asks the one terminator it
		# consumes. Declined rather than answered for one of them (26.930).
		if placement.delimiters and placement.type_name in structs \
				and (not placement.delimiter_consumed
				     or len(placement.delimiters) > 1):
			return False
		# A COUNTED run too, as the emitters ask it: an element whose arm
		# takes the rest left `held[c]` with no `required`, and the frame
		# layer a reader calling it (26.1377).
		if not is_run(placement, structs) \
				and not is_counted_run(structs, placement):
			continue
		element = structs.get(placement.type_name or "")
		if element is None:
			return False
		# A counted run of the struct itself ends by its count, so the cycle
		# is framed if the rest of it is: what is being asked.
		if is_counted_run(structs, placement) \
				and element.name in seen | {struct.name}:
			continue
		if not frameable(structs, element, seen | {struct.name}):
			return False
	return True


def bit_extractor(scalar: ScalarType, placement: Placement) -> str:
	"""Which of the runtime's bit extractors reads this field: msb, lsb or ne.

	**Two questions that look like one.** A field narrower than a byte, or
	one that straddles, is assembled in the schema's *bit* order -- that is
	what `bit_order msb_first` means and it has nothing to do with byte
	order. A field that is a whole number of bytes but not 1, 2, 4 or 8 --
	`u24`, `u40`, `u48`, `u56` -- has no `get_le32` to go through and falls
	to the same extractor, but there the *byte* order decides, because the
	bytes are whole and their order is what `endian` states.

	Shared because the two callers answered it differently and the answers
	agreed everywhere anybody looked. The view read `endian` for the second
	case; `--owned` read `bit_order` for both. They coincide for every
	big-endian schema and for every width that is not a whole number of
	bytes, which is why no test and no example separated them -- and for a
	little-endian `u24` the view read 0x332211 where the owned decode read
	0x112233, self-consistently and wrong. Reported by openmlx4, who found
	it by pointing this tree's own lens at it rather than by tripping over
	it: a conversion the accessor applies and the path beside it skips.
	"""
	if scalar.is_bit_packed:
		return "lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST else "msb"
	if placement.endian is ast.Endian.NATIVE:
		return "ne"
	return "lsb" if placement.endian is ast.Endian.LITTLE else "msb"


def is_recursive(structs: dict[str, "ResolvedStruct"], name: str) -> bool:
	"""Whether this struct can contain itself (0054).

	One decision, four spellings. Every backend needs it for the same two
	reasons and each would otherwise answer it privately: a self-referencing
	extent calls its own run's span and that span calls the extent back, so
	the pair may need forward declaration, and the recursion needs a depth or
	a hostile message nests as deep as its own bytes allow.

	**Reachability, not direct self-reference.** `[depth]` bounds a cycle
	rather than a struct, so `expr -> item -> expr` makes both recursive and
	both need everything above. The first version asked whether any entry's
	type was this struct's own name, which is direct self-reference with a
	bug on top: `entries` is flattened, so `expr` holding `item items[n]`
	carries `expr.items[].body` typed `expr` and answered **True** while
	`item` answered False. One struct of a two-struct cycle was recursive,
	which is not a state anything downstream can be right about -- the packer
	wrote a depth row for one shape and the walker's ceiling was this build's
	default for the other.

	`own_members` rather than `entries` for the same reason: the flattened
	view answers about a struct's contents, and this asks about its
	references.
	"""
	if name not in structs:
		return False
	return name in _reaches(structs, name)


def descends(structs: dict[str, "ResolvedStruct"], parent: "ResolvedStruct",
		name: str) -> bool:
	"""Whether a member of `parent` typed `name` is a level of `name`'s cycle.

	`[depth]` bounds a cycle and counts its edges from wherever a message
	enters it, which is what `nesting` counts. A member of a struct outside
	the cycle IS that entry, so it is level zero and carries no depth: `tree {
	node root; }` measured `root` at one, so a `node` nested exactly `[depth]`
	deep had its last level cut to nothing and the member after it read from
	inside it, in all four. A struct taking arguments can only be reached this
	way, so that was the common case (26.904).
	"""
	return name in _reaches(structs, parent.name) \
		and parent.name in _reaches(structs, name)


def member_recurses(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether measuring this member comes back round to `struct`.

	A variant through any of its arms. What it says is what the cost of a
	second measurement is: a member that does not recurse costs its own bytes
	again, and one that does costs the second measurement of every level
	beneath it, so each level doubles the one below (26.909).
	"""
	if placement.kind == "variant":
		return any(member is not None
		           and descends(structs, struct, member.type_name or "")
		           for _, member in arm_members(struct, placement))
	return descends(structs, struct, placement.type_name or "")


def _sources_read(struct: "ResolvedStruct", placement: Placement
		) -> list[str]:
	"""Every expression measuring this member evaluates."""
	inside = ([member for _, member in arm_members(struct, placement)
	           if member is not None]
	          if placement.kind == "variant" else [])
	found = [placement.size_expr, placement.sized_by, placement.discriminant,
	         placement.tail_source,
	         *(value for _, value in placement.arguments or ())]
	for member in inside:
		found.extend(_sources_read(struct, member))
	return [str(source) for source in found if source]


def _read_from_where_it_is(structs: dict[str, "ResolvedStruct"],
		member: Placement) -> bool:
	"""Whether a member's offset alone is enough to read it, or read in it."""
	return ((member.scalar is not None or member.varint is not None
	         or (member.type_name in structs and member.array_count is None
	             and member.size_expr is None))
	        and not member.parameter and member.located is None
	        and member.since is None)


def read_behind_recursion(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> tuple[list[Placement], list[Placement]]:
	"""The fields behind a recursing member that measuring `struct` reads.

	Two lists, the first a subset of the second: what the struct's own
	lengths, counts, discriminants and arguments read, and that with what a
	`while` condition over a run of it reads as well. Such a field's accessor
	finds it by measuring everything in front of it, the recursion included,
	so reading one while measuring is the second measurement. Only what can
	be read from its offset alone is here, and a nested struct is: a read of
	`h.len` starts at `h`, and finding `h` over again at each level is what
	made one exponential (26.916).
	"""
	own = own_members(struct)
	first = next((at for at, member in enumerate(own)
	              if member.located is None
	              and member_recurses(structs, struct, member)), None)
	if first is None:
		return [], []
	behind = [member for member in own[first + 1:]
	          if _read_from_where_it_is(structs, member)]

	sources = [source for member in own
	           for source in _sources_read(struct, member)]
	conditions = [entry.placement.repeat_while
	              for other in structs.values() for entry in other.entries
	              if entry.placement.repeat_while is not None
	              and entry.placement.type_name == struct.name]

	def named(among: list[str]) -> list[Placement]:
		return [member for member in behind
		        if any(_names_a_field(source, local_name(struct, member))
		               for source in among)]

	return named(sources), named([*sources, *conditions])


@dataclass(frozen=True)
class CursorStep:
	"""One step of an extent measured front to back.

	`advance` moves the cursor over `size` fixed bytes, `read` records where
	`member` is, and `term` measures `member` and moves past it. `pad` is that
	with the cursor aligned to `size` rather than moved by the length, as the
	offset chain moves it. `align`, asked for only, aligns the cursor by what
	a variant of pads chooses.
	"""
	kind:   str
	member: Placement | None = None
	size:   int = 0


def cursor_walk(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> list[CursorStep] | None:
	"""How to measure a recursive struct with each member measured once, or
	None where summing its members already does.

	A sum of members is only that where each term can find its own base, and
	a term behind a recursing member finds it by measuring the recursion over
	again. So from there on this keeps the base in hand, which is the one fact
	a sum throws away (26.909). None for a struct with nothing behind its
	recursion, and for one a sum cannot be taken of: one whose length is its
	version's or its frame's has a rule of its own.
	"""
	if not is_recursive(structs, struct.name) \
			or extent_parts(structs, struct) is None:
		return None
	own = own_members(struct)
	first = next((at for at, member in enumerate(own)
	              if member.located is None
	              and member_recurses(structs, struct, member)), None)
	if first is None:
		return None
	marked = {member.path for member in read_behind_recursion(structs, struct)[1]}
	later  = any(not spans_a_constant(struct, member)
	             for member in own[first + 1:] if member.located is None)
	if not marked and not later:
		return None
	if versioned_tail(structs, struct) is not None \
			or ends_in_the_frame(structs, struct, always=True):
		return None

	return _steps_over(struct, own, marked)


def read_behind_a_length(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> list[Placement]:
	"""The fields a struct's own lengths read from where the data put them.

	`read_behind_recursion`'s question, with a variable member standing in
	for the recursion. The answer to why it matters is the same: such a
	field's accessor finds it by measuring what is in front of it, and that
	can be another such field.
	"""
	own = own_members(struct)
	first = next((at for at, member in enumerate(own)
	              if member.located is None
	              and not occupies_fixed_bytes(member)), None)
	if first is None:
		return []
	sources = [source for member in own
	           for source in _sources_read(struct, member)]
	return [member for member in own[first + 1:]
	        if _read_from_where_it_is(structs, member)
	        and any(_names_a_field(source, local_name(struct, member))
	                for source in sources)]


def parts_after(struct: "ResolvedStruct", noted: list[Placement],
		placement: Placement, parts: list[int | Placement]
		) -> tuple[int, list[int | Placement]] | None:
	"""The last of `noted` ahead of `placement`, and what lies between them.

	A member's offset summed every length ahead of it, each of which reads a
	field the struct's pass finds by walking them all: fifteen walks for the
	last string of fifteen, and the sum spelled out in each member. From the
	field noted nearest, one walk and what is left (26.1977).
	"""
	for index in range(len(noted) - 1, -1, -1):
		ahead = preceding_parts(struct, noted[index])
		if noted[index].path == placement.path or noted[index].skip \
				or ahead is None:
			continue
		*same, last = ahead
		if len(parts) <= len(same) or parts[:len(same)] != same:
			continue
		here = parts[len(same)]
		if isinstance(here, int) and isinstance(last, int) and here > last:
			return index, [here - last, *parts[len(ahead):]]
	return None


def offset_walk(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> tuple[list[CursorStep],
		                                   list[Placement]] | None:
	"""One pass to where a struct's chained lengths are, or None without any.

	Each field a length reads found itself by summing the lengths ahead of
	it, each of which read a field the same way, and read it twice: three
	calls for every link, so twelve length-prefixed strings took fifteen
	million calls to validate and SSH's ten name-lists were most of the way
	there. A pass front to back reads each once (26.918).

	Two or more, because one has nothing to multiply. None for a recursive
	struct, which `cursor_walk` already measures, and for one a sum cannot be
	taken of. Past the last field nothing needs walking.
	"""
	if is_recursive(structs, struct.name) \
			or extent_parts(structs, struct) is None:
		return None
	reads = read_behind_a_length(structs, struct)
	if len(reads) < 2 or versioned_tail(structs, struct) is not None \
			or ends_in_the_frame(structs, struct, always=True):
		return None
	# A varint among them that nothing reads is one more: only its own bytes
	# say how long it is, and its accessor finds them by asking where it
	# stands, which is this walk's answer. The walk asked itself (26.1828).
	own   = own_members(struct)
	first = own.index(reads[0])
	last_read = own.index(reads[-1])
	known = {member.path for member in reads}
	reads = [member for member in own[first:last_read + 1]
	         if member.path in known
	         or (member.varint is not None and member.located is None)]
	steps = _steps_over(struct, own, {member.path for member in reads})
	if steps is None:
		return None
	last = max(at for at, step in enumerate(steps) if step.kind == "read")
	return steps[:last + 1], reads


def _steps_over(struct: "ResolvedStruct", own: list[Placement],
		marked: set[str], aligns: bool = False) -> list[CursorStep] | None:
	"""A struct's members as cursor steps, stopping to note each in `marked`.

	`aligns` asks for a variant of pads at a run-time offset as an `align`
	step, the cursor aligned by what the discriminant chooses, rather than
	no walk at all: C's one-pass check reaches radiotap that way (26.1207).
	"""
	steps: list[CursorStep] = []
	bits = 0

	def flush() -> bool:
		nonlocal bits
		if bits % BITS_PER_BYTE:
			return False
		if bits:
			steps.append(CursorStep("advance", size=bits // BITS_PER_BYTE))
		bits = 0
		return True

	for member in own:
		if arm_alignments(struct, member) is not None:
			if not aligns or member.located is not None or not flush():
				return None
			if member.path in marked:
				steps.append(CursorStep("read", member))
			steps.append(CursorStep("align", member))
			continue
		if member.path in marked:
			if not flush():
				return None
			steps.append(CursorStep("read", member))
		if member.located is not None:
			continue		# none of this struct's bytes (26.1813)
		if spans_a_constant(struct, member):
			bits += fixed_span_bits(member)
			continue
		if not flush():
			return None
		steps.append(CursorStep(
			"term" if pad_alignment(member) is None else "pad", member,
			pad_alignment(member) or 0))
	return steps


def reaches_a_cycle(structs: dict[str, "ResolvedStruct"], name: str) -> bool:
	"""Whether `name` is recursive or holds, at any depth, one that is.

	Such a struct's `required` can refuse a message too deep to frame
	(26.1174) rather than only answer how many bytes it needs, so a caller
	framing it has a third answer to hand on.
	"""
	return is_recursive(structs, name) or any(
		is_recursive(structs, other) for other in _reaches(structs, name))


def carries_framing_depth(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> bool:
	"""Whether this struct's `required` takes the depth (26.1174).

	A recursive struct framed by walking its members does; one whose
	`required` answers from a fixed size or a version does not, having no
	member to descend into -- `chain [depth = 8]` whose recursion is placed
	`at` an offset outside its frame is fixed-size, and its `required_at`
	was declared and never defined. The four backends ask this one
	question, so the call and the definition cannot disagree.
	"""
	return is_recursive(structs, struct.name) \
		and struct.layout.register is None \
		and not (struct.layout.is_fixed_size and struct.layout.is_byte_sized) \
		and version_steps(struct) is None


def enters_a_cycle(structs: dict[str, "ResolvedStruct"],
		parent: "ResolvedStruct", placement: Placement) -> bool:
	"""Whether a member is where a message enters a cycle from outside it."""
	name = placement.type_name or ""
	return is_recursive(structs, name) and not descends(structs, parent, name)


def recursion_cycle(structs: dict[str, "ResolvedStruct"],
		name: str) -> list[str]:
	"""The structs `name` is mutually recursive with, itself included, in
	schema order.

	The strongly connected component: everything `name` reaches that reaches
	`name` back. That is the unit `[depth]` applies to, so it is also the
	unit a diagnostic has to name -- 0054 left the mutual case open partly
	because "naming one struct in a two-struct cycle sends the reader to
	whichever happened to be listed first", and the answer is to name them
	all.

	Empty for a struct that is not recursive at all.
	"""
	if not is_recursive(structs, name):
		return []
	return [other for other in structs
	        if other == name
	        or (other in _reaches(structs, name)
	            and name in _reaches(structs, other))]


def chain_link(structs: dict[str, "ResolvedStruct"], schema: Schema,
		name: str) -> Placement | None:
	"""The one member a linked list follows to its next element, or None.

	A struct whose only way back to itself is one member placed by `at`:
	FS2's sections, a TIFF directory's next offset, a FAT cluster chain.
	Its elements sit wherever the links say, so a link can point back at
	one already passed, and the chain is then not deep but endless. Past
	`[limit]` the readers refused that as DEPTH -- "well formed, and more
	than this build follows" (0054) -- which no message that loops is: no
	limit would accept it (26.1254).

	Only the list: one struct, one link, no parameter. The element is then
	known by where it starts, so two equal views are the same element and
	everything after them is the same chain; a tree of links, or an
	element whose reading depends on what it is handed, would need more
	than a position to be known again, and keeps DEPTH.
	"""
	if recursion_cycle(structs, name) != [name] \
			or any(owner == name for owner, _ in parameters(schema)):
		return None
	struct = structs[name]
	found: list[Placement] = []
	for placement in own_members(struct):
		if placement.type_name == name or holds_of(placement) == name:
			found.append(placement)
		if placement.kind == "variant":
			found.extend(member for _, member in arm_members(struct, placement)
			             if member is not None and member.type_name == name)
	if len(found) != 1 or found[0].located is None \
			or "[" in local_name(struct, found[0]):
		return None
	return found[0]


def _reaches(structs: dict[str, "ResolvedStruct"],
		name: str) -> frozenset[str]:
	"""Every struct reachable from `name`, once per resolved schema."""
	return _remembered(structs, "reaches", name, False,
	                   lambda: _reaches_afresh(structs, name))


def reached(structs: dict[str, "ResolvedStruct"],
		struct: "ResolvedStruct") -> list["ResolvedStruct"]:
	"""`struct`, and every struct a member of it is, at any depth, each once:
	for asking whether any of them has something, whatever path leads there.
	Not what a `[holds]` names, which is bytes to the struct holding it."""
	found = {struct.name: struct}
	queue = [struct]
	while queue:
		for entry in queue.pop().entries:
			name = entry.placement.type_name or ""
			if name in structs and name not in found:
				found[name] = structs[name]
				queue.append(structs[name])
	return list(found.values())


def _reaches_afresh(structs: dict[str, "ResolvedStruct"],
		name: str) -> frozenset[str]:
	"""Every struct reachable from `name` through struct-typed members.

	**A struct's own frame, which is not `own_members` and not `entries`.**
	`entries` is flattened, so `expr` holding `item items[n]` carries
	`expr.items[].body` -- a member of the ELEMENT, arriving under this
	struct's name, which is what made the first version of `is_recursive`
	answer True for `expr` and False for `item`. `own_members` drops that
	and drops a variant's arms with it, and an arm is a real member of this
	struct: `case 1: node kid` is how a tagged tree is written, and losing
	it would turn a schema that emits a header refusing to compile into one
	that emits no bound at all.

	So the rule is the local name: a member of this frame, arm members
	included, and nothing under a `[]` -- because past a bracket the name
	belongs to the element rather than to this struct.
	"""
	found: set[str]  = set()
	queue: list[str] = [name]
	while queue:
		here   = queue.pop()
		struct = structs.get(here)
		if struct is None:
			continue
		for entry in struct.entries:
			if "[" in local_name(struct, entry.placement):
				continue
			for target in (entry.placement.type_name or "",
			               holds_of(entry.placement) or ""):
				if target in structs and target not in found:
					found.add(target)
					queue.append(target)
	return frozenset(found)


def declared_depth(schema: "ast.Schema", name: str) -> int:
	"""The format's own `[depth]`, which is what makes a message malformed
	rather than merely more than this build will follow.

	Distinct from `depth_limit`, and the distinction decides where a cap may
	be used. A *length* may only be capped by this one: the view a caller
	gets for an element is sized by the extent, so capping the extent at a
	smaller `[limit]` does not refuse a deep message, it makes the offending
	bytes invisible. A *refusal* may use either, and `[limit]` is a refusal.
	"""
	stated = format_depth(schema, name)
	if stated is not None:
		return stated
	# NO FORMAT BOUND, only this build's `[limit]` (26.1047): a format such
	# as FS2's sentinel-ended chain sets no maximum, and a `[depth]` it had
	# to invent called a legal image malformed. One past the limit is the
	# depth a build must measure to see the limit crossed, and it puts every
	# backend on the branch that refuses past `[limit]` as DEPTH -- never
	# CONSTRAINT, since no nesting is malformed in such a format.
	limit = _stated(schema, name, "limit")
	return depth_limit(schema, name) if limit is None else limit + 1


def _stated(schema: "ast.Schema", name: str, attribute: str) -> int | None:
	for decl in schema.structs():
		if decl.name != name:
			continue
		for attr in decl.attrs:
			if attr.name == attribute and isinstance(attr.value, ast.IntLiteral):
				return attr.value.value
	return None


def format_allows(schema: "ast.Schema", name: str) -> str:
	"""What the format says about how deep `name` nests, for a comment."""
	stated = format_depth(schema, name)
	return ("the format sets no bound" if stated is None
	        else f"the format allows {stated} (`[depth]`)")


def format_depth(schema: "ast.Schema", name: str) -> int | None:
	"""The `[depth]` a struct states, or None where the format sets no bound
	and only `[limit]` is given (26.1047)."""
	return _stated(schema, name, "depth")


#: What one level of a recursion takes of the stack, at most: the largest
#: frame gcc gives a generated function of a recursive struct in the corpus
#: is 368 bytes at -O2 and 208 at -Os, and a level is one struct's. A bound
#: `test_a_recursion_says_what_stack_it_takes` measures (26.1585).
STACK_PER_LEVEL = 512

#: The stack a build says nothing about: a megabyte, below what a main
#: thread has anywhere and above what a small thread or a device may.
STACK_UNSAID = 1 << 20


def deep_recursions(schema: "ast.Schema",
		structs: dict[str, "ResolvedStruct"]) -> list[tuple[list[str], int]]:
	"""Each cycle whose bound lets a compiled reader take more stack than
	`STACK_UNSAID`, and how many levels it follows. 0054 asks an author for
	"a stack to budget" and counts it in levels; this is the bytes."""
	found: list[tuple[list[str], int]] = []
	for name in structs:
		cycle = recursion_cycle(structs, name)
		if not cycle or cycle[0] != name:
			continue
		levels = max(depth_limit(schema, one) for one in cycle)
		if levels * STACK_PER_LEVEL > STACK_UNSAID:
			found.append((cycle, levels))
	return found


def depth_limit(schema: "ast.Schema", name: str) -> int:
	"""How deep a build follows a recursion before it stops measuring.

	`[limit]` where the schema states one and `[depth]` otherwise.
	`check_depth_bounds` has already refused a limit above the depth, so the
	format's own bound is the ceiling either way.

	Read from the declaration rather than from a placement: both attributes
	say what the generated code must enforce, and nothing downstream of the
	solver needs them, so they are not carried on `StructLayout`.
	"""
	found: dict[str, int] = {}
	for decl in schema.structs():
		if decl.name != name:
			continue
		for attr in decl.attrs:
			if attr.name in ("depth", "limit") \
					and isinstance(attr.value, ast.IntLiteral):
				found[attr.name] = attr.value.value
	return found.get("limit", found.get("depth", 1))


def declared_value_bounds(placement: Placement,
		env: Env) -> tuple[int | None, int | None]:
	"""`[min]` and `[max]` folded to integers, for export as constants.

	The bounds are already stated once, formally, and enforced in `validate`
	-- and were reachable from nowhere else, so hand-written code validating
	the same value (a CLI flag that fills this field, a config key) restated
	the number and drifted. Exporting them is the single-source rule applied
	to the value domain (26.125).

	One decision, four spellings: each backend renders what this returns and
	none re-derives it.

	**A bound is stated in the domain the getter returns**, which is what
	makes the export safe for every converted type rather than only for
	plain integers. Fixed point returns the raw stored integer -- 8.1 says
	so, and the caller scales with `_SCALE` and `_FRAC_BITS` -- and BCD
	returns the decoded number. In both cases `validate` compares the
	schema's number against that same value, so the constant exported here
	is the one a hand-written caller needs and no conversion is applied to
	it.

	Fixed point and BCD were excluded until 2026-09-06 on the stated grounds
	that "the getter's value is scaled or decoded, so exporting the raw
	bound would hand a caller a constant in the wrong domain". Half of that
	was false and the other half stopped being true the same day. **Nothing
	scales anywhere**: every backend's fixed-point getter returns the raw
	integer, which contradicted 8.1 in a sentence copied into two test
	docstrings as well. And BCD's bound is compared decoded in all four only
	since 26.274 -- before that Rust compared it against the packed nibbles,
	so the domains genuinely did differ in one description of four. The
	rationale was describing a real hazard that has since been fixed, in a
	type it was never true of.

	`FLOAT` stays out, and for a reason the others did not have: a bound
	folds to an integer here, and a float field's domain is not the
	integers, so there is nothing to export rather than something in the
	wrong units.

	A bound that does not fold (it references a field, say) is skipped rather
	than refused: `validate` still enforces it, and a constant that cannot be
	computed at compile time is not a constant.
	"""
	from situc.expr import evaluate
	from situc.types import NUMERIC_BOUNDS, ScalarKind

	if placement.kind != "field":
		return (None, None)
	scalar = placement.scalar
	if scalar is None or scalar.kind is ScalarKind.FLOAT:
		return (None, None)

	found: dict[str, int] = {}
	for attr in placement.attrs:
		if attr.name not in NUMERIC_BOUNDS or attr.value is None:
			continue
		try:
			value = evaluate(attr.value, env)
		except Exception:	# noqa: BLE001 - not foldable, so not a constant
			continue
		# `[must_eq = n]` is the point interval, which is a floor and a
		# ceiling at once -- the solver already reads it as `Interval.point`.
		# Exporting it under both names rather than inventing a third is what
		# keeps the two spellings of one constraint generating one surface
		# (26.238); a caller filling this field wants the number, and which
		# attribute the author reached for is not their business.
		if attr.name == "must_eq":
			found["min"] = found["max"] = value
		else:
			found[attr.name] = value
	return (found.get("min"), found.get("max"))


def is_float(placement: Placement) -> bool:
	"""Whether a member's value is an IEEE one, which a bound is compared
	with as a double: a float's bits are no number, and as an integer it
	has lost what stands after the point (26.1843)."""
	from situc.types import ScalarKind

	scalar = placement.scalar
	return (scalar is not None and scalar.kind is ScalarKind.FLOAT
	        and scalar.bits in (32, 64) and placement.radix is None)


def bound_cannot_fail(placement: Placement, attr: str, folded: int) -> bool:
	"""Whether the member's own type already guarantees this `[min]`/`[max]`.

	`u8 a [max = 255]` states something true that nothing can violate, so the
	comparison generated for it is one the compiler proves false:

	    error: comparison is always false due to limited range of data type
	           [-Werror=type-limits]

	`-Wextra` turns that on and this project's own flags make it an error, so
	six spellings -- `[max]` at an unsigned ceiling, `[min = 0]` on an
	unsigned, and either limit of a signed type -- generated C that situc's
	own gate would not compile (0061).

	**Not a refusal, and that was measured rather than argued.** A bound may
	be a `const`: `u8 x [max = CAP]` with `--define CAP=100` is a bound that
	bites, and the same schema at `CAP=255` is this case. Refusing the
	schema would refuse one that is correct for every other value of its own
	constant.

	**Conservative outside the plain integers.** A BCD field's bound is
	compared against the decoded value rather than the packed nibbles, and a
	fixed-point one is in units this does not establish -- so neither is
	answered here and both keep their checks. The six spellings that broke
	the build are all `uint`/`sint`, so nothing is lost by declining to guess.
	"""
	from situc.expr import scalar_interval
	from situc.types import ScalarKind

	scalar = placement.scalar
	if scalar is None or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
		return False
	# `must_eq` is a point, which a type cannot guarantee short of a type with
	# one value: `u1 [must_eq = 0]` fails on a 1.
	if attr not in ("min", "max"):
		return False

	domain = scalar_interval(scalar.bits, scalar.signed)
	if attr == "max":
		# `hi` is an int for every width this reaches; the guard is for the
		# type, which admits None for an expression nothing bounds above.
		return domain.hi is not None and folded >= domain.hi
	return folded <= domain.lo


def pinned_runs(placement: Placement) -> tuple[bytes, ...] | None:
	"""The byte runs this member may hold, or None where it holds none.

	One for a `[must_eq]` or a `preamble`, and one per arm for a field typed
	by a byte-run enum (0052) -- the same question asked of a set rather
	than a value, which is why it is one function.

	The decision layer answers this once so the backends and the walkers
	spell one rule. Narrow by construction, and the narrowness is the point:
	the element must be a single byte, because a span of wider scalars has an
	endianness the literal does not (0024), and the count must be known, so
	that the comparison is a fixed loop rather than a scan.

	`wellformed.check_byte_run_equality` has already refused a literal whose
	length disagrees with the run, so a caller may treat the two as equal.
	"""
	from situc.layout import BITS_PER_BYTE

	# A preamble is a reserved run whose content is stated rather than
	# governed by a policy (0052). It carries its bytes on the placement
	# rather than in `attrs`, because `reserved [must_eq = N]` is refused --
	# the two vocabularies must not merge (26.233).
	if placement.pinned_runs is not None:
		return placement.pinned_runs

	if placement.kind != "field" or placement.array_count is None:
		return None
	scalar = placement.scalar
	if scalar is None or scalar.bits != BITS_PER_BYTE:
		return None

	for attr in placement.attrs:
		if attr.name != "must_eq" or not isinstance(attr.value, ast.StringLiteral):
			continue
		# The front end has refused a non-byte literal and a length that
		# disagrees; both are re-asked here rather than assumed, because a
		# `None` would otherwise reach four backends as a crash.
		held = literal_bytes(attr.value.value)
		if held is not None and len(held) == placement.array_count:
			return (held,)
	return None


def stated_scalar(placement: Placement, env: Env) -> int | None:
	"""The value `must_eq` pins on a scalar, or None where none is pinned.

	`pinned_runs`' sibling for a scalar, and both answer the same question:
	what does the schema STATE these bytes are. A writer puts a stated
	value down rather than asking a caller for it -- which is what the
	builder's `LITERAL` role does, and what the owned encoder did for a
	`preamble` and not for a `must_eq` (26.660).

	Deliberately narrower than `checks._required_pattern`, which answers
	what a BASELINE message may hold: that folds in `min` and an enum's
	smallest member, neither of which the schema states. A writer that
	wrote the smallest satisfying value would be choosing, not recording.
	"""
	from situc.expr import evaluate

	for attr in placement.attrs:
		if attr.name != "must_eq" or attr.value is None:
			continue
		if isinstance(attr.value, ast.StringLiteral):
			return None		# a byte run: `pinned_runs` answers for it
		try:
			return int(evaluate(attr.value, env))
		except Exception:	# noqa: BLE001 - not foldable, so not stated
			return None
	return None


def pad_alignment(placement: Placement) -> int | None:
	"""`pad_to(n)`'s n, or None where the member is not padding (0043).

	The decision layer answers this once so the offset sum and the length
	accessor spell one rule: a pad member advances the running offset to the
	next multiple of n rather than by a fixed size, and its own length is the
	distance covered.
	"""
	return placement.pad_to


#: What a `reserved` member's content policy may be (8.8). The two the
#: schema STATES are a fact a writer can put down; the other two say the
#: bytes are somebody else's, which is a different thing from saying they
#: are zero.
RESERVED_STATED = frozenset({"must_be_zero", "must_be_one"})
RESERVED_OPEN   = frozenset({"preserve", "unknown"})


def arguments(struct: "ResolvedStruct") -> list[Placement]:
	"""The struct's own arguments, in declaration order (0050).

	A `parameter` member is not in the message: the caller of a reader
	passes it per accessor, and the caller of a WRITER passes it once,
	because the writer puts the whole struct down in one call. Both need
	the same list and the same spelling, which is why this is here.
	"""
	return [held for held in own_members(struct)
	        if held.parameter and held.scalar is not None]


def handed_range(struct: "ResolvedStruct", held: Placement,
		source: str) -> tuple[int, int] | None:
	"""What a value handed to parameter `held` is held to, if anything.

	`u16 length [min = 4]; sa(n = length - 4) body;` is proved to fit by
	reading the `[min]`, and the `[min]` is a check. A message that breaks it
	reaches every reader before `validate` says so: C and C++ wrapped -3 to
	65533, Rust too in a release build and a panic in a debug one, and Python
	and both walkers kept -3 -- so the four disagreed about the child's
	length, and C called the message short where its rule was broken.

	Held to the parameter's own range, as `situ_nonneg_u32` holds a negative
	length to zero and for its reason: the member is empty and `validate`
	refuses the message for the constraint, which is the error a reader wants.

	None where the type alone says the value fits, so a literal and a plain
	field of a width that fits read as they always did, and for a 64-bit
	parameter, which no arithmetic here can exceed without leaving `int64_t`.
	"""
	assert held.scalar is not None
	bits, signed = held.scalar.bits, held.scalar.signed
	if bits >= 64 or re.fullmatch(r"-?(0[xX][0-9a-fA-F]+|[0-9]+)", source):
		return None
	for member in own_members(struct):
		if member.name != source or member.scalar is None:
			continue
		given = member.scalar
		if given.signed == signed and given.bits <= bits \
				or signed and not given.signed and given.bits < bits:
			return None
	room = 1 << bits
	return (-(room >> 1), (room >> 1) - 1) if signed else (0, room - 1)


def hands_its_index(placement: Placement) -> bool:
	"""Whether each element of a run is handed what its own index decides, so
	that no two need be handed the same (26.1897)."""
	return any("index()" in source for _, source in placement.arguments or ())


#: What an expression over arguments alone may call: no byte is read by it.
_PURE = frozenset({"popcount", "min", "max", ast.LOOKUP})


def one_size(structs: dict[str, "ResolvedStruct"],
		placement: Placement) -> bool:
	"""Whether every element of a counted run is as long as the first, since
	an argument says how long and all are handed the same (26.1990).

	The size is no constant, so nothing before an element's own bytes are
	asked knows it; asked once, a walk steps over all the others at once.
	"""
	return bool(placement.arguments) and not hands_its_index(placement) \
		and ends_by_count(placement) and placement.tally_each is None \
		and is_counted_run(structs, placement) \
		and _sized_by_arguments(structs, placement.type_name or "")


def _sized_by_arguments(structs: dict[str, "ResolvedStruct"], name: str,
		seen: frozenset[str] = frozenset()) -> bool:
	"""Whether this struct's length is its arguments' and no byte's. Where
	this cannot tell it says no, which leaves the walk as it was."""
	struct = structs.get(name)
	if struct is None or name in seen:
		return False
	if struct.layout.is_fixed_size:
		return True
	handed = {local_name(struct, one) for one in arguments(struct)}

	def from_them(source: str) -> bool:
		return set(names_written(source)) <= handed | _PURE

	for member in own_members(struct):
		if member.parameter or member.located is not None:
			continue
		if member.kind not in ("field", "reserved", "marker") \
				or member.delimiters or member.repeat_while is not None \
				or member.pad_to is not None or member.varint is not None \
				or member.since is not None or member.tally_each is not None \
				or member.tail_source is not None or member.tail_bytes \
				or member.pinned_bits is not None:
			return False
		length = member.size_expr or member.sized_by
		if length is not None and not from_them(length):
			return False
		if member.scalar is None and not (
				all(from_them(source) for _, source in member.arguments or ())
				and _sized_by_arguments(structs, member.type_name or "",
				                        seen | {name})):
			return False
	return True


def ends_by_count(placement: Placement) -> bool:
	"""Whether a count, and nothing in the bytes, says where a run ends."""
	return (placement.sized_by != "remaining" and not placement.delimiters
	        and placement.repeat_while is None)


def passes_empty(structs: dict[str, "ResolvedStruct"],
		placement: Placement) -> bool:
	"""Whether an element of no bytes may stand before one that has some.

	A run steps by its elements' own bytes, so an element of none is followed
	by itself and ends every walk (26.1592). Not where each is handed what
	its index decides: an Ogg page's empty packet stands between two others,
	and a page whose last packet filled its segments ends with one (26.1897).
	The count alone ends such a run, and `EMPTIES` how many elements of no
	bytes a frame may declare.
	"""
	return (hands_its_index(placement) and ends_by_count(placement)
	        and is_counted_run(structs, placement)
	        and may_be_empty(structs, placement.type_name or ""))


#: How many elements a run may pass that have no bytes, beside eight for each
#: byte of the frame: a count is up to 2**32 - 1 and may be all a message has,
#: so without one five bytes were a walk of four thousand million elements.
EMPTIES = 65536


def at_index(rendered: str, index: str | None, placement: Placement) -> str:
	"""An argument as a target has it, with the element's own index in it;
	refused where what asks has none to give."""
	if EACH_TOKEN not in rendered:
		return rendered
	if index is None:
		assert placement.span is not None
		raise error(
			f"`{placement.path}` hands its elements what `index` decides,"
			" which this output does not compute", placement.span,
			label = "an argument of each element's own",
			notes = ["the layout is a legal one, and another output of it "
			         "may (26.1897)"])
	return rendered.replace(EACH_TOKEN, index)


ARGUMENT_PREFIX = "arg_"


def marker_literals(decl: ast.EndianMarkerDecl, order: str,
		env: object) -> list[int]:
	"""Every value that says `order`, the one a writer emits first (26.975).

	A format may write more than one -- pcap's microsecond and nanosecond
	magics -- and each reader's test is membership in this list.
	"""
	from situc.expr import evaluate

	return [int(evaluate(one, env)) for one in decl.literals(order)]  # type: ignore[arg-type]


def marker_argument(struct: ResolvedStruct,
		placement: Placement) -> Placement | None:
	"""The parameter a member's byte order is handed in, or None.

	`[endian = from(order)]` names either an `endian_marker` among the
	struct's own members, read from the message, or a `parameter` typed by
	a marker -- `parameter magic order;` -- which is that marker's value as
	the CALLER read it: a pcap record is in the order its file header's
	magic states, and holds no marker of its own. Every reader asks this
	before reading a governed member, because the two are answered from
	different places: the message, or the argument.
	"""
	if placement.marker is None:
		return None
	for held in own_members(struct):
		if held.parameter and held.name == placement.marker:
			return held
	return None


def nested_marker(structs: Mapping[str, ResolvedStruct],
		placement: Placement) -> Placement | None:
	"""The member of the OWNER that decides a nested member's byte order, or
	None where the member is the owner's own.

	`u8 body[header.len]` reads `len` from the frame of the struct holding
	`header`, and `len`'s marker is a name in `header`'s scope: a field there,
	or a parameter `header` was handed. Every backend asked its own struct
	for that name, and named an accessor nobody writes (26.1785). This follows
	it outwards: a field of the child is answered by the owner's placement of
	it, a parameter by what the owner's member was handed.
	"""
	parts = placement.path.split(".")
	owner = structs.get(parts[0])
	if owner is None or placement.marker is None or len(parts) <= 2:
		return None
	placed = {held.path: held for held in owner.layout.placements}
	prefix, name = parts[:-1], placement.marker
	while len(prefix) > 1:
		holder = placed.get(".".join(prefix))
		child  = structs.get(holder.type_name or "") if holder else None
		if holder is None or child is None:
			return None
		if any(held.parameter and held.name == name
		       for held in own_members(child)):
			given = dict(holder.arguments).get(name, "")
			if not given.isidentifier():
				return None
			prefix, name = prefix[:-1], given
			continue
		return placed.get(".".join([*prefix, name]))
	return next((held for held in own_members(owner) if held.name == name),
	            None)


def argument_named(struct: ResolvedStruct, name: str) -> Placement:
	"""A struct's `parameter` by its name, as a named value reads it."""
	return next(held for held in arguments(struct) if held.name == name)


def argument_spelling(name: str,
		spell: "Callable[[str], str]") -> str:
	"""`arg_` on a schema's parameter name, THEN the backend's sanitiser.

	Every backend prefixes a `parameter`'s name, and the premise that only
	C needed to was false. What this said was that the other three "put
	the value on the view object, where a schema's name cannot collide
	with anything" -- and the view object is exactly where it collides.
	Rust gives the view a `bytes` field beside the parameter's, so
	`parameter u8 bytes` declares `bytes` twice and every `self.bytes` in
	the module reads the number rather than the buffer. Python's `at`
	already takes `cls`, `msg`, `offset` and `length`, and a keyword-only
	argument named for any of the four is a `SyntaxError` -- the module
	does not import, which is the one failure Python cannot defer to a
	call.

	Measured 2026-10-27 over seven names declared as a parameter: `bytes`
	and `data` break Rust, `cls`, `data`, `msg` and `offset` break Python,
	`have` breaks Rust alone by shadowing a local inside `required`, and
	C -- the one backend that prefixed -- took all seven (26.706).

	The sanitiser is the caller's because each backend has one and they do
	not agree on keywords. The prefix is the part that must not vary, so it
	is stated here once.

	**The order matters and the other one is wrong.** Spelling first and
	prefixing after gave Rust `arg_r#fn` for `parameter u8 fn`, which is
	not an identifier at all: `_ident` escapes a keyword as `r#fn` and the
	prefix landed in front of the escape. Prefixed first, `arg_fn` is a
	keyword in none of the four languages, so no escape is called for and
	none is applied -- which also retires a C++ data member spelled
	`arg_class__`. That one predates the prefix, `bare_name` having
	suffixed the keyword and `_argument_local` adding the underscore that
	makes every member of a frame reader, and two underscores anywhere in
	an identifier are reserved to the implementation.
	"""
	return spell(ARGUMENT_PREFIX + name)


def argument_name(placement: Placement) -> str:
	"""What a struct argument is called in generated C.

	Moved here from `codegen/c/emit.py` when the writer needed it: the
	reader's accessor argument and the writer's parameter are the same
	name, and a caller holding one value for both should not have to
	learn two spellings of it.
	"""
	from situc.codegen.c.names import c_name

	return argument_spelling(placement.name, c_name)


def reserved_policy(attrs: tuple[ast.Attr, ...]) -> str:
	"""Reserved behaviour, defaulting to must_be_zero (section 8.8).

	The default is deliberate: every ignored bit is a malleability surface,
	so the safe option is the silent one.

	Here rather than in a backend because six files held a copy of it, in
	two conventions -- this one, and a `str | None` that folds `preserve`
	and `unknown` into None because it is answering what `validate` must
	CHECK rather than what the policy IS. The C backend's three copies read
	this one now; the other three backends still hold their own (26.628).
	"""
	for attr in attrs:
		if attr.name in RESERVED_STATED or attr.name in RESERVED_OPEN:
			return attr.name
	return "must_be_zero"


def reserved_constraint(attrs: tuple[ast.Attr, ...]) -> str | None:
	"""Which reserved policy `validate` must CHECK, or None where none.

	`reserved_policy`'s sibling, and the difference is the question it
	answers: that one says what the policy IS, this one what a check has
	to enforce, so `preserve` and `unknown` fold into None -- those bits
	are carried, not checked.

	Both conventions existed and the second had FOUR copies: the C++,
	Python and Rust emitters and the C check builder, each spelling the
	policy names as literals where the frozensets above hold them. They
	were byte-identical when this replaced them, measured, so nothing had
	drifted yet.

	**What they were waiting for is a new stated policy.** Adding one to
	`RESERVED_STATED` is a one-line change that the sets pick up and a
	literal does not, and the failure is silent in the worst direction:
	an unrecognised policy falls through to the default, so a field the
	schema says must hold ones would be zero-filled by a writer and
	checked for zero by a validator (26.658).
	"""
	for attr in attrs:
		if attr.name in RESERVED_STATED:
			return attr.name
		if attr.name in RESERVED_OPEN:
			return None
	return "must_be_zero"


def pinned_bytes(placement: Placement) -> int | None:
	"""The footprint `[size = N]` pinned, in bytes, or None where none is.

	The decision layer answers this once so four backends, two walkers and
	the dissector spell one rule rather than each deriving it (0039). A pinned member is
	`Fixed(N)` in the layout while its length stays whatever the message says,
	so "does the declared length fit the footprint" is a question no other
	check asks: the frame check compares against what is left in the *view*,
	which is larger than the member whenever anything follows it.
	"""
	if placement.pinned_bits is None:
		return None
	return placement.pinned_bits // 8


def varints_the_schema_counts(placement: Placement) -> bool:
	"""Whether this is a run of varints whose count the schema states.

	`lv pair[2]` declares no length of its own, so `declares_its_own_length`
	says no and no reader held it to the frame -- but a struct's minimum
	counts each varint one byte, so the last one can be cut short inside
	the frame: `07 01 81` validated in all four readers while the walker,
	and `required`, said the second element is not there (26.1679).
	"""
	return (is_varint_run(placement)
	        and not declares_its_own_length(placement)
	        and not walks_to_the_frame_end(placement)
	        and not placement.delimiters
	        and placement.located is None)


def placed_pin(placement: Placement) -> int | None:
	"""`pinned_bytes` of a run placed by `at` whose length the message
	declares: the one bound on it this frame can ask (26.1842)."""
	return pinned_bytes(placement) if placement.located is not None \
		and data_sized(placement) and placement.sized_by != "remaining" \
		else None


def declares_its_own_length(placement: Placement) -> bool:
	"""Whether the message, rather than the schema, says how long this is.

	The distinction the length checks turn on: a count from the schema is a
	number the frame was sized around, and a count from a field is a number an
	attacker chooses. Only the second can exceed the frame it sits in.

	`[remaining]` is excluded because it *is* what is left -- it cannot claim
	more -- and a delimited member because its extent is where the scan
	stopped, which is inside the view by construction.

	A *located* member is excluded too, and for a different reason: its bytes
	are not in this frame at all. Asking whether its length fits the frame is
	the wrong question, and the right one -- does it fit the message -- is
	asked by its accessor, on every call, because the offset is the message's
	as well (section 9.8).

	Through `data_sized`, which is the fix for what this asked before: only
	`sized_by`, so a length written as arithmetic -- `u8 data[(len + 1) * 8 -
	2]`, the shape `example/ipv6ext` is made of -- was not a length the
	message declares as far as this was concerned, and no backend emitted the
	check for one.
	"""
	return (data_sized(placement)
	        and placement.sized_by != "remaining"
	        and not placement.delimiters
	        and placement.located is None)


def self_as(attrs: tuple[ast.Attr, ...]) -> int | None:
	"""What a self-covering tag's own bytes read as, or None (14.2).

	A checksum defined over its own field runs the algorithm with those
	bytes taken as a constant -- zero for the four internet checksums here,
	a space for tar's header sum, which is why it carries a value rather
	than being a flag.

	One definition because there were four, byte-identical, one per
	backend, and the packer was about to be a fifth (26.579). Four copies
	of a predicate agree until one of them learns something.
	"""
	# The byte each of those bytes reads as: every backend's `situ_span_byte`
	# takes a `uint8_t` fill and the C walker its low byte, so openmlx4's
	# `[self_as = 0xFFFF]` over two bytes is two 0xFF. Taken here, once:
	# Rust declared it a `u8` constant of 0xffff, which does not compile,
	# and the Python walker raised on it (26.1440, 26.1444).
	for attr in attrs:
		if attr.name == "self_as" and isinstance(attr.value, ast.IntLiteral):
			return int(attr.value.value) & 0xFF
	return None


def length_is_transform_output(placement: Placement) -> bool:
	"""Whether this member's own length can only be read after a transform.

	26.440 asked the same question of a length that NAMES a field: `u8
	body[len]` inside a sealed region reads `len` through the gate, and the
	arithmetic placing whatever follows the region runs on the plain view,
	where there is none. The predicate there calls the renderer and catches
	`UnknownName`, which is exact for a name.

	A self-delimiting member has no name to ask about. A varint's length is
	in its own continuation bits, a delimited run's is wherever the scan
	stopped, and a `while` run's is where the condition failed -- and inside
	a coded region every one of those bytes is the codec's output. So the
	three sibling branches of each backend's length builder inherited the
	fault the name branch had fixed: they returned `<region>_<member>_len`
	or `_span`, which no backend defines on the plain view (26.570).

	`codec` rather than `sealed_by`, because a plain `coded` region has the
	same bytes and no gate at all -- so the fault is wider than the seal
	and a predicate keyed on the seal would have found half of it. It is
	set on the region's own placement and on its interior, and not on what
	follows the region, which is what makes it the right field to ask.

	A counted run is deliberately NOT here. Its length is `count` elements
	wide, and `count` is a name -- so where it sits inside the region
	26.440's predicate already answers, and where it sits outside the
	length is genuinely readable.
	"""
	if placement.codec is None or placement.kind != "field":
		return False
	return (placement.varint is not None
	        or bool(placement.delimiters)
	        or placement.repeat_while is not None)


def selected_arm(struct: ResolvedStruct,
		placement: Placement) -> tuple[Placement, Arm] | None:
	"""The arm a fixture selects to check this member.

	`enclosing_arm` where the member is inside one. Where it is not, and a
	variant's discriminant is a field whose zero is `default: error`, the
	first case: a zeroed fixture otherwise holds no arm at all and
	`validate` refuses it before a check breaks anything. MPEG-TS reserves
	`adaptation_control = 0`, and C++, Rust and Python reported the baseline
	of `sync`'s check as not validating (26.1186).
	"""
	found = enclosing_arm(struct, placement)
	if found is not None:
		return found
	for variant in own_members(struct):
		if variant.kind != "variant" or variant.discriminant is None:
			continue
		chooser = next((held for held in own_members(struct)
		                if held.name == variant.discriminant), None)
		if chooser is None or chooser.parameter \
				or chooser.pinned_bits is not None:
			continue
		cases = variant.arm_cases
		if any(arm.value == 0 for arm in cases) or not any(
				arm.value is None and arm.member is None for arm in cases):
			continue
		first = next((arm for arm in cases if arm.value is not None), None)
		if first is not None:
			return variant, first
	return None


def enclosing_arm(struct: ResolvedStruct,
		placement: Placement) -> tuple[Placement, Arm] | None:
	"""The arm this member is *inside*, which is not the same question.

	`arm_of` asks whether a placement **is** an arm's member; this asks
	whether it is one or lives within one. A reserved field inside a struct
	an arm selects is neither in the enclosing struct's bytes nor out of
	them: it is there only when the discriminant says so.

	`gen-checks` needed the difference. It poked the bytes of an arm nobody
	had selected and asserted `validate` would refuse them -- which it will
	not, because those bytes belong to whichever arm *is* selected, and the
	one selected by a zeroed discriminant had nothing to say about them.
	"""
	local = placement.path[len(struct.name) + 1:]
	if "." not in local:
		return None

	head = local.split(".")[0]
	variant = next((held for held in own_members(struct)
	                if held.kind == "variant" and held.name == head), None)
	if variant is None or variant.discriminant is None:
		return None

	for arm, member in arm_members(struct, variant):
		if member is not None and (placement.path == member.path
		                           or placement.path.startswith(member.path + ".")):
			return variant, arm
	return None


def measured_from_a_moving_base(placement: Placement) -> bool:
	"""Whether this member's `offset_bits` is no place in the message.

	A member of a nested struct behind variable bytes carries an offset
	measured from that struct, so it is a number and not a position.
	`example/pes` is where it bit: the second flag-gated group sits wherever
	the first ended, and a check for a pin inside it wrote to byte 0.
	"""
	return placement.frame_relative and placement.frame_base_dynamic


def unplaced(struct: ResolvedStruct, placement: Placement,
		start: object) -> bool:
	"""Whether a member of this struct has nowhere a backend can read it,
	`start` being that backend's offset for it: it stands behind one nobody can
	measure, has no accessor, and so nothing to check through (26.1415)."""
	return start is None and placement.offset_bits is None \
		and placement.located is None and is_own_member(struct, placement)


def behind_a_sized_pad(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether the member ahead is `reserved u8[align_up(n, 4) - n]`. A
	builder fills that pad to where the reader puts this member, so it has an
	`_offset` whatever else it has (26.1024, 26.1415)."""
	own = own_members(struct)
	at  = next((at for at, one in enumerate(own) if one is placement), 0)
	return at > 0 and own[at - 1].kind == "reserved" \
		and own[at - 1].size_ast is not None and placement.offset_bits is None


def at_no_one_offset(placement: Placement) -> bool:
	"""Whether `offset_bits` is no place in a buffer a check could write.

	Measured from a struct the message places, or from an element of a run:
	`struct p { u8 n; e x[n]; }` with a `[must_eq]` in `e` came with a check
	that broke the byte where `kind` sits in `e`, over a message holding no
	element, and failed against a validator with nothing wrong in it. The
	element type has the check, over its own bytes (26.1398).
	"""
	return measured_from_a_moving_base(placement) or "[]" in placement.path


def gated_by_its_own_type(placement: Placement) -> bool:
	"""Whether a sealed region, or a member inside one, is the gate of the
	struct that declares it and of no struct holding that one.

	An element's of a run, whose gate here opened element zero under the
	run's name (26.1384). And one of a nested struct behind variable bytes,
	whose offset is measured from that struct: the parent's gate read it
	from the parent's own start, so a caller who had verified the tag was
	handed other bytes as the plaintext, and `_range` other bytes to open,
	in all four backends (26.1392). The nested struct's view has the gate.
	"""
	return placement.sealed_by is not None and (
		"[]" in placement.path or measured_from_a_moving_base(placement))


def inside_an_unresolved_arm(struct: ResolvedStruct,
		placement: Placement) -> bool:
	"""Whether this member is inside a variant whose arm cannot be named.

	`enclosing_arm` answers `None` for two different reasons -- the member
	is in no arm at all, and the member is in one that cannot be matched --
	and a caller that reads the second as the first emits a check about
	bytes nobody selected. This separates them.

	**The case that needs it**: an arm whose member is anonymous. For
	`case 1: reserved u8 [must_be_zero];` the layout records the arm's
	member as `s.body.arm` while the placement it created is
	`s.body.<reserved0>` -- one thing under two names, so
	`arm_members` looks the first up among the placements, finds nothing,
	and `enclosing_arm` reports no arm. `gen-checks` then poked the field's
	byte in a message whose zeroed discriminant selects the OTHER arm and
	asserted `validate` would refuse it; `validate` accepted, correctly,
	in `--target c` and `--target python` alike (26.839).

	The name mismatch is the defect underneath and is recorded rather than
	fixed here, a placement's name being a layout decision. What this
	gives a caller is the ability to decline instead of asserting -- which
	is the documented stance for an arm that cannot be selected.
	"""
	local = placement.path[len(struct.name) + 1:]
	if "." not in local:
		return False

	head = local.split(".")[0]
	variant = next((held for held in own_members(struct)
	                if held.kind == "variant" and held.name == head), None)
	if variant is None:
		return False
	return enclosing_arm(struct, placement) is None


def encoding_source(structs: Container[str], struct: ResolvedStruct,
		source: str) -> Placement | None:
	"""The member `[encoding = from(source)]` names, or None.

	One of this struct's own declarations -- `wellformed` resolves the
	name against the members declared before the governed one, which
	reach into a region or an arm and never into a nested struct's type.
	All four backends matched the LAST path component over every entry
	instead, and a nested struct's field of the same name comes first in
	layout order: `inner h; document_charset says; u8 body[] [encoding =
	from(says)]` with a `says` inside `inner` took that one's token set,
	found no arm for `us-ascii`, and accepted a body that is not ASCII
	in all four (26.762).
	"""
	nested = [held.path + "." for held in struct.layout.placements
	          if held.kind == "field" and held.type_name in structs]
	for entry in struct.entries:
		held = entry.placement
		if held.path.rsplit(".", 1)[-1] != source or "[]" in held.path:
			continue
		if any(held.path.startswith(prefix) for prefix in nested):
			continue
		return held
	return None


def in_a_region(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether this member sits directly in a sealed region.

	Sealed only: a plain `coded` region's interior is the codec's output
	and no backend emits an accessor into it at all, so its arms have
	nothing to guard.
	"""
	return placement.path.rsplit(".", 1)[0] in _sealed_paths(struct)


@once
def _sealed_paths(struct: ResolvedStruct) -> frozenset[str]:
	return frozenset(held.path for held in struct.layout.placements
	                 if held.kind == "sealed")


@once
def _region_arms(struct: ResolvedStruct) -> tuple[str, ...]:
	"""What opens the path of each member inside an arm of a variant in a
	sealed region, and of each arm of a variant a nested struct there has,
	or whose choice is a nested struct's field (26.1833), which no gate reads:
	few, or none, where every member asks."""
	variants = [held for held in struct.layout.placements
	            if held.kind == "variant" and held.sealed_by is not None]

	def guarded(variant: Placement) -> bool:
		return in_a_region(struct, variant) \
			and "." not in (variant.discriminant or "")

	return tuple(member.path + "."
	             for variant in variants if guarded(variant)
	             for _arm, member in arm_members(struct, variant)
	             if member is not None) \
		+ tuple(variant.path + "." for variant in variants
		        if not guarded(variant))


def not_the_gates_to_read(struct: ResolvedStruct,
		placement: Placement) -> bool:
	"""Whether a member under a sealed region is read by the view of the
	struct that declares it, and by no accessor of the gate.

	A field of `case 1: pair p;` is where the arm puts it only when the arm
	is the one present, and no backend's gated family has a guard for it:
	each read `v_p_b` at its offset whatever the discriminant said, past the
	frame where the shorter arm was chosen (ASan, before 26.760). The arm
	itself is declined unless it is a scalar (26.760), and so is everything
	in it (26.763).

	So is an arm of a variant that a nested struct has, which is no arm of
	this struct's to guard, and a member of a nested struct the message
	places: its offset counts from that struct, and the gate read it from
	the message's first byte (26.1830).

	And a text number or a member that ends at a delimiter, which `inside()`
	reads: a gate read the ASCII of one as a big-endian number (26.1840). Not
	the region itself, which may end at a delimiter and is the gate.
	"""
	return placement.path.startswith(_region_arms(struct)) \
		or (placement.sealed_by is not None
		    and (measured_from_a_moving_base(placement)
		         or (placement.radix is not None
		             or bool(placement.delimiters))
		         and placement.kind != "sealed" and not placement.unverified_ok))


def framing_variant(struct: ResolvedStruct,
		placement: Placement) -> Placement | None:
	"""The variant whose stated size ends this arm's `remaining`, if one does.

	`variant v[n]` is its arms' frame (26.1040). A struct in an arm was handed
	it and a run written there was not: `u8 p[remaining]` read on through the
	members behind the variant, in six readers alike (26.1425)."""
	found = arm_of(struct, placement)
	return found[0] if found is not None \
		and found[0].size_expr is not None else None


def framed_inside(struct: ResolvedStruct, placement: Placement) -> bool:
	"""An arm that takes the rest of a variant whose size is read inside a
	region, or looks for its delimiter in it (26.1900): where it ends is said
	by the region's own view alone (26.1840)."""
	frame = framing_variant(struct, placement)
	return frame is not None \
		and (placement.sized_by == "remaining" or bool(placement.delimiters)) \
		and a_variant_chosen_inside(struct, frame)


@once
def _region_variants(struct: ResolvedStruct) -> dict[str, Placement]:
	"""The variants directly in the struct's sealed regions, by path."""
	return {held.path: held for held in struct.layout.placements
	        if held.kind == "variant" and in_a_region(struct, held)}


def arm_of(struct: ResolvedStruct,
		placement: Placement) -> tuple[Placement, Arm] | None:
	"""The variant this member is an arm of, and which arm, or None.

	A fact about the layout, so it is asked once rather than in each backend:
	four of them need it to guard an arm's accessor, and the only part that
	differs between them is how the discriminant is read.

	None where the member is not in an arm at all, or where the variant has
	no discriminant this can name.
	"""
	local = placement.path[len(struct.name) + 1:]
	if "." not in local:
		return None

	head = local.split(".")[0]
	variant = next((held for held in own_members(struct)
	                if held.kind == "variant" and held.name == head), None)
	# ...or a variant inside one of this struct's SEALED regions, whose
	# arms are this struct's to emit exactly as a top-level variant's are:
	# a region is not a type. Looking only at the first path component found
	# `body`, the region, and called its arms plain members -- so all four
	# read an arm through the gate without asking the discriminant, and C
	# read a two-byte arm past a message whose frame held the one-byte arm
	# the discriminant chose (26.760).
	if variant is None:
		parent = placement.path.rsplit(".", 1)[0]
		variant = _region_variants(struct).get(parent)
	if variant is None or variant.discriminant is None:
		return None

	for arm, member in arm_members(struct, variant):
		if member is not None and member.path == placement.path:
			return variant, arm
	return None


#: Stuffing codes a derived implementation exists for.
#:
#: The names are the key set of `kernels.STUFFING_BOUNDS`, which records what
#: each code's overhead actually is so that the derivation can refuse a schema
#: declaring one the implementation does not have. A name in that table and a
#: name in this list are the same claim, so they are one object rather than
#: two that agree today.
#:
#: The direction is the only one available. `codegen.c.derived` imports this
#: module, so the list could never have lived there; `kernels` imports nothing
#: from here, so it can own what both read.
#:
#: It was in both, and the comment here said the C generator owned it -- which
#: was true of nothing, since neither read the other. `derived.py` carries a
#: note saying "one list because there were two", written when a dispatch and
#: a prototype gate were consolidated; this was a third copy that pass did not
#: find. Adding `slip` and `ppp_async` to the C generator's copy left this one
#: at three codes, so every backend asked whether a SLIP region had a settled
#: decode shape and was told no, and declined an accessor it could have
#: emitted. `test_the_stuffing_code_list_has_one_home` is the guard.
DERIVED_STUFFING = tuple(sorted(kernels.STUFFING_BOUNDS))


def extern_symbol(schema: Schema, codec: str) -> str | None:
	"""The symbol a tier-1 codec's implementation is bound to (13.1, 13.2a).

	`impl x extern "my_x"` binds one, and the two functions situ calls are
	`my_x_encode` and `my_x_decode` -- the tier-1 ABI, which is the one shape
	a harness and an accessor can both assume because the compiler never
	learns what the algorithm does.

	`None` for a codec bound to a derived implementation, or to none at all: a
	signature may exist with no implementation (13.1), and asking for a symbol
	that was never named is how a header comes to declare a function nobody
	agreed to write.

	It was nobody's, and that is why `gen-codec-tests` invented
	`situ_codec_<codec>_encode` while the accessors called something else and
	`impl x extern "my_x"` named a symbol appearing nowhere at all (26.35).
	"""
	for decl in schema.impls():
		if decl.codec != codec:
			continue
		if getattr(decl.kind, "value", None) != "extern":
			return None
		return decl.symbol
	return None


def decoder_symbol(schema: Schema, codec: str,
		prefix: str = "situ") -> str | None:
	"""The symbol a region decodes through on the tier-1 ABI: the caller's,
	or the one situ generates for an `lz77` kernel, whose decoder takes its
	room and may refuse as a tier-1 one does (26.1532)."""
	symbol = extern_symbol(schema, codec)
	if symbol is not None or not decodes_in_room(schema, codec):
		return symbol
	return f"{prefix}_{codec.replace('::', '_').replace('.', '_')}"


def decodes_in_room(schema: Schema, codec: str) -> bool:
	"""Whether `codec` is bound to an `lz77` decoder situ generates."""
	return any(
		decl.name == codec and decl.kernel is not None
		and decl.kernel.family.value == "lz77"
		for decl in schema.codecs()) and any(
		decl.codec == codec and getattr(decl.kind, "value", None) == "derived"
		for decl in schema.impls())


def codec_entry_point(schema: Schema, codec: str) -> str | None:
	"""The decode symbol a consumer must call, where an accessor will not.

	A backend that declines to generate a decode -- because the region's
	encoded extent is the codec's to report, so there is no length to hand a
	buffer -- still owes the caller the name of what to call. Without it the
	generated module says a decode is somebody else's job and does not say
	whose, which is a refusal that names no remedy.

	Measured before this existed: for a length-changing region the four
	backends gave three answers about which entry point a consumer could
	reach. C declared the derived pair because C defines them; C++ and Rust
	declared the *tier-1* symbol and not the derived one, which is backwards
	-- the declared symbol is the one situ does not control and the omitted
	one is the C function it generated itself; and Python declared neither,
	though for a region it *can* decode it already names the symbol and the
	buffer size in a comment. That last is the shape worth having everywhere,
	and this is where the answer is decided so it stays one answer.

	`None` where there is no implementation to name -- a signature with no
	`impl` (13.1). A refusal that invents a symbol nobody agreed to write is
	worse than one that says only that the region is not decoded here.
	"""
	symbol = decoder_symbol(schema, codec)
	if symbol is not None:
		return f"{symbol}_decode"

	for decl in schema.impls():
		if decl.codec == codec:
			return f"situ_{codec}_decode"
	return None


def decodes_here(codec: object) -> bool:
	"""Whether a decode accessor has a settled shape to call.

	`(in, count, out) -> count` for a `table` kernel and for a `stuffing` one
	whose named code is generated. The other families emit implementations too,
	but their interfaces differ enough -- a Hamming codeword is a nibble in and
	a byte out, with a correction flag -- that a generic region decode would be
	guessing.

	Asked here because four backends ask it, and it was `family is TABLE` in
	each of them with a comment saying the rest were "described and not yet
	generated". They were generated, and none of the four comments noticed.
	"""
	kernel = getattr(codec, "kernel", None)
	if kernel is None:
		return False
	# `permutation` and `shift_register` emit the same `(in, len, out) ->
	# count` shape as `table`, so a region decode over them is not a guess.
	# They were excluded by a docstring that named Hamming's nibble-in,
	# byte-out interface as the reason and then generalised it to "the other
	# families" -- which is the mistake this function's own history records
	# one step earlier, when `stuffing` was in the same position.
	family = getattr(getattr(kernel, "family", None), "value", None)
	if family in ("table", "permutation", "shift_register"):
		return True
	if family != "stuffing":
		return False

	named = kernel.argument("code")
	return getattr(named, "name", None) in DERIVED_STUFFING


def table_is_padded(codec: object) -> bool:
	"""Whether a table kernel fills out a partial final group (13.2).

	`pad` is what separates base64 from Manchester: both are symbol maps, and
	one of them emits whole groups and fills the last. That changes the shape
	of the generated loop -- a symbol at a time cannot express it, because the
	last group's symbol count depends on how much input was left -- and with
	it the unit the generated function counts.
	"""
	kernel = getattr(codec, "kernel", None)
	if kernel is None:
		return False
	if getattr(getattr(kernel, "family", None), "value", None) != "table":
		return False
	return kernel.argument("pad") is not None


def decode_counts_bits(codec: object) -> bool:
	"""Whether the decoder's count is bits rather than bytes.

	A `table` kernel is bit-oriented by construction -- *unless* it pads, and
	then it is not: the padded loop walks whole input bytes into whole output
	groups, and counts both in bytes. A `stuffing` kernel declares `unit`,
	because HDLC counts bits where COBS scans bytes.

	Getting this wrong is not a wrong answer, it is a buffer overrun. Every
	padded codec in `std/kernels.situ` -- base32, base64, base64url -- was
	declared in bits and defined in bytes, so a coded region using one passed
	`encoded * 8` to a loop that reads that many *bytes*: eight times the
	region in, eight times the output written, past whatever the caller
	supplied. The prototype and the definition differ in a parameter *name*,
	which C does not check, and no schema in the tree used such a region so
	nothing ran it (26.35).
	"""
	kernel = getattr(codec, "kernel", None)
	if kernel is None:
		return False
	if getattr(getattr(kernel, "family", None), "value", None) == "table":
		return not table_is_padded(codec)

	unit = kernel.argument("unit")
	return getattr(unit, "name", None) == "bit"


def decode_ratio(codec: object) -> tuple[int, int] | None:
	"""How the decoded length follows the encoded one, as a ratio.

	The codec's declared ratio, or `1:1` where it declares none and preserves
	length. A length-preserving kernel computes no ratio -- there is nothing
	for one to say -- and four backends read `codec.ratio` directly and
	emitted no decode accessor at all for `permutation` and `shift_register`
	as a result. The buffer size was never the unknown: it is the encoded
	length, exactly.

	`None` still, where neither a ratio nor length-preservation is declared:
	then the decoded size genuinely is not computable without decoding, and a
	wrong number would size a buffer the decode overruns.
	"""
	expansion = getattr(codec, "expansion", None)

	# A BOUNDED ratio is the ENCODER's worst case, and inverting it sizes the
	# buffer from the most favourable input rather than the least. `slip`
	# declares `worst_case = 2, per = 1` -- at most two bytes out per byte in,
	# and only for a payload that is nothing but END or ESC. A frame with
	# nothing stuffed encodes 1:1, so `encoded / 2` is a LOWER bound on what
	# decoding produces: the guard it sized admitted a buffer half the message
	# and the decode wrote past it. Reproduced under ASan from unmodified
	# `example/slip` output, with the buffer at exactly the capacity the
	# generated guard demands -- a heap-buffer-overflow WRITE reachable from
	# any frame that happens not to need stuffing, which is most of them.
	#
	# Decoding a stuffing code removes bytes and never adds them, so 1:1 is
	# the tight upper bound and the only safe one. The docstring above named
	# this failure -- "a wrong number would size a buffer the decode overruns"
	# -- for every case but the one that was committing it.
	if expansion is ast.Expansion.RATIO_BOUNDED:
		return (1, 1)

	ratio: tuple[int, int] | None = getattr(codec, "ratio", None)
	if ratio is not None:
		return ratio if ratio[0] else None

	return (1, 1) if expansion is ast.Expansion.PRESERVING else None


def decode_bound(codec: object, placement: Placement) -> int | None:
	"""How many bytes the decoded form of this region can occupy.

	The codec's declared ratio against the region's largest encoded form, so
	a caller can size the buffer the decode writes into. None where either is
	unknown -- and a bound nobody can compute is a decode nobody can call
	safely, which is why the accessor is not emitted then.

	Here rather than in four backends because it is arithmetic over two
	declared numbers, and the only thing that differs is how each spells the
	result.
	"""
	ratio = decode_ratio(codec)
	if ratio is None or placement.size_max_bits is None:
		return None

	bound = (placement.size_max_bits // BITS_PER_BYTE) * ratio[1] // ratio[0]

	# None rather than a number no target can hold. A region sized by a varint
	# has a maximum of 2^64 bytes -- the varint's own -- and doubling it is a
	# constant that does not fit the type it is emitted as: Rust said `literal
	# out of range for usize` and refused to compile, which is the loud end;
	# C would have wrapped it. A bound that cannot be represented is not a
	# bound, and the accessor that sizes a buffer from it is better absent
	# (26.53).
	return None if bound >= 1 << 32 else bound


@dataclass(frozen=True)
class LetSpelling:
	"""How one language spells a named value's arithmetic (26.1056).

	Every reader computes modulo 2^64 with each field read widened to 64
	bits, so the four agree: `/` and `%` by zero are 0 and a shift by 64 or
	more is 0, where C would be undefined and Rust would panic. `binary`
	takes (op, left, right) and returns the spelling; `read` takes a field
	name and returns its widened read; `literal` a number."""

	read: Callable[[str], str]
	literal: Callable[[int], str]
	binary: Callable[[str, str, str], str]
	negate: Callable[[str], str]
	invert: Callable[[str], str]
	#: (op, left, right) for `== != < <= > >=`, as 1 or 0 (26.1079).
	compare: "Callable[[str, str, str], str] | None" = None
	#: The same for `< <= > >=` over operands that may be negative, ordered
	#: as signed 64-bit numbers: an explicit `int64_t`/`i64` where the
	#: language has one, the sign bit flipped where it does not (26.1431).
	compare_signed: "Callable[[str, str, str], str] | None" = None
	#: (member, arm index): 1 where the token member spells that arm, else
	#: 0 -- an unknown spelling is no arm (26.1079).
	token: "Callable[[str, int], str] | None" = None
	#: (the read, its index) as `with_elements` hands them: an element of a
	#: run or a number of an arm, widened as `read` widens (26.1948).
	element: "Callable[[str, str], str] | None" = None
	#: (the index, every number of the table): one of them, and 0 where the
	#: index, taken as signed, is none of theirs (26.2038).
	lookup: "Callable[[str, tuple[int, ...]], str] | None" = None


LET_COMPARE = ("==", "!=", "<", "<=", ">", ">=")

#: The comparisons whose answer depends on how the operands are ordered.
LET_ORDER = ("<", "<=", ">", ">=")


def let_tokens(schema: "ast.Schema",
		decl: "ast.StructDecl") -> dict[str, tuple[str, list[str]]]:
	"""Each token member of `decl`: its set's name and its arms in order,
	which is the order every reader numbers them in (26.1079)."""
	sets = {one.name: [arm.name for arm in one.members]
	        for one in schema.token_sets()}
	return {member.name: (member.type_ref.name, sets[member.type_ref.name])
	        for member in decl.members
	        if isinstance(member, ast.Field)
	        and member.type_ref.name in sets}


def read_lets(structs: dict[str, "ResolvedStruct"], struct: "ResolvedStruct",
		decl: "ast.StructDecl") -> list["ast.Let"]:
	"""The named values a backend can read: not one over a member behind one
	nobody can measure, which has no getter to read it by (26.1415)."""
	from situc.unparse import expr_to_source
	return [let for let in decl.lets
	        if not any(offset_unresolvable(structs, struct, named)
	                   for named in fields_named(struct,
	                                             expr_to_source(let.expr)))]


def let_ranges(struct: "ResolvedStruct",
		decl: "ast.StructDecl") -> "dict[str, Interval]":
	"""What each number a named value reads may be, which decides how it is
	ordered (26.1431): a field's by its type, and an element's or an arm's as
	the solver found it (26.1948)."""
	return {**let_field_intervals(decl.members), **struct.layout.let_elements}


def reads_signed(struct: "ResolvedStruct", name: str) -> bool:
	"""Whether the number `name`, a path a size could read, may be negative."""
	held = readable_by_name(struct)[name]
	return held.varint_signed or held.scalar is not None and held.scalar.signed


def let_split(decl: "ast.StructDecl", let: "ast.Let",
		struct: "ResolvedStruct",
		invalidating: "set[str] | frozenset[str]" = frozenset()
		) -> "list[tuple[str, int, int]] | None":
	"""How a named value splits back into its fields, or None (26.1061).

	`(field, shift, bits)` for each term of an `|` of unsigned fields, each
	alone or shifted left by a constant: `.mfa`'s `(high << 32) | low` is
	`[("high", 32, 16), ("low", 0, 32)]`. Offered only where the split is
	the getter's exact inverse -- the terms' bits disjoint and every one
	inside the value's width, an unsigned value, plain fields with no
	attribute deciding what may be stored -- so setting `v` and reading
	back gives `v` for every `v` whose bits the fields hold, and a value
	with any other bit set is refused rather than silently cut. Anything
	else (`a - b`, a mask, a field twice) has no setter, which is what
	26.1056 said of all of them.

	And each field's own setter has to be the plain one in every backend:
	not one a checksum covers, whose C setter takes the message for its
	dirty bit, and not one a version gates, which can refuse. A named value
	over either is declined here rather than spelt four ways.
	"""
	scalar = let.type_ref.scalar
	if scalar is None or scalar.signed:
		return None
	fields = {member.name: member for member in decl.members
	          if isinstance(member, ast.Field)}

	terms: list[tuple[str, int]] = []

	def gather(node: "ast.Expr") -> bool:
		if isinstance(node, ast.Binary) and node.op == "|":
			return gather(node.left) and gather(node.right)
		shift = 0
		if isinstance(node, ast.Binary) and node.op == "<<" \
				and isinstance(node.right, ast.IntLiteral):
			shift = node.right.value
			node = node.left
		if not isinstance(node, ast.NameRef):
			return False
		terms.append((node.name, shift))
		return True

	if not gather(let.expr):
		return None
	split: list[tuple[str, int, int]] = []
	taken = 0
	for name, shift in terms:
		held = fields.get(name)
		if held is None or held.attrs or held.type_ref.scalar is None \
				or held.type_ref.scalar.signed or held.array is not None \
				or held.radix is not None or held.pin is not None \
				or held.until is not None or held.repeat is not None:
			return None
		entry = next((entry for entry in struct.entries
		              if entry.placement.path == f"{struct.name}.{name}"),
		             None)
		placed = None if entry is None else entry.placement
		if placed is None or placed.kind != "field" or placed.covered_by \
				or placed.since:
			return None
		# And a field whose setter is the plain one: a variant's
		# discriminant re-selects the arm when written, so C's setter takes
		# the message, and msgpack's `pos_int7_value = b1` called it as
		# `b1_set(view, value)` -- one with no setter at all is the same
		# case (26.1335).
		from situc.capability import Axis
		if entry is not None and entry.vector.get(Axis.MUTATE).base \
				not in ("InPlaceFixed", "InPlaceSlack"):
			return None
		if any(other.kind == "variant"
		       and _names_a_field(other.discriminant or "", name)
		       for other in struct.layout.placements):
			return None
		# Nor one whose write moves a later member -- `invalidating_members`,
		# here or in a struct that places a member by it: its C setter takes
		# the message to bump the generation, and s3m's `value = lo | (hi <<
		# 16)`, `lo` and `hi` placing a sample by `at`, called them with
		# the view alone.
		if name in invalidating:
			return None
		bits = held.type_ref.scalar.bits
		if shift < 0 or shift + bits > scalar.bits:
			return None
		mask = ((1 << bits) - 1) << shift
		if taken & mask:
			return None
		taken |= mask
		split.append((name, shift, bits))
	return split


def let_source(expr: "ast.Expr", spell: LetSpelling,
		consts: dict[str, int],
		tokens: "dict[str, tuple[str, list[str]]] | None" = None,
		fields: "dict[str, Interval] | None" = None) -> str:
	"""A named value's definition in one language (26.1056); `check_lets`
	has held it to what this can spell. `tokens` is `let_tokens`; `fields`
	is `let_ranges` of the struct, which decides how an ordering
	comparison orders (26.1431) -- None orders unsigned."""
	tokens = tokens or {}
	if isinstance(expr, ast.Binary) and expr.op in ("==", "!="):
		pair = _token_comparison(expr, tokens)
		if pair is not None:
			assert spell.token is not None, "a backend that cannot spell it"
			member, index = pair
			said = spell.token(member, index)
			return said if expr.op == "==" \
				else spell.binary("^", said, spell.literal(1))
	if isinstance(expr, ast.IntLiteral):
		return spell.literal(expr.value & 0xFFFF_FFFF_FFFF_FFFF)
	if isinstance(expr, ast.NameRef):
		if expr.name in consts:
			return spell.literal(consts[expr.name] & 0xFFFF_FFFF_FFFF_FFFF)
		return spell.read(expr.name)
	if isinstance(expr, ast.Unary):
		inner = let_source(expr.operand, spell, consts, tokens, fields)
		return spell.negate(inner) if expr.op == "-" else spell.invert(inner)
	if isinstance(expr, ast.Binary):
		left  = let_source(expr.left, spell, consts, tokens, fields)
		right = let_source(expr.right, spell, consts, tokens, fields)
		if expr.op in LET_COMPARE:
			assert spell.compare is not None, "a backend that cannot spell it"
			if expr.op in LET_ORDER and fields is not None \
					and comparison_order(expr.left, expr.right, fields,
					                     consts) == "signed":
				assert spell.compare_signed is not None, \
					"a backend that cannot order signed"
				return spell.compare_signed(expr.op, left, right)
			return spell.compare(expr.op, left, right)
		if expr.op in ("/", "%", ">>") and fields is not None \
				and signed_operation(expr.op, expr.left, expr.right, fields,
				                     consts) == "signed":
			# Signed, from the language's own unsigned operators: the
			# formula every reader builds alike (26.1433).
			built = signed_formula(
				expr.op, left, right,
				lambda op, one, two: spell.binary(op, str(one), str(two)),
				lambda value: spell.literal(value))
			return str(built)
		return spell.binary(expr.op, left, right)
	if isinstance(expr, ast.Call) and expr.name == ast.ELEMENT:
		from situc.unparse import expr_to_source
		if spell.element is None:
			raise ValueError(f"no element in a named value here: {expr!r}")
		return spell.element(
			expr_to_source(expr, explicit=True),
			expr_to_source(ast.element_parts(expr)[1], explicit=True))
	if isinstance(expr, ast.Call) and expr.name == ast.LOOKUP:
		assert spell.lookup is not None, "a backend that cannot spell it"
		return spell.lookup(
			let_source(expr.args[0], spell, consts, tokens, fields),
			looked_up(expr))
	if isinstance(expr, ast.Access):
		return spell.read(path_text(expr) or "")		# `hdr.len` (26.1948)
	raise ValueError(f"not a named value's arithmetic: {expr!r}")


def _token_comparison(expr: "ast.Binary",
		tokens: dict[str, tuple[str, list[str]]]) -> tuple[str, int] | None:
	"""`member == set.arm` either way round: the member and the arm's index."""
	for side, other in ((expr.left, expr.right), (expr.right, expr.left)):
		if isinstance(side, ast.NameRef) and side.name in tokens \
				and isinstance(other, ast.Access):
			set_name, arms = tokens[side.name]
			if isinstance(other.base, ast.NameRef) \
					and other.base.name == set_name and other.name in arms:
				return side.name, arms.index(other.name)
	return None


def takes_its_frame(schema: "ast.Schema", struct: "ResolvedStruct") -> bool:
	"""Whether a fixed-size struct's root view is the rest of the message
	rather than its own size (26.1063).

	A `when` that reads `remaining` -- the one `[fills_frame]` implies, or
	one the author wrote (26.980) -- asks about the frame, and a fixed
	struct's view was cut to the struct's size: the frame was the struct,
	`remaining` could never exceed `size(s)`, and C, C++ and Python
	accepted bytes after it that Rust and both walkers refused. Such a
	struct's root view takes the rest of the message, which is what Rust's
	`new` and the walkers already hand it; a nested one is still cut by its
	parent to its own extent, where the rule holds by construction
	(26.981).

	And a `[remaining] max N` run, which reads the frame as such a `when`
	does: `u8 t[remaining] max 0` makes its struct fixed, and cut to its
	size the frame could never hold a byte past the cap, so C, C++ and
	Python accepted `00 00` that Rust and both walkers refuse as a frame
	past the struct's maximum (0059, 26.1681)."""
	return frame_cap(struct) is not None or any(
		_reads_the_frame(when.expr) for when in messages(schema, struct.name))


def _reads_the_frame(expr: object) -> bool:
	"""Whether `remaining` occurs anywhere in an expression."""
	import dataclasses

	if isinstance(expr, ast.Remaining):
		return True
	if isinstance(expr, (tuple, list)):
		return any(_reads_the_frame(one) for one in expr)
	if dataclasses.is_dataclass(expr) and not isinstance(expr, type):
		return any(_reads_the_frame(getattr(expr, held.name))
		           for held in dataclasses.fields(expr)
		           if held.name != "span")
	return False


def skipped_lead(placement: "Placement") -> "tuple[tuple[int, ...], int] | None":
	"""For a whole-byte scalar its reader finds past leading bytes (`skip`):
	the bytes skipped, and the shift that brings the value's first byte in
	the message to the bottom -- or None where there is no such member, or
	where the byte order is the message's to say (a marker), which no
	setter can know ahead of the write.

	A value whose first byte is one the reader skips is written and then
	passed over: the reader takes the next byte for the member, and the
	message reads as another one `validate` accepts. The builders refuse
	such a value (26.1430); the setters do too (26.1432)."""
	if not placement.skip or placement.scalar is None \
			or placement.marker or placement.radix is not None \
			or placement.size_bits is None or placement.size_bits % 8:
		return None
	width = placement.size_bits // 8
	little = placement.endian is ast.Endian.LITTLE
	return tuple(placement.skip), 0 if little else 8 * (width - 1)

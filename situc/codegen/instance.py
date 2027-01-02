"""One concrete instance of a struct that has no worst case (26.1300).

Shared by every backend's `gen-checks`: which members drive a length,
the size each member takes once every driver holds `INSTANCE_COUNT`,
and where each member then starts. C's suite held these offsets alone,
and its arithmetic moved here so that C++, Rust and Python assert the
same numbers rather than re-deriving them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from situc.codegen import UNMEASURED_ROOM, zero_is_no_message
from situc.diagnostics import SituError
from situc.expr import Env, evaluate
from situc.layout import BITS_PER_BYTE, Arm, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import arm_members, data_sized, own_members

if TYPE_CHECKING:
	from situc.ast import Schema
	from situc.propagate import Resolved
	from situc.traverse import Obligation

#: What each dynamic member is given when an instance is synthesised. Two, so
#: that a stride exists to be wrong about, and small enough that the whole
#: instance stays a comfortable buffer.
INSTANCE_COUNT = 2

#: Bytes left over for a trailing `remaining` member, so it has somewhere to be.
INSTANCE_TAIL = 8

#: Floor for an instance whose tail cannot be sized, so a run walking it has
#: room for more than the one element nobody is claiming it has.
MIN_INSTANCE = 32


def element_bytes(resolved: ResolvedSchema, placement: Placement) -> int | None:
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


def content_bytes(placement: Placement) -> int:
	"""How much content a delimited member of the instance holds.

	None where a delimiter starts with a zero byte, the fill being zeroes:
	`u8 d[] until "\\0"` ends at its own first byte there, and the check put
	what follows three bytes on (26.1400)."""
	return 0 if any(bytes(one)[:1] == b"\0" for one in placement.delimiters) \
		else INSTANCE_CONTENT


def zeros_overrun(resolved: ResolvedSchema, struct: ResolvedStruct) -> bool:
	"""Whether a `struct` of zero bytes is cut short however many there are:
	a line whose newline never comes runs to the end, and something stands
	behind it, or it comes out shorter than any of its kind. No reader gives
	a view of one, so no check may ask for it."""
	return ends_early(resolved, struct, wary=True) \
		or _short_over_zeros(resolved, struct)


def ends_early(resolved: ResolvedSchema, struct: ResolvedStruct,
		wary: bool = False) -> bool:
	"""The first of the two alone, which is so of a message that is not zeros
	but what a check's baseline writes: the least of each number, and no
	delimiter. `wary` takes an arm nobody here can choose for the one that
	ends with the frame."""
	return _over_zeros(resolved, struct, frozenset(), wary)[0]


def _short_over_zeros(resolved: ResolvedSchema, struct: ResolvedStruct) -> bool:
	"""A count stated as 1 or more, `u8 n [min = 1]; u8 x[n]`, is none of it
	at zero, and a struct shorter than any of its kind is refused (26.2112)."""
	if any(one.since for one in own_members(struct)):
		return False
	least = zero_bytes(resolved, struct)
	return least is not None and least < struct.layout.size_bytes


def _over_zeros(resolved: ResolvedSchema, struct: ResolvedStruct,
		held: frozenset[str], wary: bool) -> tuple[bool, bool]:
	"""Whether it is cut short, and whether it runs to the end."""
	if struct.name in held:
		return False, False
	ran = ends = False
	for placement in own_members(struct):
		if placement.located is not None or placement.peek:
			continue
		# A zero byte is no number in this encoding (26.925): EBML's width
		# is its first set bit, so zeros measure nothing, a view of one is
		# refused below its minimum (26.1466), and no check may ask it.
		if placement.varint_needs_a_mark:
			return True, True
		if ran and not placement.delimiters \
				and not _may_be_none(struct, placement, wary):
			return True, True
		if placement.kind == "variant":
			# Whichever arm zero selects: of a struct's, the worst of them,
			# and another's only where that is the one selected.
			taken = _arms_at_zero(resolved, struct, placement)
			if taken and all(arm is not None and arm.since
			                 for _case, arm in taken):
				continue		# a later version's member
			inner = [(arm.type_name in resolved.structs,
			          *_member_over_zeros(resolved, struct, arm, held, wary))
			         for _case, arm in taken if arm is not None]
			cut  = any(one for nested, one, _ in inner if nested)
			runs = placement.size_expr is None and (
				any(one for nested, _, one in inner if nested)
				or (wary or len(taken) == 1)
				and (any(arm.opaque for arm, _ in taken)
				     or any(one for _, _, one in inner)))
		else:
			cut, runs = _member_over_zeros(resolved, struct, placement,
			                               held, wary)
		if cut:
			return True, True
		# What may stand behind a `[remaining]` run has its room kept, a tag's.
		if placement.sized_by == "remaining" or placement.kind == "tlv":
			ends = True
		else:
			ran = ran or runs	# one of no bytes leaves it as it was
	return False, ran or ends


def _may_be_none(struct: ResolvedStruct, placement: Placement,
		wary: bool) -> bool:
	"""Whether zeros may leave this member no bytes, as far as is known;
	`wary` takes what an argument counts or an arm holds for some."""
	if placement.size_bits:
		return False
	if wary and (placement.kind == "variant" and not placement.is_fixed_size
	             or any(one.parameter and one.name == placement.sized_by
	                    for one in own_members(struct))):
		return False
	if placement.size_expr is not None:
		count = _count_stated(placement, {
			held.path[len(struct.name) + 1:]: 0 for held in own_members(struct)
			if not held.parameter})
		return count == 0 or count is None and not wary
	return True


def _arms_at_zero(resolved: ResolvedSchema, struct: ResolvedStruct,
		variant: Placement) -> list[tuple[Arm, Placement | None]]:
	"""The arm zero selects where a field of `struct` does, or else each."""
	arms  = arm_members(struct, variant)
	field = resolved.find(f"{struct.name}.{variant.discriminant}")
	if field is None or field.placement.parameter \
			or field.placement.scalar is None:
		return arms
	return [one for one in arms if one[0].value == 0] \
		or [one for one in arms if one[0].value is None]


def _member_over_zeros(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, held: frozenset[str],
		wary: bool) -> tuple[bool, bool]:
	"""`_over_zeros` of one member or arm of `struct`."""
	if placement.delimiters:
		return False, _runs_over_zeros(placement)
	nested = resolved.structs.get(placement.type_name or "")
	if placement.sized_by == "remaining" or placement.kind == "tlv":
		return False, True
	if placement.repeat_while is not None:
		return False, wary		# it ends where zeros stop, if they do
	if nested is None or placement.sized_by is not None:
		return False, False
	# How many stand there: one, the number stated, or what the arithmetic
	# comes to over zeros, taken for some where unknown.
	count = placement.array_count or 1
	if placement.size_expr is not None:
		count = _at_zero_count(struct, placement)
	cut, runs = _over_zeros(resolved, nested, held | {struct.name}, wary) \
		if count else (False, False)
	return (True, True) if runs and count > 1 else (cut, runs)


def _runs_over_zeros(placement: Placement) -> bool:
	"""Whether a run to a delimiter meets none of its own in zeros. One of
	zeros alone is there; H.264's `00 00 01` only begins so (26.2117)."""
	return bool(placement.delimiters) and all(
		any(bytes(one)) for one in placement.delimiters)


def _at_zero_count(struct: ResolvedStruct, placement: Placement) -> int:
	"""What `T x[n + 1]` counts where `n` and the rest are zero."""
	named = {held.path[len(struct.name) + 1:]: 0 for held in own_members(struct)}
	count = _count_stated(placement, named)
	return 2 if count is None else count


def _variant_bytes(resolved: ResolvedSchema, struct: ResolvedStruct,
		variant: Placement, chosen: dict[str, int],
		held: frozenset[str], first_case: bool = False) -> int | None:
	"""The arm the instance's discriminant selects: a driver's value, or zero.
	None of them is no bytes, as every reader measures it."""
	if variant.size_expr is not None or variant.sized_by is not None:
		return None
	switched = resolved.find(f"{struct.name}.{variant.discriminant}")
	if switched is None or switched.placement.parameter \
			or switched.placement.scalar is None:
		return None
	value = chosen.get(variant.discriminant or "", 0)
	arms  = arm_members(struct, variant)
	taken = next((one for one in arms if one[0].value == value), None) \
		or next((one for one in arms if one[0].value is None), None)
	# Where zero is `default: error` a check's fixture writes the first
	# case (`selected_arm`, 26.1186), so that is what its buffer holds:
	# measured as the error arm, it was a five-byte arm short (26.1458).
	# Only there: an instance's nested struct is zeros, and holds no arm.
	if first_case and taken is not None and taken[1] is None \
			and not taken[0].opaque and taken[0].value is None and value == 0:
		taken = next((one for one in arms if one[0].value is not None),
		             taken)
	if taken is None:
		return 0
	arm, member = taken
	if member is None:
		return None if arm.opaque else 0
	# An arm the instance's version lacks is no bytes (26.947), and a
	# version nothing chose is zero.
	if member.since and member.version_field \
			and chosen.get(member.version_field, 0) < member.since:
		return 0
	# The instance writes the delimiter of a member, and none of an arm's.
	if _runs_over_zeros(member):
		return None
	return member_bytes(resolved, member, chosen, held, struct)


def zero_bytes(resolved: ResolvedSchema, struct: ResolvedStruct,
		held: frozenset[str] = frozenset(), outermost: bool = False
		) -> int | None:
	"""How many bytes one `struct` takes where every byte is zero, which is
	what stands in the instance for a nested one; None where zeros do not say.

	Its minimum was taken for that. A newline zeros never spell leaves a line
	running to the end of the buffer, a `[remaining]` tail takes the rest, and
	`T x[n + 1]` holds one at `n` of zero: what followed such a member was
	asserted where no reader puts it (26.1414).

	`outermost` measures the message itself, whose frame is the buffer: a
	`[remaining]` run of its own is empty there, and what follows the run
	is counted as ever. Unmeasured, a check's buffer fell back to the
	minimum, and a member behind a run zeros size at one element was
	outside it before anything was broken (26.1458).
	"""
	if struct.layout.is_fixed_size:
		return int(struct.layout.size_bytes) if struct.layout.is_byte_sized \
			else None
	if struct.name in held:
		return None
	# Every field is zero, so a count over fields, `t x[n + 1]`, is what
	# it comes to at zero: only a bare `[n]` was given its zero, and the
	# measure gave up at the sum (26.1458).
	drivers = {placement.name: 0 for placement in own_members(struct)
	           if placement.scalar is not None and not placement.parameter}
	drivers.update({placement.sized_by: 0
	                for placement in own_members(struct)
	                if placement.sized_by and placement.sized_by != "remaining"})
	total = 0
	bits  = 0
	final = next((placement for placement in reversed(own_members(struct))
	              if placement.located is None and not placement.peek), None)
	for placement in own_members(struct):
		if placement.located is not None or placement.peek:
			continue
		# A version of zero has none of what a later one brought; the message
		# itself may be given one by the check, and is measured with it.
		arms = [arm for _case, arm in arm_members(struct, placement)]
		if not outermost and (placement.since or arms and all(
				arm is not None and arm.since for arm in arms)):
			continue
		# Fields narrower than a byte are counted in bits, and whole bytes
		# of them join the total: `u4 h; u4 l;` is one (26.1458).
		if placement.kind == "field" and placement.scalar is not None \
				and placement.array_count is None \
				and placement.size_expr is None and placement.sized_by is None \
				and placement.size_bits % BITS_PER_BYTE:
			bits += placement.size_bits
			continue
		if bits % BITS_PER_BYTE:
			return None
		total += bits // BITS_PER_BYTE
		bits   = 0
		if outermost and placement.sized_by == "remaining" \
				and not placement.parameter:
			continue
		if placement.parameter or placement.sized_by == "remaining" \
				or placement.kind == "tlv" and not outermost \
				or any(any(bytes(one)) for one in placement.delimiters):
			return None
		# A pad reaches the next multiple of its n from the struct's own
		# start (0043), which is where `total` counts from (26.1453).
		if placement.pad_to:
			total += -total % placement.pad_to
			continue
		if outermost and placement is final:
			# The message's last member, so its own `[remaining]` run ends
			# where the fixture does and is empty too, where one of it is
			# there: `t2 x[m + 1]` at `m` of zero (26.1460).
			whole = _one_at_the_end(resolved, placement, drivers,
			                        held | {struct.name})
			if whole is not None:
				total += whole
				continue
		if outermost and placement.kind == "variant" \
				and not placement.is_fixed_size:
			size = _variant_bytes(resolved, struct, placement, drivers,
			                      held | {struct.name}, first_case = True)
		elif _counted_frames(resolved, placement) is not None:
			size = _zero_run(resolved, placement, drivers, held | {struct.name})
		else:
			size = member_bytes(resolved, placement, drivers,
			                    held | {struct.name}, struct)
		if size is None:
			return None
		total += size
	if bits % BITS_PER_BYTE:
		return None
	return total + bits // BITS_PER_BYTE


def _one_at_the_end(resolved: ResolvedSchema, placement: Placement,
		chosen: dict[str, int], held: frozenset[str]) -> int | None:
	"""A struct the message ends in, one of it, measured as a message."""
	nested = resolved.structs.get(placement.type_name or "")
	if nested is None or nested.layout.is_fixed_size \
			or placement.kind != "field" or placement.delimiters \
			or placement.repeat_while is not None:
		return None
	if placement.sized_by is not None or placement.size_expr is not None:
		if _counted_frames(resolved, placement) is None:
			return None
		count = chosen.get(placement.sized_by, None) \
			if placement.sized_by is not None \
			else _count_stated(placement, chosen)
		if count != 1:
			return None
	elif placement.array_count is not None:
		return None
	return zero_bytes(resolved, nested, held, outermost = True)


def _counted_frames(resolved: ResolvedSchema,
		placement: Placement) -> ResolvedStruct | None:
	"""The element of a counted run of structs of no fixed size."""
	nested = resolved.structs.get(placement.type_name or "")
	if nested is None or nested.layout.is_fixed_size \
			or placement.kind != "field" or placement.delimiters \
			or placement.repeat_while is not None \
			or placement.sized_by == "remaining" \
			or (placement.sized_by is None and placement.size_expr is None):
		return None
	return nested


def _zero_run(resolved: ResolvedSchema, placement: Placement,
		chosen: dict[str, int], held: frozenset[str]) -> int | None:
	"""`t0 x[n + 1]` over zeros: one `t0` of zeros, where `t0` has no fixed
	size and `element_bytes` none to give (26.1458)."""
	nested = _counted_frames(resolved, placement)
	assert nested is not None, "asked by zero_bytes"
	count = chosen.get(placement.sized_by, None) \
		if placement.sized_by is not None else _count_stated(placement, chosen)
	if count is None:
		return None
	if count == 0:
		return 0
	each = zero_bytes(resolved, nested, held)
	return None if each is None else each * count


def _count_stated(placement: Placement, chosen: dict[str, int]) -> int | None:
	"""What a member's size expression comes to with its drivers as chosen."""
	if placement.size_ast is None:
		return None
	try:
		return max(0, evaluate(placement.size_ast, Env(consts=dict(chosen))))
	except SituError:
		return None


def member_bytes(resolved: ResolvedSchema, placement: Placement,
		chosen: dict[str, int], held: frozenset[str] = frozenset(),
		struct: ResolvedStruct | None = None) -> int | None:
	"""The size this member takes in the synthesised instance.

	`None` means the walk cannot continue: something here has no size this code
	knows how to pin down, and guessing would put every later member on an
	offset the check would then assert with confidence.
	"""
	if placement.kind == "variant" and struct is not None \
			and not placement.is_fixed_size:
		return _variant_bytes(resolved, struct, placement, chosen, held)

	if placement.kind == "indexed":
		return None			# as long as its table says, and zeros say none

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
		return content_bytes(placement) + len(placement.delimiter)

	if placement.sized_by == "remaining":
		# A tail of RECORDS holds whole ones, and a record longer than the
		# tail is none at all: pcap's `record packets[remaining]` was given
		# eight bytes for a sixteen-byte record, and the check then asserted
		# a first element the buffer could not hold. Not pinned, so the
		# buffer is sized from the layout instead.
		inner = resolved.structs.get(placement.type_name or "")
		if inner is not None and inner.layout.size_bytes > INSTANCE_TAIL:
			return None
		if placement.remaining_cap is not None:
			# No more elements of zeros than the run may hold (26.1802).
			each = 1 if placement.varint is not None \
				else element_bytes(resolved, placement)
			if each is None and inner is not None:
				each = zero_bytes(resolved, inner, held)
			return None if not each \
				else min(INSTANCE_TAIL, placement.remaining_cap * each)
		return INSTANCE_TAIL
	if placement.sized_by is not None:
		each, count = element_bytes(resolved, placement), \
			chosen.get(placement.sized_by)
		if count is None:
			# What sizes an arm's run alone drives nothing: it is a zero the
			# instance holds, unless the caller states it (26.2112).
			driver = None if struct is None \
				else resolved.find(f"{struct.name}.{placement.sized_by}")
			if driver is None or driver.placement.parameter:
				return None
			count = 0
		return None if each is None else each * count
	if placement.repeat_while is not None:
		# How many elements a `while` run has is decided by the bytes, and
		# this instance is zeroed -- so whether the run ends at the first
		# element is a question about the predicate, which this does not
		# evaluate. Falling through below answered "one element", which is the
		# `array_count` lie by another route: the members after it were then
		# placed at an offset the run walks straight past.
		return None
	if placement.array_count is not None:
		each = element_bytes(resolved, placement)
		return None if each is None else each * placement.array_count
	if placement.pad_to is not None \
			or placement.kind == "reserved" and placement.size_expr is not None:
		# Padding to a boundary is what the count ahead of it makes it, and
		# `size_bits` is the least it can be (26.1400).
		return None
	if placement.size_expr is not None and placement.kind != "variant":
		# `size_bits` is the least here too: `t x[n + 1]` is three at two.
		each, count = element_bytes(resolved, placement), \
			_count_stated(placement, chosen)
		return None if each is None or count is None else each * count
	if placement.size_bits is None or placement.size_bits % BITS_PER_BYTE:
		return None
	nested = resolved.structs.get(placement.type_name or "")
	if nested is not None and not nested.layout.is_fixed_size:
		return zero_bytes(resolved, nested, held)
	return placement.size_bits // BITS_PER_BYTE



def told_by_its_length(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> bool:
	"""Whether some number of bytes left makes `struct`, or one in it, none:
	`switch (remaining) { case 2: ...; default: error; }`. A view of it is
	refused over the room an instance has to spare (26.2131)."""
	return any(
		one.kind == "variant"
		and (one.discriminant_written or one.discriminant) == "remaining"
		and any(arm.member is None and not arm.opaque for arm in one.arm_cases)
		or (one.type_name or "") in resolved.structs
		and told_by_its_length(
			resolved, resolved.structs[one.type_name or ""])
		for one in own_members(struct) if one.type_name != struct.name)


@dataclass
class Plan:
	"""One instance: what each driver is set to, where each member
	starts, and how many bytes hold it."""

	#: The members that size another, by path, each given `INSTANCE_COUNT`.
	drivers: list[str]
	chosen: dict[str, int]
	#: Each member the walk reached, and where it starts. The last one is
	#: where the walk stopped when `unpinned` is set.
	offsets: list[tuple[Placement, int]]
	#: The member whose extent the bytes decide, after which nothing is
	#: asserted; None where every member was placed.
	unpinned: str | None
	total: int
	#: Delimiter bytes the instance writes, so a scan finds each one.
	delimiters: list[tuple[int, bytes]] = field(default_factory=list)


def plan(resolved: ResolvedSchema, struct: ResolvedStruct) -> Plan | str:
	"""The instance, or why there is none."""
	if zero_is_no_message(resolved, struct):
		return "a zero byte is no number here, so a zeroed instance holds no message"

	# Not a member placed by `at`: it is where the message says rather than
	# after the member before it, so this frame's walk has no offset for it.
	# ZIP's directory, after a run of unknown length, was asserted to start
	# where the end record stops -- 22 in a zeroed archive -- and the call
	# made to check it did not compile (26.1180).
	members = [placement for placement in own_members(struct)
	           if placement.located is None]
	# A member sized by *arithmetic* is driven too: `u8 value[length - 1]`
	# has a `size_expr` and no `sized_by` (26.36).
	named = {placement.sized_by for placement in members
	         if placement.sized_by and placement.sized_by != "remaining"}
	for placement in members:
		if placement.size_expr is not None:
			# Not the run inside a `sum`: it is a table, and it has no setter
			# to choose a length with (26.896).
			# Nor one an element is read of (26.1895): only what is in the
			# brackets has a setter.
			source = re.sub(r"\bsum\(\s*\w+\s*\)|\b\w+(?=\[)|\][\w.]*", " ",
			                placement.size_expr)
			named |= {word for word in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*",
			                                      source)
			          if resolved.find(f"{struct.name}.{word}") is not None}
	# In layout order, not by name (26.1300): setting a driver moves what
	# follows it, so a driver set before one ahead of it lands where that
	# one's run later pushes it from. `count` before `n`, where `n` sizes
	# the run ahead of `count`, wrote `count` at byte 1, and `n` then moved
	# it onto zeros -- a correct accessor reported wrong, in C, for every
	# struct with two drivers in that order.
	order   = {placement.path[len(struct.name) + 1:]: index
	           for index, placement in enumerate(members)}
	drivers = sorted(named, key=lambda path: (order.get(path, len(order)),
	                                          path))
	chosen: dict[str, int] = {}
	for path in drivers:
		target = resolved.find(f"{struct.name}.{path}")
		if target is None or target.placement.scalar is None:
			return f"`{path}` sizes a member but has no setter"
		# A flag holds no two: as many as it can.
		signed = bool(getattr(target.placement.scalar, "signed", False))
		chosen[path] = min(INSTANCE_COUNT,
		                   (1 << target.placement.size_bits - signed) - 1)

	# Nor where one nested in it is cut short, before any offset is asked.
	for placement in members:
		nested = resolved.structs.get(placement.type_name or "")
		if nested is None or placement.delimiters:
			continue
		# A run's element is not viewed, so it may be short of its least.
		run = data_sized(placement) or placement.array_count is not None \
			or placement.repeat_while is not None
		if ends_early(resolved, nested, wary=True) if run \
				else zeros_overrun(resolved, nested):
			return f"`{nested.name}` of zero bytes is cut short"

	offsets: list[tuple[Placement, int]] = []
	at = 0
	unpinned: str | None = None
	for placement in members:
		size = member_bytes(resolved, placement, chosen, struct=struct)
		held = resolved.structs.get(placement.type_name or "")
		if held is not None and told_by_its_length(resolved, held):
			unpinned = placement.path
			break
		local = placement.path[len(struct.name) + 1:]
		if held is not None and not held.layout.is_fixed_size and any(
				path.startswith(local + ".") and path[len(local) + 1:] in read
				for read in held.layout.member_reads.values()
				for path in chosen):
			# A driver in it sizes what it holds too, and it is no longer as
			# long as zeros make it (26.2131).
			size = None
		offsets.append((placement, at))
		if size is None:
			unpinned = placement.path
			break
		at += size
	# Never less than a view is given over: no arm for zero is no bytes, and
	# the least a message has is its smallest arm's.
	at = max(at, struct.layout.size_bytes)
	if unpinned is not None:
		# The minimum, doubled, so a run has room for more than the one
		# element it is not being asserted to have.
		at = max(at * 2, struct.layout.size_bytes * 2, MIN_INSTANCE)
		# And for one of what it runs over, however long that is: a DTLS
		# record is thirty-seven bytes at least (26.1384).
		held = next((resolved.structs.get(placement.type_name or "")
		             for placement, _ in offsets
		             if placement.path == unpinned), None)
		if held is not None:
			# One handed an argument is as long as that makes it.
			room = UNMEASURED_ROOM if any(
				one.parameter for one in own_members(held)) else 0
			at = max(at, offsets[-1][1] + held.layout.size_bytes + room)

	delimiters = []
	for placement, offset in offsets:
		if not placement.delimiters:
			continue
		# A byte array's delimiter ends its content; a run's terminator
		# stands where an element would start.
		where = offset if placement.type_name in resolved.structs \
			else offset + content_bytes(placement)
		delimiters.append((where, bytes(placement.delimiter)))
	return Plan(drivers, chosen, offsets, unpinned, at, delimiters)


def covered_writes(schema: "Schema", resolved: ResolvedSchema,
		struct: ResolvedStruct) -> "list[tuple[Obligation, Resolved]]":
	"""Each obligation of `struct`, with the field a check writes through
	to make it stale (26.1304): a plain scalar it covers, writable in
	place, not inside a nested member, not a run and not behind a gate.
	Shared by every backend's covered-write check, C's first."""
	from situc.capability import Axis
	from situc.invariant import never_stored
	from situc.traverse import not_written_from_here, obligations
	found: list[tuple[Obligation, Resolved]] = []
	# Behind a struct zeros leave without an end, or a line of its own, the
	# frame the check builds holds no place for a member (26.1420, 26.2112).
	lost = ends_early(resolved, struct) or any(one.type_name in resolved.structs
	           and zeros_overrun(resolved, resolved.structs[one.type_name])
	           for one in own_members(struct) if one.located is None)
	for one in obligations(schema, struct):
		# Nor one nothing discharges (26.2126).
		if one.kind == "invariant" and any(
				held.path == f"{struct.name}.{one.local}"
				and never_stored(held) is not None
				for held in struct.layout.placements):
			continue
		# Not a `parameter`, and not a nested member's interior at a
		# dynamic offset: neither has a setter on this struct (26.818,
		# 26.821). An array or a nested struct is reached by pointer and
		# marks nothing by itself.
		entry = next((entry for entry in struct.entries
		              if one.label in entry.placement.covered_by
		              and entry.placement.scalar is not None
		              and entry.placement.kind == "field"
		              and not entry.placement.parameter
		              and not not_written_from_here(
		                  struct, resolved.structs, entry.placement)
		              and entry.placement.array_count is None
		              and entry.placement.sized_by is None
		              and entry.placement.sealed_by is None
		              and not (lost and entry.placement.offset_bits is None)
		              and entry.vector.get(Axis.MUTATE).base == "InPlaceFixed"),
		             None)
		if entry is not None:
			found.append((one, entry))
	return found


def tag_writes(schema: "Schema", resolved: ResolvedSchema,
		struct: ResolvedStruct) -> list[tuple[str, str, list[str]]]:
	"""(tag, member, every tag covering it) for each covered write whose
	obligations are all tags (26.1304): the C++, Rust and Python checks.
	A derived field's recompute writes bytes, and C asks that one alone."""
	from situc.traverse import obligations
	held = obligations(schema, struct)
	found: list[tuple[str, str, list[str]]] = []
	for one, entry in covered_writes(schema, resolved, struct):
		placement = entry.placement
		covering = [other for other in held
		            if other.label in placement.covered_by]
		if (one.kind != "tag" or any(other.kind != "tag" for other in covering)
				or placement.scalar is None
				or placement.type_name != placement.scalar.name):
			continue
		found.append((one.local, placement.path[len(struct.name) + 1:],
		              [other.local for other in covering]))
	return found


def covered_span(resolved: ResolvedSchema, struct: ResolvedStruct,
		tag: str, admitted: bool = True) -> tuple[int, int] | None:
	"""The bytes `tag` must cover, `[begins, ends)`, from the members the map
	says it covers (26.1308), or None where there is no such range or no
	`_covered` accessor for it. Every backend's span check bounds the
	accessor's answer by these, C's first.

	Only what *this* tag covers: a struct may carry several, each over its
	own region. And not a member whose offset is frame-relative -- one of
	a nested struct behind a variable-length member -- which read as
	absolute demanded a tag cover bytes 0..3 of a frame whose covered
	region starts at 1. Nor a member of a run's element, whose offset is from
	the element: a run at byte 1 was asked for from byte 0 (26.1806).

	`admitted` says the check asks a message the schema admits. Where none
	could be built it asks zeros, and there a length the data decides may be
	less than the least the map has for it: `facts[size * 4 - 1]` behind a
	`size [min = 1]`, three bytes by the map and none of zeros (26.2003)."""
	from situc.traverse import covered_run, measured_from_a_moving_base
	# Nor a member of a variant's arm: it is in the message only where the
	# discriminant selects it, and the instance the check builds selects
	# whichever arm its zeros or baseline do. PNG's chunk with IHDR's body
	# covered demanded the CRC span IHDR's 13 bytes over a zeroed type,
	# whose arm is the empty default (26.1470).
	arms = tuple(f"{entry.placement.path}." for entry in struct.entries
	             if entry.placement.kind == "variant")
	known = [entry.placement for entry in struct.entries
	         if tag in entry.placement.covered_by
	         and entry.placement.offset_bits is not None
	         and not measured_from_a_moving_base(entry.placement)
	         and "[]" not in entry.placement.path
	         and entry.placement.size_bits
	         and (admitted or entry.placement.array_count is not None
	              or (entry.placement.sized_by is None
	                  and entry.placement.size_expr is None))
	         and entry.placement.kind != "authenticated"
	         and not entry.placement.path.startswith(arms or ("\0",))]
	if not known:
		return None
	# Nor one covering a struct that zeros leave without an end: the frame
	# does not hold it, and the accessor says so (26.1420).
	if any(tag in placement.covered_by
	       and placement.type_name in resolved.structs
	       and zeros_overrun(resolved, resolved.structs[placement.type_name])
	       for placement in own_members(struct)):
		return None
	first = min(placement.offset_bits or 0 for placement in known)
	last  = max((placement.offset_bits or 0) + placement.size_bits
	            for placement in known)
	if first % BITS_PER_BYTE or last % BITS_PER_BYTE:
		return None
	# Only where the accessor the check calls is emitted: a coverage with
	# no single byte range gets none (26.367).
	held = next((entry.placement for entry in struct.entries
	             if entry.placement.name == tag), None)
	if held is None or covered_run(struct, held) is None:
		return None
	return first // BITS_PER_BYTE, last // BITS_PER_BYTE

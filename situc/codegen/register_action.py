"""The word a register action writes, for every backend (26.1270).

A `w1c` clear, a `w1s` set and an `on_write = trigger` are writes of one
field, and the bus writes the whole word: every other field gets whatever
bits the word holds. The backends wrote the one bit and zero everywhere
else ("which leaves neighbouring w1c fields alone"), so clearing an error
flag beside an `rw` enable switched the device off, and a `w0c` clear
wrote ones that cleared every `w1c` flag beside it.

So each sibling gets the value that leaves it alone. Some have one
without reading: a write-one-to-act field takes 0, a write-zero-to-act
field 1, a trigger 0, a `reserved [must_be_one]` run ones (26.1278), and
a read-only or `rsvd` field ignores what is written. An `rw` field and a `reserved [preserve]` run have none -- they
keep what they hold only if the word carries it back -- so the action
reads the register first, where reading is free: no `no_rmw` and no field
whose read does something. Where it is not, the action writes zero there,
and says so beside the function: the caller who needs those fields kept
composes the whole word and writes it once.
"""

from __future__ import annotations

from dataclasses import dataclass

from situc import ast
from situc.layout import Placement, reserved_policy
from situc.resolve import ResolvedStruct

__all__ = ["Action", "RegisterCheck", "action", "note", "quiet",
           "reads_freely", "register_checks", "reserved_masks", "update"]

#: Modes whose write acts on a 1, and on a 0: the value that leaves each
#: alone is the other one.
_ACTS_ON_ONE = (ast.AccessMode.W1C, ast.AccessMode.W1S)
_ACTS_ON_ZERO = (ast.AccessMode.W0C, ast.AccessMode.W0S)


@dataclass(frozen=True)
class Action:
	"""`word = (read & keep) | ones` where `read`, else `word = ones`."""

	read: bool
	keep: int
	ones: int
	#: Fields this write sets to something other than what they hold.
	overwritten: tuple[str, ...] = ()


def reads_freely(struct: ResolvedStruct) -> bool:
	"""Whether reading the register changes nothing."""
	info = struct.layout.register
	if info is None or info.no_rmw:
		return False
	for entry in struct.entries:
		placement = entry.placement
		if placement.on_read is not ast.SideEffect.NONE:
			return False
		mode = placement.access_mode
		if mode is not None and mode.reading_has_an_effect:
			return False
	return True


def _bits(placement: object) -> int:
	low  = getattr(placement, "offset_bits", None) or 0
	wide = getattr(placement, "size_bits", None) or 0
	return ((1 << wide) - 1) << low


def action(struct: ResolvedStruct, target: str, acts_on_one: bool,
		supplied: bool = False) -> Action:
	"""The word that performs the action on field `target`: writing a 1 to
	it where `acts_on_one`, a 0 otherwise, and leaving every other field
	alone as far as the bus allows. Where the caller `supplied` the word
	-- Python composes words and drives no bus -- it is carried as a read
	would be."""
	keep = ones = 0
	wanted: list[str] = []
	for entry in struct.entries:
		placement = entry.placement
		bits = _bits(placement)
		if placement.name == target and placement.kind != "reserved":
			ones |= bits if acts_on_one else 0
			continue
		mode = placement.access_mode
		if placement.kind == "reserved":
			if any(attr.name == "preserve" for attr in placement.attrs):
				keep |= bits
				wanted.append(placement.path)
			elif reserved_policy(placement) == "must_be_one":
				ones |= bits			# written as the datasheet says (26.1278)
			continue
		if mode is None:
			continue
		if placement.on_write is not ast.SideEffect.NONE:
			continue				# writing 0 starts nothing
		if mode in _ACTS_ON_ONE:
			continue
		if mode in _ACTS_ON_ZERO:
			ones |= bits
			continue
		if not mode.writable or mode is ast.AccessMode.RSVD:
			continue				# the write does not reach it
		if mode is ast.AccessMode.RW:
			keep |= bits
		wanted.append(placement.path)	# rw, and wo: no value to carry back
	if not keep:
		return Action(False, 0, ones, tuple(wanted))
	if supplied or reads_freely(struct):
		lost = tuple(name for name in wanted
		             if _mode_of(struct, name) in (ast.AccessMode.WO,
		                                          ast.AccessMode.WO_ONCE))
		return Action(True, keep, ones, lost)
	return Action(False, 0, ones, tuple(wanted))


def update(struct: ResolvedStruct, target: str) -> Action | None:
	"""The word an assignment to `target` starts from, or None where no
	word leaves the others alone.

	`write(with_en(read(), 1))` is the obvious spelling and writes back
	what every `w1c` flag read: each pending one is cleared. The update
	reads, sets each write-to-act field to the value that leaves it alone,
	and assigns `target` into that. Where reading is not free -- the
	field is `RewriteRequired` then, and has no in-place setter -- or a
	write-only sibling would be written with what a read cannot return,
	there is none."""
	held = action(struct, target, False)
	if held.overwritten:
		return None
	return held


def unchanged(struct: ResolvedStruct) -> tuple[int, int]:
	"""(keep, ones): a word as read, made safe to write back. Every
	write-to-act field at the value that leaves it alone; everything else
	as it was."""
	held = action(struct, "", False, supplied=True)
	return held.keep, held.ones


def quiet(struct: ResolvedStruct) -> int:
	"""The word a caller composes a whole word from (26.1282): every
	write-to-act field at the value that leaves it alone -- a `w0c` flag 1,
	a `w1c` 0 -- each `[must_be_one]` run ones, everything else 0. From 0
	instead, a whole-word write clears every `w0c` flag and drives every
	must-be-one bit low, and composing the whole word is what a register
	that cannot be read freely is told to do."""
	return action(struct, "", False).ones


def reserved_masks(struct: ResolvedStruct) -> tuple[int, int]:
	"""(held, ones): the bits a register's reserved runs hold at a policy,
	and which of them must be ones. A word is valid where `word & held`
	is `ones` (26.1280); (0, 0) where no run has a policy to hold."""
	held = ones = 0
	for entry in struct.entries:
		placement = entry.placement
		policy = reserved_policy(placement)
		if policy is None or placement.offset_bits is None:
			continue
		bits = _bits(placement)
		held |= bits
		if policy == "must_be_one":
			ones |= bits
	return held, ones


def _mode_of(struct: ResolvedStruct, path: str) -> ast.AccessMode | None:
	for entry in struct.entries:
		if entry.placement.path == path:
			return entry.placement.access_mode
	return None


def note(held: Action) -> list[str]:
	"""What the action does to the rest of the word, in a sentence or two,
	for the comment beside each backend's function."""
	if held.read:
		said = ["Reads the register first and writes back what the other",
		        "fields hold, each write-to-act field at the value that",
		        "leaves it alone."]
	else:
		said = ["Writes every other field at the value that leaves it",
		        "alone, without reading first."]
	if held.overwritten:
		names = ", ".join(f"`{one}`" for one in held.overwritten)
		said += [f"It also writes 0 to {names}: reading the register is not",
		         "free here, so to keep them compose the whole word -- from",
		         "the register's QUIET word where it has one -- and write",
		         "it once."] if not held.read else [
		        f"It writes 0 to {names}, write-only, which no read returns."]
	return said


@dataclass(frozen=True)
class RegisterCheck:
	"""One generated check of a register (26.1276), the same arithmetic for
	every backend that spells it.

	`compose`: from 0 the field's builder places `mask << shift` and its
	getter reads `mask` back; from all ones, writing 0 clears exactly
	those bits. `action`: from a register reading all ones, the clear,
	set or trigger leaves `expected` on the bus, and `supplied` in a word
	the caller hands it (Python's). `update`: from a register reading all
	ones, assigning the field 0 leaves `expected` on the bus, and
	`unchanged()` then the assignment leaves `supplied` in a word.
	`validate`, once per register: the word `expected` passes and each
	of `refused` is refused."""

	kind: str
	field: str
	path: str
	verb: str
	mask: int
	shift: int
	full: int
	cleared: int
	expected: int
	supplied: int
	readable: bool
	enum: bool
	#: `validate`'s: words it must refuse, one per reserved run with a
	#: policy, that run's lowest bit flipped.
	refused: tuple[int, ...] = ()


#: Register widths a word type exists for, in every backend.
WORD_BITS = (8, 16, 32, 64)


def register_checks(struct: ResolvedStruct,
		enums: frozenset[str] = frozenset()) -> list[RegisterCheck]:
	"""The checks `gen-checks` emits for a register, C's set (26.1270)."""
	info = struct.layout.register
	if info is None or info.access_width not in WORD_BITS:
		return []
	full  = (1 << info.access_width) - 1
	found = []
	held, ones = reserved_masks(struct)
	if held:
		# `validate` (26.1280): a word at the policy passes, and each run
		# with its lowest bit flipped -- a must-be-zero set, a must-be-one
		# clear -- is refused, so a validate that skips a run fails.
		refused = tuple(ones ^ (1 << entry.placement.offset_bits)
		                for entry in struct.entries
		                if reserved_policy(entry.placement) is not None
		                and entry.placement.offset_bits is not None)
		found.append(RegisterCheck(
			"validate", "", struct.name, "validate", held, 0, full, 0,
			ones, 0, True, False, refused))
	for entry in struct.entries:
		placement = entry.placement
		mode = placement.access_mode
		if mode is None or placement.kind != "field" \
				or placement.offset_bits is None \
				or placement.size_bits is None:
			continue
		mask  = (1 << placement.size_bits) - 1
		shift = placement.offset_bits
		enum  = placement.type_name in enums
		# A field the caller assigns composes and decodes whether or not
		# writing it also triggers something: an `[rw, on_write = trigger]`
		# field has a builder and a getter too, which C checked and the
		# other three did not (26.1285).
		if mode.readable and mode.writable and mode.is_assignment:
			found.append(RegisterCheck(
				"compose", placement.name, placement.path, "", mask, shift,
				full, full & ~(mask << shift), 0, 0, True, enum))
			found.extend(_update_check(struct, placement, mask, shift, full,
			                           enum))
		if placement.on_write is not ast.SideEffect.NONE and mode.writable:
			verb, ones = "trigger", True
		elif mode.writable and not mode.is_assignment:
			verb = ("clear" if mode in (ast.AccessMode.W1C,
			                            ast.AccessMode.W0C) else "set")
			ones = mode in _ACTS_ON_ONE
		else:
			continue
		bus  = action(struct, placement.name, ones)
		word = action(struct, placement.name, ones, supplied=True)
		found.append(RegisterCheck(
			"action", placement.name, placement.path, verb, mask, shift,
			full, 0,
			((full & bus.keep) | bus.ones) if bus.read else bus.ones,
			(full & word.keep) | word.ones, mode.readable, enum))
	return found


def _update_check(struct: ResolvedStruct, placement: Placement, mask: int,
		shift: int, full: int, enum: bool) -> list[RegisterCheck]:
	"""The check of `update_x` (26.1271), where the field has one: from
	a register reading all ones -- every `w1c` flag pending -- assigning
	the field 0 must clear its bits and write every other field at the
	value that leaves it alone. The obvious read-modify-write writes the
	pending flags back and clears them, which is the fault it exists to
	catch (26.1277)."""
	if placement.access_mode is not ast.AccessMode.RW \
			or placement.on_write is not ast.SideEffect.NONE:
		return []
	held = update(struct, placement.name)
	if held is None:
		return []
	field = ~(mask << shift) & full
	bus   = ((full & held.keep) | held.ones) if held.read else held.ones
	keep, ones = unchanged(struct)
	return [RegisterCheck(
		"update", placement.name, placement.path, "update", mask, shift,
		full, 0, bus & field, ((full & keep) | ones) & field, True, enum)]

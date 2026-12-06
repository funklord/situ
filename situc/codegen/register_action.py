"""The word a register action writes, for every backend (26.1270).

A `w1c` clear, a `w1s` set and an `on_write = trigger` are writes of one
field, and the bus writes the whole word: every other field gets whatever
bits the word holds. The backends wrote the one bit and zero everywhere
else ("which leaves neighbouring w1c fields alone"), so clearing an error
flag beside an `rw` enable switched the device off, and a `w0c` clear
wrote ones that cleared every `w1c` flag beside it.

So each sibling gets the value that leaves it alone. Some have one
without reading: a write-one-to-act field takes 0, a write-zero-to-act
field 1, a trigger 0, and a read-only or `rsvd` field ignores what is
written. An `rw` field and a `reserved [preserve]` run have none -- they
keep what they hold only if the word carries it back -- so the action
reads the register first, where reading is free: no `no_rmw` and no field
whose read does something. Where it is not, the action writes zero there,
and says so beside the function: the caller who needs those fields kept
composes the whole word and writes it once.
"""

from __future__ import annotations

from dataclasses import dataclass

from situc import ast
from situc.resolve import ResolvedStruct

__all__ = ["Action", "action", "note", "reads_freely", "update"]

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
		         "free here, so to keep them compose the whole word and",
		         "write it once."] if not held.read else [
		        f"It writes 0 to {names}, write-only, which no read returns."]
	return said

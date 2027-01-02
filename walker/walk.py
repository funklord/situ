"""Walking a buffer with an image.

The sixth spelling of `traverse.py`. The four backends and `gen-dissector`
are five renderings of the same questions -- which entries are a struct's own
members, which bytes a placement occupies, what order to ask what kind of
member it is -- and this is those answers read from a table instead of
compiled in.

What it cannot do is the thing decision 0026 says to write down plainly: an
interpreter cannot make an operation *absent*. Every accessor here is a
function that may refuse at run time, where a generated API simply has no
setter for a member it cannot write. Under a walker the capability map stops
being the shape of the interface and becomes data a caller may consult.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Literal

from walker import vm
from walker.image import (BIG, LITTLE, NATIVE, NONE, PEEK, PROGRAM, REMAINING, Image, Placement,
                          Struct)

#: What a walk may be handed. Read-only either way -- nothing here writes
#: through it -- so the distinction is the caller's storage rather than the
#: walker's behaviour, and refusing a `bytearray` would refuse the buffer an
#: embedded reader is most likely to have: one it just received into.
#:
#: Spelled as a union because `collections.abc.Buffer` says it in one word
#: and arrived in 3.12, which is above the declared floor. mypy promoted
#: `bytearray` to `bytes` for years and stopped, which is how a signature
#: that had always been too narrow became visible.
Bytes = bytes | bytearray

BITS_PER_BYTE = 8

#: A region row's bit 3: inside a struct or a variant the region holds.
NESTED_IN_REGION = 8

#: The check row saying a run must end at its terminator: `report.TERMINATED`,
#: which imports this module and asserts the two agree. Its absence beside a
#: consumed terminator is `| end`.
TERMINATED_ROW = 7


class Refused(Exception):
	"""The buffer does not support the question.

	One exception rather than a returned sentinel, because every backend
	refuses these cases and a walker that answered zero where C returns an
	error would disagree with all four while looking like it agreed.
	"""


class Unreached(Refused):
	"""...a number the frame ends ahead of: a generated getter reads 0 there,
	and `validate` is what refuses the message."""


class Unsupplied(Exception):
	"""An argument the schema declares and the caller did not supply (0050).

	Deliberately NOT a `Refused`. Everything else in this module answers a
	question about bytes, and a caller catching `Refused` is asking one; this
	is the caller's own omission, and situ does not know what they meant. A
	default would be a guess -- the block size, the cipher suite, the card
	class -- and a view built on a guessed one reads the wrong bytes with no
	sign that it did. `situ verify` draws the same line and exits 2 rather
	than 1 for it (26.394): "these bytes are wrong" and "you did not say
	which layout to read them under" are different findings.
	"""


class Stump(Refused):
	"""A field of a struct the frame does not hold the least of: no place to
	count from, and 0 in a length, as every reader takes it (26.2043)."""


class Unplaceable(Refused):
	"""...and this one is not about the buffer at all.

	A member nothing can place, whatever bytes it is given: something before
	it has no length in closed form, so no backend emits an offset for it
	and none checks it either. That is a different answer from a frame too
	short to hold it -- one is BOUNDS and the other is silence -- and
	folding the two together made a struct whose members ran off the end
	report OK, because the walk stopped where it should have refused.

	A subclass, so a caller that does not care still catches `Refused`.
	"""


class Uncarried(Unplaceable):
	"""...the size being one the image could not hold (26.1943): the four
	place the member and this walker cannot say where."""


class TooDeep(Unplaceable):
	"""...and this one is not about the message at all.

	The ceiling: the schema's `[limit]` where it states one, this build's
	`WALK_DEPTH_MAX` otherwise. A statement about how far this walker
	follows, which is why it is not a verdict on the bytes -- past
	`[limit]` a message is *well formed* and refused anyway, which is
	26.284's reasoning and the reason the generated backends spell it
	`SITU_ERR_DEPTH` rather than a constraint error.

	A subclass of `Unplaceable` because everything that stops for one
	stops for this: the two run walks re-raise it, and `size_bits` has
	nothing to answer either way. What separates them is `validate`, which
	*breaks* on a member nothing can place -- correctly, since no backend
	emits an offset for one -- and must not, for this. Breaking here
	reported a twelve-level message as well formed under `[limit = 8]`,
	from a walk that had stopped: C answered `cannot-say` for the same
	bytes, and the two validators disagreed.
	"""


class Unhanded(TooDeep):
	"""...nor is this: the image does not say what a nested struct is handed.

	The packer writes no program for an argument it cannot compile, one read
	through a struct that takes an argument itself. The four languages read
	it, so no answer here is a verdict on the bytes (26.1874)."""


@dataclass
class View:
	"""A struct over a buffer: a base, a limit, and the image behind them."""

	image: Image
	buffer: Bytes
	struct: int
	at: int
	limit: int
	#: The arguments this view was acquired with (0050), by placement index.
	#: A mapping rather than a sequence because every reader here is holding
	#: a placement index and nothing else -- an ordinal would be a second
	#: numbering to keep in step with the first.
	#:
	#: It does not travel into a SUB-view: a child's arguments are the
	#: ones its parent hands it (0068), computed by `child_args` from the
	#: image's ARGUMENTS rows, and never the parent's own.
	args: dict[int, int] = field(default_factory=dict)
	#: What each member measured, while `struct_extent` holds this view. A
	#: member behind a recursive one finds its offset by summing what is in
	#: front of it, so without this every read during a measurement measured
	#: the recursion over and a level cost twice the level below it (26.909).
	#: None outside a measurement: a write moves what is held here.
	sizes: dict[int, int] | None = None
	#: How many messages of its own cycle this one is inside of, each a
	#: `known` value of the one around it (26.1957).
	level: int = 0

	@property
	def shape(self) -> Struct:
		return self.image.structs[self.struct]


def parameters_of(image: Image, struct: int) -> list[int]:
	"""The placements of `struct` that are arguments, in declaration order.

	The order is the ORDER A CALLER SUPPLIES THEM IN, so it is read off the
	one thing both walkers have -- the placement table, which the packer
	writes in declaration order. Names live in the image's tail and a device
	omits the tail, so keying the arguments by name would make an argument a
	thing only a tooling walker could take.
	"""
	return [index for index in image.members(image.structs[struct])
	        if image.placements[index].parameter]


def acquire(image: Image, buffer: Bytes, struct: int,
            args: Sequence[int] = (), *,
            at: int = 0, limit: int | None = None) -> View:
	"""The one bounds check, which everything after it trusts.

	A fixed struct needs its whole size present; a frame takes what there is.
	Section 20.2 makes this the check every constant-offset access below it
	depends on, and it is where two backends once disagreed with the other
	two (26.27).

	`at` and `limit` are the WINDOW, and they are here rather than in the
	caller because this is the one bounds check: a reader that built its own
	`View` to start part-way into a file would have skipped it. `View` has
	carried both since the beginning -- what was missing was a way to ask
	for them, so every caller opened at byte zero and a chunked container
	had to be cut up with `dd` before `situ-edit` could read a chunk
	(26.581).

	A fixed struct's size is then checked against the WINDOW rather than
	against the file, which is the point: 25 bytes of chunk at offset 8 of a
	PNG is a frame of 25, not of the whole image.

	`args` are the schema's `parameter` members (0050), positionally and in
	declaration order. A caller that supplies too few is REFUSED here rather
	than defaulted: situ does not know the caller's block size, and a view
	built on a guessed one reads the wrong bytes confidently. Too many is
	refused for the same reason read backwards -- an argument nothing
	declares is one the caller believes is being used.
	"""
	held = parameters_of(image, struct)
	if len(args) != len(held):
		raise Unsupplied(
			f"struct {struct} takes {len(held)} argument(s) and "
			f"{len(args)} were supplied")

	end = len(buffer) if limit is None else limit
	if at < 0 or end > len(buffer) or end < at:
		raise Refused(f"a window of [{at}, {end}) is not inside "
		              f"{len(buffer)} bytes")

	shape = image.structs[struct]
	if shape.fixed:
		need = (shape.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE
		if end - at < need:
			raise Refused(f"frame of {end - at} does not reach {need}")
	return View(image, buffer, struct, at, end,
	            dict(zip(held, args)))


def lead_bytes(view: View, index: int) -> int:
	"""How many bytes of whitespace stand in front of a member (`skip`).

	Those bytes are the member's own -- a struct's members partition its
	bytes exactly, and the lead cannot belong to the member before it,
	which is finished. So this is part of the member's SPAN and not of its
	size, and `offset_bits` and `size_bits` each add it once.

	A membership test repeated rather than a scan: it stops at the first
	byte that is NOT in the set, where `scan` stops where a sequence
	matches.
	"""
	lead = view.image.skip.get(index)
	if not lead:
		return 0

	# Bounded by the BUFFER as well as by the view. A view's limit is what
	# the caller said the frame holds, and a message shorter than its own
	# declared lengths is exactly the input this walker exists to survive --
	# so a lead at an offset past the end reads no bytes rather than raising.
	start = view.at + chain_bits(view, index) // BITS_PER_BYTE
	end   = min(view.at + view.limit, len(view.buffer))
	at    = 0
	while start + at < end:
		if view.buffer[start + at] not in lead:
			break
		at += 1
	return at


def offset_bits(view: View, index: int) -> int:
	"""Where a member starts, in bits from the view's base.

	Past its lead, where it has one: `chain_bits` is where the whitespace
	begins and this is where the member does.
	"""
	return chain_bits(view, index) \
		+ lead_bytes(view, index) * BITS_PER_BYTE


def chain_bits(view: View, index: int) -> int:
	"""Where a member's own bytes begin, whitespace included.

	A constant where the image knows one. Otherwise the members before it
	are summed, SATURATING at the frame, which is the answer
	`offset = Dynamic` names -- and the reason a walk costs what the
	capability map says it costs.
	"""
	placement = view.image.placements[index]
	# An unknown offset whose row carries a number is measured from the
	# frame's end, and past the frame where the frame is shorter (26.905).
	if not placement.offset_known and placement.offset_bits != NONE:
		room = view.limit - view.at
		back = placement.offset_bits // BITS_PER_BYTE
		return (room - back if room >= back else room) * BITS_PER_BYTE
	if placement.located_code != NONE:
		# `at expr` is measured from the start of the *message* (9.8), and
		# this function answers from the view's base -- every caller adds
		# `view.at` back. The two are the same byte only for a top-level
		# struct, which is every located member the corpus has: `bmp`'s
		# `pixels at file.pixel_offset` is the tree's one `at expr`, and
		# `bitmap_file` is acquired at zero. Nested, this walker read two
		# bytes past where the generated C read, which is the interoperability
		# break 0043 describes for the other base question (26.228).
		where = _evaluate(view, placement.located_code)
		if where < 0:
			raise Refused(f"placement {index} starts before the message")
		return (where - view.at) * BITS_PER_BYTE
	if placement.offset_known:
		return placement.offset_bits
	gate = view.image.region_owner.get(index)
	if gate is not None and gate != index \
			and index not in view.image.members(view.shape):
		return _inside(view, gate, index)

	# SATURATING at the view, which is `situ_advance_u32`'s rule spelled in
	# bits: `at + min(by, limit - at)`, so an offset never leaves the frame.
	# Every backend does this and 26.27 says why -- a term is a length the
	# message chose, and `offset + by` running past a short frame is a
	# pointer nothing downstream can check.
	#
	# This walk summed without a cap, so on a truncated frame it produced an
	# offset past the limit and the read behind it refused. C computes the
	# same member's offset as the limit itself, takes a zero-length sub-view
	# there and answers `ok=1 extent=0`, and `validate` is what calls the
	# message malformed. A fifth reader that refuses where four agree is the
	# disagreement the differential exists to surface, and it surfaced.
	if view.sizes is not None:
		return _summed(view, index)
	# Held for the length of the sum, as `struct_extent` holds it. Each length
	# in it reads a field, which sums what is in front of that, so a read
	# otherwise cost twice the member before it (26.918).
	view.sizes = {}
	try:
		return _summed(view, index)
	finally:
		view.sizes = None


def _inside(view: View, gate: int, index: int) -> int:
	"""`chain_bits` of a member inside a sealed region: where the region
	starts, and what precedes the member in it.

	It is no member of the struct, so the struct's own sum never met it and
	refused -- and the listing left such a member out, so a keystore's
	`plaintext`, behind a variant, was read by four backends and neither
	walker (26.1373)."""
	room  = max(0, view.limit - view.at) * BITS_PER_BYTE
	total = min(offset_bits(view, gate), room)
	for before in sorted(held for held, owner in view.image.region_owner.items()
	                     if owner == gate and held != gate):
		# A member of a struct or a variant in here, which is counted
		# whole: beside its members a struct was counted twice (26.1834).
		if view.image.region_flags.get(before, 0) & NESTED_IN_REGION:
			if before == index:
				break
			continue
		# An arm of a variant in here starts where the variant does, as in
		# `_summed`: summed past it, every arm behind a member the data
		# sizes was read from what follows the region (26.1832).
		if before == index or any(
				index == chosen
				for _, chosen, _ in view.image.arms.get(before, (0, ()))[1]):
			return total
		earlier = view.image.placements[before]
		if earlier.located_code != NONE:
			continue
		pad = earlier.pad_to or _chosen_pad(view, before)
		if pad:
			unit  = pad * BITS_PER_BYTE
			total = min(((total + unit - 1) // unit) * unit, room)
			continue
		total = min(total + span_bits(view, before), room)
	raise Refused(f"placement {index} is not inside its region")


def _summed(view: View, index: int) -> int:
	"""`chain_bits` of a view holding what its members measure."""
	room  = max(0, view.limit - view.at) * BITS_PER_BYTE
	total = 0
	for before in view.image.members(view.shape):
		if before == index:
			return total
		# An arm starts where its variant does. Summing the variant here asks
		# for the arm's size, and a delimited arm scans from this offset: a
		# cycle a one-level message ran to the end of the stack on (26.909).
		if before in view.image.arms and any(
				index == chosen
				for _, chosen, _ in view.image.arms[before][1]):
			return total
		earlier = view.image.placements[before]
		if earlier.located_code != NONE:
			continue		# a located member joins no offset chain
		if earlier.pad_to:
			# `pad_to(n)` advances the total to the next multiple, not by a
			# fixed size (0043) -- the same align every backend's offset
			# function does, spelled in bits here. Clamped for the reason
			# above, which is `situ_align_up_u32`'s own.
			unit = earlier.pad_to * BITS_PER_BYTE
			total = min(((total + unit - 1) // unit) * unit, room)
			continue
		# A pad arm is the same step. Asked for its size it would ask for
		# its variant's offset, which is this sum again: a cycle, and past
		# that a walk from the start for every pad (26.889).
		arm = _chosen_pad(view, before)
		if arm:
			unit = arm * BITS_PER_BYTE
			total = min(((total + unit - 1) // unit) * unit, room)
			continue
		total = min(total + span_bits(view, before), room)
	raise Refused(f"placement {index} is not a member of this struct")


def _chosen_pad(view: View, index: int) -> int:
	"""The alignment a variant's chosen arm pads to, or zero."""
	if index not in view.image.arms:
		return 0
	chosen = chosen_arm(view, index)
	if chosen is None or chosen == NONE:
		return 0
	return view.image.placements[chosen].pad_to or 0


def size_bits(view: View, index: int, depth: int = 0) -> int:
	"""How many bits a member occupies, its lead included.

	The SPAN rather than the size, because this is what `chain_bits` sums:
	a member's whitespace is part of what it occupies even though it is no
	part of what it holds. `content_bits` is the member alone.

	A PEEKED member's span is its lead and nothing else (0057): it is read
	at the cursor and not spent, so the member after it begins where it
	began -- and the whitespace in front of a discriminant is still the
	discriminant's, or nobody would own it. Here rather than in the two
	callers, because `chain_bits` and `struct_extent` both sum this and a
	rule stated at one of them is a member placed on top of another. The
	first version skipped the member in both and dropped its lead with it,
	which a document beginning with whitespace showed at once.
	"""
	# A PARAMETER occupies nothing at all -- not even a lead (0050). It is
	# not in the message, so there are no bytes in front of it for anything
	# to own, and the member after it begins exactly where it began. First,
	# because the row still carries `size_bits` for the argument's width and
	# falling through would spend it: `u8 body[n]` after a `parameter u8 n`
	# would start one byte late and `tail` would be read off the end.
	if view.image.placements[index].parameter:
		return 0
	held = view.sizes
	if held is not None and index in held:
		return held[index]
	lead = lead_bytes(view, index) * BITS_PER_BYTE
	if view.image.placements[index].text_flags & PEEK:
		found = lead
	else:
		found = lead + content_bits(view, index, depth)
	if held is not None:
		held[index] = found
	return found


def span_bits(view: View, index: int, depth: int = 0) -> int:
	"""What a member adds to where the next one starts: `size_bits`, or all
	of the `[size = N]` it is pinned to, however little of it the message
	fills. A read is held to the length and this is not -- behind a member
	the data sizes, where no static offset says it, both walkers placed what
	followed a pinned run inside it (26.1380)."""
	placement = view.image.placements[index]
	found = size_bits(view, index, depth)
	if placement.pinned and placement.size_max_bits != NONE \
			and placement.size_code != NONE \
			and index not in view.image.arms:
		return max(found, placement.size_max_bits)
	return found


def content_bits(view: View, index: int, depth: int = 0) -> int:
	"""How many bits a member occupies.

	A delimited member's is the scan's answer plus the delimiter itself: the
	content stops where the delimiter starts, and the *member* ends where the
	delimiter does, or the member after it would begin on the terminator.
	Where the delimiter is absent the member is truncated and reaches as far
	as it got, which is what makes everything after it unplaceable rather
	than merely short.
	"""
	placement = view.image.placements[index]
	held_tlv = view.image.tlvs.get(index)
	if held_tlv is not None and held_tlv[5] is not None:
		return tlv_reach_bits(view, index)
	if placement.pad_to:
		# `align_up(offset, n) - offset` (0043), in bits. The offset is the
		# sum of what precedes this pad, which `offset_bits` already knows.
		#
		# CLAMPED TO THE FRAME, which the offset chain above already does
		# and this did not (26.578). Every backend's pad check is
		# `situ_align_up_u32(at, n, view.limit) - at` and then a loop over
		# however many bytes that is, so a pad running past the end is as
		# many zero bytes as are there -- not a short frame. Unclamped,
		# `validate` called `padded.byte_run` BOUNDS where C answers
		# CONSTRAINT over a nonzero byte it could see and this could not,
		# and the two readers disagreed about which refusal a message
		# earns rather than about whether it is malformed.
		#
		# At a DYNAMIC offset only. A pad at a static offset has the size
		# the layout gives it, and the frame holds all of it or the struct
		# is short: `padded_arm`'s `pad_to(4)` after one byte is three
		# bytes, and over a three-byte frame the four backends refuse the
		# arm as BOUNDS while this, clamped to two, read a nonzero byte in
		# them as CONSTRAINT (26.1142).
		unit = placement.pad_to * BITS_PER_BYTE
		off  = offset_bits(view, index)
		room = (view.limit - view.at) * BITS_PER_BYTE
		aligned = ((off + unit - 1) // unit) * unit
		if placement.offset_known:
			return aligned - off
		return min(aligned, room) - off
	# An `indexed` region is its offset table: `count` entries, the
	# elements living past it at offsets the table gives, as every
	# backend's extent has it (`1 + n * 2` for a `u16` table after a
	# byte). Its row names the ELEMENT type, so the struct branch below
	# measured the region as one element -- reading a `rec` that a count
	# of zero says is not there -- and refused as BOUNDS a struct holding
	# one, one member down, that all four accept.
	table = view.image.indexes.get(index)
	if table is not None:
		entry_bits, count_code, _measured_from = table
		if entry_bits == NONE or count_code == NONE:
			raise Unplaceable(f"placement {index} is an index table this "
			                  "image does not size")
		count = _evaluate(view, count_code,
		                  lambda: _remaining_start(view, index), length=True)
		return min(max(count, 0), 0xFFFFFFFF) * entry_bits
	if placement.repeat_code != NONE and placement.type_struct != NONE:
		# A `while` run's extent is however far the walk got. Falling
		# through to the record's `size_bits` gave the *minimum* -- one
		# element -- so a struct holding one measured a byte where it held
		# two, and dnsname's `qname` sub-view came back the wrong length.
		return _while_walk(view, index, depth)[1] * BITS_PER_BYTE
	if index in view.image.arms:
		# A variant stating its size is that long whichever arm is there
		# (26.1040): MQTT's remaining length.
		if placement.size_code != NONE:
			return max(0, _evaluate(view, placement.size_code,
			                        length=True)) \
				* BITS_PER_BYTE
		return _variant_bits(view, index, depth)
	if index in view.image.varints and index in view.image.region_codec:
		# Inside a coded or sealed region those bytes are the codec's
		# output, so the width is in the plaintext and not here: the four
		# decline the region's extent and everything placed after it
		# (26.570), and reading the groups out of ciphertext held a tag to
		# a length no sender wrote (26.1737).
		raise Unplaceable(f"placement {index} is a varint whose width is "
		                  "the codec's output")
	if index in view.image.varints:
		# A varint's width is in its own bytes. The record's `size_bits` is
		# the minimum -- one byte -- so summing that placed everything after
		# a varint at the wrong offset, which is what kept sqlite's
		# `payload` unrenderable.
		#
		# A *truncated* one is zero bytes wide, not a refusal. This is the
		# lax reader again: C's `_len` returns 0 where the encoding runs off
		# the end and goes on placing what follows, and only the getter
		# refuses. Refusing here made `02 c3 a9` -- a one-byte payload size
		# and a rowid that never terminates -- come back BOUNDS from a
		# struct C reads to the end.
		#
		# A RUN of them is the sum of its elements' own lengths, which is
		# what `_varint_run_bits` walks. Without it this answered ONE
		# element for `uvar v[n]` and every member after the run was
		# placed on top of it -- the walker's half of 26.683, and it
		# agreed with the four backends only because all five were wrong
		# the same way. The bare `[remaining]` form is walked too: it was
		# excluded here while all four declined it, and measured as ONE
		# varint (26.742).
		if is_run(view.image, index):
			return _varint_run_bits(view, index)
		try:
			consumed, _ = varint(view, index)
		except Refused:
			return 0
		return consumed * BITS_PER_BYTE
	# `type_struct` is what separates the two uses of `until`. A member ends
	# at the first occurrence of its delimiter, anywhere; a *run of records*
	# ends where the terminator stands in for a record, checked at each
	# element boundary and nowhere else -- 8.6.3, and `edges` says it is the
	# one construct in the tree where the delimiter is not looked for
	# anywhere. Scanning for it made `kv_block.payload` 935 bytes long where
	# every backend said nothing.
	# A text number's width is its digits, not its value's. `decimal u32
	# n[4]` is four bytes holding one number, and reading `[4]` as four
	# 32-bit elements made it sixteen -- which put `edges`' `text_driver`
	# tail twelve bytes past where every backend places it. The delimited
	# form is measured by its scan below; this is the fixed-width one,
	# whose digit count the image carries beside the radix.
	if placement.radix and placement.radix_digits \
			and index not in view.image.delimiters:
		return placement.radix_digits * BITS_PER_BYTE
	# A delimited run of RECORDS, which had no branch here at all: the
	# span fell through to the single-element path below and came back
	# one element wide with no terminator, so a nested `[A]` measured two
	# bytes where it is three and the enclosing walk stopped an element
	# early (26.680).
	if index in view.image.delimiters and placement.type_struct != NONE:
		return record_run_bits(view, index, depth)
	if index in view.image.delimiters and placement.type_struct == NONE:
		content, terminated, took = scan(view, index)
		# The delimiter is part of the member only when it is there. An
		# unterminated one reached as far as the cap or the buffer allowed,
		# and the member after it starts at that point rather than being
		# unplaceable: `verb[] until " " max 16` over bytes with no space in
		# them is sixteen bytes long, and smtp's `argument` begins at
		# sixteen. Refusing instead dropped every member after a truncated
		# one, which is not what any backend does.
		# `took` and not the delimiter's length, because with several
		# alternatives there is no such thing: which one matched is a fact
		# about the message. `len(delimiters[index])` was the COUNT of them
		# the moment that field became a tuple, which would have been a
		# wrong span that happened to be right for every one-alternative
		# schema -- so the type change and the scan change had to land
		# together.
		# `before` adds nothing: a separator belongs to neither side, so the
		# member ends where the scan stopped and the delimiter is the next
		# member's first byte.
		consumed = view.image.delimiter_consumed.get(index, True)
		width = content + (took if terminated and consumed else 0)
		return width * BITS_PER_BYTE
	if placement.size_code != NONE:
		count = _evaluate(
			view, placement.size_code,
			lambda: _remaining_start(view, index), length=True)
		# Negative reads as zero and an overflow saturates high (14.2b).
		# The walker evaluates in Python, which does not overflow, so the
		# bound is here to *agree* with the three backends that do rather
		# than for its own sake: a lying varint has to produce the same
		# offset in all four, and a bound applied everywhere but here is a
		# disagreement waiting to happen.
		count = min(max(count, 0), 0xFFFFFFFF)
		# A counted run of *variable-length* elements. The count says how
		# many, each element says how long it is, and there is no stride to
		# multiply -- so the fallback below is wrong by exactly the factor
		# the elements vary by. C shipped this once and placed whatever
		# followed such a run `count` bytes past its start, "a plausible
		# number, which is the failure this repository rates worst"
		# (`edges`' own comment on `segments`).
		#
		# Walked, since 26.267. This refused instead, and said why: "the
		# walk could add the elements up, and then it would be the only
		# implementation that could: no backend emits a span for one, so
		# nothing after such a run is placed by anybody". That premise was
		# true and has stopped being: `classify` called this shape an ARRAY
		# where `is_counted_run` called it a run, and once the two were
		# reconciled all five descriptions emit the span and place what
		# follows. A refusal resting on a fact about other implementations
		# is one to re-read when they change.
		if placement.type_struct != NONE and placement.element_bits == NONE:
			at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
			start = at
			for nth in range(count):
				if not element_starts(view, index, at):
					break
				inner = View(view.image, view.buffer, placement.type_struct,
				             at, view.limit, child_args(view, index, nth))
				try:
					# The depth travels with the descent. Without
					# it the counter restarts here and bounds
					# nothing, which is a bound with a public entry
					# point that restarts it (26.112).
					size = struct_extent(inner, depth + 1)
				except Unplaceable:
					# The ceiling, which is a refusal about the
					# walk rather than about this element --
					# `_while_walk`'s distinction, which this loop
					# did not make. `Unplaceable` subclasses
					# `Refused`, so `except Refused` swallowed it:
					# a twelve-level chain under `[limit = 8]` came
					# back eight bytes long instead of refused,
					# which is a plausible number and the answer
					# this walker's own notes twice say not to
					# give. The `while` run beside it refused
					# correctly throughout, so the two runs
					# disagreed about the same schema's number.
					raise
				except Refused:
					break
				# The two bounds every generated walk carries: a zero-extent
				# element would not advance, and one the frame does not hold
				# was never an element (invariant 24).
				if not element_steps(view, index, at, size, nth):
					break
				at += size
			return (at - start) * BITS_PER_BYTE
		# `size_code` for the bare `x[remaining]` states BYTES rather than
		# a count of elements, so multiplying it by the element width
		# inflates the extent by exactly the stride -- and then
		# `sized_run_count` divides by the stride and reports bytes as a
		# count. `_sizes_in_bytes` is what tells the two spellings apart.
		#
		# Invisible in this corpus, and the reason is worth keeping: every
		# bare `[remaining]` run in it is `u8`, where the stride is 1 and
		# `count * 8` is the right number of BITS by coincidence. A `u16`
		# run or a run of records is the shape that breaks, and the corpus
		# has neither -- so no test could have caught this (26.649).
		if _sizes_in_bytes(view.image, placement.size_code):
			width = count * BITS_PER_BYTE
		else:
			element = (placement.element_bits
			           if placement.element_bits != NONE else BITS_PER_BYTE)
			width = count * element
			# Values of no whole byte, counted by the message: what follows
			# starts on a byte, so the last one is filled up (26.1837).
			if element % BITS_PER_BYTE and placement.array_count == NONE:
				width = -(-width // BITS_PER_BYTE) * BITS_PER_BYTE
		# Clamped to a *pin* and to nothing else. `[size = N]` makes the
		# member hold N bytes whatever the length field says, which is what
		# the four backends clamp their accessors to (0039).
		#
		# Clamping to every `size_max_bits` instead looks equivalent and is
		# not: C clamps a length to what is left in the *view* rather than to
		# a declared maximum, so the general form disagreed with it about
		# `arp` and `ble` the moment it was tried. The flag is what tells a
		# pin from an ordinary bound, and it exists because that attempt
		# failed rather than because the shape was foreseen.
		if placement.pinned and placement.size_max_bits != NONE:
			width = min(width, placement.size_max_bits)
		return width
	# A nested struct with no single size is as long as its own bytes turn
	# out to be, and `placement.size_bits` is the *minimum* -- which for
	# dnsname's `question.qname` is one byte, the length of a name holding
	# nothing but its root label. Everything after such a member was then
	# placed inside it: `qtype` at byte 1 instead of 55, comfortably within
	# a frame it does not actually reach, so `validate` said OK where C
	# said BOUNDS.
	#
	# Only where the struct can be measured from its own bytes. Where it
	# cannot, no backend places what follows either, and the minimum is not
	# a better guess than refusing.
	#
	# A member of *this* struct, and the test has to come first. An arm is
	# not one, and asking `offset_bits` for one walks the struct summing
	# every member -- including the variant this arm belongs to, whose
	# extent is the arm's. `_variant_bits` calls straight back into here and
	# the two recur until the stack ends. The arm's extent is the variant
	# member's and `_variant_bits` already knows it, so there is nothing to
	# measure here.
	shape = view.image.structs[view.shape] if isinstance(view.shape, int) \
		else view.shape
	if placement.type_struct != NONE \
			and index in view.image.members(shape) \
			and not view.image.structs[placement.type_struct].fixed:
		if not view.image.structs[placement.type_struct].measurable:
			# What the image does not wholly carry may be measured by the
			# four: a run of it was none here, and the message passed
			# (26.2101).
			raise (Unplaceable if view.image.structs[
				placement.type_struct].validatable else Uncarried)(
				f"placement {index} is a struct that cannot be measured "
				"from its own bytes")
		inner = View(view.image, view.buffer, placement.type_struct,
		             view.at + offset_bits(view, index) // BITS_PER_BYTE,
		             frame_end(view, index), child_args(view, index))
		return struct_extent(inner, depth + 1) * BITS_PER_BYTE

	# A FIXED-SIZE struct is as long as the struct says, whatever the row
	# carries. A member naming its own struct is laid out while that
	# struct is still in flight, so its row holds the solver's placeholder
	# -- zero to unbounded -- and `size_bits` read 0: a chain of fixed
	# three-byte links placed by `at` measured each link at nothing and
	# refused it BOUNDS against its own minimum, where the C walker and
	# all four backends followed it.
	if placement.type_struct != NONE and placement.array_count == NONE \
			and placement.size_code == NONE and placement.repeat_code == NONE:
		inner_struct = view.image.structs[placement.type_struct]
		if inner_struct.fixed and inner_struct.size_bits != NONE:
			return inner_struct.size_bits

	if placement.size_bits == NONE:
		raise Refused(f"placement {index} has no size this image carries")
	return placement.size_bits


def remaining_at(view: View, index: int) -> int:
	"""`switch (remaining)`'s value (26.1125): the bytes from variant
	`index` to the end of the view, as a size reads `remaining` (26.986)."""
	return max(0, view.limit - view.at
	           - offset_bits(view, index) // BITS_PER_BYTE)


def run_word(view: View, index: int) -> int:
	"""A byte-run enum selecting an arm, as the word its cases were folded
	to: first byte most significant (26.1468). The one run the solver lets
	select an arm, and at most eight bytes; `chosen_arm` and
	`report._arm_selects` both read it here, as the backends' `_word`."""
	return int.from_bytes(read_bytes(view, index), "big")


def discriminant(view: View, selects: int) -> int:
	"""The value a variant's discriminant holds, strictly: a run as its
	word, anything else as `read_scalar` reads it."""
	if selects & PROGRAM == 0 and is_run(view.image, selects):
		return run_word(view, selects)
	return read_scalar(view, selects)


def chosen_arm(view: View, index: int) -> int | None:
	"""Which arm this variant's discriminant selects, or None for no arm.

	Extracted from `_variant_bits` so `report._validate` can ask the same
	question (26.578). It had no arm handling at all, so a variant's
	selected arm was never validated -- `sexpr.sexpr` is a recursive
	variant whose arm is a nested struct, and the walker read a message C
	refuses. Two copies of this loop would be two answers to which arm a
	message selects, which is the one thing a differential oracle cannot
	afford.

	`NONE` is an arm that selects nothing to read -- `case 0:` with no
	member -- and is distinct from None, which is no matching arm and no
	usable default. The extent is zero for both and `validate` is what
	separates them: a discriminant naming no arm is a malformed message.
	"""
	selects, arms = view.image.arms[index]
	if selects == NONE:
		raise Uncarried(f"variant {index} has no discriminant in this image")

	if selects == REMAINING:
		value = remaining_at(view, index)
	elif selects & PROGRAM:
		try:
			value = read_scalar(view, selects)
		except Refused:
			value = 0			# past the frame, as below
	elif view.image.placements[selects].parameter:
		# In no frame, so every frame reaches it: asked the question below,
		# an empty one answered zero for what the caller handed (26.1375).
		value = argument(view, selects)
	else:
		# A discriminant the frame does not reach reads as ZERO, which is
		# what the four backends do rather than a choice made here.
		start = offset_bits(view, selects)
		width = content_bits(view, selects)
		if view.at * BITS_PER_BYTE + start + width \
				> view.limit * BITS_PER_BYTE:
			value = 0
		elif is_run(view.image, selects):
			value = run_word(view, selects)
		else:
			# As an expression reads it: digits that are none are zero here
			# and `validate`'s to refuse, where the strict reader left a
			# chunk with a broken size line no extent at all (26.1404).
			value = _value_of(view, selects)

	fallback = None
	for case, arm, flags in arms:
		if flags & 2:
			if not flags & 1 and case == value:
				return NONE		# `case X: error`: no bytes (26.1911)
			continue			# `default: error` selects nothing
		if flags & 1:				# the default arm
			fallback = arm
			continue
		if case == value:
			return arm
	if fallback is not None and fallback != NONE:
		return fallback
	return None


def _variant_bits(view: View, index: int, depth: int = 0) -> int:
	"""A variant's extent: the arm the discriminant selects, not the worst
	case and not the minimum.

	"It cannot be computed" is often "it is not a constant" (invariant 37).
	A variant's extent is a switch: read the discriminant this message
	carries, take the arm it names, and the answer is that arm's size. Using
	the minimum instead made a dnsname label one byte long and walked
	thirty-nine of them through a thirty-eight byte buffer.
	"""
	selects, arms = view.image.arms[index]
	if selects == NONE:
		raise Uncarried(f"variant {index} has no discriminant in this image")

	# A discriminant the frame does not reach reads as ZERO, which is what
	# the four backends do rather than a choice made here. Their generated
	# getter carries the guard and the comment: "Its offset is a sum of
	# lengths the message chose, and the frame does not reach it. `validate`
	# reports such a message." So the switch runs on 0, no case matches, and
	# the default arm answers -- the same two lines below that already say a
	# discriminant naming no arm is `validate`'s business and not an extent's.
	#
	# This walker refused instead, and that refusal propagated all the way
	# out: `struct_extent` sums `size_bits`, so one unreachable discriminant
	# made the whole enclosing struct unmeasurable and `member.held` came
	# back `ok=0` against four backends' `ok=1 extent=0`. The bound is
	# restated here rather than caught from `read_scalar`, which refuses for
	# half a dozen other reasons that are all real.
	chosen = chosen_arm(view, index)
	if chosen is not None:
		if _arm_predates(view, chosen) if chosen != NONE \
				else selects != REMAINING:
			return 0
		if chosen == NONE:
			return _left_bits(view, index)
		return _arm_bits(view, index, chosen, depth)
	# A bare `default: opaque` selects no member and holds the rest of the
	# frame, as `default: u8 rest[remaining]` does (26.1593).
	if any(flags & 3 == 1 and arm == NONE for _, arm, flags in arms):
		return _left_bits(view, index)
	# No arm matches and the default selects nothing. The extent is zero
	# rather than a refusal: a discriminant naming no arm is a malformed
	# message, and saying so is `validate`'s job, not the extent's. C's
	# generated extent has the same `: 0u`, and refusing here counted zero
	# dnsname labels where every backend counted one.
	#
	# Unless every arm is of one size. That is the variant's whatever it
	# selects, and every backend places what follows by it (26.1832).
	#
	# And unless it is by what is left that an arm is chosen: a struct that is
	# a member has a frame of its own length, and chose by 0 there (26.2040).
	placement = view.image.placements[index]
	if placement.fixed:
		return placement.size_bits
	return _left_bits(view, index) if selects == REMAINING else 0


def _left_bits(view: View, index: int) -> int:
	"""What the frame has from where a variant starts."""
	room = (view.limit - view.at) * BITS_PER_BYTE
	return max(0, room - offset_bits(view, index))


def _arm_predates(view: View, chosen: int) -> bool:
	"""Whether the chosen arm carries `[since]` and this message's version
	predates it. Such an arm is ABSENT and frames as no bytes -- the
	copyright holder's answer to the versioned arm (26.947); `validate`
	already treated it as nothing to check (26.424). A version that cannot
	be read yet leaves it counted, the longer answer, as `_absent_tail`
	does for a member. `situ_walk.c`'s `arm_predates`."""
	since = view.image.placements[chosen].since
	if not since:
		return False
	carries = view.image.versions.get(view.struct)
	if carries is None:
		return False
	try:
		return read_scalar(view, carries) < since
	except Refused:
		return False


def _arm_bits(view: View, variant: int, chosen: int, depth: int) -> int:
	"""How many bytes the selected arm occupies.

	An arm that is a variable-length struct is measured here rather than
	through `size_bits`, which cannot: its nested-struct branch tests that
	the member belongs to THIS struct, and an arm does not -- so an arm fell
	through to the record's `size_bits`, which is the MINIMUM. That is the
	same fault this file records dnsname catching one construct over, and it
	was invisible until a schema recursed through an arm, where the minimum
	is the struct with the recursion left out.

	The arm starts where the variant does, which is what makes it
	measurable without asking `offset_bits` for the arm -- and asking would
	walk the variant whose extent is this, which is why the test in
	`size_bits` is there.
	"""
	placement = view.image.placements[chosen]
	# Placed by `at`, so none of its bytes are the variant's (26.1044): the
	# four backends measure such an arm as nothing.
	if placement.located_code != NONE:
		return 0
	if placement.pad_to:
		# From where the variant starts, for the reason above, and clamped
		# only where that start is dynamic (26.1142).
		unit = placement.pad_to * BITS_PER_BYTE
		off  = offset_bits(view, variant)
		room = (view.limit - view.at) * BITS_PER_BYTE
		aligned = ((off + unit - 1) // unit) * unit
		if view.image.placements[variant].offset_known:
			return aligned - off
		return min(aligned, room) - off
	shape     = view.image.structs[placement.type_struct] \
		if placement.type_struct != NONE else None

	# A run of records to the frame's end is as long as the frame, not as
	# far as whole records reach: a member as long as those hid the one the
	# frame cuts from `validate` (26.907, 26.1788).
	if shape is not None and _sizes_in_bytes(view.image, placement.size_code):
		return remaining_at(view, variant) * BITS_PER_BYTE

	if (shape is not None and not shape.fixed and shape.measurable
			and placement.array_count == NONE
			and placement.size_code == NONE
			and placement.repeat_code == NONE
			and chosen not in view.image.delimiters):
		at = view.at + offset_bits(view, variant) // BITS_PER_BYTE
		if at > view.limit:
			raise Refused(f"arm {chosen} starts past the frame")
		inner = View(view.image, view.buffer, placement.type_struct, at,
		             view.limit, child_args(view, chosen))
		return struct_extent(inner, depth + 1) * BITS_PER_BYTE
	return span_bits(view, chosen, depth)


def _value_in(view: View, index: int, base: int) -> int:
	"""`_value_of` for a field of a struct nested `base` bytes into the frame.

	A placement's offset is within its own struct, so reading one belonging
	to a nested struct at that offset alone lands at the right offset of the
	wrong struct -- right only where the nested struct sits at 0, and wrong
	by the nesting offset everywhere else. `example/packet` reads a sealed
	region's extent from `hdr.length`, at 2 in `header` and 6 in `packet`
	(26.184).

	The field's own offset may be the message's: it is read as the struct it
	belongs to, and that struct's walk finds it (26.1393).
	"""
	placement = view.image.placements[index]
	if placement.parameter:
		# A nested struct's argument is its parent's to hand, and a read
		# from outside has none to give (0050): refused, as the C walker's.
		raise Refused(f"placement {index} is an argument")
	# Read as the struct the field belongs to, over its own bytes at `base`,
	# so a text number is parsed, a varint decoded and a value held to its
	# domain exactly as `_value_of` holds a field of the frame itself. This
	# read the raw bits instead -- a `decimal` field's ASCII as a number --
	# which nothing reached until `FIELD_AT` let a struct after a run be
	# read at all (26.1178).
	return _value_of(_owner_view(view, index, base), index)


def _owner_view(view: View, index: int, base: int) -> View:
	"""The struct a member belongs to, over its bytes `base` into the frame.

	Refused where the frame does not hold that struct's minimum, as every
	backend's view of it is: they answer a length there with zero and a
	place with a refusal, and a field read out of the stump is neither.
	"""
	owner = next(number for number, shape in enumerate(view.image.structs)
	             if shape.first_placement <= index
	             < shape.first_placement + shape.placement_count)
	least = view.image.structs[owner].size_min_bits
	if least != NONE and (view.limit - view.at - base) * BITS_PER_BYTE < least:
		raise Stump(f"the frame does not hold struct {owner}'s minimum")
	return View(view.image, view.buffer, owner, view.at + base, view.limit,
	            _handed_at(view, owner, base))


def _handed_at(view: View, owner: int, base: int) -> dict[int, int]:
	"""What this frame's struct hands the one of type `owner` `base` bytes in:
	`one(k = n) o; u8 x[o.d];`, where `k` counts `d`'s digits (26.1844).

	Refused where it takes arguments and is no member of this one, but of a
	struct between."""
	image = view.image
	shape = image.structs[owner]
	if not any(image.placements[at].parameter for at in range(
			shape.first_placement,
			shape.first_placement + shape.placement_count)):
		return {}
	for index in image.members(image.structs[view.struct]):
		# Or what a variant has there, its chosen arm: `o.h.k` read where `h`
		# is handed arguments (26.1937). Asked only of one that can hold it,
		# since a later one's choice may stand behind what is being sized.
		if index in image.arms and any(
				arm != NONE and image.placements[arm].type_struct == owner
				for _, arm, _ in image.arms[index][1]):
			chosen = chosen_arm(view, index)
			if chosen is None or chosen == NONE:
				continue
			index = chosen
		member = image.placements[index]
		if member.type_struct == owner and member.array_count == NONE \
				and index in image.arguments \
				and offset_bits(view, index) == base * BITS_PER_BYTE:
			return child_args(view, index)
	raise Unhanded(f"nothing here hands struct {owner} its arguments")


def _offset_in(view: View, index: int, base: int) -> int:
	"""Where a member of the struct at `base` sits, from this frame's start."""
	return base + offset_bits(_owner_view(view, index, base),
	                          index) // BITS_PER_BYTE


#: `report.DIGITS_VALID`, whose row carries a text number's ceiling; named
#: here because `report` imports this module.
_DIGITS_VALID = 9


def _value_of(view: View, index: int) -> int:
	"""A member's value as a size or offset expression reads it.

	The lax half of a distinction every backend makes and this walker did
	not. C emits two readers for a text number: `_get`, which returns an
	error when the bytes are not digits, and `_value`, which cannot fail and
	yields zero when they are not. Expressions call `_value` -- a length is
	needed to place the next member whether or not the field parsed -- and
	`validate` calls `_get`, which is where a field that is not a number is
	called malformed.

	Reading both through the strict one made `edges`' `text_driver` answer
	BOUNDS over a buffer whose four digit bytes were `" 1\n4"`, where C
	sized `d[n]` at zero and said the message was fine.
	"""
	# An argument is an argument in both readers: there is no lax/strict
	# distinction to make about a value that was handed in rather than
	# parsed. Named here as well as in `read_scalar` because the `radix`
	# branch below it would otherwise reach the buffer first.
	if index & PROGRAM and index != NONE:
		return read_scalar(view, index)		# lax itself (26.1393)
	if view.image.placements[index].parameter:
		return argument(view, index)
	if view.image.placements[index].radix:
		try:
			value = parse_digits(view, index)
		except Refused:
			return 0
		# And held to the member's domain, which `_value` parses against:
		# `4294967296` in a `decimal u32` is no value of it, and every
		# backend reads 0 where this read the number (26.1079). The digits
		# row carries the ceiling; a signed member's floor is one below its
		# negation, as `report._validate` reads it.
		for check, ceiling in view.image.constraints.get(index, ()):
			if check != _DIGITS_VALID:
				continue
			signed = view.image.placements[index].signed
			if not signed:
				ceiling &= (1 << 64) - 1	# held as two's complement
			if value > ceiling or (signed and value < -ceiling - 1):
				return 0
		return value
	# A label of bytes is the word it is compared as, the one run an
	# expression may name (26.1970).
	if view.image.placements[index].array_count != NONE \
			and is_run(view.image, index):
		return run_word(view, index)
	# And a varint's `_value`, for the same reason. An element cut inside its
	# length is measured by the backends, whose read is zero there, and this
	# refused and ended the run a member early (26.921).
	if index in view.image.varints and not is_run(view.image, index):
		try:
			return read_scalar(view, index)
		except Refused:
			return 0
	return read_scalar(view, index)


def _remaining_start(view: View, index: int) -> int:
	"""Where `remaining` counts from for a member, in bytes from the view.

	Its own start, and for an arm of a variant that states its size as much
	further on as the frame goes past the variant, which is where such an
	arm's `remaining` ends (26.1040, 26.1425)."""
	start = offset_bits(view, index) // BITS_PER_BYTE
	# Placed by `at`, it runs to the message's end and not to this frame's
	# (26.1842).
	if view.image.placements[index].located_code != NONE:
		return start - (frame_end(view, index) - view.limit)
	variant = view.image.framed_by.get(index)
	if variant is None:
		return start
	ends = start + size_bits(view, variant) // BITS_PER_BYTE
	return start + max(0, view.limit - view.at - ends)


def _arm_limit(view: View, index: int, start: int) -> int:
	"""Where a search from `start` in the buffer ends: with the view, or
	with the variant whose arm this is, where that states its size
	(26.1900)."""
	variant = view.image.framed_by.get(index)
	if variant is None:
		return view.limit
	return min(view.limit, start + size_bits(view, variant) // BITS_PER_BYTE)


def _evaluate(view: View, code_at: int,
		from_byte: int | Callable[[], int] = 0,
		outer: Sequence[int] = (), nth: int | None = None,
		length: bool = False) -> int:
	"""Run one program, with `remaining` measured from `from_byte`. A
	`length` reads 0 where a place is refused (`Stump`).

	`remaining` is "to the end of the enclosing frame" *from here*, not the
	frame's whole length. Evaluating it as the latter made every
	`[remaining]` run as long as the buffer rather than as long as what is
	left of it, which sqlite and ipv6ext both caught: 44 against C's 37, and
	38 against 46. The member's own offset is the thing the word is relative
	to, so it has to be passed in.
	"""
	def load_field_in(index: int, base: int) -> int:
		try:
			return _value_in(view, index, base)
		except Stump:
			if not length:
				raise
			return 0

	try:
		return vm.run(
			view.image.code, code_at,
			load_field = lambda i: _value_of(view, i),
			load_field_in = load_field_in,
			offset_in  = lambda i, base: _offset_in(view, i, base),
			size_of    = lambda i: size_bits(view, i) // BITS_PER_BYTE,
			offset_of  = lambda i: offset_bits(view, i) // BITS_PER_BYTE,
			count_of   = lambda i: _count_there(view, i),
			tally_of   = lambda i, goal, body: _tally(view, i, goal, body),
			sum_of     = lambda i: _sum(view, i),
			element_of = lambda run, k, i, base, frame: (	# noqa: E731
				_element(view, run, k, i, base) if frame is None
				else _element_below(view, run, k, i, base, frame)),
			spells     = lambda i, run, fold: _spells(view, i, run, fold),
			let_of     = lambda row: let_value(view, row),
			# A THUNK, so the offset it is measured from is computed only by a
			# program that asks for it (26.585). Every caller passed
			# `offset_bits(...)` eagerly, and for a member interior to a region
			# that offset is not answerable against the parent view: the sum
			# walked the parent's members, reached the region, needed the
			# region's size, needed this member again. keystore's sealed
			# `plaintext` is the case -- `situ-edit` and `report.listing` both
			# died with a RecursionError on any keystore whose version selects
			# an arm, and its own size program never uses `remaining` at all.
			remaining  = lambda: max(			# noqa: E731
				0, view.limit - view.at
				- (from_byte() if callable(from_byte) else from_byte)),
			# `offset(s)`: the view's start is its offset in the message, every
			# nested view being made over the one buffer (26.1045).
			here       = view.at,
			rule_of    = (None if RULE_VALUE is None
			              else lambda row: RULE_VALUE(view, row)),
			matches_of = lambda index, grammar: _matches(view, index, grammar),
			# A rule body's reads of its enclosing struct, by slot (26.1487);
			# an ordinary program has none and loads no argument.
			load_arg   = ((lambda arg, slot: _outer(outer, arg, slot))
			              if outer else None),
			nth        = nth,
		)
	except vm.NoIndex:
		raise Uncarried("the image does not carry this size") from None


def _matches(view: View, index: int, grammar: int) -> int:
	"""`matches(s.f, g)` (26.1493): 1 where the run's bytes -- its content,
	a delimiter not among them -- are a word of the grammar at `grammar`,
	as `[matches]` holds a run."""
	from walker import report
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	if index in view.image.delimiters:
		size = scan(view, index)[0]
	else:
		size = size_bits(view, index) // BITS_PER_BYTE
	if start + size > view.limit:
		raise Refused("the run is not all in the frame")
	return 1 if report.grammar_accepts(
		view.image, grammar, bytes(view.buffer[start:start + size])) else 0


def _outer(outer: Sequence[int], arg: int, slot: int) -> int:
	"""`arg_field 1, slot` in a rule's body: the enclosing struct's read."""
	if arg != 1 or slot >= len(outer):
		raise vm.VmError(f"a rule body reads argument {arg}, slot {slot}, "
		                 "which nothing handed it")
	return outer[slot]


#: How a rule over a run's elements is valued (26.1170). `report` walks the
#: run with its own element validation beside it, and this module cannot
#: import it, so it hands the function in; None leaves `RULE` unread.
RULE_VALUE: "Callable[[View, int], int] | None" = None


def let_value(view: View, row: int) -> int:
	"""A `let`'s value over this view: its program, held to its width and
	sign as the backends' getter holds it (26.1059, 26.1102)."""
	held  = view.image.lets[row]
	value = _evaluate(view, held.code) & ((1 << held.bits) - 1)
	if held.signed and value >> (held.bits - 1):
		value -= 1 << held.bits
	return value


def _sizes_in_bytes(image: Image, code_at: int) -> bool:
	"""Whether a run's size program states BYTES rather than elements.

	The bare `x[remaining]` is the only form that does, and it compiles to
	exactly `REMAINING, END` -- two bytes. Every other form yields a count
	of elements: `x[n]` is `FIELD n, END`, `x[n + 1]` adds a `PUSH`, and
	`x[remaining / 2]` opens with `REMAINING` and is an element count all
	the same, because the schema language treats a bare `remaining` and
	`remaining` inside arithmetic as different things (the parser makes
	the first `sized_by` and the second a `size_expr`, and every backend
	branches on that).

	So the test is that the program IS `REMAINING`, not that it mentions
	it -- a program that merely mentions it would take `remaining / 2` for
	a byte count and divide by the stride a second time.

	26.642 said "nothing in the image says which" and closed the walker's
	count gap by deriving every such count from the extent. That was a
	claim about `size_code`'s VALUE, which is indeed ambiguous, and it
	held for the field while being false for the program the field points
	at. Measured on four one-line schemas before this was written.
	"""
	return (code_at != NONE
	        and code_at + 1 < len(image.code)
	        and image.code[code_at] == vm.REMAINING
	        and image.code[code_at + 1] == vm.END)


#: How long each step is that a sum or a product of fields is made of.
_COUNT_STEPS = {vm.PUSH: 9, vm.FIELD: 5, vm.FIELD_IN: 9,
                vm.ADD: 1, vm.SUB: 1, vm.MUL: 1}


def _count_most(image: Image, code_at: int) -> int:
	"""The most a count read from a message is held to.

	The backends hold each value a length is computed from to 2^31 - 1
	(26.921) and the length itself to 32 bits. So a count that is one of the
	message's numbers stops at the first, and a sum or a product of them at
	the second (26.1927).
	"""
	grown = False
	at    = code_at
	while image.code[at] != vm.END:
		step = image.code[at]
		if step not in _COUNT_STEPS:
			return 0x7FFFFFFF
		grown = grown or step in (vm.ADD, vm.MUL)
		at   += _COUNT_STEPS[step]
	return 0xFFFFFFFF if grown else 0x7FFFFFFF


def _count(view: View, index: int) -> int:
	placement = view.image.placements[index]
	if placement.array_count != NONE:
		return placement.array_count
	# A delimited run of bytes counts its content, the terminator not
	# among it (26.1171), as each backend's `_len` does.
	if index in view.image.delimiters and placement.type_struct == NONE \
			and not placement.radix:
		return scan(view, index)[0]
	if placement.size_code != NONE:
		count = _evaluate(
			view, placement.size_code,
			lambda: _remaining_start(view, index))
		# The bare `x[remaining]` states bytes, and a count of values is how
		# many of them those hold (26.1837).
		if _sizes_in_bytes(view.image, placement.size_code) \
				and placement.type_struct == NONE \
				and placement.element_bits not in (NONE, 0):
			return count * BITS_PER_BYTE // placement.element_bits
		return count
	raise Refused(f"placement {index} has no count this image carries")


def _count_there(view: View, index: int) -> int:
	"""`count(run)` as an expression asks it: what the frame has of a run of
	numbers, as the four languages count the slice they hand out -- one of a
	stated length is all there or not at all (26.2010)."""
	placement = view.image.placements[index]
	count     = _count(view, index)
	bits      = placement.element_bits
	if placement.type_struct != NONE or index in view.image.delimiters \
			or bits in (NONE, 0) or bits % BITS_PER_BYTE:
		return count
	room = max(0, view.limit - view.at
	           - offset_bits(view, index) // BITS_PER_BYTE) \
		// (bits // BITS_PER_BYTE)
	if placement.array_count != NONE:
		return count if count <= room else 0
	return min(max(count, 0), room)


def _sum(view: View, index: int) -> int:
	"""`sum(lens)`: a run's elements added, as `situ_sum_run` adds them.

	Only those the frame holds, and saturating at 32 bits (26.896).
	"""
	placement = view.image.placements[index]
	# A text number's elements are its characters (26.949).
	width = (1 if placement.radix
	         else placement.element_bits // BITS_PER_BYTE
	         if placement.element_bits != NONE else 1)
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	room  = max(0, view.limit - start)
	total = 0
	for at in range(min(_count(view, index), room // width)):
		piece = view.buffer[start + at * width:start + (at + 1) * width]
		total += int.from_bytes(piece, _order(view, index))
	return min(total, 0xFFFFFFFF)


def _tally(view: View, index: int, goal: int, body: int) -> int:
	"""How many elements of a run add up to `goal` (26.1979): one more than
	the frame holds where it ends first, which is refused as any count is
	that lies. `body` says what each adds."""
	placement = view.image.placements[index]
	if placement.type_struct == NONE:
		raise Refused(f"placement {index} is not a run of structs")
	at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
	goal  = min(max(goal, 0), 0xFFFFFFFF)
	total = count = 0
	while at < view.limit and total < goal:
		sub = View(view.image, view.buffer, placement.type_struct, at,
		           view.limit, child_args(view, index, count), {})
		try:
			extent = struct_extent(sub, 0)
		except Unplaceable:
			raise
		except Refused:
			break
		if extent <= 0 or at + extent > view.limit:
			break
		try:
			adds = _evaluate(sub, body, extent)
		except Unplaceable:
			raise
		except Refused:
			adds = 0
		at    += extent
		count += 1
		total += min(max(adds, 0), 0xFFFFFFFF)
	return count + 1 if total < goal else count


def _element(view: View, run: int, at: int, field: int, base: int) -> int:
	"""One element of a run in what sizes or places a member (26.1895), as
	`situ_element_u64` reads it: 0 where the run has no element `at`, or the
	frame does not hold it whole. A run that is an arm's member has one
	element, where its arm is the one chosen (26.1896)."""
	placement = view.image.placements[run]
	limit, count = view.limit - view.at, None
	variant = next((index for index, (_, arms) in view.image.arms.items()
	                if any(chosen == run for _, chosen, _ in arms)), None)
	# Nothing starts behind the frame, and what counts or chooses it may be
	# behind that as well (26.1947).
	try:
		first = offset_bits(view, run if variant is None else variant) \
			// BITS_PER_BYTE
	except Unplaceable:
		raise
	except Refused:
		return 0
	if first >= limit:
		return 0
	if variant is not None:
		if chosen_arm(view, variant) != run:
			return 0
		count = 1
	bits = (view.image.structs[placement.type_struct].size_min_bits
	        if placement.type_struct != NONE else placement.element_bits)
	if bits in (0, NONE) or bits % BITS_PER_BYTE:
		raise Refused(f"placement {run}'s elements have no one size")
	width = bits // BITS_PER_BYTE
	if variant is not None \
			and view.image.placements[variant].size_code != NONE:
		limit = min(limit, first + size_bits(view, variant) // BITS_PER_BYTE)
	if count is None:
		count = _count(view, run)
	if not 0 <= at < min(count, max(0, limit - first) // width):
		return 0
	start = first + at * width
	if field != NONE:
		return _value_in(view, field, start + base)
	piece = view.buffer[view.at + start:view.at + start + width]
	return int.from_bytes(piece, _order(view, run), signed=placement.signed)


def _element_below(view: View, run: int, at: int, field: int, base: int,
		frame: int) -> int:
	"""`_element` of a run in the struct `frame` bytes in, read over that
	struct's own view, and 0 where the frame does not hold it (26.1939)."""
	image  = view.image
	member = next((index for index, (_, arms) in image.arms.items()
	               if any(chosen == run for _, chosen, _ in arms)), run)
	owner  = next(number for number, shape in enumerate(image.structs)
	              if shape.first_placement <= member
	              < shape.first_placement + shape.placement_count)
	least = image.structs[owner].size_min_bits
	room  = view.limit - view.at - frame
	if room < 0 or least != NONE and room * BITS_PER_BYTE < least:
		return 0
	return _element(View(image, view.buffer, owner, view.at + frame, view.limit,
	                     {}), run, at, field, base)


#: How many elements of no bytes a run may pass, beside eight for each byte of
#: its frame: `traverse.EMPTIES`, repeated as the opcodes are (26.1897).
EMPTIES = 65536


def element_steps(view: View, index: int, at: int, size: int, nth: int) -> bool:
	"""Whether a counted run's walk goes on past element `nth`, `size` bytes
	at `at`: the frame holds it, and it has bytes or is one that may have none
	between two that do (26.1897)."""
	if at + size > view.limit:
		return False
	if size:
		return True
	return index in view.image.passes_empty \
		and nth < 8 * (view.limit - view.at) + EMPTIES


def element_starts(view: View, index: int, at: int) -> bool:
	"""Whether an element may start at `at`: before the frame's end, or on it
	where one of no bytes may stand there."""
	return at < view.limit \
		or at == view.limit and index in view.image.passes_empty


def child_args(view: View, index: int, nth: int | None = None) -> dict[int, int]:
	"""What the parent hands the nested member at `index` (0068), as element
	`nth` where that is a run (26.1897).

	Each program is the parent's expression, so it is evaluated over the
	parent's view, before descending -- the value a caller would have
	passed to `acquire` had the child been the top. Empty for a member
	whose type takes none, which is what a sub-view always had. `remaining`
	in one is from the member's start, as in its size (26.1770).
	"""
	if index in view.image.unhanded:
		raise Unhanded(f"the image does not say what placement {index} hands")
	return {parameter: _held(view.image, parameter, _evaluate(
		view, code, lambda: _remaining_start(view, index), nth=nth))
	        for parameter, code in view.image.arguments.get(index, ())}


def _held(image: Image, parameter: int, value: int) -> int:
	"""A handed value, held to what its parameter can hold (26.904).

	The range is proved by reading a `[min]` or a `[max]`, which are checks,
	so a message that breaks one arrives here out of range. Every reader
	holds it there, for `traverse.handed_range`'s reason: the child is empty
	and `validate` refuses the message for the broken rule.
	"""
	placement = image.placements[parameter]
	bits      = placement.size_bits
	if bits >= 64:
		return value
	if placement.signed:
		return max(-(1 << (bits - 1)), min((1 << (bits - 1)) - 1, value))
	return max(0, min((1 << bits) - 1, value))


def argument(view: View, index: int) -> int:
	"""The value a caller supplied for a `parameter` member (0050).

	`Unsupplied` rather than a zero where the caller gave none, and that is
	the whole point of the construct being an argument: the layout after a
	`[stream]` parameter is a function of it, so a value nobody supplied is
	a layout nobody chose. `acquire` refuses a short argument list at the
	door; this refuses it again at the point of use, so a View assembled by
	hand -- which the sub-view paths and the tests both do -- cannot get a
	defaulted answer either.
	"""
	if index not in view.args:
		raise Unsupplied(f"placement {index} is an argument no caller "
		                 f"supplied")
	return view.args[index]


def is_run(image: Image, index: int) -> bool:
	"""Whether a placement holds several values rather than one.

	Three spellings reach the same shape -- a sized run, a fixed array, a
	repeated record -- and the question is asked in three places: both
	scalar accessors refuse one, and `document._store` has to choose a
	writer for a checksum tag that is spelled `u8 crc[4]` (26.579). It is
	named once because a second copy of the condition is a second thing to
	be wrong, and the editor's branch going one way while `write_scalar`
	refuses the other is the drift that would cost most.
	"""
	placement = image.placements[index]
	return (placement.size_code != NONE or placement.array_count != NONE
	        or placement.repeat_code != NONE)


def read_scalar(view: View, index: int) -> int:
	"""One member's value, bounds-checked against the frame.

	Bit-packed members are read from the bytes they straddle, most
	significant bit first where the schema says so, which is the one place a
	walker has to know something an offset table cannot say on its own.
	"""
	if index & PROGRAM and index != NONE:
		# An arm row's `selects` where no placement names the field: a
		# nested struct places it, and a program reads it (26.1393).
		return _evaluate(view, index & ~PROGRAM)
	placement = view.image.placements[index]

	# An ARGUMENT, not bytes (0050). First of everything here, because the
	# row below this line describes a member the message does not carry: its
	# `offset_bits` is where the NEXT member begins, so every reader past
	# this point would answer with that member's first byte -- a wrong value
	# that reads exactly like a right one, which is the failure 26.32 rates
	# worst and the reason every backend refused the construct until it
	# could carry one.
	if placement.parameter:
		return argument(view, index)

	if placement.radix:
		return parse_digits(view, index)

	# A run is not a scalar, however few bytes it happens to hold. This used
	# to answer one -- `u8 name[n]` over "hello" came back as 448378203247,
	# the five bytes as an integer -- because the width fitted and nothing
	# asked whether the result meant anything. The C walker refused it, and
	# the differential between the two is what surfaced the disagreement;
	# `read_bytes` is the reader for these, and every probe that wants one
	# already calls it.
	if is_run(view.image, index):
		raise Refused(f"placement {index} is a run, not a scalar; its bytes "
		              f"are `read_bytes`")

	# A varint *is* a scalar, and its value is what it encodes rather than the
	# bytes it is written in. Falling through read those bytes as an integer:
	# `ac 02` came back as 44034 where leb128 says 300. The byte-run question
	# with the opposite answer -- a run has no single value and is refused, a
	# varint has one -- and decoding is what every compiled backend's `_get`
	# does.
	if index in view.image.varints:
		varint_admissible(view, index)
		return varint(view, index)[1]

	# A delimited member is a byte run whose end the data decides, so it has
	# no more of a value than a counted one has. This answered `"GET "` as
	# 1195725856 -- the third construct to reach here as bits where the walk's
	# public answer wants values, and the second to be settled by refusing.
	# `read_bytes` is its reader, and the C walker cannot give it a number
	# either.
	if index in view.image.delimiters and placement.type_struct == NONE:
		raise Refused(f"placement {index} ends at a delimiter, so its bytes "
		              f"are `read_bytes`")

	# A variant is a shape the discriminant chooses, not a number. This read
	# the selected arm's bytes as an integer -- a two-byte arm came back as
	# 43707 and an eight-byte one as 4822678189205111 -- for the same reason
	# a byte run did: the width fitted and nothing asked whether the result
	# meant anything. The fifth construct to reach here as bits, and the
	# third settled by refusing; the arm is what has a value, and it has its
	# own placement to be read through.
	if index in view.image.arms:
		raise Refused(f"placement {index} is a variant, not a scalar; the arm "
		              f"the discriminant selects is what holds a value")

	start = offset_bits(view, index)
	width = content_bits(view, index)
	if width <= 0 or width > 64:
		raise Refused(f"a {width}-bit scalar is not one to read")

	end = start + width
	if view.at * BITS_PER_BYTE + end > frame_end(view, index) * BITS_PER_BYTE:
		raise Unreached("the frame does not reach this member")
	return _read_at(view, index, start, width)


def write_scalar(view: View, index: int, value: int) -> None:
	"""Store one member's value, bounds- and range-checked.

	`read_scalar`'s mirror, and it refuses exactly what that refuses: a run,
	a varint, a delimited member and a variant have no single value to read
	and none to write either, and each says so in the same terms. A text
	number is refused too, and separately: `parse_digits` reads one, and
	writing it back is an encoding rather than a store -- the digits may need
	a different count than the ones there.

	**The range is checked rather than truncated.** Storing 70000 in a `u16`
	is a schema violation, and a writer that masked it would put a number in
	the message that the schema says cannot be there, which is the one thing
	an editor must not do quietly.

	This says nothing about whether the *schema* permits the write. That is
	`mutate`, it lives in the capability vectors, and it is the editor's to
	ask before calling this (26.178).
	"""
	placement = view.image.placements[index]
	if placement.radix:
		raise Refused(f"placement {index} is a text number; writing one is an "
		              f"encoding rather than a store")
	if is_run(view.image, index):
		raise Refused(f"placement {index} is a run, not a scalar")
	if index in view.image.varints:
		raise Refused(f"placement {index} is a varint; its width depends on "
		              f"the value, so a store may not fit where it sits")
	if index in view.image.delimiters and placement.type_struct == NONE:
		raise Refused(f"placement {index} ends at a delimiter, so its extent "
		              f"is not the schema's to keep")
	if index in view.image.arms:
		raise Refused(f"placement {index} is a variant, not a scalar")

	start = offset_bits(view, index)
	width = content_bits(view, index)
	if width <= 0 or width > 64:
		raise Refused(f"a {width}-bit scalar is not one to write")

	if view.at * BITS_PER_BYTE + start + width \
			> frame_end(view, index) * BITS_PER_BYTE:
		raise Refused("the frame does not reach this member")

	# Packed decimal is range-checked on what it *stores*, not on what the
	# bits could hold: `bcd2 [bits = 7]` reaches 79 and not 127, because 80
	# encodes to 0x80 and the field is seven bits. C says the same number in
	# a `_MAX` macro; here it falls out of encoding and then measuring, which
	# needs no second statement of the rule.
	stored = _encoded(value, placement)
	low, high = _range(width, placement.signed)
	if placement.text_flags & BCD:
		if value < 0 or stored > high:
			raise Refused(f"{value} does not fit a {width}-bit packed decimal "
			              f"member of {placement.radix_digits} digit(s)")
	elif not low <= value <= high:
		raise Refused(f"{value} does not fit a {width}-bit "
		              f"{'signed' if placement.signed else 'unsigned'} member "
		              f"({low} to {high})")

	# A view may be over `bytes`, which the read path is happy with and this
	# is not. Said here rather than discovered at the store: mypy names it
	# ("unsupported target for indexed assignment"), and without the check
	# the caller gets a `TypeError` from inside the walker instead of a
	# refusal saying what it needs.
	buffer = view.buffer
	if not isinstance(buffer, bytearray):
		raise Refused("this view is over immutable bytes; a write needs a "
		              "`bytearray`")

	_write_at(buffer, view, index, start, width, stored)


def scalar_range(view: View, index: int) -> tuple[int, int] | None:
	"""The values `write_scalar` would store in this member, lowest and
	highest -- the same width, sign and packed-decimal rule, asked before a
	write rather than learned from a refusal. An editor's number field
	refuses at the key what the store would refuse after Enter (26.1114).
	None where the member is not a scalar a write could reach."""
	placement = view.image.placements[index]
	try:
		width = content_bits(view, index)
	except Refused:
		return None
	if width <= 0 or width > 64:
		return None
	low, high = _range(width, placement.signed)
	if placement.text_flags & BCD:
		# What the digits store, not what the bits hold: `bcd2 [bits = 7]`
		# reaches 79. The largest number whose nibbles fit under `high`:
		# keep each nibble of `high` from the top while it is a digit, and
		# at the first that is not, 9 from there down. Checked against
		# `_encoded`, which `write_scalar` measures with, and no bound at
		# all where the two disagree rather than a wrong one.
		digits = placement.radix_digits or 0
		top = 0
		for nibble in f"{high:x}":
			if int(nibble, 16) > 9:
				top = int(f"{top}{'9' * (len(f'{high:x}') - len(str(top)))}")
				break
			top = top * 10 + int(nibble, 16)
		if digits:
			top = min(top, 10 ** digits - 1)
		try:
			fits = _encoded(top, placement) <= high
		except (Refused, ValueError):
			fits = False
		return (0, top) if fits else None
	return low, high


def _range(width: int, is_signed: bool) -> tuple[int, int]:
	if is_signed:
		return -(1 << (width - 1)), (1 << (width - 1)) - 1
	return 0, (1 << width) - 1


def _write_at(buffer: bytearray, view: View, index: int, start: int,
		width: int, value: int) -> None:
	"""`_read_at` backwards, and split out for the same reason it was.

	The buffer is passed rather than read off the view because only the
	caller has established that it is writable.
	"""
	placement = view.image.placements[index]
	raw = value & ((1 << width) - 1)		# two's complement for a negative

	if start % BITS_PER_BYTE == 0 and width % BITS_PER_BYTE == 0:
		first = view.at + start // BITS_PER_BYTE
		size  = width // BITS_PER_BYTE
		buffer[first:first + size] = raw.to_bytes(size, _order(view, index))
		return

	# Bit-packed: read the bytes the value touches, clear its bits, put it
	# back. The block covers whole bytes, so the value sits `after` bits from
	# its end -- the same arithmetic the read does, in the other direction.
	end   = start + width
	first = start // BITS_PER_BYTE
	last  = (end + BITS_PER_BYTE - 1) // BITS_PER_BYTE
	span  = buffer[view.at + first:view.at + last]

	# `situ_bits_set_lsb`'s mirror, and here for 26.223's reason rather than
	# because a test asked: a transformation on the way in and its inverse on
	# the way out are one fact, and fixing only the direction the evidence
	# came from leaves the other silently wrong.
	if placement.bit_order == LSB_FIRST:
		skip = start - first * BITS_PER_BYTE
		mask = ((1 << width) - 1) << skip
		acc  = int.from_bytes(span, "little")
		acc  = (acc & ~mask) | (raw << skip)
		buffer[view.at + first:view.at + last] = \
			acc.to_bytes(last - first, "little")
		return

	block = int.from_bytes(span, "big")
	after = last * BITS_PER_BYTE - end
	mask  = ((1 << width) - 1) << after
	block = (block & ~mask) | (raw << after)
	buffer[view.at + first:view.at + last] = \
		block.to_bytes(last - first, "big")


def _read_at(view: View, index: int, start: int, width: int) -> int:
	"""One value of `width` bits at `start`, in the member's own terms.

	Split out of `read_scalar` because an element of a run is the same read
	at a different offset, and two spellings of "how do these bits become a
	number" is how a backend and its own run accessor once disagreed.
	"""
	return _decoded(_stored_at(view, index, start, width),
	                view.image.placements[index])


def _stored_at(view: View, index: int, start: int, width: int) -> int:
	"""`_read_at` before packed decimal is decoded: the bits as stored,
	which is where a nibble above nine can still be seen (26.1138)."""
	placement = view.image.placements[index]
	end = start + width
	if view.at * BITS_PER_BYTE + end > frame_end(view, index) * BITS_PER_BYTE:
		raise Refused("the frame does not reach this value")

	if start % BITS_PER_BYTE == 0 and width % BITS_PER_BYTE == 0:
		first = view.at + start // BITS_PER_BYTE
		raw   = view.buffer[first:first + width // BITS_PER_BYTE]
		return _signed(int.from_bytes(raw, _order(view, index)), width,
		               placement.signed)

	# Bit-packed: gather the bytes the value touches and shift it out. The
	# block covers whole bytes, so the value sits `after` bits from its end.
	#
	# **Which end depends on `bit_order`**, and this read was msb-first
	# whatever the image said until 2026-09-04. C picks between
	# `situ_bits_get_msb` and `situ_bits_get_lsb` on the same field, and for
	# `u3 low; u5 high;` over `0xAB` under `lsb_first` it answers 3 and 21
	# where this answered 5 and 11. The image has carried `bit_order` since
	# it was written; nothing here consulted it, and the one schema in the
	# tree that declares `lsb_first` is a `register`, which is the one kind
	# no walk acquires (26.224).
	first = start // BITS_PER_BYTE
	last  = (end + BITS_PER_BYTE - 1) // BITS_PER_BYTE
	block = int.from_bytes(view.buffer[view.at + first:view.at + last], "big")
	if placement.bit_order == LSB_FIRST:
		bits = _bits_lsb(block, last - first, start - first * BITS_PER_BYTE,
		                 width)
	else:
		bits = (block >> (last * BITS_PER_BYTE - end)) & ((1 << width) - 1)
	return _signed(bits, width, placement.signed)


def within_pin(view: View, index: int) -> bool:
	"""Whether the length a message declares fits the `[size = N]` its member
	is pinned to. The reads are clamped to the pin (0039), so only a check
	can see one that is longer; the four backends made it (26.1380). And
	whether the frame holds all N bytes, filled or not: what follows begins
	behind them (26.1417)."""
	placement = view.image.placements[index]
	if not placement.pinned or placement.size_max_bits == NONE \
			or placement.size_code == NONE or index in view.image.arms \
			or _sizes_in_bytes(view.image, placement.size_code) \
			or placement.element_bits == NONE:
		return True
	if placement.located_code == NONE and view.at * BITS_PER_BYTE \
			+ offset_bits(view, index) + placement.size_max_bits \
			> view.limit * BITS_PER_BYTE:
		return False
	count = _evaluate(view, placement.size_code,
	                  lambda: _remaining_start(view, index), length=True)
	return count * placement.element_bits <= placement.size_max_bits


def bcd_valid(view: View, index: int) -> bool:
	"""Whether a packed-decimal member's nibbles are all digits.

	The backends' `bcd_valid`, asked where they ask it -- in `validate`,
	after the member's enum and before its bounds -- because the getter
	decodes whatever the nibbles hold (see `_decoded`) and cannot report
	one above nine. Neither walker asked, so DS1307's `year` holding 0xff
	validated clean here while all four refused it (26.1138). True for a
	member that is not packed decimal.
	"""
	placement = view.image.placements[index]
	if not placement.text_flags & BCD:
		return True
	# A run, every byte of it: `_bcd_run_check` in C (26.1379).
	if (placement.array_count != NONE or placement.size_code != NONE) \
			and placement.element_bits % BITS_PER_BYTE:
		# One digit an element, which may start inside a byte (26.1837).
		first = offset_bits(view, index)
		width = placement.element_bits
		# Each read before any is judged, so a run cut short is refused.
		digits = [_stored_at(view, index, first + at * width, width)
		          for at in range(_count(view, index))]
		return all(digit <= 9 for digit in digits)
	if placement.array_count != NONE or placement.size_code != NONE:
		start = view.at + offset_bits(view, index) // BITS_PER_BYTE
		width = size_bits(view, index)
		if placement.size_code == NONE and placement.element_bits != NONE:
			width = placement.array_count * placement.element_bits
		last  = frame_end(view, index)
		end   = min(last, start + width // BITS_PER_BYTE)
		# One placed by `at` that the message does not hold states nothing
		# of its digits, and its accessor refuses it (26.1842).
		if placement.located_code != NONE \
				and start + width // BITS_PER_BYTE > last:
			return True
		return all(held >> 4 <= 9 and held & 0xF <= 9
		           for held in view.buffer[start:end])
	stored = _stored_at(view, index, offset_bits(view, index),
	                    content_bits(view, index))
	return all((stored >> (4 * digit)) & 0xF <= 9
	           for digit in range(placement.radix_digits or 0))


def marker_order(view: View) -> Literal["little", "big"]:
	"""The byte order a marker in this struct states (26.576).

	`endian_marker` resolves byte order from a value in the data, which is
	the whole of section 8.3's argument for the construct: TIFF's first two
	bytes say which order the rest of the file uses. The generated C reads
	it and branches --
	`is_little(view) ? situ_get_le16(...) : situ_get_be16(...)` -- and this
	walker did not, so every field of a little-endian TIFF came back
	byte-swapped. `magic [must_eq = 42]` read 10752 and `ifd_offset` read
	335544320 where the file says 20.

	The marker is read BIG-ENDIAN whatever it turns out to say, because it
	is what decides byte order and so cannot be read in the order it is
	about. `walker/report.py` already did exactly this for its own
	`little=` line; what it did not do was tell the scalar reader.

	Public since 26.597, when a second caller arrived: the editor has to
	tell a reader what a marker row holds, and the alternative was a
	second comparison of the held value against `image.markers` -- which
	is the shape `chosen_arm` was extracted to stop (26.578).

	The marker among this struct's own members, which is where both
	schemas that have one put it -- measured, and the only two in the
	corpus. A governed member with no marker in scope REFUSES rather than
	falling back to big: a wrong order is silently wrong data, which is the
	failure this whole entry is about.
	"""
	image = view.image
	members = image.members(image.structs[view.struct])
	found = [index for index in members if index in image.markers]
	if not found:
		raise Refused(
			"this member's byte order comes from a marker and no marker is "
			"among its struct's members")

	index = found[0]
	# Handed in (`parameter magic order;`): the caller's marker as the
	# caller read it, which is the value the argument carries.
	if image.placements[index].parameter:
		return "little" if says_little(image, index, argument(view, index)) \
			else "big"
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	width = size_bits(view, index) // BITS_PER_BYTE
	if start + width > view.limit:
		raise Refused("the frame does not reach the byte-order marker")

	held = int.from_bytes(view.buffer[start:start + width], "big")
	return "little" if says_little(image, index, held) else "big"


def says_little(image: Image, index: int, held: int) -> bool:
	"""Whether a marker value is one of the literals that say little.

	One literal, or several where a format writes more than one for an
	order -- pcap's microsecond and nanosecond magics (26.975).
	"""
	return held == image.markers[index] \
		or held in image.markers_also.get(index, ())


def _order(view: View, index: int) -> Literal["little", "big"]:
	"""Which end this member's bytes start at.

	`endian native` is the *host's* order and not a synonym for big: netlink
	is the format whose byte order is the sending machine's, and reading it
	as big-endian is how this walker first disagreed with C about
	`nlmsg_len`. A walk on a machine of the other endianness would have seen
	the mirror of that bug, which is the argument for the marker construct
	rather than for `native` (26.81).

	The marker case is asked FIRST, because a governed placement carries
	whatever endianness the struct was written with as well -- so a check
	on `placement.endian` answers before the marker is consulted and the
	marker never gets a say.
	"""
	placement = view.image.placements[index]
	if placement.marker_governed:
		return marker_order(view)
	if placement.endian == LITTLE:
		return "little"
	if placement.endian == NATIVE:
		return "little" if sys.byteorder == "little" else "big"
	return "big"


#: `image_bit_order`: 0 unset, 1 msb_first, 2 lsb_first.
LSB_FIRST = 2


def _bits_lsb(block: int, span: int, skip: int, width: int) -> int:
	"""`situ_bits_get_lsb`, over a block already assembled big-endian.

	The runtime assembles the span the other way round -- earlier bytes carry
	the *less* significant bits -- so the two agree once the block is
	reversed. Reversing here rather than assembling twice keeps one read of
	the buffer, which is what `_read_at` is split out to have.
	"""
	little = int.from_bytes(block.to_bytes(span, "big"), "little")
	return (little >> skip) & ((1 << width) - 1)


#: `text_flags` value 2 on a fixed-width text number: `[padded]` (26.948).
#: The same bit is `[trim]` on a delimited member (`TRIMMED` below);
#: wellformed refuses each attribute in the other's place.
TEXT_PADDED = 2

#: The same bit on a DELIMITED member: `[trim]`.
TRIMMED = TEXT_PADDED

#: What `[trim]` removes where the image carries no set: HTTP's OWS and
#: SIP's LWS, and deliberately not `isspace`, which is locale dependent and
#: includes CR, LF, VT and FF -- three of which are framing in the protocols
#: this default is for.
#:
#: A default rather than the answer, and the comment below said why while
#: this was the answer: a schema states its set with `whitespace`, the image
#: carries it, and this is what an image written before that section means.
OWS = (0x20, 0x09)


def trim_span(view: View, index: int, content: int) -> tuple[int, int]:
	"""Where a delimited member's value starts inside its span, and how long.

	`[trim]` says whitespace at either end is framing rather than value. The
	member's *span* is unchanged -- the bytes are still there and still
	partition the struct -- and only what is handed to a caller shrinks,
	which is why this is applied to the answer and not to the extent. C says
	the same thing in two accessors, `situ_trim_start` shifting the pointer
	and `situ_trim_len` shortening the length.

	Both numbers, because a length alone cannot say which bytes: the probe
	wants the second and an owned value wants the span. One derivation, since
	a second copy of "what does `[trim]` remove" is how two readers of one
	attribute start disagreeing -- and `digits_of` is the second reader:
	it parsed a trimmed text number untrimmed, so JSON's `1` after a
	space or a CR was no number to this walk while all four backends and
	the C walker read 1 (26.1137).
	"""
	placement = view.image.placements[index]
	if not placement.text_flags & TRIMMED:
		return 0, content
	start = view.at + offset_bits(view, index) // 8
	data  = view.buffer[start:start + content]
	# The MEMBER's set: `whitespace` is per file and an imported struct is
	# written against its own file's. `OWS` where the image carries no row,
	# which is a member the schema did not trim or an image written before
	# the section was keyed this way.
	removes = view.image.whitespace.get(index, OWS)
	head    = 0
	while head < len(data) and data[head] in removes:
		head += 1
	tail = len(data)
	while tail > head and data[tail - 1] in removes:
		tail -= 1
	return head, tail - head


#: `text_flags` bit 3: the value is packed decimal, a digit per nibble.
BCD = 1 << 3


def _decoded(value: int, placement: "Placement") -> int:
	"""Packed decimal read as the number its nibbles spell.

	The same omission `_signed` records one axis over, and found the same
	way: the image did not carry it, so this walker read `bcd2 seconds`
	holding 0x45 as **69** where the generated C read **45** -- and then
	refused a valid DS1307 reading against `[max = 59]` that C accepted.
	Neither differential could see it: `codegen/differ` skips a BCD member
	outright, so C's side of the comparison never mentions one and the
	intersection the walker is held to never contains it (26.222).

	**`situ_bcd_decode` verbatim, including what it does with a nibble above
	nine.** The runtime multiplies out whatever the nibbles hold --
	`value * 10 + nibble` for `digits` of them -- so `0x2F` at two digits is
	35, not a refusal. The first version of this stopped at such a nibble on
	the reasoning that the bytes can hold what the format cannot mean, and
	the differential caught it on the fourth random buffer: the walker said
	`day 0` where C said `day 35`. That reasoning may even be better; it is
	not what the four backends do, and a fifth description inventing its own
	answer for malformed input is the whole defect this function exists to
	repair.
	"""
	if not placement.text_flags & BCD:
		return value

	out = 0
	for shift in range((placement.radix_digits or 0) - 1, -1, -1):
		out = out * 10 + ((value >> (4 * shift)) & 0xF)
	return out


def _encoded(value: int, placement: "Placement") -> int:
	"""`_decoded`'s mirror: `situ_bcd_encode`, verbatim.

	Needed because fixing only the read side broke the walker's own round
	trip. Before packed decimal was carried at all, read and write were both
	raw and agreed with each other while both disagreed with C; teaching the
	reader to decode without teaching the writer to encode left `write 45`
	storing 0x2D and `read` answering 33 (26.223).
	"""
	if not placement.text_flags & BCD:
		return value

	packed = 0
	for digit in range(placement.radix_digits or 0):
		packed |= (value % 10) << (4 * digit)
		value //= 10
	return packed


def _signed(value: int, width: int, is_signed: bool) -> int:
	"""Two's complement, where the image says the value is signed.

	The image did not carry signedness at all until this walker read a BMP
	and disagreed with C about `i32 width` -- 3136328947 against
	-1158638349, one set of bits under two readings. Which of those is right
	is not something a walk can infer from the bytes, so it is a fact the
	image has to state (26.81).
	"""
	if not is_signed or width <= 0:
		return value
	sign = 1 << (width - 1)
	return value - (1 << width) if value & sign else value


def read_bytes(view: View, index: int) -> bytes:
	"""A member's bytes, for the runs and arrays that have no scalar value."""
	# A parameter has none. Its offset is the next member's, so the obvious
	# fall-through hands back that member's first bytes under this member's
	# name -- the same wrong answer `read_scalar` refuses, in the reader a
	# caller reaches for when the value one refuses (0050).
	if view.image.placements[index].parameter:
		raise Refused(f"placement {index} is an argument, so it has no "
		              f"bytes in the message; its value is `read_scalar`")
	start = offset_bits(view, index)
	width = content_bits(view, index)
	if start % BITS_PER_BYTE:
		raise Refused("a byte run that does not start on a byte")
	if width % BITS_PER_BYTE:
		raise Refused("a byte run that is not a whole number of bytes")
	first = view.at + start // BITS_PER_BYTE
	last  = first + width // BITS_PER_BYTE
	if last > view.limit:
		raise Refused("the frame does not reach this run")
	# Copied, like every other run this module hands out as a value: the
	# buffer may be a `bytearray`, and a slice of one is a `bytearray` that
	# follows the caller's later writes. Three sites here already spelled it
	# `bytes(...)` and three did not, which nothing could see while mypy
	# promoted the two to one type.
	return bytes(view.buffer[first:last])


def write_bytes(view: View, index: int, value: bytes) -> None:
	"""`read_bytes` backwards, at the same length and no other.

	A run is what a file editor most often edits -- a payload, a name, a
	magic -- and a run written at the length it already has moves nothing,
	which puts it in the same class as a fixed scalar written in place
	(0034's first row) rather than in the shifting one.

	**The length is the whole guard here.** A shorter or longer value is a
	layout change however it is spelled, so it is refused by count rather
	than left for the caller's own check: `read_bytes` says how many bytes
	are there and this writes exactly that many.
	"""
	start = offset_bits(view, index)
	width = content_bits(view, index)
	if start % BITS_PER_BYTE:
		raise Refused("a byte run that does not start on a byte")
	if width % BITS_PER_BYTE:
		raise Refused("a byte run that is not a whole number of bytes")

	first = view.at + start // BITS_PER_BYTE
	last  = first + width // BITS_PER_BYTE
	if last > view.limit:
		raise Refused("the frame does not reach this run")

	size = width // BITS_PER_BYTE
	if len(value) != size:
		raise Refused(f"this run is {size} byte(s) and the value is "
		              f"{len(value)}; changing a run's length moves what "
		              f"follows it")

	buffer = view.buffer
	if not isinstance(buffer, bytearray):
		raise Refused("this view is over immutable bytes; a write needs a "
		              "`bytearray`")
	buffer[first:last] = value


def scan(view: View, index: int) -> tuple[int, bool, int]:
	"""How far a delimited member reaches, whether it was terminated, and
	how long the delimiter that ended it was.

	The first two are separate on purpose, and the C runtime says why: a
	member whose delimiter is absent is *truncated*, not empty, and a getter
	is not the place to decide what to do about that.

	The third exists because `until "," | "]" | "}"` makes the delimiter's
	length a property of the MESSAGE. The span includes the delimiter, so a
	caller that added a constant would place the next member wrongly on two
	of the three -- and only where the alternatives differ in length, which
	is the kind of thing a corpus finds a year later. Zero where nothing
	terminated it.

	Naive matching, as the runtime does it, and the same tie-break: the
	earliest offset wins, and the longest alternative at that offset --
	`"\r"` and `"\r\n"` can match in the same place, and taking the
	shorter would leave the newline as the next member's first byte.
	"""
	delims = view.image.delimiters.get(index)
	if not delims:
		raise Refused(f"placement {index} has no delimiter in this image")
	quote, escape, cap = view.image.delimiter_rules.get(index, (NONE, NONE, NONE))

	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	limit = max(0, _arm_limit(view, index, start) - start)
	if cap != NONE:
		limit = min(limit, cap)

	data   = view.buffer[start:start + limit]
	shortest = min(len(one) for one in delims)
	quoted, at = False, 0
	while at + shortest <= len(data):
		byte = data[at]
		if escape != NONE and byte == escape:
			at += 2			# the next byte is content, whatever it is
			continue
		if quote != NONE and byte == quote:
			quoted = not quoted
			at += 1
			continue
		if not quoted:
			took = max((len(one) for one in delims
			            if data[at:at + len(one)] == one), default=0)
			if took:
				return at, True, took
		at += 1
	return limit, False, 0


def varint_run_count(view: View, index: int) -> int:
	"""How many varints a run holds.

	The count the message declares, for `uvar v[n]`. For the bare `uvar
	v[remaining]` the frame says how many BYTES and nothing says how many
	varints, so the count is the whole ones from the run's start to the end
	of the view: one the frame cuts short is not counted, and
	`counted_run_fits` refuses that frame instead (26.742). The four
	backends emit the same walk in `_count`.
	"""
	placement = view.image.placements[index]
	if not _sizes_in_bytes(view.image, placement.size_code):
		# Bounded at the leaf, as `run_count` bounds a run of records and
		# the backends bound every leaf (14.2b): a five-byte `uleb` count
		# past 32 bits read 34359737172 here and 2147483647 in all four
		# (26.1142).
		return min(max(_count(view, index), 0),
		           _count_most(view.image, placement.size_code))
	rules = view.image.varint_rules.get(index)
	if rules is None:
		raise Refused(f"placement {index} has no varint rules in this image")
	at   = view.at + offset_bits(view, index) // BITS_PER_BYTE
	seen = 0
	while at < view.limit:
		try:
			consumed, _ = decode_varint(view, at, *rules)
		except Refused:
			break
		at   += consumed
		seen += 1
	return seen


def _varint_run_bits(view: View, index: int) -> int:
	"""How far a run of varints reaches, in bits.

	`uvar v[n]` holds `n` varints of 1 to `max_bytes` each, so its extent
	is the sum of their own lengths and not the count times anything.
	There is no stride to multiply by, which is exactly why
	`project.md` documents the construct's `access` as Sequential.

	A run that stops early stops, as the single-element branch above
	does: a truncated element ends the walk and the extent is the bytes
	actually there, so a short frame is reported by whatever reads the
	extent rather than refused here. The lax reader again.

	`varint_run_at` is the element reader beside it; this is the one the
	offset chain needs.
	"""
	rules = view.image.varint_rules.get(index)
	if rules is None:
		raise Refused(f"placement {index} has no varint rules in this image")

	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	at    = start
	seen  = 0
	count = varint_run_count(view, index)

	while seen < count:
		if at >= view.limit:
			break
		try:
			consumed, _ = decode_varint(view, at, *rules)
		except Refused:
			break
		at   += consumed
		seen += 1
	return (at - start) * BITS_PER_BYTE


def varint_run_at(view: View, index: int, element: int) -> int:
	"""The `element`th value of a run of varints.

	`read_scalar` refuses a run and `read_bytes` hands back its bytes
	undecoded, so without this the walker could say how far a run reached
	and not what was in it -- while all four backends emit an `_at`. The
	walk is the documented cost: an element's offset is the sum of the
	lengths before it.
	"""
	rules = view.image.varint_rules.get(index)
	if rules is None:
		raise Refused(f"placement {index} has no varint rules in this image")
	if not is_run(view.image, index):
		raise Refused(f"placement {index} is one varint, not a run; `varint` "
		              f"reads it")

	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	at    = start
	count = varint_run_count(view, index)

	for seen in range(count):
		if at >= view.limit:
			break
		consumed, raw = decode_varint(view, at, *rules)
		# Each it passes, as each backend's `_at` refuses one on the way.
		if index in view.image.varint_minimal \
				and consumed != _minimal_length(view, index, raw):
			raise Refused(
				f"placement {index}[{seen}] is encoded in "
				f"{consumed} bytes and needs "
				f"{_minimal_length(view, index, raw)}; `minimal` "
				f"admits one encoding")
		if seen == element:
			return _varint_transform(view, index, raw)
		at += consumed
	raise Refused(f"element {element} is past the {count} this run holds")


#: The image's code for a marked integer, and its table: `(direct, first,
#: widths, big, mask)`. `ast.MARKED` says what each is.
MARKED = {
	200: (0x80, 0x81, (1, 2, 3, 4, 5, 6, 7, 8), True, 0xFF),
	201: (0xFD, 0xFD, (2, 4, 8), False, 0xFF),
	202: (0xFB, 0xFC, (2, 3, 8), False, 0xFF),
	203: (24, 24, (1, 2, 4, 8), True, 0x1F),
	227: (126, 126, (2, 8), True, 0x7F),
}

#: The image's code for a BER tag number, and the base of HPACK's: the code
#: less this is its prefix.
BERTAG = 204
HPACK  = 210

#: The rest of the image's codes (26.925). `LEBPREFIX` is a base like HPACK's.
SLEB128      = 205
EBML         = 206
EBML_ID      = 207
UTF8         = 208
BIJECTIVE128 = 209
LEBPREFIX    = 220
#: This and its `max_bits`, 8 to 32: the number may be longer than the image's
#: byte for the longest can say (26.2115).
LACING       = 220


def prefix_of(terminal: int) -> int | None:
	"""How many bits of its first byte a prefixed integer has, if it is one."""
	if terminal == BERTAG:
		return 5
	return terminal - HPACK if HPACK < terminal <= HPACK + 8 else None


def lebprefix_of(terminal: int) -> int | None:
	"""How many bits of a shared first byte a `lebprefix` number has."""
	return terminal - LEBPREFIX if LEBPREFIX < terminal <= LEBPREFIX + 6 \
		else None


def lacing_of(terminal: int) -> int | None:
	"""How many bits a `lacing` number may have, if it is one."""
	return terminal - LACING if LACING + 8 <= terminal <= LACING + 32 \
		else None


def own_form(data: bytes, terminal: int) -> tuple[int, int] | None:
	"""A number of a form whose first bytes say how it ends: its size and
	value, `None` where this is no such form. A signed one is its zigzag form,
	as every read of a signed varint is."""
	prefix = lebprefix_of(terminal)
	lacing = lacing_of(terminal)
	if terminal not in (SLEB128, EBML, EBML_ID, UTF8, BIJECTIVE128) \
			and prefix is None and lacing is None:
		return None
	if not data:
		raise Refused("the buffer ends mid-varint")

	if lacing is not None:
		held = 0
		for i, byte in enumerate(data):
			held += byte
			if held >> lacing:
				raise Refused(f"a number of {lacing} bits is past them")
			if byte != 0xFF:
				return i + 1, held
		raise Refused("the buffer ends mid-varint")

	if terminal in (EBML, EBML_ID):
		size = 9 - data[0].bit_length() if data[0] else 0
		if not 0 < size <= len(data):
			raise Refused("the buffer ends mid-varint")
		held = int.from_bytes(data[:size], "big")
		return size, held if terminal == EBML_ID \
			else held & ((1 << (7 * size)) - 1)

	if terminal == UTF8:
		if data[0] < 0x80:
			return 1, data[0]
		size = 8 - (data[0] ^ 0xFF).bit_length()
		if not 2 <= size <= min(7, len(data)) or any(
				byte & 0xC0 != 0x80 for byte in data[1:size]):
			raise Refused("the buffer ends mid-varint")
		held = data[0] & (0x7F >> size)
		for byte in data[1:size]:
			held = (held << 6) | (byte & 0x3F)
		return size, held

	held = 0
	for i, byte in enumerate(data):
		group = byte & 0x7F
		if terminal == SLEB128:
			if i == 9 and group not in (0, 0x7F):
				break
			held |= group << (7 * i)
			if not byte & 0x80:
				if byte & 0x40:
					held -= 1 << (7 * (i + 1))
				return i + 1, held << 1 if held >= 0 else (~held << 1) | 1
		elif terminal == BIJECTIVE128:
			held = ((held + 1 if i else 0) << 7) | group
			if held >> 64:
				break
			if not byte & 0x80:
				return i + 1, held
		else:
			assert prefix is not None
			held = data[0] & ((1 << prefix) - 1) if i == 0 \
				else held | (group << (prefix + 7 * (i - 1)))
			if held >> 64:
				break
			if not byte & 0x80:
				return i + 1, held
	raise Refused("the buffer ends mid-varint")


def own_form_length(value: int, terminal: int) -> int | None:
	"""The fewest bytes of `own_form`'s numbers, `None` for any other."""
	prefix = lebprefix_of(terminal)
	if prefix is not None:
		return 1 + ((value >> prefix).bit_length() + 6) // 7
	if lacing_of(terminal) is not None:
		return value // 0xFF + 1
	if terminal == SLEB128:
		return 1 + (value >> 1).bit_length() // 7
	if terminal == EBML:
		return next((n for n in range(1, 8)
		             if value < (1 << (7 * n)) - 1), 8)
	if terminal == EBML_ID:
		return (value.bit_length() + 7) // 8
	if terminal == UTF8:
		return next((n for n, bits in enumerate(
			(7, 11, 16, 21, 26, 31, 36), 1) if value < 1 << bits), 7)
	if terminal == BIJECTIVE128:
		count = 1
		while value >= 0x80:
			value = (value >> 7) - 1
			count += 1
		return count
	return None


def varint(view: View, index: int) -> tuple[int, int]:
	"""Decode one varint: the bytes it consumed and the value it holds.

	Two encodings, and the difference is which end the groups come from.
	`leb128` puts the low group first; `be128` the high one, which is ASN.1's
	identifier octets, MIDI's delta times and SQLite's record varints.

	`terminal_bits` of eight is the case worth naming: the last permitted
	byte has no spare bit for a continuation flag, so it is read whole and
	ends the value whatever its high bit says. That is SQLite's ninth byte,
	and it is why a nine-byte varint holds sixty-four bits where seven-bit
	groups would need ten.

	Raises where the buffer ends mid-value, which is what the *getter*
	does in every backend. The length accessor does not: it answers zero and
	lets the offset chain carry on, so `size_bits` catches this rather than
	propagating it. Two readers again, as for a text number.
	"""
	rules = view.image.varint_rules.get(index)
	if rules is None:
		raise Refused(f"placement {index} has no varint rules in this image")

	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	consumed, raw = decode_varint(view, start, *rules)
	# The TRANSFORM only. `minimal` is the getter's refusal and this
	# function serves the width path too: `content_bits` asks it how many
	# bytes the member occupies, catches a refusal as a zero width, and
	# then places every later member on top of the varint. Measured --
	# `varint_canonical { edge_canonical v; u16 tail; }` over
	# `85 00 00 00` put `tail` at offset 0 and read 0x8500 as its value.
	# The four backends draw the same line: `_len` returns the encoded
	# length whatever its minimality, and only `_get` refuses.
	return consumed, _varint_transform(view, index, raw)


def _varint_transform(view: View, index: int, raw: int) -> int:
	"""What a varint's groups MEAN, which the decoder cannot know.

	`transform = zigzag` makes the accumulator a signed number, and the
	image carried no bit for it until 26.687 -- so this walker answered
	the raw groups where every backend applies the transform, reading -1
	as 1 and 1 as -2.

	Named for the transform and not for the value, because `minimal` is
	the other half of what the image was missing and does NOT belong
	here: see `varint_admissible`.

	`_varint_transform` and not `_decoded`, which this file already has
	for a scalar's BCD and sign handling. The first spelling shadowed it,
	and mypy named both call sites rather than letting a walker answer a
	scalar through a varint's rules.
	"""
	if index in view.image.varint_zigzag:
		return (raw >> 1) ^ -(raw & 1)
	return raw


def varint_admissible(view: View, index: int) -> None:
	"""Refuse a padded encoding where the varint declares `minimal`.

	The getter's refusal and `validate`'s (26.1572): `_len` answers the
	encoded length whatever its minimality. Asked by `read_scalar` and by the run's element
	reader, and deliberately not by `varint` itself -- that function
	serves the width path, where a refusal becomes a zero width and
	places every later member on top of this one.
	"""
	if index not in view.image.varint_minimal:
		return
	rules = view.image.varint_rules.get(index)
	if rules is None:
		return
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	consumed, raw = decode_varint(view, start, *rules)
	least = _minimal_length(view, index, raw)
	if consumed != least:
		raise Refused(
			f"placement {index} is encoded in {consumed} bytes and needs "
			f"{least}; `minimal` admits one encoding")


def varint_spelled(view: View, index: int) -> bool:
	"""Whether a `minimal` varint, or each of a run, is in its one spelling
	(26.1572). Asked once the member is known to be whole."""
	if index not in view.image.varint_minimal:
		return True
	try:
		if not is_run(view.image, index):
			varint_admissible(view, index)
			return True
		rules = view.image.varint_rules[index]
		at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
		for _ in range(varint_run_count(view, index)):
			consumed, raw = decode_varint(view, at, *rules)
			if consumed != _minimal_length(view, index, raw):
				return False
			at += consumed
	except Refused:
		return False
	return True


def _minimal_length(view: View, index: int, value: int) -> int:
	"""How many bytes the minimal encoding of `value` takes.

	The encoding's own rule, which is the backends' `situ_varint_len` and
	`situ_varint_be_len`: seven bits a byte, and for `be128` a last byte
	that may carry `terminal_bits` instead.
	"""
	return minimal_length(*view.image.varint_rules[index], value)


def minimal_length(max_bytes: int, terminal: int, big: bool,
		value: int) -> int:
	"""The same of an encoding by its parameters, a `tlv` region's tag and
	lengths having no placement of their own."""
	if big and terminal == 0:
		return next(size for size, bits in ((1, 6), (2, 14), (4, 30))
		            if value < 1 << bits) if value < 1 << 30 else 8
	if big and terminal in MARKED:
		direct, _, widths, _, _ = MARKED[terminal]
		return 1 if value < direct else next(
			(n + 1 for n in widths if value < 1 << (8 * n)), 0)
	least = own_form_length(value, terminal) if big else None
	if least is not None:
		return least
	prefix = prefix_of(terminal) if big else None
	if prefix is not None:
		mask = (1 << prefix) - 1
		if value < mask:
			return 1
		rest = value if terminal == BERTAG else value - mask
		return 1 + max(1, (rest.bit_length() + 6) // 7)
	count = 1
	while value >= 0x80:
		value >>= 7
		count += 1
	# `situ_varint_be_len`'s own clamp, copied rather than re-derived: the
	# whole-byte terminal form encodes one more value per length than the
	# grouped one, so a value needing every grouped byte fits in the
	# terminal byte instead. The first draft here worked the bound out
	# from the group widths and was a reproduction of half a function.
	if big and terminal == BITS_PER_BYTE and count > max_bytes:
		count = max_bytes
	return count


def decode_number(view: View, start: int, max_bytes: int,
		terminal_bits: int, big: bool, fixed: bool = False) -> tuple[int, int]:
	"""A tag or a length, as the image says it is encoded.

	`fixed` is a scalar of `max_bytes` bytes rather than a varint, which is
	what `tag_type = u8` and `prefixed(u8)` are. Without it the image's
	fallback made both a ten-byte leb128, so a `u8` tag at or above 0x80
	consumed the byte after it and every offset past that item was wrong
	(26.664). The generated backends had the same fallback and the same
	fix; this is the pair of walkers' half.
	"""
	if not fixed:
		return decode_varint(view, start, max_bytes, terminal_bits, big)

	if view.limit - start < max_bytes:
		raise Refused(f"a {max_bytes}-byte number at {start} runs past the"
		              f" frame")
	held = view.buffer[start:start + max_bytes]
	return max_bytes, int.from_bytes(held, "big" if big else "little")


def decode_varint(view: View, start: int, max_bytes: int,
		terminal_bits: int, big: bool) -> tuple[int, int]:
	"""`varint`'s loop, over parameters rather than a placement.

	Split out for a `tlv` region, whose tag and length varints belong to no
	placement: they are the region's grammar rather than members of it, so
	there is nothing to look up `varint_rules` by. The arithmetic is the
	same and there is one copy of it, which is the point.
	"""
	avail = max(0, view.limit - start)
	if not big or lacing_of(terminal_bits) is None:
		avail = min(avail, max_bytes)
	data  = view.buffer[start:start + avail]

	# `quic`, which the image says as big with no terminal bits: the first
	# byte's top two bits are the length and there are no groups.
	if big and terminal_bits == 0:
		if not data or 1 << (data[0] >> 6) > len(data):
			raise Refused("the buffer ends mid-varint")
		size = 1 << (data[0] >> 6)
		return size, int.from_bytes(data[:size], "big") \
			& ((1 << (size * BITS_PER_BYTE - 2)) - 1)

	# A marked integer, which the image says as big with a form's code where a
	# last group's bits would be (26.921). Its table is held here, as a walker
	# is handed nothing else.
	if big and terminal_bits in MARKED:
		direct, first, widths, order, mask = MARKED[terminal_bits]
		if not data:
			raise Refused("the buffer ends mid-varint")
		lead = data[0] & mask
		if lead < direct:
			return 1, lead
		if not 0 <= lead - first < len(widths) \
				or widths[lead - first] + 1 > len(data):
			raise Refused("the buffer ends mid-varint")
		size = widths[lead - first]
		return size + 1, int.from_bytes(data[1:size + 1],
		                                "big" if order else "little")

	found = own_form(bytes(data), terminal_bits) if big else None
	if found is not None:
		return found

	# An integer in the low bits of a byte (26.922): all of them set says
	# groups follow, and HPACK's add to the prefix where a tag number's do not.
	prefix = prefix_of(terminal_bits) if big else None
	if prefix is not None:
		if not data:
			raise Refused("the buffer ends mid-varint")
		mask = (1 << prefix) - 1
		if data[0] & mask != mask:
			return 1, data[0] & mask
		held = 0
		for i, byte in enumerate(data[1:], 1):
			held = (held << 7) | (byte & 0x7F) if terminal_bits == BERTAG \
				else held | ((byte & 0x7F) << (7 * (i - 1)))
			if not byte & 0x80:
				if terminal_bits != BERTAG:
					held += mask
				if held >> 64:
					break
				return i + 1, held
			if held >> 64:
				break
		raise Refused("the buffer ends mid-varint")

	# Held to 64 bits, as the generated readers' `uint64_t` and `u64` hold
	# it: a tenth leb128 group lands at bit 63 and keeps one bit there, and
	# a Python integer kept all seven, so a malformed number read past 2^64
	# here and in the Python backend and nowhere else (26.942).
	acc = 0
	for i, byte in enumerate(data):
		if big:
			if terminal_bits == 8 and i + 1 == max_bytes:
				return i + 1, ((acc << 8) | byte) & 0xFFFFFFFFFFFFFFFF
			acc = ((acc << 7) | (byte & 0x7F)) & 0xFFFFFFFFFFFFFFFF
		else:
			if i * 7 < 64:
				acc = (acc | ((byte & 0x7F) << (i * 7))) & 0xFFFFFFFFFFFFFFFF
		if not byte & 0x80:
			return i + 1, acc
	raise Refused("the buffer ends mid-varint")


def _spells(view: View, index: int, run: bytes, fold: bool) -> int:
	"""1 where a token member's span is `run`, compared whole, folding ASCII
	case where its set does; 0 otherwise (26.1082). A span the frame does
	not hold spells nothing, as each backend's `which` over its clamped
	pointer and length answers no arm."""
	try:
		if index in view.image.delimiters:
			content, _, _ = scan(view, index)
		else:
			content = content_bits(view, index) // BITS_PER_BYTE
		start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	except (Refused, Unplaceable):
		return 0
	held = bytes(view.buffer[start:min(start + content, view.limit)])
	if fold:
		return int(held.lower() == run.lower())
	return int(held == run)


def digits_of(view: View, index: int) -> bytes:
	"""The bytes a text number is written in.

	Split out of `parse_digits` because `[minimal]` is a question about the
	spelling rather than the value -- a leading zero and an upper-case digit
	are both numbers that parse perfectly well -- and the two checks must
	read exactly the same bytes or they are checking different fields.
	"""
	if index in view.image.delimiters:
		content, _, _ = scan(view, index)
	else:
		content = content_bits(view, index) // BITS_PER_BYTE
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	# The digits the member declares, all in the frame: a slice past the
	# end is quietly shorter, so `u8 n; decimal u32 count[n]` over `30 30`
	# -- 48 digits declared, one there -- read the one and answered 0 where
	# the four backends and the C walker refuse (26.1142).
	if start + content > view.limit:
		raise Refused("the frame does not hold this text number's digits")
	if index in view.image.delimiters:
		head, content = trim_span(view, index, content)
		start += head
	data  = bytes(view.buffer[start:start + content])
	if index not in view.image.delimiters \
			and view.image.placements[index].text_flags & TEXT_PADDED:
		# `[padded]` (26.948): the digits stop at a NUL or a space, and the
		# rest of the width is those alone. All padding is zero, as tar
		# reads it; a malformed padding is no digits, refused below as the
		# runtime's parse refuses it.
		stop = next((at for at, byte in enumerate(data) if byte in (0, 0x20)),
		            len(data))
		if any(byte not in (0, 0x20) for byte in data[stop:]):
			data = b""
		else:
			data = data[:stop] if stop else b"0"
	if not data and view.image.placements[index].radix \
			not in (BYTES_HIGH, BYTES_LOW):
		raise Refused("a text number with no digits")
	return data


def parse_scaled_digits(view: View, index: int) -> tuple[int, int]:
	"""A scaled text number's value: a significand and a power of ten (0056).

	The fifth reading of the same rule, and it has to be the same rule: the
	walk exists to disagree with the four backends when one of them is
	wrong, which it cannot do if it is running a different parse. `12.5e3`
	is `(125, 2)` here exactly as it is there, and the pair reflects the
	bytes rather than the value -- `1.50` is `(150, -2)`.

	Written out rather than deferred to `decimal.Decimal`, which accepts
	spellings this grammar does not: `Infinity`, `NaN`, a leading `+` and
	surrounding space. Narrowing it afterwards would be a second set of
	rules to keep in step with four others.
	"""
	placement = view.image.placements[index]
	data = digits_of(view, index)

	if not data:
		raise Refused("no digits")

	negative = data[:1] == b"-"
	if negative:
		data = data[1:]

	at = 0
	magnitude = 0
	fraction = 0

	start = at
	while at < len(data) and 0x30 <= data[at] <= 0x39:
		magnitude = magnitude * 10 + (data[at] - 0x30)
		at += 1
	if at == start:
		raise Refused("no digits before the point")

	if at < len(data) and data[at] == 0x2E:
		at += 1
		first = at
		while at < len(data) and 0x30 <= data[at] <= 0x39:
			magnitude = magnitude * 10 + (data[at] - 0x30)
			fraction += 1
			at += 1
		if at == first:
			raise Refused("a point with nothing after it")

	exponent = 0
	if at < len(data) and data[at] in (0x65, 0x45):
		at += 1
		down = False
		if at < len(data) and data[at] in (0x2B, 0x2D):
			down = data[at] == 0x2D
			at += 1
		first = at
		while at < len(data) and 0x30 <= data[at] <= 0x39:
			# The same ceiling the other four use, so all five refuse the
			# same spellings. Python would carry the integer happily and
			# then disagree about `1e99999999999999999999`.
			if exponent > 1_000_000_000:
				raise Refused("an exponent too large to be one")
			exponent = exponent * 10 + (data[at] - 0x30)
			at += 1
		if at == first:
			raise Refused("an exponent marker with no digits")
		if down:
			exponent = -exponent

	if at != len(data):
		raise Refused("a byte the grammar does not have")

	scale = exponent - fraction
	if scale < -0x80000000 or scale > 0x7FFFFFFF:
		raise Refused("an exponent that does not fit an int32")

	value = -magnitude if negative else magnitude
	if not placement.signed and value < 0:
		raise Refused("a negative value in an unsigned member")
	return value, scale


#: A `number` (26.1983) is digits of base 256, whichever end comes first,
#: and no bytes at all are 0.
BYTES_HIGH, BYTES_LOW = 1, 17


def parse_digits(view: View, index: int) -> int:
	"""A text number's value: digits, not bits (section 8.6.2).

	The scalar type beside it gives the value's domain rather than its width
	in the buffer, which for a text number depends on the number. Reading the
	bytes as an integer instead is what made `edges`' `texty.body` 38 bytes
	long over a buffer with no digits in it at all, where every backend said
	zero.

	A byte that is not a digit of this radix fails the whole parse, as the
	runtime does: a field that is meant to be a number and is not is a
	malformed message, not a number with some of it ignored.

	A signed text number is one leading `-` and then digits, which is the
	whole of the grammar: no `+`, because two spellings of a positive number
	is one spelling too many for a byte-exact layout, and no `-0`, because
	that is a second spelling of zero. Both are refused rather than accepted
	and normalised, which is `situ_parse_int`'s rule and has to be this
	walker's too or the fifth column disagrees with the four it exists to
	check.
	"""
	placement = view.image.placements[index]
	radix = placement.radix
	if radix in (BYTES_HIGH, BYTES_LOW):
		return int.from_bytes(digits_of(view, index),
		                      "big" if radix == BYTES_HIGH else "little",
		                      signed=bool(placement.signed))
	if radix < 2 or radix > 16:
		raise Refused(f"radix {radix} is not one to parse")

	data = digits_of(view, index)

	negative = placement.signed and data[:1] == b"-"
	if negative:
		data = data[1:]
		if not data:
			raise Refused("a sign with no digits after it")

	value = 0
	for byte in data:
		if 0x30 <= byte <= 0x39:
			digit = byte - 0x30
		elif 0x61 <= byte <= 0x66:
			digit = byte - 0x61 + 10
		elif 0x41 <= byte <= 0x46:
			digit = byte - 0x41 + 10
		else:
			raise Refused("a byte that is not a digit of this radix")
		if digit >= radix:
			raise Refused("a digit outside this radix")
		value = value * radix + digit
	if negative:
		if value == 0:
			raise Refused("a negative zero, which is zero written twice")
		return -value
	return value


def while_count(view: View, index: int) -> int:
	"""How many elements a `while` run holds."""
	return _while_walk(view, index)[0]


#: `image_tlv_rule.rule_kind` (9.5), the walker's copy. One more table
#: written twice on purpose -- this package imports nothing from `situc` --
#: and `test_the_tlv_rule_kinds_match_the_packer` is what stops it drifting.
TLV_FIXED, TLV_PREFIXED, TLV_SELF_DELIMITING, TLV_ERROR = 0, 1, 2, 3
#: A size the tag's own parts give, carried as a program over `tag` with the
#: parts inlined -- so it runs on the same VM the selector does and needs no
#: opcode of its own.
TLV_COMPUTED = 4


def tlv_count(view: View, index: int) -> int:
	"""How many items a `tlv` region holds (section 9.5): `_tlv_walk`'s
	count."""
	return _tlv_walk(view, index)[0]


def tlv_whole(view: View, index: int) -> str | int | None:
	"""Why a `tlv` region's items do not fill it, or None where they do.

	"bounds" for an item the frame cuts short and "constraint" for one no
	rule admits -- the errors the generated `_whole` returns, which is what
	`validate` asks in all four backends. Nothing asked it before, so
	`example/protobuf` passed a cut varint and a wire type its own schema
	declares an error, each as zero items (26.737).
	"""
	return tlv_whole_validating(view, index, None)


def tlv_whole_validating(view: View, index: int,
		validate: "Callable[[int, int, int, int], int | None] | None"
		) -> str | int | None:
	"""`tlv_whole`, and a value held to a struct (26.1167) validated by
	`validate(struct, start, end, level)` -- `report._validate`, which this module
	cannot import. Its nonzero verdict is the answer as it stands, and
	"cannot-say" where it has none; without it such a region is declined.
	"""
	return _tlv_walk(view, index, policed=True, validate=validate)[1]


def tlv_reach_bits(view: View, index: int) -> int:
	"""How far a `tlv` region that names its `end` reaches, end tag
	included, in bits: what places the member after it (26.1261). A walk
	stopping anywhere but the end tag reaches the frame's end, as the four
	backends' `_len` does."""
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	grammar = view.image.tlvs.get(index)
	if grammar is None or grammar[0] == NONE \
			or not view.image.tlv_rules.get(index):
		# A region the image could not describe -- one whose tag parts are
		# extended from bytes after the tag (26.1262) -- has no reach this
		# walk can measure, so what follows it cannot be placed: a
		# question it cannot answer, not bytes it refuses.
		raise Unplaceable(f"placement {index}: the image cannot walk this "
		                  "tlv region")
	ended: list[int] = []
	_tlv_walk(view, index, ended=ended)
	if start > view.limit:
		return 0
	reach = ended[0] if ended else view.limit
	return (reach - start) * BITS_PER_BYTE


def _tlv_walk(view: View, index: int, policed: bool = False,
		validate: "Callable[[int, int, int, int], int | None] | None" = None,
		ended: list[int] | None = None) -> tuple[int, str | int | None]:
	"""The walk both of those read: how many items, and why it stopped
	short of the region's end, or None where it did not.

	A walk, because nothing in the region records a count: read an item's
	tag, decode the selector out of it, take the rule that selector names,
	and that rule says how far the value reaches. Held to the generated C
	item reader, whose refusals are the stopping conditions -- a tag varint
	that does not fit, a value that runs past the frame, and a selector no
	rule answers for, which is `default: error` and is a refusal rather
	than a guess about where the value ends.

	The image could not describe this until 26.343: `image_tlv` carried the
	tag varint and two policies, so a reader could find an item's tag and
	nothing about its value.
	"""
	grammar = view.image.tlvs.get(index)
	rules   = view.image.tlv_rules.get(index)
	if grammar is None or not rules:
		raise Refused(f"placement {index} has no tlv grammar in this image")
	selector_code, tag_bytes, tag_terminal, tag_big, tag_fixed, end_tag = \
		grammar
	if selector_code == NONE:
		raise Refused(f"placement {index} has no tlv selector in this image")

	# The message says, for the tag and for a `prefixed` length alike: the
	# image holds no order for a governed region (26.864).
	governed = view.image.placements[index].marker_governed
	if governed:
		tag_big = marker_order(view) == "big"

	at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
	count = 0

	# The region's policies, for `validate` alone -- the count is every
	# item the walk reads, whatever they say. Each item's identity against
	# the tags `known` names, in the order the four backends ask: a tag
	# outside them, a second of one admitted once, one below the last
	# (26.738, 26.740, 26.741).
	policies = view.image.tlv_policies.get(index) if policed else None
	seen: set[int] = set()
	last = 0
	carried = 0

	while at < view.limit:
		try:
			used, tag = decode_number(view, at, tag_bytes, tag_terminal,
			                          tag_big, tag_fixed)
		except Refused:
			return count, "bounds"
		if used == 0:
			return count, "bounds"
		# One spelling of a `minimal` tag (26.1572).
		if index in view.image.tlv_minimal and used != minimal_length(
				tag_bytes, tag_terminal, tag_big, tag):
			return count, "constraint"
		# The tag `end` names closes the region: not an item, and where
		# the walk stops having read everything (26.1261).
		if end_tag is not None and tag == end_tag:
			if ended is not None:
				ended.append(at + used)
			return count, None
		# The parts, where the region reads any on from after the tag
		# (26.1262): each decoded by its own program, then each extension
		# applied in declaration order -- at most once a part, its cases
		# compared with the value the tag gave -- its bytes the item's
		# header. Every program below then reads the parts' slots.
		parts: list[int] | None = None
		part_codes = view.image.tlv_parts.get(index)
		if part_codes is not None:
			parts = [vm.run(view.image.code, code,
			                load_field = lambda i: _value_of(view, i),
			                size_of    = lambda i: size_bits(view, i)
			                                       // BITS_PER_BYTE,
			                offset_of  = lambda i: offset_bits(view, i)
			                                       // BITS_PER_BYTE,
			                count_of   = lambda i: _count_there(view, i),
			                sum_of     = lambda i: _sum(view, i),
			                remaining  = max(0, view.limit - at),
			                tag        = tag,
			parts      = parts)
			         for code in part_codes]
			extended: set[int] = set()
			for slot, label, wide, bias in view.image.tlv_extends.get(index,
			                                                         []):
				if slot in extended or parts[slot] != label:
					continue
				if view.limit - (at + used) < wide:
					return count, "bounds"
				# The 32 bits an item has for a part (26.1955).
				parts[slot] = min(0xFFFFFFFF, int.from_bytes(
					bytes(view.buffer[at + used:at + used + wide]),
					"big" if tag_big else "little") + bias)
				used += wide
				extended.add(slot)
		at += used

		which = vm.run(
			view.image.code, selector_code,
			load_field = lambda i: _value_of(view, i),
			size_of    = lambda i: size_bits(view, i) // BITS_PER_BYTE,
			offset_of  = lambda i: offset_bits(view, i) // BITS_PER_BYTE,
			count_of   = lambda i: _count_there(view, i),
			sum_of     = lambda i: _sum(view, i),
			remaining  = max(0, view.limit - at),
			tag        = tag,
			parts      = parts)

		found = next((one for one in rules
		              if not one[2] and one[0] == which),
		             next((one for one in rules if one[2]), None))
		if found is None:
			return count, "constraint"
		_label, kind, _default, fixed, length_rule, size_code = found

		if kind == TLV_FIXED:
			size = fixed if fixed != NONE else 0
		elif kind == TLV_COMPUTED:
			# The same VM call the selector just made, on this arm's own
			# program: the parts are inlined, so `tag` is the only input and
			# the generated code's arithmetic is this arithmetic.
			if size_code == NONE:
				return count, "constraint"
			size = vm.run(
				view.image.code, size_code,
				load_field = lambda i: _value_of(view, i),
				size_of    = lambda i: size_bits(view, i) // BITS_PER_BYTE,
				offset_of  = lambda i: offset_bits(view, i) // BITS_PER_BYTE,
				count_of   = lambda i: _count_there(view, i),
				sum_of     = lambda i: _sum(view, i),
				remaining  = max(0, view.limit - at),
				tag        = tag,
			parts      = parts)
			# The four backends clamp a computed size at both ends (14.2b)
			# and so does this: a negative size is not a short item, and
			# the bound below takes the rest.
			size = min(max(size, 0), 0xFFFFFFFF)
		elif kind == TLV_SELF_DELIMITING:
			# The value IS a varint, so its own bytes say where it stops --
			# and it is read with the TAG varint's parameters, which is what
			# the generated C does: `situ_varint_get(..., max_tag, ...)`.
			# This read `length_rule` first and agreed by coincidence, both
			# being ten bytes of leb128 where `terminal_bits` is not
			# consulted at all; a `be128` tag would have separated them.
			try:
				size, _held = decode_number(view, at, tag_bytes,
				                            tag_terminal, tag_big,
				                            tag_fixed)
			except Refused:
				return count, "bounds"
			if size == 0:
				return count, "bounds"
			if index in view.image.tlv_minimal and size != minimal_length(
					tag_bytes, tag_terminal, tag_big, _held):
				return count, "constraint"
		elif kind == TLV_PREFIXED:
			try:
				width, terminal, big, fixed, minimal = length_rule
				used, length = decode_number(view, at, width, terminal,
				                             tag_big if governed else big,
				                             fixed)
			except Refused:
				return count, "bounds"
			if used == 0:
				return count, "bounds"
			at += used
			if length > view.limit - at:
				return count, "bounds"
			if minimal and used != minimal_length(width, terminal, big,
			                                      length):
				return count, "constraint"
			size = length
		else:
			# `default: error` (TLV_ERROR), and a kind this build does not
			# know, which an image from a later situc may carry. Both mean
			# the same thing here -- where the value ends is not knowable,
			# so the count stops -- and C returns CONSTRAINT for the first,
			# which is the same stopping point.
			#
			# ONE branch and not two. This was written with an explicit
			# `if kind == TLV_ERROR: break` above the chain as well, and
			# that branch was dead: the `else` caught the same case, so
			# sabotaging either left the walk answering correctly and the
			# test could not tell them apart.
			return count, "constraint"

		# The second of two bounds on a `prefixed` value, and C has both in
		# the same order. For that kind they catch the same message: the
		# check above refuses a declared length past the frame, and this
		# one refuses the size it became. Neither is dead -- this is the
		# only bound `fixed` and `self_delimiting` get -- but a sabotage of
		# the first alone does not show, and saying so here is cheaper than
		# somebody re-deriving it.
		if size > view.limit - at:
			return count, "bounds"
		if policies is not None:
			bits, identity_code, known = policies
			identity = vm.run(
				view.image.code, identity_code,
				load_field = lambda i: _value_of(view, i),
				size_of    = lambda i: size_bits(view, i) // BITS_PER_BYTE,
				offset_of  = lambda i: offset_bits(view, i) // BITS_PER_BYTE,
				count_of   = lambda i: _count_there(view, i),
				sum_of     = lambda i: _sum(view, i),
				remaining  = max(0, view.limit - at),
				tag        = tag,
				# One slot past the parts: the identity of the item before,
				# which a carried one is counted from (26.1955).
				parts      = [*(parts or []), carried]) & 0xFFFFFFFFFFFFFFFF
			carried = identity
			flags, form, width, element = known.get(identity,
			                                        (0, 0, 0, NONE))
			if bits & 2 and not flags & 1:
				return count, "constraint"
			if bits & 4 and flags & 2:
				if identity in seen:
					return count, "constraint"
				seen.add(identity)
			if bits & 1:
				if identity < last:
					return count, "constraint"
				last = identity
			# A value held to its type (26.1167), as the backends hold it:
			# at most `width` bytes for one number, a whole number of
			# elements otherwise, and each element a struct's own checks.
			if bits & 8 and form == 2 and size > width:
				return count, "constraint"
			if bits & 8 and form in (1, 3) and size % width:
				return count, "constraint"
			# One struct over the whole value, on the wire it names
			# (26.1956): a message in a message. One that can hold this
			# struct again is followed as deep as the schema says, past
			# which it is malformed or more than this walker follows
			# (26.1957).
			if bits & 8 and form == 255 and width & 0xFF in (0xFF, which):
				if validate is None:
					return count, "cannot-say"
				if width >> 8 and view.level >= width >> 8:
					return count, "constraint" if flags & 4 else "cannot-say"
				verdict = validate(element, at, at + size,
				                   view.level + 1 if width >> 8 else 0)
				if verdict is None:
					return count, "cannot-say"
				if verdict:
					return count, verdict
			if bits & 8 and form == 3:
				if validate is None:
					return count, "cannot-say"
				for start in range(at, at + size, width):
					verdict = validate(element, start, start + width, 0)
					if verdict is None:
						return count, "cannot-say"
					if verdict:
						return count, verdict
		at    += size
		count += 1
	return count, None


def counted_run_fits(view: View, index: int, depth: int = 0,
		start_bits: int | None = None) -> bool:
	"""Whether every element a counted run declares is inside the frame.

	The sixth implementation of the verdict 26.676 is about, and the fifth
	and sixth were the ones nobody enumerated: `content_bits` returns how
	far the run REACHED, which is what places the member after it, and a
	walk that gave up early reaches less. So nine bytes whose one element
	declared 203 compared 8 against 0 and validated clean, here and in all
	four backends.

	A separate walk rather than a flag on the span, for the reason the
	generated code gives: a span is summed into the enclosing struct's
	extent, so a value that says "does not fit" wraps when added.

	**A zero extent answers True.** It is a `[depth]`/`[limit]` cap or a
	degenerate element rather than a short frame, and a message past the
	cap is refused by the nesting answer instead -- which is why this
	cannot simply ask whether the walk placed `count` elements.

	`start_bits` is where the run starts, for a run in a variant arm: an
	arm is not in the struct's member chain, so `offset_bits` refuses one,
	and the arm starts where its variant does (26.689).
	"""
	placement = view.image.placements[index]
	# `[remaining]` placed by `at` is to the message's end, which a struct's
	# own check says nothing of (26.1829).
	if placement.located_code != NONE \
			and _sizes_in_bytes(view.image, placement.size_code):
		return True
	# A run of VARINTS, which the condition below lets through for having
	# no element struct -- so `{ 3, 0x01, 0x01 }` against `uvar v[n]`
	# validated clean with two of three elements present, here and in all
	# four backends (26.735). Its own walk, because an element's extent is
	# in its own bytes rather than a struct's.
	if index in view.image.varints and is_run(view.image, index):
		if _sizes_in_bytes(view.image, placement.size_code):
			return _varints_reach_the_end(view, index)
		return _varint_run_fits(view, index)
	# A bare `x[remaining]` states BYTES rather than a count of elements, so
	# walking `count` of them is walking a byte figure as though it were a
	# population -- mqtt's `mqtt_string filters[remaining]` then refused a
	# message every backend accepts (26.676). It has its own question:
	# whether the frame is whole elements (26.736).
	if index not in view.image.varints \
			and _sizes_in_bytes(view.image, placement.size_code):
		return _remaining_run_fits(view, index, depth)
	if placement.size_code == NONE or placement.type_struct == NONE:
		return True

	first = (offset_bits(view, index) if start_bits is None
	         else start_bits) // BITS_PER_BYTE
	count = _evaluate(view, placement.size_code, lambda: first, length=True)
	count = min(max(count, 0), 0xFFFFFFFF)
	at    = view.at + first

	# Records of ONE size: the count times that size has to fit. Answered
	# True for every such run, so `{ u8 n; pt r[n]; }` declaring two
	# records over one validated clean in both walkers while the four
	# refused it -- their "length the message declares has to fit" (26.793).
	if placement.element_bits != NONE:
		return at + count * (placement.element_bits // BITS_PER_BYTE) \
			<= view.limit

	for nth in range(count):
		if not element_starts(view, index, at):
			return False
		inner = View(view.image, view.buffer, placement.type_struct,
		             at, view.limit, child_args(view, index, nth))
		try:
			size = struct_extent(inner, depth + 1)
		except Uncarried:
			# The four measure it and refuse one cut short: to say the run
			# is whole was to pass what nobody asked (26.2101).
			raise
		except TooDeep:
			# The ceiling is a statement about this walker rather than
			# about the message, which is `content_bits`' distinction and
			# is re-raised there. Here it means the same as a zero extent:
			# nothing further can be measured, so this cannot say.
			return True
		except Unplaceable:
			# Nothing can place this element, so no backend emits a check
			# for it either -- the generated predicate is emitted only
			# where the element has a computable extent. Inventing a
			# refusal here would be the walker answering a question the
			# other five do not ask.
			return True
		except Refused:
			# The frame does not reach this element, which IS the frame's
			# doing and is what this predicate exists to report. Returning
			# True here left the walker answering OK for `oob_run` where
			# every backend refused -- `walk.py`'s own loop treats the same
			# exception as a reason to stop walking.
			return False
		if size == 0 and index in view.image.passes_empty:
			if not element_steps(view, index, at, size, nth):
				return False
			continue
		if size == 0:
			return view.image.structs[placement.type_struct].may_be_empty
		if size > view.limit - at:
			return False
		at += size
	return True


def _remaining_run_fits(view: View, index: int, depth: int) -> bool:
	"""Whether a bare `x[remaining]` run is whole elements to the frame's end.

	Every reader divided or walked and dropped what was left: `u16
	v[remaining]` over three bytes was one element, and a string in mqtt's
	`filters[remaining]` claiming five bytes with two present was no
	element at all -- both with `validate` clean, here and in all four
	backends (26.736). A record run walks to the end, which serves a fixed
	element as well as a variable one: a fixed element that overhangs the
	frame is refused like any other. A scalar run asks whether its width
	divides what is left.

	The walk's other answers are `counted_run_fits`' and for its reasons:
	a zero extent or an element nothing can measure says nothing about the
	frame.
	"""
	placement = view.image.placements[index]
	at        = view.at + offset_bits(view, index) // BITS_PER_BYTE
	if placement.type_struct == NONE:
		bits = placement.element_bits
		if bits == NONE or bits % BITS_PER_BYTE or bits <= BITS_PER_BYTE:
			return True
		return max(view.limit - at, 0) % (bits // BITS_PER_BYTE) == 0

	nth = 0
	while at < view.limit:
		inner = View(view.image, view.buffer, placement.type_struct,
		             at, view.limit, child_args(view, index, nth))
		try:
			size = struct_extent(inner, depth + 1)
		except Uncarried:
			raise
		except (TooDeep, Unplaceable):
			return True
		except Refused:
			return False
		if size == 0:
			return view.image.structs[placement.type_struct].may_be_empty
		if size > view.limit - at:
			return False
		at += size
		nth += 1
	return True


def _varints_reach_the_end(view: View, index: int) -> bool:
	"""Whether a `uvar v[remaining]` run is whole varints to the frame's end.

	Its count is the whole ones the frame holds, so `_varint_run_fits`'
	question -- is every counted element there -- cannot fail; what can be
	wrong is the last one, cut short by the frame (26.742).
	"""
	reach = _varint_run_bits(view, index) // BITS_PER_BYTE
	at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
	return at + reach >= view.limit


def _varint_run_fits(view: View, index: int) -> bool:
	"""Whether every varint a run declares is whole inside the frame.

	`_varint_run_bits`' walk with the other answer: that one stops where
	an element is cut short and reports the bytes it reached, which is
	right for placing what follows and is why it cannot say this.
	"""
	rules = view.image.varint_rules.get(index)
	if rules is None:
		return True
	count = min(max(_count(view, index), 0), 0xFFFFFFFF)
	at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
	for _ in range(count):
		if at >= view.limit:
			return False
		try:
			consumed, _ = decode_varint(view, at, *rules)
		except Refused:
			return False
		at += consumed
	return True


def element_lead(image: Image, buffer: Bytes, element: int,
		at: int, limit: int) -> int:
	"""How many bytes of an element's lead stand at `at`, where its first
	member has one: what a run's terminator is looked for past (26.995).

	The terminator ends the run where an element's own bytes would begin,
	so the whitespace before `)` is the lead of an element that turned out
	to be the terminator, and a walk steps over it. `element_lead` in the
	generator; the first member's is the only lead visible from outside.
	"""
	struct = image.structs[element]
	lead   = (image.skip.get(struct.first_placement, ())
	          if struct.placement_count else ())
	end    = min(limit, len(buffer))
	n      = 0
	while lead and at + n < end and buffer[at + n] in lead:
		n += 1
	return n


def _record_run_walk(view: View, index: int,
		depth: int = 0) -> tuple[int, int, int]:
	"""One walk of a delimited run of records, answering all three questions.

	`(count, span_bytes, terminator_bytes)`, the last zero where the frame
	stopped first. Three callers and one loop, because the count and
	the span must agree about where the run ends and two loops over one
	rule drift apart -- which is exactly how 26.680 happened: this loop was
	right and the span was computed somewhere else that had never heard of
	a terminator.

	`T x[] until "D"` (8.6.3).

	`until` asks about the position BEFORE each element -- is the terminator
	standing where the next one would start -- which is the whole difference
	from `while`, that asks about the element just read. So a record run can
	be empty and a `while` run never is.

	The terminator only terminates where an element would start; inside one
	it is that element's own byte, which is why this tests for a match at
	`at` rather than scanning forward for one.

	Held to the generated C line for line, because the two stopping
	conditions below are not obvious and both are load-bearing: a
	zero-extent element would walk here for ever, and one running past the
	limit was never in this frame.
	"""
	placement = view.image.placements[index]
	element   = placement.type_struct
	if element == NONE:
		raise Refused(f"placement {index} is not a run of records")
	delims = view.image.delimiters.get(index)
	if not delims:
		raise Refused(f"placement {index} has no terminator in this image")

	# C's loop guard, `record_simple` in the generator: the terminator's own
	# room where one terminator must stand there, and otherwise the frame's
	# end, so an element shorter than a `before` or `| end` terminator in
	# the frame's last bytes is still one of the run's (26.930).
	consumed = view.image.delimiter_consumed.get(index, True)
	open_end = not consumed or not any(
		check == TERMINATED_ROW
		for check, _ in view.image.constraints.get(index, ()))
	room  = len(delims[0]) if len(delims) == 1 \
		and (not open_end or len(delims[0]) == 1) else 1
	at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
	start = at
	count = 0
	view  = View(view.image, view.buffer, view.struct, view.at,
	             _arm_limit(view, index, start), view.args, view.sizes)

	# `until D max N` ends within N bytes, as a scan does (26.2048).
	cap   = view.image.delimiter_rules.get(index, (NONE, NONE, NONE))[2]
	end   = view.limit if cap == NONE else min(view.limit, start + cap)

	def stands(here: int) -> int:
		"""The length of the longest terminator standing at `here`, or 0:
		a byte scan's rule, so `\r\n` is the run's where `\r` matches too."""
		return max((len(one) for one in delims
		            if here + len(one) <= end
		            and view.buffer[here:here + len(one)] == one), default=0)

	while at + room <= end:
		past = element_lead(view.image, view.buffer, element, at, view.limit)
		if stands(at + past):
			at += past
			break			# the terminator stands here
		sub = View(view.image, view.buffer, element, at, view.limit,
		           child_args(view, index, count))
		try:
			extent = struct_extent(sub, depth + 1)
		except Unplaceable:
			# The ceiling is a refusal about this walk and not about the
			# message, so it travels rather than becoming a short count --
			# `_while_walk`'s rule, for its reason.
			raise
		except Refused:
			break
		if extent <= 0 or at + extent > end:
			break
		at    += extent
		count += 1
	# The terminator belongs to this member, as a delimiter does, and where
	# the run ran out of buffer instead there is none to count -- C's rule
	# at its own emission site, in those words. `before` leaves it to the
	# next member: whether it stood there is still the run's answer.
	took = stands(at)
	return count, (at - start) + (took if consumed else 0), took


def record_run_ended(view: View, index: int) -> bool:
	"""Whether the terminator stands where a run's walk ended (26.926).

	Asked of the walk and not of the last bytes: an element may end in the
	terminator's byte, and that is the element's.
	"""
	if view.image.placements[index].repeat_code != NONE:
		return _while_walk(view, index)[2]
	return _record_run_walk(view, index)[2] > 0


def while_run_reaches_end(view: View, index: int) -> bool:
	"""Whether a `while` run's walk reached the frame's end, which ends a
	`| end` run as surely as its rule (26.927); a walk that stopped short of
	it stopped at an element it could not read."""
	_, reach, _ = _while_walk(view, index)
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	return start + reach >= view.limit


def record_run_count(view: View, index: int, depth: int = 0) -> int:
	"""How many records a delimited run holds. See `_record_run_walk`."""
	return _record_run_walk(view, index, depth)[0]


def record_run_bits(view: View, index: int, depth: int = 0) -> int:
	"""How far a delimited run of records REACHES, in bits.

	`content_bits` had no branch for this shape at all, so the span fell
	through to the single-element path and a run measured one element with
	no terminator. A nested `[A]` came back two bytes where it is three,
	which moved the enclosing walk onto the inner run's own terminator and
	stopped it an element early: `[[A]A]` counted 1 where every backend
	counts 2 (26.680).

	The same walk as the count, because two loops over one rule drift --
	which is this walker's own lesson about `while` and the counted run,
	and was the shape of the bug it is fixing: `record_run_count` had the
	loop right and nothing else used it.
	"""
	return _record_run_walk(view, index, depth)[1] * BITS_PER_BYTE


def sized_run_count(view: View, index: int, depth: int = 0) -> int:
	"""How many elements a run of records the MESSAGE sizes holds.

	The fifth count beside `while`, `until`, `tlv` and `indexed`, and the
	one no list had: a run whose length comes from a count field, from
	arithmetic, or from `remaining`. 26.639's probe asked five of these
	and this walk answered nothing.

	**The count the message DECLARES, where it declares one** -- set by
	the copyright holder after the probe showed this walk and the four
	backends answering different questions: ble's `reports` read 2 here
	against C's 32, and edges' `parts` 0 against 234. The backends report
	what the driving field says, bounded at the leaf; this reported how
	many elements fit in the extent. 0032's closing invariant settles
	which is right -- no rung invents a fact the schema did not state --
	and a declared count is stated while "how many fit" is derived.

	It is not a weaker answer. Nothing is unbounded by it: every element
	accessor checks its own read, so a declared 32 over a buffer holding
	2 yields two elements and then refusals, which is what a reader needs
	to be told rather than a count quietly trimmed to the truncation.

	**The exception is the bare `x[remaining]`**, which declares BYTES and
	no count at all, so there is nothing to report but what the extent
	holds -- and the generated backends compute exactly that, dividing the
	bytes left by the stride. `_sizes_in_bytes` tells the two apart by the
	size program rather than by its value, which is what 26.642 could not
	see a way to do.

	Bounded twice in that branch, as every walk here is: by the extent
	rather than by the view, and by refusing to advance on a zero-length
	element.
	"""
	placement = view.image.placements[index]
	element   = placement.type_struct
	if element == NONE:
		raise Refused(f"placement {index} is not a run of records")
	if placement.size_code == NONE:
		raise Refused(f"placement {index} is not sized by the message")

	if not _sizes_in_bytes(view.image, placement.size_code):
		# Negative reads as zero and an overflow saturates high (14.2b),
		# the same two lines `size_bits` carries and for the same reason:
		# this walker evaluates in Python and cannot overflow, so the
		# bound is here to AGREE with the three backends that can. Theirs is
		# the leaf's, `SITU_LEAF_MAX`, at every width of driver (26.921),
		# or 32 bits where the count is computed (26.1927).
		return min(max(_count(view, index), 0),
		           _count_most(view.image, placement.size_code))

	reach = size_bits(view, index, depth) // BITS_PER_BYTE
	if placement.element_bits != NONE and placement.element_bits:
		stride = placement.element_bits // BITS_PER_BYTE
		return reach // stride if stride else 0

	# Variable elements: the same walk a terminated run makes, stopping
	# at the extent instead of at a delimiter. The extent is the walked
	# length for this shape, so the two agree by construction -- and the
	# zero-extent guard is still load-bearing, a zero-length element
	# being the way a walk of a lying message fails to advance.
	at    = view.at + offset_bits(view, index) // BITS_PER_BYTE
	end   = min(at + reach, view.limit)
	count = 0
	while at < end:
		sub = View(view.image, view.buffer, element, at, end,
		           child_args(view, index, count))
		try:
			extent = struct_extent(sub, depth + 1)
		except Unplaceable:
			raise
		except Refused:
			break
		if extent <= 0 or at + extent > end:
			break
		at    += extent
		count += 1
	return count


def arm_records(view: View, index: int) -> tuple[int, int, int]:
	"""How many records the run in this arm holds, their bytes together and
	the last one's: what the accessors of 26.2064 hand out, which is what is
	there and not what a count says. The caller asks whether the arm is the
	one present."""
	image     = view.image
	placement = image.placements[index]
	at        = view.at + offset_bits(view, index) // BITS_PER_BYTE
	end       = _arm_limit(view, index, at)
	within    = View(image, view.buffer, view.struct, view.at, end, view.args,
	                 view.sizes)
	if index in image.delimiters:
		most = _record_run_walk(within, index)[0]
	elif placement.repeat_code != NONE:
		most = _while_walk(within, index)[0]
	elif placement.array_count != NONE:
		most = placement.array_count
	elif _sizes_in_bytes(image, placement.size_code):
		most = end - at
	else:
		most = max(_count(view, index), 0)
	count = last = 0
	start = at
	while count < most and at < end:
		one = View(image, view.buffer, placement.type_struct, at, end,
		           child_args(view, index, count))
		try:
			extent = struct_extent(one, 1)
		except Unplaceable:
			raise
		except Refused:
			break
		if extent <= 0 or at + extent > end:
			break
		count, at, last = count + 1, at + extent, extent
	return count, at - start, last


def _while_walk(view: View, index: int,
		depth: int = 0) -> tuple[int, int, bool]:
	"""How many elements a `while` run holds, how far it reaches, and whether
	it ended by its own rule rather than where the frame stopped (26.927).

	The predicate is asked about the element *just parsed*, which is the
	whole difference from `until`: `until` asks about the position before
	each element -- is the terminator standing where one would start -- and
	`while` asks about the one behind it. So a `while` run is never empty:
	the first element is parsed before anything is asked.

	The predicate's names resolve in the *element's* struct rather than in
	the struct holding the run, which is netlink's `nla_ok`: `nla_len`
	belongs to the attribute and not to the message.
	"""
	placement = view.image.placements[index]
	if placement.repeat_code == NONE or placement.type_struct == NONE:
		raise Refused(f"placement {index} is not a `while` run")

	element = placement.type_struct
	cap     = placement.repeat_cap or 0xFFFF
	at      = view.at + offset_bits(view, index) // BITS_PER_BYTE
	count   = 0

	start = at
	while count < cap and at < view.limit:
		# The condition below asks about this element, so it keeps what
		# measuring it found rather than measuring it again (26.909).
		sub = View(view.image, view.buffer, element, at, view.limit,
		           child_args(view, index, count), {})
		try:
			# The depth travels with the descent, or the counter restarts
			# one level down and bounds nothing (26.112).
			extent = struct_extent(sub, depth + 1)
		except Unplaceable:
			# The ceiling, which is a refusal about the walk rather than
			# about this element. Breaking here would call a too-deep
			# message a short run, which is the answer this walker's own
			# notes say not to give.
			raise
		except Refused:
			break
		# The element has to *be there* before it counts. netlink's first
		# attribute declares a length past the end of the buffer, and every
		# backend answers zero: an element whose bytes the frame does not
		# hold is not a short element, it is not an element.
		if extent <= 0 or at + extent > view.limit:
			break
		count += 1
		at    += extent
		# From past the element, not from its start. A `while` is a
		# post-condition -- it asks about the element just read -- so
		# `remaining` is what is left after it, which is what the four
		# compiled backends and the dissector all measure. Evaluated on
		# `sub`, whose base is the element, that is `extent` bytes along:
		# without it a run over a 40-byte frame took four 8-byte elements
		# where every other description takes three, swallowing the two
		# members after the run. The only `_evaluate` here that did not
		# say where `remaining` starts.
		if not while_holds(sub, placement.repeat_code, extent):
			return count, at - start, True
	return count, at - start, count >= cap


def while_holds(sub: View, code: int, extent: int) -> bool:
	"""Whether a `while` run goes on past the element `sub` is at.

	A field the frame cuts short ends the run, as every `_value` the four
	compiled backends read it through answers zero. Refusing made a run with
	its last varint cut unmeasurable, so a walker let through the message
	whose struct it could not reach. The ceiling still travels.
	"""
	try:
		return bool(_evaluate(sub, code, extent, length=True))
	except Unplaceable:
		raise
	except Refused:
		return False


#: How deep this walker follows a recursive type where the schema says
#: nothing. The C walker's `WALK_DEPTH_MAX` and for the same reason: a
#: number this program chooses, because the stack is this program's.
#:
#: Where the schema *does* say -- `[depth]` and `[limit]`, carried in the
#: image since 0054 -- the smaller of the two wins. Before that this walker
#: had no bound at all, and Python's own recursion limit was the only thing
#: stopping a hostile message. A `RecursionError` is a traceback where a
#: refusal belongs, and it names no struct.
WALK_DEPTH_MAX = 8


class _Descent(threading.local):
	"""How deep the struct whose members are being measured sits, where a
	`validate` has descended to it: `report._validate` sets it, PER THREAD
	as its own state is (26.1136). A measurement starts its `depth` at 0,
	so without it each nested `validate` restarted the count one level down
	-- 26.112's fault -- and followed json's `[[[]` past the ceiling that
	the C walker, carrying its `depth` into the walk, refused (26.1739)."""

	depth = 0


DESCENT = _Descent()


def _ceiling(image: Image, shape: int) -> int:
	"""What this walker will follow for `shape`.

	A struct with no row declares no recursion and keeps this build's own
	number. Where a row exists the schema's `limit` applies, capped by this
	build's -- the arena is this program's and not the schema's.
	"""
	declared = image.depths.get(shape)
	if declared is None:
		return WALK_DEPTH_MAX
	return min(declared[1], WALK_DEPTH_MAX)


def frame_min(view: View, depth: int = 0) -> int:
	"""The fewest bytes a WHOLE instance of this struct needs.

	`struct_extent`'s companion and not its replacement: that function
	measures what is THERE, which is right for placing a member and wrong
	for framing a stream. An extent walk stops early when the bytes run
	out, so the quantity shrinks as a message gets shorter -- and
	`session.py`'s `Reader` admitted a message when `extent <=
	len(buffer)`, which a shrunken extent satisfies. Measured 2026-10-23
	on `col { uvar count [max = 100]; one d[count]; }`: a whole message
	handed back at ONE byte of five, and again at two, three and four,
	each time with a different length (26.684).

	This is the four backends' `required` as a walk. The ONE-SIDED
	property is what matters: it may answer more than a complete message
	needs -- the caller reads again, which it was doing anyway -- and
	never less, because less is a caller parsing bytes that are not
	there.

	So every member answers its MINIMUM, which is the member's own
	measurement where that cannot shrink and a lower bound where it can:

	- a fixed member: its size;
	- a varint: its length, or the bytes present plus one where it cannot
	  be read, since how much more a continuation byte promises is the
	  sender's to know (26.686);
	- a run of varints: the bytes present plus one, then one for each
	  element the count has not reached (26.683's `_span_min`);
	- a run of records: each element's own `frame_min`, plus the minimum
	  for every element the count still promises;
	- a nested struct or a selected arm: its own `frame_min`;
	- a delimited member: its scan, or the bytes present plus one.

	`TooDeep` propagates as it does from `struct_extent`: a limit folded
	into a length produces wrong values indistinguishable from right
	ones, which this walker's notes record twice.
	"""
	if depth > _ceiling(view.image, view.struct):
		raise TooDeep(
			"nested deeper than this walker follows: the schema's `[limit]` "
			"where it states one, and this build's ceiling otherwise")
	shape = view.shape
	if shape.fixed:
		return (shape.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE

	total = owed = 0
	for member in view.image.members(shape):
		if view.image.placements[member].located_code != NONE:
			continue
		ends = _undelivered_discriminant(view, member)
		if ends is not None:
			owed = max(owed, ends)
			continue
		total += _member_min(view, member, depth)
	return max(total, owed)


def _undelivered_discriminant(view: View, index: int) -> int | None:
	"""Where a variant's discriminant ends, if it reaches into the variant
	and has not arrived; None otherwise.

	`chosen_arm` reads a missing discriminant as zero, as the four
	backends do, and with `default: error` that chose nothing and the
	variant measured zero: `peek u8 kind skip;` before its variant was
	whole at no bytes here and in all four (fixed 2026-11-26, with
	`traverse.peeked_at_the_cursor`). The struct then needs at least the
	bytes through the discriminant, and at least what its other members
	need -- the larger, as the backends answer `max(at, pos + width)`.
	Adding the two instead would overstate by the discriminant's width
	wherever an arm may be empty and a fixed member follows, and an
	overstated need stalls a framer. A discriminant before the variant is
	owed by its own member already.
	"""
	arms = view.image.arms.get(index)
	if arms is None or arms[0] in (NONE, REMAINING):
		return None
	try:
		here = offset_bits(view, index) // BITS_PER_BYTE
		ends = (offset_bits(view, arms[0]) + content_bits(view, arms[0])
		        + BITS_PER_BYTE - 1) // BITS_PER_BYTE
	except (Refused, Unplaceable):
		return None
	if ends <= here or view.at + ends <= view.limit:
		return None
	return ends


def _member_min(view: View, index: int, depth: int) -> int:
	"""One member's minimum, in bytes. `frame_min`'s per-member rule.

	Bytes rather than bits, because every quantity below is a byte count
	already and a framing answer is in bytes: the one place this differs
	from `size_bits` is that it may not round a shrinking bit figure.
	"""
	placement = view.image.placements[index]
	here = offset_bits(view, index) // BITS_PER_BYTE
	left = max(0, view.limit - (view.at + here))

	# A member that cannot shrink answers for itself. `size_bits` is the
	# measurement, and for a fixed member it is a constant.
	if placement.fixed:
		return (size_bits(view, index, depth) + BITS_PER_BYTE - 1) \
			// BITS_PER_BYTE

	# A VARINT, whose `_len` answers zero for one it cannot read. One byte
	# more than has arrived is the honest bound (26.686), and a RUN of
	# them counts one for each element not started (26.683).
	if index in view.image.varints:
		if is_run(view.image, index) \
				and not _sizes_in_bytes(view.image, placement.size_code):
			span = content_bits(view, index) // BITS_PER_BYTE
			try:
				count = _count(view, index)
			except Refused:
				return left + 1
			seen = 0
			rules = view.image.varint_rules.get(index)
			at = view.at + here
			while rules is not None and seen < count:
				if at >= view.limit:
					break
				try:
					consumed, _ = decode_varint(view, at, *rules)
				except Refused:
					break
				at   += consumed
				seen += 1
			if seen < count:
				return left + 1 + (count - seen - 1)
			return span
		try:
			consumed, _ = varint(view, index)
		except Refused:
			return left + 1
		return consumed

	# A COUNTED RUN OF RECORDS: each element frames itself, and the count
	# still promises the ones the walk has not reached. This is the
	# backends' `_framing_walk` as a walk -- without it the fall-through
	# below took `size_bits`, which is the span the walk REACHED, so
	# `col { uvar count; one d[count]; }` handed back a whole message at
	# one byte of five.
	if placement.type_struct != NONE and is_run(view.image, index) \
			and index not in view.image.delimiters \
			and placement.repeat_code == NONE:
		least = _element_min(view.image, placement.type_struct)
		try:
			count = _count(view, index)
		except Refused:
			return left + 1
		at = view.at + here
		for seen in range(count):
			if at >= view.limit:
				# None of this element arrived: it and every one after it
				# need at least the element's own minimum.
				return (at - (view.at + here)) \
					+ (count - seen) * least
			element = _at_view(view, placement.type_struct, at)
			if element is None:
				return left + 1
			try:
				need = frame_min(element, depth + 1)
			except (Refused, Unplaceable):
				return left + 1
			if at + need > view.limit:
				# This one is short, so its own minimum is part of the
				# run's -- and so is a minimum for each one after it.
				return (at - (view.at + here)) + need \
					+ (count - seen - 1) * least
			try:
				at += struct_extent(element, depth + 1)
			except (Refused, Unplaceable):
				return left + 1
		return at - (view.at + here)

	# A NESTED STRUCT or a SELECTED ARM frames itself, which is the whole
	# of 26.684: its extent shrinks and its own minimum does not.
	inner = _sub_view(view, index, depth)
	if inner is not None:
		return frame_min(inner, depth + 1)

	# Anything else: its own measurement, which is a lower bound on what a
	# whole one needs wherever it can stop early -- and the caller reads
	# again, which is the cost this function is allowed to have.
	try:
		return (size_bits(view, index, depth) + BITS_PER_BYTE - 1) \
			// BITS_PER_BYTE
	except (Refused, Unplaceable):
		return left + 1


def _element_min(image: Image, struct: int) -> int:
	"""The fewest bytes one instance of a struct can be.

	The image's own figure, which for a variable struct is its minimum --
	the same number the backends emit as `SIZE_MIN` and the same one
	their framing walk multiplies by for the elements a count still
	promises.
	"""
	shape = image.structs[struct]
	return max(1, (shape.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)


def _at_view(view: View, struct: int, at: int) -> View | None:
	"""A view over one struct at an absolute byte offset in this buffer.

	The window rather than a slice, because `acquire` is the one bounds
	check and a caller that cut the buffer up itself would have skipped
	it (26.581).
	"""
	if at > view.limit:
		return None
	try:
		return acquire(view.image, view.buffer, struct, (),
		               at=at, limit=view.limit)
	except Refused:
		return None


def frame_end(view: View, index: int) -> int:
	"""Where member `index`'s bytes may run to: the frame, or the message.

	A located member is placed from the start of the MESSAGE and reaches
	past the frame by construction (9.8, 26.446), so a nested struct placed
	by `at` is measured and bounded against the message's end. Bounded by
	the parent's frame instead, every link of a chain like openmlx4's FS2
	(`chain following at head.next`) was BOUNDS unless it pointed back inside
	its own section -- and the one that did was followed until the ceiling
	(26.1043).
	"""
	if view.image.placements[index].located_code != NONE:
		return len(view.buffer)
	return view.limit


def _sub_view(view: View, index: int, depth: int) -> View | None:
	"""A view over a nested struct or the arm a discriminant selects.

	None where the member is neither, or where one cannot be opened at
	all -- which is a short frame rather than a construct this cannot
	measure, and the caller's fallback answers it.
	"""
	placement = view.image.placements[index]
	target = placement.type_struct
	if index in view.image.arms:
		try:
			chosen = chosen_arm(view, index)
		except Refused:
			return None
		if chosen is None or chosen == NONE:
			return None
		target = view.image.placements[chosen].type_struct
		index  = chosen
	if target == NONE:
		return None
	if is_run(view.image, index) or index in view.image.delimiters:
		return None		# a run of them, not one of them
	try:
		here = view.at + offset_bits(view, index) // BITS_PER_BYTE
	except (Refused, Unplaceable):
		return None
	end = frame_end(view, index)
	if here > end:
		return None
	try:
		return acquire(view.image, view.buffer, target, (),
		               at=here, limit=end)
	except Refused:
		return None


def _versioned(image: Image, member: int) -> bool:
	"""Whether some versions lack the member, or an arm of it: a length in
	front of the run it counts, both of version 2, measured a version-1
	struct as holding the length (26.1790)."""
	return bool(image.placements[member].since) or any(
		chosen != NONE and image.placements[chosen].since
		for _, chosen, _ in image.arms.get(member, (NONE, ()))[1])


def _absent_tail(view: View, rest: list[int]) -> bool:
	"""Whether `rest[0]` is a `[since]` member this message lacks, in a
	tail of versioned members (26.766)."""
	since = view.image.placements[rest[0]].since
	if not since or not all(_versioned(view.image, one) for one in rest):
		return False
	carries = view.image.versions.get(view.struct)
	if carries is None:
		return False
	try:
		return read_scalar(view, carries) < since
	except Refused:
		return False


def struct_extent(view: View, depth: int = 0) -> int:
	"""How many bytes one instance of a struct occupies, from its own bytes.

	A fixed struct answers from the image. Anything else is the sum of what
	its members turn out to be, which is what makes a run of them walkable
	rather than indexable -- and is the cost `access = Sequential` records.

	`depth` counts the descent. Reaching the ceiling is a refusal by name
	rather than a short answer: a limit folded into a length produces wrong
	values indistinguishable from right ones, which is the fault this
	walker's own notes record twice.
	"""
	# `>` and not `>=`, because `depth` counts EDGES: the root is 0, which
	# is what the four backends' `nesting` counts and what `[depth = N]`
	# states -- their `validate` refuses `nesting > N`. Compared with `>=`
	# this walker followed N structs where they follow N + 1, so the six
	# descriptions disagreed by one about every recursive schema. Found by
	# comparing a mutual pair against the generated code; the direct case
	# had it too and nothing had put the two side by side.
	if depth + DESCENT.depth > _ceiling(view.image, view.struct):
		raise TooDeep(
			"nested deeper than this walker follows: the schema's `[limit]` "
			"where it states one, and this build's ceiling otherwise")
	shape = view.shape
	if shape.fixed:
		return (shape.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE
	if view.sizes is not None:
		return _measured(view, depth)
	view.sizes = {}
	try:
		return _measured(view, depth)
	finally:
		view.sizes = None


def _measured(view: View, depth: int) -> int:
	"""`struct_extent` of a view holding what its members measure."""
	total   = 0
	members = list(view.image.members(view.shape))
	for at, member in enumerate(members):
		if view.image.placements[member].located_code != NONE:
			continue
		# A `[since]` member the message's own version does not reach is
		# not in it (19.4: "v1 is three bytes, v3 is nine"), where it
		# closes the struct -- every member after it versioned too, so
		# nothing it leaves out was still to be placed past it. This
		# summed every member, and so did every backend's `required`
		# (26.766). A version that cannot be read yet leaves it counted,
		# the longer answer.
		if _absent_tail(view, members[at:]):
			continue
		total += span_bits(view, member, depth)
	# Zero is an answer, not a refusal. A `name` whose first label does not
	# fit holds no labels and is zero bytes long, and C makes a zero-length
	# sub-view of it -- `ok=1 extent=0`. The guard against a zero extent
	# belongs where it stops something: the run walk below, which would
	# otherwise never advance.
	length = (total + BITS_PER_BYTE - 1) // BITS_PER_BYTE
	# A run to the frame's end stops at a record the frame cuts, and a view
	# as long as the run hid the record from `validate`: the backends take
	# the frame (26.907), and the walkers took the sum until 26.1376.
	room = view.limit - view.at
	return max(length, room) if view.shape.to_the_end else length

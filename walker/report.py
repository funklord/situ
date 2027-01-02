"""The listing a walk prints, in the differ's own format.

`situc/codegen/differ.py` generates a driver per backend that prints one
canonical listing per buffer, and the differential check diffs the four. This
renders the same lines from an image, so the walker can be a fifth column
(26.33's requirement 2) rather than a program nobody compares.

**It renders a subset, and says which.** The differ has sixteen probe kinds;
the image carries what a walk needs for some of them and not yet for others
-- `validate` needs the constraint set, a marker needs its predicate, a gate
needs its verification. A fifth column that guessed at those would report
disagreements that are not there, which is the failure the differ's own
docstring warns about for its probe list.

So the comparison is over the lines this file claims, `SUPPORTED` names them,
and the test asserts the claim is non-empty and that every line rendered here
appears in all four backends' output. Growing the subset is the work; passing
while rendering nothing is the failure mode that has to be impossible.
"""

from __future__ import annotations

import re
import struct as _struct
import threading
from collections.abc import Mapping, Sequence

from walker import vm
from walker.image import (FRAME_CAP, LITTLE, NONE, PROGRAM, REMAINING, Image,
                          Tag, _string_at)
from walker.walk import (BCD, BITS_PER_BYTE, DESCENT, Refused, TooDeep,
                         Unreached,
                         Uncarried, Unplaceable,
                         OWS, TRIMMED, trim_span as _trim_span,
                         bcd_valid, span_bits, within_pin,
                         varint_admissible, varint_spelled,
                         says_little, decode_varint,
                         Unsupplied, View, child_args, frame_end,
                         acquire, digits_of,
                         BYTES_HIGH, BYTES_LOW, parse_digits, parse_scaled_digits,
                         read_bytes, read_scalar, discriminant, _value_of,
                         _arm_predates, arm_records, _ceiling, _evaluate, _read_at,
                         _sizes_in_bytes,
                         counted_run_fits, element_starts, element_steps,
                         element_lead, offset_bits, record_run_count,
                         record_run_ended, while_run_reaches_end,
                         TERMINATED_ROW,
                         chosen_arm, remaining_at, scan, size_bits, sized_run_count,
                         _count, content_bits, is_run, struct_extent,
                         tlv_count, tlv_whole_validating, varint,
                         varint_run_at,
                         varint_run_count, while_holds,
                         while_count)

#: The probe kinds this walker renders. Named rather than counted so that a
#: kind quietly dropping out cannot look like agreement.
SUPPORTED = ("no-view", "needs-arguments", "scalar", "bytes", "element",
             "run_element", "bit_run", "arm_bit_run", "arm_value",
             "sealed", "gated", "delimited",
             "varint", "varint_run", "while_count", "nested", "tag",
             "marker", "validate", "relation")

#: `image_kind`, all eight of it, from the enum `std/image.situ` declares.
#: It named the first four for as long as those were the ones a reader here
#: branched on -- and a consumer then wrote the allow-list that follows from
#: a short table, dropping every member of the other four (26.597). The enum
#: says `default = error`, so a ninth kind is a refusal rather than a guess;
#: this list is the reader's copy of it and gains a name when it does.
FIELD, RESERVED, MARKER, REGION = 0, 1, 2, 3
VARIANT, TLV, INDEXED, OPAQUE = 4, 5, 6, 7

#: What each kind is, for a frontend that has to say so to a person. Not a
#: rendering of the names above: `field` and `reserved` need no sentence,
#: and a kind whose sentence is absent is one nothing has had to explain.
KIND_SAYS = {
	MARKER:  "a byte-order marker: what it holds decides how the rest of "
	         "this struct is read",
	REGION:  "a region, whose interior is placed against the region rather "
	         "than against this struct",
	VARIANT: "a variant: one of its arms is present and the others are not",
	TLV:     "a tag-length-value run",
	INDEXED: "a run located through an index table",
	OPAQUE:  "opaque: the schema places it and describes no interior",
}

#: `image_region.region_flags`; the third, that the interior carries checks
#: the image does not, so the gate's verdict is not the constant (26.1465).
SEALED, UNVERIFIED_OK, INTERIOR_CHECKED = 1, 2, 4


#: What a `[since]` member that is no single scalar has between its struct
#: and itself: the variant `situc` put it in is not one the author wrote.
CARRIED = re.compile(r"\.<since:[^>]*>")


def _local(image: Image, index: int) -> str:
	"""The name a driver prints for a member: its path after the struct,
	with the dots turned into underscores.

	`packet.sealed.inner_kind` is `sealed_inner_kind`, and an arm's
	`label.body.text` is `body_text`. Getting this wrong does not produce a
	disagreement -- it produces two lines that never meet, so the comparison
	skips them and passes. That is the quieter half of the vacuous pass:
	not a check that examined nothing, but a check whose two sides were
	talking about different names.
	"""
	# A reserved member's `<reserved0>` is `reserved0` there, as `c_name`
	# spells it (26.1741), and a carried member's arm the member (26.1792).
	return CARRIED.sub("", image.name_of(index)).split(".", 1)[-1] \
		.replace(".", "_").replace("<", "").replace(">", "")


def _scalars(image: Image, struct_index: int) -> list[int]:
	"""The members this walker will answer for, in declaration order.

	Only whole scalars: a run, a region and a variant each need a probe shape
	the image does not yet carry enough to render, and a wrong line is worse
	than a missing one.
	"""
	shape = image.structs[struct_index]
	chosen = []
	for index in image.members(shape):
		placement = image.placements[index]
		if placement.kind != FIELD:
			continue			# reserved and markers are not probed
		if placement.type_struct != NONE:
			continue			# a nested struct, not a scalar
		if not placement.fixed:
			continue			# a size the message decides
		# An offset the message decides is placed by walking the members
		# before it, which this walker does and did not use here: the filter
		# predates that and was the conservative choice when a wrong line was
		# the risk. It no longer is -- the renderer already answers a member
		# it cannot place by printing nothing, "absent rather than wrong" --
		# so the bar is what the walk can reach rather than what the image
		# states outright.
		#
		# It costs 17 scalars of differential coverage to skip them, and they
		# are the ones after a variable-length member: `adv_report.rssi` sits
		# behind `data[data_length]` and every backend answers it (26.185).
		if index in image.delimiters:
			continue			# ends at a delimiter, so a byte run
		# Behind a *gate*, which is a `sealed` region and not any region.
		# An `authenticated` one has no gate: its members sit where they
		# would have sat anyway and are read directly, which is why 5.3
		# addresses `Packet.hdr.seq`. Skipping them too left every field of
		# `example/icmp`'s `authenticated message` out of the listing, and
		# `example/udp`'s whole header once its checksum covered one.
		if _behind_gate(image, index):
			continue			# read through a gate, not directly
		if placement.size_code != NONE or placement.array_count != NONE:
			continue			# a run, not a scalar
		if placement.located_code != NONE or placement.repeat_code != NONE:
			continue
		if placement.radix:
			continue			# a text number: digits, not bits
		# ...unless it is one value rather than a byte string. A sub-byte
		# checksum -- USB's five-bit CRC -- is read by every backend with
		# the bit load a plain sub-byte field uses, so the differential
		# compares the VALUE and this has to render one. Rendering
		# `present=` against C's `crc 30` is a difference in what was
		# asked, which is the failure this file's own docstring warns
		# about (26.371).
		if placement.is_tag and placement.size_bits % 8 == 0:
			continue			# asked `present=`, not for a value
		if placement.since:
			continue			# `[since]`: present only from a
						# version, which the differ probes
						# for presence rather than value
		# A member a marker governs is reported like any other, in the
		# order the marker states: skipped, nothing compared what a TIFF or
		# pcap header holds (26.974).
		if placement.size_bits == NONE or placement.size_bits > 64:
			continue
		chosen.append(index)
	return chosen


def _runs(image: Image, struct_index: int) -> list[tuple[int, str]]:
	"""Members that are a run of elements, and which probe shape each takes.

	`bytes` where the element is a byte: the differ asks for a pointer and a
	length, and prints the first byte or -1. `located` is that shape plus
	`ok=`, for a run whose offset comes from a field. `element` where the element is
	wider and the *schema* gives the count, which is reached by index because
	a converted value has no pointer into it. `run_element` where the message
	gives the count, which is the same question with the count asked first --
	the shape that was compared by nothing until 26.47.
	"""
	shape  = image.structs[struct_index]
	chosen = []
	for index in image.members(shape):
		placement = image.placements[index]
		if placement.kind == OPAQUE and not _behind_gate(image, index):
			chosen.append((index, "bytes"))
			continue
		if placement.kind != FIELD or placement.type_struct != NONE:
			continue
		if index in image.delimiters or _behind_gate(image, index):
			continue
		if placement.since or placement.radix:
			continue
		if placement.is_tag:
			continue			# asked `present=`, not for bytes
		if placement.element_bits == NONE:
			continue

		counted = placement.array_count != NONE
		sized   = placement.size_code != NONE
		if not counted and not sized:
			continue			# a plain scalar, not a run
		if placement.element_bits == 8:
			# `located` rather than `bytes` where the offset is the
			# MESSAGE's: the drivers ask that one with `ok=`, because
			# reaching past the message is a REFUSAL and an empty run is
			# not, and `len=0 first=-1` cannot tell those apart. The
			# distinction is the whole of what a located clamp decides
			# (26.653).
			chosen.append((index, "located"
			               if placement.located_code != NONE else "bytes"))
		elif placement.element_bits % 8:
			chosen.append((index, "bit_run"))
		elif counted and placement.element_bits <= 64:
			chosen.append((index, "element"))
		elif sized and placement.element_bits <= 64:
			chosen.append((index, "run_element"))
	return chosen


def _behind_gate(image: Image, index: int) -> bool:
	"""Whether a member is read through a `sealed` region's gate rather than
	where it sits -- `_scalars`' question, asked by every list here.

	Each other list asked whether the member was in ANY region, so a nested
	struct or a run inside an `authenticated` one -- which has no gate, its
	members read directly -- was left out of the listing while every
	backend answered it: IPv4's `source` and `options`, ICMP's `rest`,
	FLAC's `fields` (26.1070).
	"""
	return index in image.regions \
		and bool(image.region_flags.get(index, 0) & SEALED)


def _element(view: View, index: int, at: int) -> int:
	"""One element of a run, by index rather than by pointer."""
	placement = view.image.placements[index]
	# A RUN OF VARINTS has no element width to multiply by: an element's
	# offset is the sum of the lengths before it, which is what makes the
	# construct's access Sequential. The arithmetic below would multiply by
	# the NONE sentinel (26.683). The bare `[remaining]` form is one of
	# these, its count a walk to the frame's end (26.742).
	if index in view.image.varints and is_run(view.image, index):
		return varint_run_at(view, index, at)
	width = placement.element_bits
	start = offset_bits(view, index) + at * width
	if (start + width) // 8 > view.limit:
		raise Refused("the frame does not reach this element")
	return _read_at(view, index, start, width)


#: `image_placement.text_flags`
MINIMAL, CASE_INSENSITIVE = 1, 4
#: 8 is BCD, which this file has no question for. 16 is `scaled`
#: (0056): the digits may carry a point and an exponent, and the value
#: is a significand and a power of ten rather than an integer.
SCALED = 16

def _trimmed(view: View, index: int, content: int) -> int:
	"""The reported length, with `[trim]` applied."""
	return _trim_span(view, index, content)[1]


def content_bytes(view: View, index: int) -> bytes:
	"""A delimited member's value: its content, without the delimiter.

	What every backend's `_ptr` and `_len` hand back, and not what
	`read_bytes` does -- that answers the member's *span*, which includes the
	delimiter, because the span is what places the member after it. The two
	numbers differ by the delimiter's width and an owned value wants the
	smaller one.
	"""
	content, _, _ = scan(view, index)
	head, width = _trim_span(view, index, content)
	start = view.at + offset_bits(view, index) // 8 + head
	if start + width > view.limit:
		raise Refused("the frame does not reach this member")
	return bytes(view.buffer[start:start + width])


def _nested(image: Image, struct_index: int) -> list[int]:
	"""Members that are another struct, asked whether they are there.

	The probe is `ok= extent=` rather than a value: what a caller gets is a
	sub-view, and what every backend can now answer is whether one can be
	made and how many bytes it covers.
	"""
	found = []
	for index in image.members(image.structs[struct_index]):
		placement = image.placements[index]
		if placement.type_struct == NONE or placement.type_struct is None:
			continue
		# A nested *member*, not a region that happens to hold a type.
		# sqlite's `cells` is an `indexed` region of `table_leaf_cell` and
		# the differ asks it `count=`; answering `ok= extent=` is a line
		# about a different question.
		if placement.kind != FIELD:
			continue
		if placement.array_count != NONE or placement.size_code != NONE:
			continue			# a run of them, not one
		if placement.repeat_code != NONE or index in image.delimiters:
			continue
		if _behind_gate(image, index) or placement.is_tag:
			continue
		found.append(index)
	return found


def _tags(image: Image, struct_index: int) -> list[int]:
	"""Tags and checksums, asked only whether their bytes are there.

	Not what they hold and not whether they verify: situ guards the bytes and
	the caller runs the algorithm (14.1), so `present=` is the whole of what
	a backend answers without one.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].is_tag
	        and image.placements[index].size_bits % 8 == 0]


def _sum(image: Image, view: View, index: int, local: str,
		prefix: bytes | None = None) -> list[str]:
	"""`name.sum <n>`: what the tag's codec makes of the bytes it covers,
	from the image's kernel tables (26.1058) -- the differential's `SUM`.

	`refused` where those bytes are not all there, which is what each
	backend's `_compute` says; nothing at all where this walk cannot compute
	the kernel, since a line it could not have written is not a
	disagreement. The span and the tag's own hole are found as situ-edit
	finds them (26.579)."""
	from walker import derived

	held = image.tags.get(index)
	if held is None or not derived.computes(image, index):
		return []
	# Declined before the bytes are asked about: a sum that also runs over
	# a pseudo-header cannot be computed from the message alone (14.2a),
	# and the C walker says so first too. Handed one, it is summed ahead of
	# the span (26.1066); a prefix of no fixed size is declined in
	# `compute`, which says why.
	if held.prefix and prefix is None:
		return []
	ahead = prefix if held.prefix else None
	# `covers(before)`: every byte of the message ahead of the tag, from
	# the first (26.1062). The view's buffer IS the message and `at` is
	# absolute in it, so a tag in a nested struct sums what the backends'
	# view owner and the dissector's root tvb both sum.
	if held.before:
		try:
			start = offset_bits(view, index) // BITS_PER_BYTE
			wide  = size_bits(view, index) // BITS_PER_BYTE
			if view.at + start + wide > view.limit:
				return [f"{local}.sum refused"]
			value = derived.compute(image, index,
			                        bytes(view.buffer[:view.at + start]))
		except Refused:
			return [f"{local}.sum refused"]
		except derived.Uncomputable:
			return []
		return [f"{local}.sum {value}"]
	if held.after or held.message:
		span = message_span(view, index, held)
		if span is None:
			return [f"{local}.sum refused"]
		lo, hi, hole = span
		try:
			value = derived.compute(image, index,
			                        bytes(view.buffer[lo:hi]), hole)
		except derived.Uncomputable:
			return []
		return [f"{local}.sum {value}"]
	if held.first == NONE or held.last == NONE:
		return []
	try:
		first, end = _covered_span(view, held.first, held.last)
		start = offset_bits(view, index) // BITS_PER_BYTE
		wide  = size_bits(view, index) // BITS_PER_BYTE
		hole = (None if start < first or start + wide > end
		        else (start - first, wide))
		value = derived.compute(
			image, index, bytes(view.buffer[view.at + first:view.at + end]),
			hole, ahead)
	except (Refused, derived.WrongPrefix):
		return [f"{local}.sum refused"]
	except derived.Uncomputable:
		return []
	return [f"{local}.sum {value}"]


def message_span(view: View, index: int, held: Tag
		) -> tuple[int, int, tuple[int, int] | None] | None:
	"""The bytes `covers(after)` or `covers(message)` sums, ABSOLUTE in the
	message, and the tag's own place among them where it is inside --
	None where they are not all there (26.1117).

	The message is the buffer, as it is for `before`: its first byte is
	the buffer's, and its last is the buffer's last, so a caller holding
	bytes past the message frames it by handing over the message. `after`
	starts where the tag's own struct ends; `message` starts at 0 and
	holds the tag, whose bytes read as its `[self_as]`."""
	try:
		start = offset_bits(view, index) // BITS_PER_BYTE
		wide  = size_bits(view, index) // BITS_PER_BYTE
		end   = len(view.buffer)
		if view.at + start + wide > end:
			return None
		if held.message:
			return 0, end, (view.at + start, wide)
		lo = view.at + struct_extent(view)
	except Refused:
		return None
	return (lo, end, None) if lo <= end else None


def _covered_span(view: View, first: int, last: int,
		whole: bool = False) -> tuple[int, int]:
	"""The bytes from covered member `first` to the end of `last`, view-
	relative, `Refused` where they are not all in the frame.

	A member inside a `coded` or `sealed` region stands for the region:
	the tag covers what is on the wire, which is the codec's output, and
	the member's own size is the interior's -- `edges.stuffed_seal`'s one
	plaintext byte is forty-eight of stuffing (26.1071). The region's
	extent is measured, as each backend's `_covered` measures it.
	"""
	image = view.image
	head  = (image.region_owner.get(first, first)
	         if first in image.region_codec else first)
	tail  = (image.region_owner.get(last, last)
	         if last in image.region_codec else last)
	# `whole`: the bytes the span touches, rounded out, which is what each
	# backend's `_covered` hands back -- a last member of four bits at bit
	# four ends a byte past its start (`two_tags`). The sum keeps the kernel's
	# own arithmetic, which the C walker shares; USB's five-bit CRC over
	# eleven bits is computed from the bytes as they stand.
	start = offset_bits(view, head) // BITS_PER_BYTE
	if whole:
		end = -(-(offset_bits(view, tail) + span_bits(view, tail))
		        // BITS_PER_BYTE)
	else:
		at, wide = offset_bits(view, tail), span_bits(view, tail)
		# A half-byte ending on a byte is in the sum (26.1419).
		end = ((at + wide) // BITS_PER_BYTE
		       if (at + wide) % BITS_PER_BYTE == 0
		       else at // BITS_PER_BYTE + wide // BITS_PER_BYTE)
	if end < start or view.at + end > view.limit \
			or _covered_overruns(view, first, last):
		raise Refused("the covered span is not all in the frame")
	return start, end


def _covered(image: Image, view: View, index: int, local: str) -> list[str]:
	"""`name.covered at+len`: the bytes a tag says it covers -- the
	differential's `COVERED_RANGE`, which every backend answered and this
	walker did not (26.1071).

	The same span `_sum` sums, asked whatever the codec: which bytes a tag
	covers is the layout's answer, and the four backends disagreed about it
	once while agreeing with the layout (26.448). `refused` where the span
	is not all in the frame, as each backend's `_covered` refuses it.
	"""
	held = image.tags.get(index)
	if held is None:
		return []
	try:
		if held.before:
			# The message ahead of the tag, from its first byte (26.1050).
			start = offset_bits(view, index) // BITS_PER_BYTE
			wide  = size_bits(view, index) // BITS_PER_BYTE
			if view.at + start + wide > view.limit:
				return [f"{local}.covered refused"]
			return [f"{local}.covered 0+{view.at + start}"]
		if held.after or held.message:
			# Absolute in the message, as `before`'s is (26.1117).
			span = message_span(view, index, held)
			if span is None:
				return [f"{local}.covered refused"]
			return [f"{local}.covered {span[0]}+{span[1] - span[0]}"]
		if held.first == NONE or held.last == NONE:
			return []
		first, end = _covered_span(view, held.first, held.last, whole=True)
	except Refused:
		return [f"{local}.covered refused"]
	return [f"{local}.covered {first}+{end - first}"]


def _covered_overruns(view: View, first: int, last: int) -> bool:
	"""Whether a member between `first` and `last` declares more than the
	frame holds.

	Every backend's `_covered` asks each declared length in the span to fit
	(26.1058), and the end of the LAST member is not that question: TCP's
	`options[(data_offset - 5) * 4]` can run past the frame while the
	`payload[remaining]` after it is placed back inside it, so a span ending
	in the frame summed a segment whose header says it is longer. Measured
	when the walkers were first handed TCP's pseudo-header and four backends
	refused what both walkers summed. A member this walk cannot place is
	not asked here; the span's own end check covers what follows it.

	Nor is one of the struct's OWN members after the span's last: `first..
	last` are placement indices, and a region's members are numbered after
	the struct's own, so where `last` is inside a region the range runs on
	through own members the span does not reach -- packet's own `tag`,
	missing from a frame that ends where the sealed body does, made a span
	wholly in the frame `refused` while every backend answered it. The
	span's last own member is `last`, or the region holding it (26.1140).
	Not "a member starting at the span's end": TCP's options do, and are
	the member this check exists for.
	"""
	image = view.image
	own = set(image.members(image.structs[view.struct]))
	tail = last if last in own else image.region_owner.get(last, last)
	for index in range(first, last + 1):
		if index in own and index > tail:
			continue
		# Nor a placement of another struct, numbered between the own
		# members and a region's: SSH's `packet` arms sit between
		# `sealed_packet`'s `mac` and its body's members, and measured in
		# this view the key exchange's proposal ran past the frame, so a
		# span every backend answered was refused (26.1678).
		if not _of_the_struct(image, own, index):
			continue
		# What a codec's region holds is measured by the region, as the span
		# is: behind a nested struct of no one size a member was placed by
		# that struct's ciphertext, past the frame (26.1831).
		if index in image.region_codec \
				and image.region_owner.get(index, index) != index:
			continue
		try:
			width = size_bits(view, index)
			end = offset_bits(view, index) + width
		except Refused:
			continue
		if view.at + (end + BITS_PER_BYTE - 1) // BITS_PER_BYTE > view.limit \
				or not within_pin(view, index):
			return True
		# A counted run of records measures as far as its walk reached, so
		# one whose element the frame cuts ends inside it and summed: `01
		# 02 aa` under `{ u8 n; inner items[n]; }` covered the count alone,
		# where the four refuse. `validate` asks the run this (26.1716).
		try:
			if not counted_run_fits(view, index):
				return True
		except (Refused, Unplaceable, TooDeep):
			pass
		# Nor is a varint cut short one, or a `minimal` one spelled longer
		# than it needs: the four refuse the span for either, and this
		# summed xz's index past a count of no number (26.1999).
		if index in image.varints:
			try:
				if not is_run(image, index):
					varint(view, index)
				if not varint_spelled(view, index):
					return True
			except Refused:
				return True
		# A nested struct shorter than any of its type is no view, and each
		# backend's `_covered` asks for the view (26.1071): the floor the
		# nested probe holds it to (26.1466).
		if _short_of_its_type(view, index, width):
			return True
	return False


def _of_the_struct(image: Image, own: set[int], index: int) -> bool:
	"""Whether a placement is one of the struct's own members, or inside a
	region one of them holds, however deep."""
	for _ in range(len(image.placements)):	# a bound: the chain is the image's
		if index in own:
			return True
		owner = image.region_owner.get(index)
		if owner is None or owner == index:
			return False
		index = owner
	return False


def _short_of_its_type(view: View, index: int, width: int) -> bool:
	"""Whether a nested member measures fewer bits than one of its struct
	can take -- not where the struct takes arguments, whose minimum is no
	floor (26.1466)."""
	image = view.image
	placement = image.placements[index]
	if placement.type_struct in (NONE, None) or placement.kind != FIELD \
			or placement.array_count != NONE or placement.size_code != NONE \
			or placement.repeat_code != NONE or index in image.delimiters \
			or child_args(view, index):
		return False
	nested_shape = image.structs[placement.type_struct]
	floor = nested_shape.size_bits if nested_shape.size_bits != NONE \
		else nested_shape.size_min_bits
	return floor != NONE and width < floor


def _while_runs(image: Image, struct_index: int) -> list[int]:
	"""Runs that end after the element failing a predicate (8.6.6)."""
	return [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].repeat_code != NONE
	        and image.placements[index].type_struct != NONE]


def _record_runs(image: Image, struct_index: int) -> list[int]:
	"""Runs of records that END at a terminator: `T x[] until "D"` (8.6.3).

	The differ asks these `count=` and this walk answered nothing, so the
	key was present on one side only and the comparison skipped it. That is
	the quieter vacuous pass: not a check that examined nothing, but two
	sides talking past each other -- which `_local`'s own docstring names
	and which happened here anyway.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if index in image.delimiters
	        and image.placements[index].type_struct != NONE
	        and not image.placements[index].is_tag
	        and not _behind_gate(image, index)]


def _sized_runs(image: Image, struct_index: int) -> list[int]:
	"""Runs of records the MESSAGE sizes: a count field, arithmetic, or
	`[remaining]` (26.642).

	The fifth list, and the complement of the four rather than a fifth
	shape somebody met: each of the others carries the same sentence in
	its own docstring -- the differ asked `count=` and this walk
	answered nothing -- and three of them exist because that happened
	three times. The question *which struct runs can the message size*
	has one answer and it is in the layout, so this is written as what
	the other four are not.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].type_struct != NONE
	        and image.placements[index].size_code != NONE
	        and image.placements[index].repeat_code == NONE
	        and not image.placements[index].is_tag
	        and index not in image.delimiters
	        and not _behind_gate(image, index)
	        and index not in image.tlvs
	        and index not in image.indexes]


def _fixed_records(image: Image, struct_index: int) -> list[int]:
	"""Runs of so many records of one size, those a version brings included:
	each asked whether its last record is inside the frame (26.1853)."""
	held = [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].kind == FIELD
	        and not _behind_gate(image, index)]
	held += [chosen for index in image.members(image.structs[struct_index])
	         for _case, chosen, _flags in image.arms.get(index, (NONE, ()))[1]
	         if chosen != NONE and CARRIED.search(image.name_of(chosen))]
	return [index for index in held
	        if image.placements[index].type_struct != NONE
	        and image.placements[index].array_count not in (NONE, 0)
	        and image.placements[index].located_code == NONE
	        and image.structs[image.placements[index].type_struct].fixed]


def _last_record(view: View, index: int) -> str:
	"""`[last] ok=`: whether the frame holds the run to its end, and the
	message is of a version that has it."""
	placement = view.image.placements[index]
	width = view.image.structs[placement.type_struct].size_bits // BITS_PER_BYTE
	last  = placement.array_count - 1
	try:
		there = not _arm_predates(view, index) and (
			view.at + offset_bits(view, index) // BITS_PER_BYTE
			+ placement.array_count * width <= view.limit)
	except Refused:
		there = False
	return f"[{last}] ok={int(there)}"


def _tlv_runs(image: Image, struct_index: int) -> list[int]:
	"""`tlv` regions whose grammar this image describes (9.5).

	The differ asks these `count=` as well. The section existed and nothing
	loaded it, and until 26.343 there was nothing in it worth loading: the
	record said how to read an item's tag and nothing about how far its
	value reaches.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if index in image.tlvs and index in image.tlv_rules
	        and image.tlvs[index][0] != NONE]


def _indexed_runs(image: Image, struct_index: int) -> list[int]:
	"""`indexed` regions whose entry count this image states.

	The differ asks these `count=` too. The section that says how many
	entries the offset table holds was written by the packer as `none`
	until 26.341 and loaded by nobody, so there was no count to give.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if index in image.indexes
	        and image.indexes[index][1] != NONE]


def _varints(image: Image, struct_index: int) -> list[int]:
	"""Members whose width is in their own bytes.

	Both numbers come off the wire and both are asked at once, because a
	varint that consumed a different number of bytes than it should have is
	a different message from one that decoded to a different value, and a
	probe reporting only the value cannot tell them apart.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if index in image.varints and not _is_varint_run(image, index)]


def _is_varint_run(image: Image, index: int) -> bool:
	"""Whether a varint member holds several of them rather than one.

	The walker's spelling of `traverse.is_varint_run`, which it cannot
	import -- decision 0026 forbids a walker reaching into `situc`, so the
	condition is asked of the IMAGE here and of the placement there. The
	bare `[remaining]` form is one too since 26.742, its count a walk to
	the frame's end; it was excluded while all four declined it.
	"""
	return is_run(image, index)


def _varint_runs(image: Image, struct_index: int) -> list[int]:
	"""Members holding a RUN of varints.

	Three quantities rather than the single one's two, and they are not the
	same questions: there is no stride, so the span is the sum of the
	elements' own lengths and an element is reached by walking. A probe
	asking a run for `len=` and `value=` asks it what one varint answers,
	which is how six readers agreed that `uvar v[n]` was one (26.683).
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if index in image.varints and _is_varint_run(image, index)]


def _delimited(image: Image, struct_index: int) -> list[int]:
	"""Members that end at a delimiter rather than at a length.

	The probe asks two things at once -- how far it reached and whether it
	was terminated -- because a member whose delimiter is absent is truncated
	rather than empty, and the difference is the whole of what a hostile
	message does to a text protocol.
	"""
	found = []
	for index in image.members(image.structs[struct_index]):
		if index not in image.delimiters:
			continue
		placement = image.placements[index]
		if placement.is_tag or _behind_gate(image, index):
			continue
		if placement.radix:
			continue		# a delimited text *number*: value, not bytes
		if placement.type_struct != NONE:
			# `header_field fields[] until "\r\n"` is a run of records that
			# *ends* at a terminator, not a member that ends at a delimiter
			# -- 8.6.3's distinction, and the differ asks it `count=`. The
			# two spellings share a keyword and nothing else.
			continue
		found.append(index)
	return found


def _gates(image: Image, struct_index: int) -> list[int]:
	"""Sealed regions whose gate this walker can answer for.

	Not one the schema waived: `[allow_unverified_read]` is the construct
	whose purpose is to give up the guarantee (14.3), and then there is no
	gate to open -- the differ skips those, having once generated a driver
	that named an `_open` no backend emitted.
	"""
	found = []
	for index in image.members(image.structs[struct_index]):
		if image.placements[index].kind != REGION:
			continue
		flags = image.region_flags.get(index, 0)
		if not flags & SEALED or flags & UNVERIFIED_OK \
				or flags & INTERIOR_CHECKED:
			continue
		found.append(index)
	return found


def _waived(image: Image, struct_index: int) -> list[int]:
	"""Sealed regions the schema waived with `[allow_unverified_read]`.

	No gate to open (`_gates`), so every backend reads the interior's
	scalars where they sit, under the member's whole name -- edges'
	`unverified.body_seq` -- and this listed none of them (26.1741)."""
	return [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].kind == REGION
	        and image.region_flags.get(index, 0) & SEALED
	        and image.region_flags.get(index, 0) & UNVERIFIED_OK]


def _text_numbers(image: Image, struct_index: int) -> list[int]:
	"""Text numbers -- digits read as a value -- that are a member here.

	Every backend answered `name ok= value=` for each and this walker
	answered nothing: `_scalars` leaves out a text number, which is digits
	rather than bits, and no other list took them. cpio's header is thirteen
	of them (26.1072). An arm's own is `_arm_values`'.
	"""
	return [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].radix
	        and image.placements[index].kind == FIELD
	        and index not in image.arms
	        and not image.placements[index].is_tag
	        and not _behind_gate(image, index)]


def _gated_bytes(image: Image, gate: int) -> list[int]:
	"""Byte runs inside one sealed region, as `_gated`'s scalars are.

	The four backends have printed these since 26.320 and this rendered
	nothing, so DTLS's `fragment` and a keystore's `plaintext` were in
	nobody's comparison (26.1373).

	Only where the image's capabilities say `Public`: the interior is what a
	key sits in, and `[secret]` gets no debug output anywhere (14.6). An
	image packed without `--metadata` cannot say, and shows none."""
	return [index for index, placement in enumerate(image.placements)
	        if index != gate and image.region_owner.get(index) == gate
	        and image.capability_of(index, "secrecy") == "Public"
	        and placement.kind == FIELD and not placement.is_tag
	        and placement.type_struct == NONE
	        and placement.element_bits == BITS_PER_BYTE
	        and (placement.array_count != NONE or placement.size_code != NONE)
	        and index not in image.delimiters and not placement.radix]


def _gated(image: Image, gate: int) -> list[int]:
	"""Plain scalars inside one sealed region, in declaration order.

	Only the scalars. A `[secret]` member has no debug accessor at all by
	design (14.6), which is why this renders none.

	A byte run inside one is `_gated_bytes`, which the differ asks about as
	`inside_bytes`.
	"""
	found = []
	# An arm is there for one choice and not another, so it is asked as an arm
	# is: read here it was whatever stands where it would be (26.1834).
	arms = {chosen for _, rows in image.arms.values() for _, chosen, _ in rows}
	for index, placement in enumerate(image.placements):
		if index == gate or image.region_owner.get(index) != gate:
			continue
		if index in arms:
			continue
		if image.capability_of(index, "secrecy") == "Secret":
			continue			# what the docstring above promises
		if placement.kind != FIELD or placement.is_tag:
			continue
		if placement.array_count != NONE or placement.size_code != NONE:
			continue			# a run inside a gate, not a scalar
		if index in image.delimiters or placement.radix:
			continue
		if placement.element_bits == NONE or placement.element_bits > 64:
			continue
		found.append(index)
	return found


def _arm_runs(image: Image,
		struct_index: int) -> list[tuple[int, int, int | tuple[int, ...], str]]:
	"""A variant's arms that are a RUN, as (arm, discriminant, case, shape).

	`_arm_values` says SCALAR in its name and means it. This is the other
	half, and until now nothing here answered it: the differ asks all four
	backends `ok= len=` for a byte-run arm and `ok= count= [0]=` for a run
	of wider elements, and the walker named neither. That matters because
	the four-way comparison intersects the member names both sides mention,
	so a member this never names is not a disagreement -- it is dropped.
	Measured when this was written: 16 such arms across `icmp`, `dnsname`
	and `edges`, every one answered by four backends and by nobody here.

	The shapes are the differ's own, keyed on the same facts. A DELIMITED
	arm is asked first and at any element width, because what the scan finds
	is bytes whether the arm is `u8 line[] until "\n"` or `decimal u32
	code[] until " "` -- the differ's own ordering, for its own reason. An
	element width of one byte is `bytes`, anything wider is `element`, and
	an arm with neither a count nor a size program is a scalar and belongs
	above.

	The delimited arms were left out when this was written, on the stated
	grounds that the walker declines a delimited run everywhere. That was
	wrong and was never checked: `_delimited` renders a plain delimited
	member and has since before any of this, so the arm was not consistent
	with the plain path -- it was missing from it. A reason that sounds like
	a design decision and is really an unchecked guess is the expensive kind,
	because it reads as settled.
	"""
	found: list[tuple[int, int, int | tuple[int, ...], str]] = []
	for index in image.members(image.structs[struct_index]):
		if index not in image.arms:
			continue
		selects, arms = image.arms[index]
		if selects == NONE:
			continue
		claimed = tuple(case for case, _, flags in arms if not flags & 1)
		for case, chosen, flags in arms:
			if chosen == NONE:
				continue		# `default: error`, or `opaque`
			# The DEFAULT arm too, as the cases it is not: the differ asks
			# four backends about `default: u8 rest[len]` and this skipped
			# it, so the comparison intersected it away (26.1097's
			# `deep_switch`). Its `case` is the tuple of values it loses to.
			asked: int | tuple[int, ...] = claimed if flags & 1 else case
			arm = image.placements[chosen]
			if arm.is_tag:
				continue
			if CARRIED.search(image.name_of(chosen)) \
					and (arm.radix or chosen in image.varints
					     or arm.type_struct != NONE):
				continue		# `_carried` has it
			# Before the width clauses, and before the count one: a
			# delimited arm has neither a count nor a size program, so
			# asking those first classifies it as a scalar and drops it.
			if chosen in image.delimiters and arm.type_struct == NONE:
				found.append((chosen, selects, asked, "delimited"))
				continue
			if arm.kind == OPAQUE:
				found.append((chosen, selects, asked, "bytes"))
				continue
			if arm.type_struct != NONE and (
					arm.array_count != NONE or arm.size_code != NONE
					or arm.repeat_code != NONE
					or chosen in image.delimiters):
				found.append((chosen, selects, asked, "records"))
				continue
			if arm.element_bits == NONE or arm.element_bits > 64:
				continue
			if arm.array_count == NONE and arm.size_code == NONE:
				continue		# a scalar arm: `_arm_values` has it
			found.append((chosen, selects, asked,
			              "bytes" if arm.element_bits == BITS_PER_BYTE
			              else "bit_run" if arm.element_bits % BITS_PER_BYTE
			              # An enum's elements are asked for how many: one
			              # reads as a name or none in Rust (26.1790).
			              else "counted" if any(
				              check == ENUM_EACH for check, _
				              in image.constraints.get(chosen, ()))
			              else "element"))
	return found


def _arm_values(image: Image, struct_index: int, gate: int | None = None) \
		-> list[tuple[int, int, int | None, frozenset[int]]]:
	"""A variant's scalar arms, as (arm placement, discriminant, case, every
	case). The default arm's own case is None: it is selected by what no
	other names, and was listed by nobody until 26.1386.

	The question a probe asks about an arm is reachability: is *this* arm the
	one the discriminant selects, for a discriminant the message chose. So
	the walker needs the case value, the member the arm names, and the field
	the switch is over -- and the last of those was missing from the image
	until arms were rendered (26.82).

	`gate` asks it of the variants inside that sealed region instead.
	"""
	found = []
	for index in (image.members(image.structs[struct_index]) if gate is None
	              else [held for held in image.arms
	                    if image.region_owner.get(held) == gate]):
		if index not in image.arms:
			continue
		selects, arms = image.arms[index]
		if selects == NONE:
			continue
		named = frozenset(case for case, _arm, flags in arms if not flags & 1)
		for case, chosen, flags in arms:
			if flags & 2 or chosen == NONE:
				continue		# `default: error`, or an arm of nothing
			arm = image.placements[chosen]
			# A struct arm is a sub-view, `_struct_arms`' question. mqtt's
			# `ident_body` arm, one u16 wide, was answered `ok= value=`
			# here: a line no backend was asked (26.1502).
			if arm.type_struct not in (NONE, None):
				continue
			if arm.element_bits == NONE or arm.element_bits > 64:
				continue
			if arm.array_count != NONE or arm.size_code != NONE:
				continue		# a byte run or an indexed run, not a value
			# A run of values wider than a byte carries neither a count nor
			# a size program in its own record -- `edges`' `body.wide` is
			# `size 0, max 48, element 16` -- so "is this one value" has to
			# be asked directly. The differ probes that shape `ok= count=
			# [0]=`, and answering it `ok= value=` is a line that looks like
			# an answer to a question nobody asked.
			if not arm.fixed or arm.size_bits != arm.element_bits:
				continue
			if chosen in image.delimiters or arm.is_tag:
				continue
			found.append((chosen, selects, None if flags & 1 else case,
			              named))
	return found


def _carried(image: Image, struct_index: int) -> list[tuple[int, str]]:
	"""The `[since]` members whose accessors are the member's own, each
	refusing an older message (26.1792): a varint and a number in text,
	asked for a value, and a run of structs or varints, asked for a count."""
	found = []
	for index in image.members(image.structs[struct_index]):
		for _case, chosen, _flags in image.arms.get(index, (NONE, ()))[1]:
			if chosen == NONE or not CARRIED.search(image.name_of(chosen)):
				continue
			arm = image.placements[chosen]
			if arm.array_count != NONE and not arm.radix:
				continue		# a count the schema states, asked of nobody
			if arm.radix:
				found.append((chosen, "text"))
			elif chosen in image.varints:
				found.append((chosen, "count" if _is_varint_run(image, chosen)
				              else "varint"))
			elif arm.type_struct != NONE and (
					chosen in image.delimiters or arm.repeat_code != NONE
					or arm.array_count != NONE or arm.size_code != NONE):
				found.append((chosen, "count"))
	return found


def _text_line(image: Image, view: View, index: int, local: str) -> str:
	"""A text number's value. `ok=0 value=0` where the digits are not a
	number, as each backend's getter refuses them; a scaled one carries its
	power of ten (26.1072)."""
	placement = image.placements[index]
	try:
		power = None
		if placement.text_flags & SCALED:
			value, power = parse_scaled_digits(view, index)
		else:
			value = parse_digits(view, index)
		# The member's own range, which the image carries on the
		# `DIGITS_VALID` row as `validate` reads it: the parse reads any
		# number of digits, and `4` is not a `hex u2` (26.1072).
		for check, against in image.constraints.get(index, ()):
			floor = -(against + 1) if placement.signed else 0
			if not placement.signed:
				against &= (1 << 64) - 1	# 26.1439
			if check == DIGITS_VALID \
					and not floor <= value <= against:
				raise Refused("a number outside the member's range")
	except Refused:
		return f"{local} ok=0 value=0" + (
			" exp=0" if placement.text_flags & SCALED else "")
	if power is not None:
		return f"{local} ok=1 value={value} exp={power}"
	return f"{local} ok=1 value={value & 0xFFFFFFFFFFFFFFFF}"


def _carried_line(image: Image, view: View, index: int, shape: str) -> str:
	"""What `_carried` asks of one, and `ok=0` in a message without it."""
	local = _local(image, index)
	if shape != "count":
		try:
			if _arm_predates(view, index):
				raise Refused("a message of a version before it")
			if shape == "text":
				return _text_line(image, view, index, local)
			value = varint(view, index)[1]
			varint_admissible(view, index)
		except Refused:
			return f"{local} ok=0 value=0" + (
				" exp=0" if image.placements[index].text_flags & SCALED else "")
		return f"{local} ok=1 value={value & 0xFFFFFFFFFFFFFFFF}"
	if _arm_predates(view, index):
		return f"{local} ok=0 count=0"
	if index in image.varints:
		count = varint_run_count(view, index)
	elif image.placements[index].repeat_code != NONE:
		count = while_count(view, index)
	elif index in image.delimiters:
		count = record_run_count(view, index)
	else:
		count = sized_run_count(view, index)
	return f"{local} ok=1 count={count}"


def _switched_on(view: View, arm: int, selects: int) -> int:
	"""What the variant holding `arm` switches on: a member, as a switch reads
	it, or how many bytes its frame has left. Every arm of the second kind was
	left out of the listing, so nothing compared one (26.1546).

	A byte-run enum is switched on as its word, as `chosen_arm` reads it:
	`_value_of` refuses a run, so png's `chunk.body_data` was listed as
	no arm selected, or not at all (26.1741)."""
	if selects != REMAINING and selects & PROGRAM == 0 \
			and is_run(view.image, selects):
		return discriminant(view, selects)
	if selects != REMAINING:
		return _value_of(view, selects)
	variant = next(index for index, (_, arms) in view.image.arms.items()
	               if any(held == arm for _, held, _ in arms))
	return remaining_at(view, variant)


def _takes_parameters(image: Image, struct_index: int) -> bool:
	shape = image.structs[struct_index]
	return any(image.placements[one].parameter for one in
	           range(shape.first_placement,
	                 shape.first_placement + shape.placement_count))


def _takes_parameters_below(image: Image, struct_index: int) -> bool:
	"""Whether a struct or anything it holds takes an argument."""
	seen: set[int] = set()
	todo = [struct_index]
	while todo:
		held = todo.pop()
		if held in seen:
			continue
		seen.add(held)
		if _takes_parameters(image, held):
			return True
		shape = image.structs[held]
		own   = range(shape.first_placement,
		              shape.first_placement + shape.placement_count)
		# And a variant's arms, which lie outside the struct's own rows
		# (26.1928).
		parts = [*own, *(arm for one in own if one in image.arms
		                 for _, arm, _ in image.arms[one][1] if arm != NONE)]
		todo.extend(inner for one in parts if (
			inner := image.placements[one].type_struct) not in (NONE, None))
	return False


def _floor_bits(image: Image, struct_index: int) -> int:
	"""`traverse.size_floor`, asked of the image: a struct's minimum, or its
	fixed members alone where something below takes an argument, whose value
	the minimum was not told (26.1595), and none a version brings, which an
	older message ends before."""
	shape = image.structs[struct_index]
	if shape.size_bits != NONE:
		return shape.size_bits
	if not _takes_parameters_below(image, struct_index):
		return shape.size_min_bits
	return sum(held.size_bits for held in (
		image.placements[one] for one in image.members(shape))
		if held.fixed and held.size_bits != NONE
		and held.located_code == NONE and not held.parameter
		and not held.since)


def _reaches_itself(image: Image, struct_index: int) -> bool:
	"""Whether a struct can contain itself, through any member naming a
	struct -- `traverse.is_recursive`'s question, asked of the image."""
	seen: set[int] = set()
	todo = [struct_index]
	while todo:
		shape = image.structs[todo.pop()]
		for one in range(shape.first_placement,
		                 shape.first_placement + shape.placement_count):
			inner = image.placements[one].type_struct
			if inner in (NONE, None):
				continue
			if inner == struct_index:
				return True
			if inner not in seen:
				seen.add(inner)
				todo.append(inner)
	return False


def _struct_arms(image: Image, struct_index: int) \
		-> list[tuple[int, int, int, int | None, frozenset[int]]]:
	"""A variant's struct arms, as (arm, variant, discriminant, case, every
	case), asked what a nested member is asked: whether a sub-view can be
	made, and how many bytes it holds (26.1502).

	Not a recursive one, nor one taking arguments: the differ asks neither,
	the four backends still splitting on the first (26.1466). Nor an empty
	one, which holds no bytes to ask about."""
	found = []
	for index in image.members(image.structs[struct_index]):
		if index not in image.arms:
			continue
		selects, arms = image.arms[index]
		if selects == NONE:
			continue
		named = frozenset(case for case, _arm, flags in arms if not flags & 1)
		for case, chosen, flags in arms:
			if flags & 2 or chosen == NONE:
				continue
			arm = image.placements[chosen]
			if arm.type_struct in (NONE, None) or arm.kind != FIELD \
					or image.structs[arm.type_struct].size_bits == 0 \
					or chosen in image.arguments \
					or _takes_parameters(image, arm.type_struct) \
					or _reaches_itself(image, arm.type_struct) \
					or arm.array_count != NONE or arm.size_code != NONE \
					or arm.repeat_code != NONE or chosen in image.delimiters:
				continue
			found.append((chosen, index, selects,
			              None if flags & 1 else case, named))
	return found


def _versioned(image: Image, struct_index: int) -> list[int]:
	"""The `[since]` scalars, each answered `ok= value=` as an arm is: one an
	older message has not got is absent rather than zero (19.4). `_scalars`
	leaves them out for that and nothing else listed one (26.1386)."""
	found = []
	for index in image.members(image.structs[struct_index]):
		held = image.placements[index]
		if held.kind == FIELD and held.since and held.fixed \
				and held.offset_known and held.type_struct == NONE \
				and held.array_count == NONE and held.size_code == NONE \
				and held.repeat_code == NONE and not held.radix \
				and held.element_bits != NONE and held.element_bits <= 64 \
				and index not in image.delimiters \
				and index not in image.varints and not held.is_tag \
				and not _behind_gate(image, index):
			found.append(index)
	return found


def _coded_regions(image: Image, struct_index: int) -> list[int]:
	"""The `coded` regions, whose bytes as they stand are what every backend
	hands out: what the codec made, and no gate in front of it."""
	return [index for index in image.members(image.structs[struct_index])
	        if image.placements[index].kind == REGION
	        and index not in image.delimiters and index not in image.arms
	        and index not in image.tlvs and index not in image.indexes
	        # A `sealed` one has a row of its own, for its gate.
	        and index not in image.region_flags]


def listing(image: Image, buffer: bytes, args: Sequence[int] = (),
		prefix: bytes | None = None,
		argued: "Mapping[str, Sequence[int]] | None" = None) -> str:
	"""What this schema says about this buffer, one struct at a time.

	`args` are the schema's `parameter` members (0050), positionally. One
	list for the whole listing, which is what a per-stream fact is (26.394)
	-- and a struct that takes a different number of them gets
	`needs-arguments` rather than a view, because the alternative is reading
	a layout the caller did not choose.

	`prefix` is the pseudo-header a `prefix(...)` checksum also sums
	(14.2a), the same per-stream kind of fact: handed to every such tag,
	and refused by one whose schema fixes another size, as the backends
	refuse it (26.1066). Without it those sums are not listed at all.

	`argued` gives a struct its OWN arguments by name, over `args`: the
	differential's drivers hand each argued struct invented values
	(`differ.argued`, 26.1051), and a walk handed none answered
	`needs-arguments` for every one, so the comparison dropped them
	(26.1103).
	"""
	lines: list[str] = []
	for struct_index, _ in enumerate(image.structs):
		name = image.struct_name(struct_index)
		lines.append(f"-- {name}")
		lines.extend(listing_of(image, buffer, struct_index,
		                        (argued or {}).get(name, args), prefix))
	return "\n".join(lines) + "\n"


def listing_of(image: Image, buffer: bytes, struct_index: int,
		args: Sequence[int] = (), prefix: bytes | None = None) -> list[str]:
	"""One struct's part of `listing`, without its `--` heading: what
	`situc dialect` compares, struct by struct (0071)."""
	try:
		view = acquire(image, buffer, struct_index, args)
	except Unsupplied:
		# Its own line and not `no-view`, because the two send a reader
		# somewhere different: `no-view` is a frame too short for the
		# struct, and this is a caller who has not said which layout the
		# bytes are in. Reporting the second as the first is a verdict
		# on bytes nobody read, which is the shape 26.394 moved `situ
		# verify`'s own refusal for.
		return ["needs-arguments"]
	except Refused:
		return ["no-view"]
	lines = _members(image, view, struct_index, prefix)
	verdict = _validate(image, view, struct_index)
	if verdict is not None:
		lines.append(f"validate {verdict}")
	return lines


#: `situ_err_t`, which the driver prints as an integer.
OK, ERR_BOUNDS, ERR_CONSTRAINT = 0, 1, 2

#: `image_severity`'s `refuse`, which is the only severity a verdict
#: reads: the other two say something about a message that conforms.
REFUSE = 0

#: The placement a message refusal names, which is none: a `when` is a
#: predicate over the whole struct. Kept out of the `image_check` space on
#: purpose -- a message is not a check, and numbering it as one would hand a
#: caller an id that resolves to whichever kind sits at that number.
BY_MESSAGE_INDEX = -2

#: `image_check`
MUST_EQ, MINIMUM, MAXIMUM, MUST_BE_ZERO, MUST_BE_ONE, ENUM_KNOWN = range(6)

#: `pack.BOUND_BY`, and the check each asks once its program has answered.
BOUND_BY = {19: MUST_EQ, 20: MINIMUM, 21: MAXIMUM}
FITS_FRAME, TERMINATED, ARM_SELECTED = 6, 7, 8
# `walk` cannot import this module, which imports it, so it names the row
# itself; one number, said twice and held together here.
assert TERMINATED == TERMINATED_ROW
DIGITS_VALID, DIGITS_MINIMAL = 9, 10


def spelled(digits: bytes, against: int, signed: bool) -> bool:
	"""Whether digits follow their spelling row (26.1166): the radix in the
	low byte, and above it the rules -- 1 no leading zero, 2 no upper-case
	digit, 4 no lower-case one -- where none means `[minimal]`'s, 1 | 2.
	`situ_digits_minimal` is what a row with no rules mirrors, skipping a
	leading `-`, and `situ_digits_spelled` one with them, skipping a `-` or
	a `+` -- so on `+07` the two name the check C names."""
	radix, rules = against & 0xFF, against >> 8 or 3
	# A `number` has no byte its value does not need (26.1983).
	if radix in (BYTES_HIGH, BYTES_LOW):
		top = bytes(digits if radix == BYTES_HIGH else digits[::-1])[:2]
		if not signed:
			return top[:1] != b"\0"
		return len(top) == 1 or len(top) == 2 \
			and 0x80 <= int.from_bytes(top, "big") < 0xFF80
	if digits[:1] == b"-" or (against >> 8 and digits[:1] == b"+"):
		digits = digits[1:]
	if not digits:
		return False
	# A `0` is a leading zero only before another digit: a scaled `0.5`
	# opens with the whole of its integer part (26.1205).
	if rules & 1 and len(digits) > 1 and digits[0:1] == b"0" \
			and chr(digits[1]).isalnum() and chr(digits[1]).isascii() \
			and int(chr(digits[1]), 36) < radix:
		return False
	if radix > 10 and rules & 2 and any(0x41 <= one <= 0x46 for one in digits):
		return False
	return not (radix > 10 and rules & 4
	            and any(0x61 <= one <= 0x66 for one in digits))
NUL_TERMINATED, ENCODED_AS, ZERO_RUN = 11, 12, 13
PINNED_RUN = 14
#: `[ascending]` (26.985): a run's keys each above the one before. Not an
#: `image_check` row -- its own table carries it -- and numbered after
#: `BOUND_BY`'s three so the C walker's kinds and these stay one list.
ASCENDING = 22
#: `enum_each` (26.1013): every element of an enum run is one of its members.
ENUM_EACH = 23
#: `[chars]` (26.1099): four rows, each 64 bits of the class's table.
CHARS = (24, 25, 26, 27)
#: `[matches]` (26.1473): the value is a grammar's offset in its section.
MATCHES = 28
#: A `follow`'s chain refused (26.1475): no check row, the identity a
#: walker names the refusal by, on the run followed (26.1486).
FOLLOW = 29
#: `[remaining] max N` counted (26.1802): the value is N.
ELEMENTS_MAX = 30
#: The value's bits are a float's (26.1843): the bounds after it compare that.
IS_FLOAT = 31
#: `pack.ORDER_*`, which `walk` cannot import from the packer.
ORDER_BYTES, ORDER_UNSIGNED, ORDER_SIGNED = 0, 1, 2
#: `[encoding = from(f)]` (0058), and the mapping it reads. ENCODED_FROM sits
#: on the governed member and its value is the SOURCE's placement; ENCODING_ARM
#: sits on the source, one row per arm of the token set in declaration order,
#: and is data rather than a check -- a walk skips it where it reads the rest.
ENCODED_FROM, ENCODING_ARM = 15, 16
#: `pad_random(min, max)` (0045): the pad's length in BYTES against its
#: bounds. Span checks rather than value comparisons -- the length is the
#: run's own and a run has no value to read, which is the distinction a
#: pinned row falling into the value loop already cost once (26.350).
PAD_LENGTH_MIN, PAD_LENGTH_MAX = 17, 18

#: `situ_err_t` again: an unknown discriminant is a message this build
#: cannot read rather than one that breaks a rule.
ERR_VERSION = 3


def _span_bytes(image: Image, view: View, index: int) -> bytes:
	"""The bytes a member spans, as the byte-run checks read them.

	A delimited member's `size_bits` is content *plus* its delimiter, because
	that is where the next member starts. What the schema called text is the
	content, and that is what every backend passes to the check -- `_len`,
	not `_span`.

	Separate from the loop that uses it because `encoded_from` reads a
	SECOND member's bytes: the encoding is whatever the source names, so the
	check has to look where the governed member is not.
	"""
	start   = view.at + offset_bits(view, index) // BITS_PER_BYTE
	if index in image.delimiters:
		content = scan(view, index)[0]
	else:
		content = size_bits(view, index) // BITS_PER_BYTE
	# What `[trim]` leaves, as every backend's check reads it (26.1836).
	if index in image.delimiters:
		head, content = _trim_span(view, index, content)
		start += head
	data = bytes(view.buffer[start:start + content])
	# A run to the end placed past it holds no bytes, and is not there
	# (26.1842).
	if image.placements[index].located_code != NONE \
			and start > len(view.buffer):
		raise Refused(f"placement {index} starts past the message")
	if len(data) != content:
		raise Refused(f"placement {index}: {content} bytes wanted, "
		              f"{len(data)} in the frame")
	return data


def _encoded_ok(data: bytes, code: int) -> bool:
	"""Whether `data` is in the encoding `code` names.

	Decoded rather than re-implemented. Each runtime validator --
	`situ_utf8_valid`, `situ_utf16le_valid`, `situ_utf16be_valid` -- refuses
	exactly the set Python's strict decoder does: an overlong form or
	surrogate half for utf8, a lone surrogate or odd byte count for utf16
	(0044). Restating the state machine here would be a second chance to get
	it wrong. The codes match `pack.ENCODING_CODE`.
	"""
	if code == 0:
		return not any(one > 0x7F for one in data)
	codec = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}.get(code)
	if codec is None:
		return True
	try:
		data.decode(codec)
	except UnicodeDecodeError:
		return False
	return True


def _arm_encoding(image: Image, source: int, said: bytes) -> int | None:
	"""Which encoding the source member's bytes name, or None for no arm.

	Two tables meet here and neither was written for this. The pinned runs
	are the token set's arms, written for its own membership check; the
	ENCODING_ARM rows are the encoding each arm names, written in the same
	declaration order. The arm is found by position in the first and read by
	position in the second, so the mapping needs no third table and no name.

	A set the packer could not write both halves for disowns the struct
	rather than arriving here short, so a length mismatch is this walk
	misreading the image rather than the message being wrong.
	"""
	arms  = image.pinned_runs.get(source, [])
	codes = [value for check, value in image.constraints.get(source, ())
	         if check == ENCODING_ARM]
	if len(codes) != len(arms):
		raise Refused(f"placement {source}: {len(arms)} arm(s) pinned, "
		              f"{len(codes)} encoding(s) named")
	folded = image.placements[source].text_flags & CASE_INSENSITIVE
	for position, arm in enumerate(arms):
		if said == arm or (folded and said.lower() == arm.lower()):
			return codes[position]
	return None


def relate(image: Image, which: int, request: View, response: View) -> int:
	"""Whether a pair satisfies relation `which` (26.95).

	`OK` or `ERR_CONSTRAINT`, which is the same answer the four compiled
	backends give and deliberately no richer: a relation is a predicate, and
	a walker that reported *which* constraint failed would be answering a
	question the generated code cannot.

	The two views are the caller's, in temporal order. Nothing here decides
	which messages are a pair -- that is the caller's at every rung, and a
	walker has no more standing to invent it than a generated predicate does.
	"""
	relation = image.relations[which]
	views    = (request, response)

	def load_arg(arg: int, index: int) -> int:
		if arg >= len(views):
			raise Refused(f"relation names parameter {arg}, and has two")
		return _read_for_relation(views[arg], index)

	for code_at in relation.musts:
		if vm.run(image.code, code_at,
		          load_field = lambda i: _read_for_relation(request, i),
		          size_of    = lambda i: size_bits(request, i) // BITS_PER_BYTE,
		          offset_of  = lambda i: offset_bits(request, i) // BITS_PER_BYTE,
		          count_of   = lambda i: 0,
		          remaining  = 0,
		          load_arg   = load_arg) == 0:
			return ERR_CONSTRAINT
	return OK


def _read_for_relation(view: View, index: int) -> int:
	"""One placement's value, out of the view the parameter named.

	`read_scalar` is the walk's own reader and is reused rather than
	reimplemented: a relation compares *values*, so whatever byte swapping,
	scaling or digit parsing that member needs is the same work it needs
	anywhere else.
	"""
	return read_scalar(view, index)


class _Walk(threading.local):
	"""One `validate`'s own state, PER THREAD (26.1136).

	`descent`: how many structs this `validate` is inside. Nothing measures
	a `[holds]` run's interior, so nothing else stops a cycle through one,
	and the walk reaches here again through a run's elements with no
	parameter to carry this (26.898). The C walker's `depth`, and the same
	ceiling.

	`clean`: what this `validate` has found clean -- the image, the buffer,
	a struct, the frame it was given, and how deep and with what arguments.
	A variant asks its arm twice, once as a nested member held to its own
	reach and once as the selected arm in the frame around it, so each
	level cost two of the level below (26.909). A clean answer alone, since
	a refusal ends the walk, and only for one call.

	Both were module globals keyed by neither image nor buffer, so a walk
	in one thread moved another's depth and could hand it a struct some
	other schema's walk had found clean: replaying six schemas' corpora in
	six threads, one protobuf message the walker refuses read as valid.
	"""

	def __init__(self) -> None:
		self.descent = 0
		self.clean: set[tuple[int, int, int, int, int, int, int,
		                      tuple[tuple[int, int], ...]]] = set()


_walk = _Walk()


def _nesting_within(view: View, depth: int = 0) -> None:
	"""Raise `TooDeep` where a cycle through a run of bytes nests too far.

	The generated `nesting`, asked where `check` asks it: first, and of the
	whole message. A cycle through members needs no such thing, since
	measuring the first member already follows it down; nothing measures a
	`[holds]` run's interior. Without this a message both too deep and cut
	short was `cannot-say` or a constraint to the four backends and a bounds
	refusal here (26.901).

	Followed as they follow it: through what the cycle reaches, whether or
	not the rest of the message is sound, and not into an arm.
	"""
	image = view.image
	if depth > _ceiling(image, view.struct):
		raise TooDeep("nested deeper than this walker follows")
	for index in image.members(view.shape):
		placement = image.placements[index]
		child     = image.holds.get(index, placement.type_struct)
		if child not in image.depths or placement.kind != FIELD:
			continue
		try:
			at = view.at + offset_bits(view, index) // BITS_PER_BYTE
			if index in image.holds:
				reach = size_bits(view, index) // BITS_PER_BYTE
				spans = [(at, reach)] if at + reach <= view.limit else []
			elif is_run(image, index):
				spans = _run_elements(view, index) or []
			else:
				spans = [(at, frame_end(view, index) - at)]
			runs   = is_run(image, index)
			handed = {} if runs else child_args(view, index)
		except TooDeep:
			raise
		except (Refused, Unplaceable):
			continue
		for nth, (start, size) in enumerate(spans):
			_nesting_within(View(image, view.buffer, child, start,
			                     start + size, child_args(view, index, nth)
			                     if runs else handed), depth + 1)


def _validate(image: Image, view: View, struct_index: int,
		found: list[tuple[int, int]] | None = None) -> int | None:
	"""`_validate_here`, refused past the ceiling as the C walker refuses."""
	walk = _walk
	if walk.descent > _ceiling(image, struct_index):
		return None
	if walk.descent == 0:
		walk.clean.clear()
	asked = (id(image), id(view.buffer), struct_index, view.at, view.limit,
	         walk.descent, view.level, tuple(sorted(view.args.items())))
	if asked in walk.clean:
		return OK
	if image.holds and struct_index in image.depths:
		try:
			_nesting_within(view)
		except TooDeep:
			return None
	walk.descent += 1
	# Its members are measured from where it sits, as the C walker carries
	# its `depth` into each walk (26.1739).
	outer = DESCENT.depth
	DESCENT.depth = walk.descent - 1
	try:
		verdict = _validate_here(image, view, struct_index, found)
		if verdict == OK and struct_index in image.follows:
			verdict = _follow(image, view, struct_index)
			# Named on the run followed, as the C walker names it: the
			# chain is that run's, and nothing else recorded it (26.1486).
			if verdict not in (OK, None) and found is not None:
				found.append((image.follows[struct_index][0], FOLLOW))
	finally:
		walk.descent -= 1
		DESCENT.depth = outer
	if verdict == OK:
		walk.clean.add(asked)
	return verdict


def _follow(image: Image, view: View, struct_index: int) -> int | None:
	"""A `follow`'s chain, walked as the four backends walk it (26.1475).

	Each pointer strictly before itself, at most `hops` of them and
	`total` bytes of elements behind them. Behind a pointer the run has to
	be there and end by its own `while`, and each element is held to its
	own checks; the first view's run is `_validate_here`'s already."""
	run, condition, offset, hops, total = image.follows[struct_index]
	element = image.placements[run].type_struct
	going = image.placements[run].repeat_code
	at_view = view
	jumps = 0
	behind = 0
	while True:
		try:
			spans = _run_elements(at_view, run)
		except Refused:
			spans = None
		if spans is None:
			return None
		last: View | None = None
		for at, size in spans:
			one = View(image, view.buffer, element, at, at + size)
			if jumps:
				said = _validate(image, one, element)
				if said is None or said != OK:
					return said
			try:
				points = _evaluate(one, condition)
			except Refused:
				return None
			if not points:
				behind += size
				if behind > total:
					return ERR_CONSTRAINT
			last = one
		if last is None:
			return ERR_CONSTRAINT if jumps else OK
		try:
			if jumps and going != NONE and _evaluate(last, going):
				return ERR_CONSTRAINT
			if not _evaluate(last, condition):
				return OK
			to = _evaluate(last, offset)
		except Refused:
			return None
		jumps += 1
		if to >= last.at or jumps > hops:
			return ERR_CONSTRAINT
		try:
			at_view = acquire(image, view.buffer, struct_index, at=to)
		except Refused:
			return ERR_BOUNDS


def _validate_here(image: Image, view: View, struct_index: int,
		found: list[tuple[int, int]] | None = None) -> int | None:
	"""What `validate` returns, or None where this image cannot say.

	`found`, where a caller passes one, collects `(placement, check)` for
	the failure that decided the answer -- the identity 0051 asks for. It is
	recorded on the way out rather than reconstructed afterwards, because
	the walk already knows which check answered and rebuilding it would be a
	second implementation of the order this function's own docstring says
	matters. `check` is `NONE` where the failure is not a declared check but
	the frame running out under one.

	The whole answer or nothing. Every other probe can be rendered for the
	members the image describes and skipped for the rest, because each is a
	separate line -- `validate` is one line about the whole struct, so a
	partial one reports OK where the schema refuses. The packer sets a bit
	per struct saying every check is carried, and this declines otherwise.

	Order matters because the first failure is the answer: a member the
	frame does not reach is `BOUNDS` and a constraint that fails is
	`CONSTRAINT`, and which comes first decides which is returned.
	"""
	def fail(code: int, index: int = NONE, check: int = NONE) -> int:
		"""Record which check answered, then return its code."""
		if found is not None:
			found.append((index, check))
		return code

	if not image.structs[struct_index].validatable:
		return None

	# The frame has to hold the struct's own minimum before anything in it
	# is placed -- section 20.2's check, which `acquire` makes for the
	# OUTERMOST struct and which a nested view never goes through: a nested
	# `View` is constructed directly, so nothing asked.
	#
	# Both the C walker's `validate_deep` and every generated `check` test
	# it first, and skipping it here did not make this walk more permissive
	# -- it made it answer the WRONG REFUSAL. `cpio_entry` over 42 bytes is
	# BOUNDS in all five other readers; this descended into `cpio_header`,
	# found its `magic` wrong and said CONSTRAINT. A short frame's members
	# are not wrong, they are absent.
	#
	# **And the MINIMUM where there is no fixed size.** This read
	# `size_bits` alone, which is `NONE` for a variable struct, and
	# justified the gap by pointing at the other reader: "which is the C
	# walker's own condition: the image does not carry a minimum for one,
	# so neither reader checks it and the four backends -- which have
	# `SIZE_MIN` from the compiler -- can still refuse where these two
	# cannot."
	#
	# The image has carried `size_min_bits` since 26.577. The sentence was
	# true when written and became false then, and **each walker's comment
	# cited the other's condition as the reason for its own** -- two
	# readers agreeing because each had copied the other's gap, which is
	# the one way a differential can be silent about a fault both sides
	# share.
	#
	# `example/keystore` is the input: it needs 87 bytes, and over 46 the
	# accessor says "keystore needs at least 87 bytes; 46 given" while
	# this walk descended and reported CONSTRAINT. A short frame's members
	# are not wrong, they are absent -- which is what the paragraph above
	# already says about `cpio_entry` (26.841).
	shape = image.structs[struct_index]
	floor = shape.size_bits
	if floor == NONE:
		floor = shape.size_min_bits
	if floor != NONE:
		need = (floor + BITS_PER_BYTE - 1) // BITS_PER_BYTE
		if view.limit - view.at < need:
			return fail(ERR_BOUNDS)

	# The mirror of that floor, and only where a cap was DECLARED: a
	# `[remaining] max N` run takes the whole remainder, so a frame past
	# the struct's maximum holds a run past its cap (0059). Every bounded
	# struct has a maximum and is read out of a longer buffer every day,
	# which is why the image carries this ceiling only for a struct with
	# such a run -- the condition each backend's `SIZE_MAX` check has.
	#
	# The STRUCT's ceiling, not the run's. This asked each capped run's own
	# reach here, ahead of the members, so behind a variable member --
	# bbq's bodies, `u16 count [max = 4096]; ... u8 trailing[remaining]
	# max 0` -- a frame within the struct's maximum was BOUNDS for the run
	# where all four backends, asking the run in its place, found the
	# count first and said CONSTRAINT. The run's own cap is asked in
	# member order below (26.1681).
	if shape.size_max_bytes != NONE \
			and view.limit - view.at > shape.size_max_bytes:
		return fail(ERR_BOUNDS)

	for index in image.members(image.structs[struct_index]):
		# A `[since]` member is there only in a message whose own version
		# reaches it, and a field that is not there is not a field that is
		# wrong. So the version is read first and the member skipped
		# entirely -- not merely left unchecked, because placing it would
		# ask the frame for bytes the message never claimed to carry and
		# answer BOUNDS where C answers OK.
		#
		# Nothing after it moves: `[since]` is append-only by construction,
		# so every member keeps the offset it would have had and only its
		# presence varies. That is why this needs a scalar read and not a
		# second offset chain.
		since = image.placements[index].since
		if since:
			carries = image.versions.get(struct_index)
			if carries is None:
				return None		# the packer should not have said yes
			try:
				if read_scalar(view, carries) < since:
					continue
			except Refused:
				return fail(ERR_BOUNDS, index)

		# Every member is *placed*, not only the constrained ones: a struct
		# whose members after a coded region cannot be reached fails with
		# BOUNDS before any constraint is asked, and checking only the
		# constrained ones answered OK for `edges`' `coded_run` where every
		# backend answered 1.
		try:
			at   = offset_bits(view, index)
			# Where the member's own bytes END: its offset is past its
			# lead, and its span -- `size_bits`, which this added -- counts
			# the lead again, so the sum overran by the lead. Invisible while a frame had bytes
			# after the member, and exposed when an element's view ends
			# exactly at it -- sexpr's `kind` after whitespace (26.791).
			# What the backends ask is `in_bounds(offset, size)`.
			reach = at + (0 if image.placements[index].parameter
			              else content_bits(view, index))
		except (TooDeep, Uncarried):
			# The ceiling, which is a statement about this walker and not
			# about the message: past `[limit]` a message is well formed
			# and refused anyway (26.284), which is why the four backends
			# spell it `SITU_ERR_DEPTH` rather than a constraint error.
			# There is no such verdict here and there should not be, so
			# the answer is the one this function already has for "this
			# image cannot say" -- `cannot-say`, which is what the C
			# walker returns for the same bytes.
			#
			# Before the split this arrived as `Unplaceable` and hit the
			# `break` below, so a twelve-level chain under `[limit = 8]`
			# validated **clean** off a walk that had stopped. C said
			# `cannot-say` throughout, and the disagreement was invisible
			# because the validate differential's corpus has no recursion
			# in it.
			return None
		except Unplaceable:
			# Not BOUNDS, and the distinction is the whole of this branch.
			# A member nothing can place -- something before it has no
			# length in closed form -- is one no backend emits an offset
			# for and none checks. `segments.after` sits behind a counted
			# run of variable-length elements and C emits a comment where
			# its offset would be.
			#
			# Nothing after it can be placed either, so the walk stops
			# rather than skipping one member and carrying on:
			# `_offset_blocker` scans every earlier member, so once one
			# blocks, all of them do.
			break
		except Refused:
			# A run placed by `at` is where the message says, past this
			# frame by construction, and before it as well: its accessor
			# asks the message, and no backend's `validate` does (26.1591)
			# of one nothing is asked of. A checked one has to be there.
			placed = image.placements[index]
			if placed.located_code != NONE and placed.type_struct == NONE \
					and not _placed_to_be_read(image, index):
				continue
			# The ordinary case: the frame does not reach it.
			return fail(ERR_BOUNDS, index)

		# A `[remaining] max N` run's own cap, in its place: behind a
		# variable member the struct's ceiling above is looser than the
		# run's, and a member before it that breaks a rule is the answer
		# first, as in every backend (26.681, 26.1681). `offset_bits` as
		# well as `size_max_bits`, both being numbers here only where not
		# NONE (26.558); the offset is asked of the message where the
		# bytes decide it.
		capped = image.placements[index]
		if capped.text_flags & FRAME_CAP and capped.size_max_bits != NONE:
			reach = at + capped.size_max_bits
			if view.limit - view.at \
					> (reach + BITS_PER_BYTE - 1) // BITS_PER_BYTE:
				return fail(ERR_BOUNDS, index)
		if _past_max(view, index, at, view.limit):
			return fail(ERR_BOUNDS, index)

		# A varint the frame cuts short. Its width is zero so that the
		# lax reader goes on placing what follows, which is that reader's
		# answer and not this one's: `ff ff` under `{ v; u8 last; }` placed
		# `last` on the varint and said whole, where all four backends say
		# short (26.919). A random buffer rarely ends inside a varint, so
		# no sweep drew it.
		if index in image.varints and not is_run(image, index):
			try:
				varint(view, index)
			except Refused:
				return fail(ERR_BOUNDS, index)

		# A member of *fixed* size at a *dynamic* offset. Its offset is a
		# sum of lengths the message chose, so the bounds check that
		# acquired the view never answered for it: `example/packet`'s tag
		# is sixteen fixed bytes and was 65 kilobytes past a 62-byte view.
		# Both facts are flags the image already carries, so this is the
		# walk's own arithmetic rather than a constraint the packer emits
		# -- which is what the C backend does too, from the same pair.
		#
		# A member that declares its own length is the case below and is
		# never fixed-size, so the two do not overlap.
		#
		# NOT a located member, whatever the pair says. `at off` is a
		# dynamic offset and is usually fixed-size, so it satisfies both
		# flags -- and "a `located` member reaches past the frame by
		# construction (9.8)". Its accessor asks the message on every
		# call, which is where that question belongs; asking it here
		# refused frames all four backends accept, because none of them
		# emits this check for one. Three other artifacts had already made
		# exactly this assumption (26.446).
		#
		# And a `[since]` member its version admits, which sits at a STATIC
		# offset past the struct's minimum: the acquiring check never
		# answered for it either. A version-3 message one byte short of its
		# version-3 field validated here, in the C walker and in all four
		# backends, while every accessor refused the field (26.746).
		placed = image.placements[index]
		if placed.fixed and (not placed.offset_known or since) \
				and placed.located_code == NONE:
			if view.at * 8 + reach > view.limit * 8:
				return fail(ERR_BOUNDS, index)

		# An `indexed` region's offset table is `count` entries of
		# `entry_bits` and has to fit the frame, which is the one check
		# every backend makes about such a table:
		#
		#     if (situ_remaining_u32(view.limit, 8u) < count * 2u)
		#             return SITU_ERR_BOUNDS;
		#
		# This walk could not ask it -- the image wrote an INDEXES section
		# and nothing loaded it -- so the packer deferred `validate` on any
		# struct holding one. A sqlite page declaring 2644 cells in a
		# 46-byte frame was refused by all four backends and clean here,
		# and had been since indexed regions arrived; no draw had reached
		# it. The section is loaded now and carries the count's bytecode,
		# which the packer had been writing as `none`.
		#
		# `NONE` in either field is still a deferral rather than a pass: a
		# table whose entry width or whose size nothing states is one
		# nobody can bounds-check.
		table = image.indexes.get(index)
		if table is not None:
			entry_bits, count_code, _measured_from = table
			if entry_bits == NONE or count_code == NONE:
				return None
			# `from_byte` is an offset WITHIN the view -- `_evaluate`
			# computes `remaining` as `limit - at - from_byte` -- while
			# `room` is measured between two absolute bytes. Passing the
			# absolute one for both subtracts `view.at` twice, which is
			# invisible for a top-level struct and wrong for every nested
			# one.
			here  = at // BITS_PER_BYTE
			start = view.at + here
			room  = view.limit - start if view.limit > start else 0
			count = _evaluate(view, count_code, here)
			if count < 0 or room < count * (entry_bits // BITS_PER_BYTE):
				return fail(ERR_BOUNDS, index)

		# A run whose length the message declares has to fit the frame.
		# The accessor clamps; `validate` is where a message that does not
		# fit is called malformed, and it answers BOUNDS rather than
		# CONSTRAINT. udp's `payload[length - 8]` is the shape. Which runs
		# carry this is the packer's to say -- `remaining` and a `while`
		# run do not.
		#
		# And a text number the message counts, for any way of counting: past
		# the frame its digits are absent, which is no parse to fail.
		if any(check == FITS_FRAME
		       for check, _ in image.constraints.get(index, ())) \
				or (image.placements[index].radix
				    and not image.placements[index].radix_digits
				    and index not in image.delimiters):
			if view.at * 8 + reach > view.limit * 8:
				return fail(ERR_BOUNDS, index, FITS_FRAME)
		if not within_pin(view, index):
			return fail(ERR_BOUNDS, index, FITS_FRAME)

		# And a region's extent, which is its codec's and declared by no
		# member: with nothing behind it to miss, one running past the frame
		# was clean here and BOUNDS in the four (26.776, 26.1384).
		if image.placements[index].kind == REGION \
				and index not in image.delimiters \
				and view.at * 8 + reach > view.limit * 8:
			return fail(ERR_BOUNDS, index, FITS_FRAME)

		# And every element a counted run declares, which no span check can
		# see: a span is how far the run REACHED, and a walk that gave up
		# early reaches less -- so nine bytes whose one element declared 203
		# compared 8 against 0 and validated clean (26.676).
		#
		# OUTSIDE the `FITS_FRAME` branch, and that is the point: `segments`
		# carries no such constraint, so asking there left the walker
		# answering OK where every backend refused. Which runs carry
		# `FITS_FRAME` is the packer's to say and is a different question
		# from which runs are counted runs of variable-size elements --
		# `counted_run_fits` decides the second for itself and answers True
		# for everything else, so this is asked of every member.
		if not counted_run_fits(view, index):
			return fail(ERR_BOUNDS, index, FITS_FRAME)

		# And a `minimal` varint in its one spelling, or each of a run: the
		# getter refused a longer one and this did not (26.1572).
		if index in image.varints and not varint_spelled(view, index):
			return fail(ERR_CONSTRAINT, index)

		# A run of records ends by its own rule before its elements are
		# asked: an element the frame cut is how the run went unended, and
		# C, like each backend, answers the missing end (26.926).
		ends = next((against for check, against
		             in image.constraints.get(index, ())
		             if check == TERMINATED), None)
		if image.placements[index].type_struct != NONE and ends is not None:
			try:
				# A row of 1 is `| end`: a walk that reached the frame's
				# end ended the run as well (26.927).
				if not record_run_ended(view, index) and not (
						ends == 1 and while_run_reaches_end(view, index)):
					return fail(ERR_CONSTRAINT, index, TERMINATED)
			except Refused:
				return fail(ERR_BOUNDS, index, TERMINATED)

		# And every element of a run of structs, through its own validator,
		# as the four backends now ask -- a refusal names the run (26.789).
		verdict = _elements_validate(view, index, _run_elements(view, index),
		                             found)
		if verdict is None:
			return None
		if verdict:
			return fail(verdict, index)

		# And a `tlv` region's items fill it, which nothing asked: a cut
		# item and a `default: error` arm each read as the region ending
		# there, so `example/protobuf` validated both as zero items, here
		# and in all four backends (26.737). The kinds are the nearest the
		# image already has -- the frame for a cut item, the arm for one
		# no rule admits -- rather than a new one in its numbering.
		if index in image.tlvs and index in image.tlv_rules \
				and image.tlvs[index][0] != NONE:
			# A region with an order, a set of admitted tags or a tag admitted
			# once, which the four backends enforce and the image cannot
			# describe: neither the tags nor the part they are matched on is
			# in it. Declined rather than passed (26.738, 26.740, 26.741).
			if index in image.tlv_unenforceable:
				return None
			# A value held to a struct is that struct's own `validate`
			# over each element's bytes (26.1167), and its verdict is the
			# answer as it stands.
			why = tlv_whole_validating(
				view, index,
				lambda element, start, end, level: _validate(
					image, View(image, view.buffer, element, start, end, {},
					            level = level),
					element))
			if why == "cannot-say":
				return None
			if why == "bounds" or why == ERR_BOUNDS:
				return fail(ERR_BOUNDS, index, FITS_FRAME)
			if why == "constraint":
				return fail(ERR_CONSTRAINT, index, ARM_SELECTED)
			if isinstance(why, int):
				return fail(why, index, ARM_SELECTED)

		# A run of bytes holding a struct frames it with exactly those
		# bytes, so the inner limit is the run's end and nothing past it
		# (26.898).
		if index in image.holds:
			framed   = image.holds[index]
			inner_at = view.at + offset_bits(view, index) // 8
			try:
				reach = size_bits(view, index) // BITS_PER_BYTE
			except Uncarried:
				return None
			except Unplaceable:
				break
			except Refused:
				return fail(ERR_BOUNDS, index)
			if inner_at + reach > view.limit:
				return fail(ERR_BOUNDS, index, FITS_FRAME)
			floor = image.structs[framed].size_min_bits
			if floor != NONE and reach * BITS_PER_BYTE < floor:
				return fail(ERR_BOUNDS, index)
			verdict = _validate(image, View(image, view.buffer, framed,
			                                inner_at, inner_at + reach),
			                    framed, found)
			if verdict is None or verdict:
				return verdict

		# A run of an enum: every element one of its members (26.1013), read
		# in the run's own byte order, as the four backends' indexed getters
		# read it. After the run's own checks, so the elements are in frame.
		for check, against in image.constraints.get(index, ()):
			if check != ENUM_EACH:
				continue
			held_run = image.placements[index]
			if held_run.element_bits % BITS_PER_BYTE:
				# Read by its bits, having no bytes of its own (26.1837).
				try:
					values = [_element(view, index, one)
					          for one in range(_run_count(view, index))]
				except (Unplaceable, Refused):
					return None
				if not image.enum_values.get(against, set()).issuperset(values):
					return fail(ERR_CONSTRAINT, index, ENUM_EACH)
				continue
			try:
				if not _enum_each(image, view, index, against):
					return fail(ERR_CONSTRAINT, index, ENUM_EACH)
			except (Unplaceable, Refused):
				return None

		# A run whose keys ascend: each above the one before, compared as
		# the four backends compare it -- bytes first byte first, or the
		# number they spell (26.985). After the run's own checks, so the
		# elements compared are ones the frame holds.
		if index in image.orderings:
			try:
				if not _ascends(image, view, index):
					return fail(ERR_CONSTRAINT, index, ASCENDING)
			except (Unplaceable, Refused):
				if image.placements[index].located_code != NONE:
					return fail(ERR_BOUNDS, index)
				return None

		# A nested member is `validate` called through, and its error is
		# returned as it stands: C propagates the inner code rather than
		# folding it into CONSTRAINT.
		placement = image.placements[index]
		# One nested member, not a run of them. `nl_message.attrs` is a
		# `while` run of `nlattr` and gets the repeated check, not the
		# nested one -- recursing into it validated element zero as though
		# it were the member and answered BOUNDS where C answered OK.
		if placement.type_struct != NONE and placement.kind == FIELD \
				and placement.array_count == NONE \
				and placement.size_code == NONE \
				and placement.repeat_code == NONE \
				and index not in image.delimiters:
			# The MEMBER'S OWN EXTENT as the inner limit, not the rest
			# of the parent's frame (26.577). C acquires it that way --
			#
			#     situ_view_sub(view, base, situ_name_extent(whole), out)
			#
			# so a nested struct that measures SHORTER THAN ITS OWN
			# MINIMUM is refused by the sub-view, and this handed the
			# inner walk nineteen bytes where the member occupies none.
			# `dnsname.question` is the case: its `qname` is a `while`
			# run of labels whose first label claims 43 bytes in a
			# 19-byte message, so the run holds no element, `name`
			# measures 0, and `name`'s minimum is 1. C answers BOUNDS and
			# this answered OK -- a validator accepting a truncated name,
			# which is the permissive direction and the dangerous one.
			inner_at = view.at + offset_bits(view, index) // 8
			try:
				reach = size_bits(view, index) // BITS_PER_BYTE
			except Unplaceable:
				break
			except Refused:
				return fail(ERR_BOUNDS, index)
			# A member the frame cuts short is BOUNDS before anything inside
			# it is asked (26.800): every backend acquires it with
			# `situ_view_sub(view, base, extent, out)`, which refuses an
			# extent past the limit, so a broken rule inside a truncated
			# member is never reached. Clamping the inner frame instead
			# answered CONSTRAINT for it.
			if inner_at + reach > frame_end(view, index):
				return fail(ERR_BOUNDS, index)
			inner = View(image, view.buffer, placement.type_struct,
			             inner_at, inner_at + reach,
			             child_args(view, index))

			# The nested struct's own MINIMUM against the extent it
			# measures, which is the check every backend makes and this
			# could not until the image carried the number (26.577).
			# `_validate` below tests `size_bits`, which is `NONE` for a
			# variable struct -- so a variable nested struct went
			# unchecked by both and `dnsname.question` read OK over a
			# name that holds nothing.
			floor = image.structs[placement.type_struct].size_min_bits
			if floor != NONE and reach * BITS_PER_BYTE < floor:
				return fail(ERR_BOUNDS, index)

			# None is "cannot say", and a struct this walker cannot judge
			# makes the whole answer one it cannot give: read as a pass, a
			# chain looping back on itself was OK here where the four
			# backends refuse it and the C walker cannot say (26.1043).
			verdict = _validate(image, inner, placement.type_struct, found)
			if verdict is None or verdict:
				return verdict

		# A VARIANT'S SELECTED ARM, which this never looked at (26.578).
		# `_validate` had no arm handling at all, so a variant whose arm is
		# a nested struct went unchecked: `sexpr.sexpr` is `peek u8 kind`
		# and a switch whose arms are `list`, `text` and `symbol`, and a
		# 61-byte buffer opening with `)` selects `symbol` -- which C
		# refuses and this read as OK.
		#
		# The arm is asked of `walk.chosen_arm`, extracted from
		# `_variant_bits` for this, because two copies of "which arm does
		# this discriminant select" would be two answers to the question a
		# differential oracle exists to compare.
		if index in image.arms:
			try:
				arm = chosen_arm(view, index)
			except Refused:
				return fail(ERR_BOUNDS, index)
			if arm is not None and arm != NONE:
				arm_placement = image.placements[arm]
				# AND ONLY AN ARM THE BACKENDS CAN ACQUIRE. C emits no
				# `_view` for an arm whose struct it cannot measure, so
				# `packet_check` has no block for one and says nothing
				# about it. Validating it here refused three schemas C
				# accepts, which is the second thing this check got wrong
				# by reasoning from the field case instead of reading what
				# C emits.
				# Nor a RUN of records, which is not one record: an
				# empty one is shorter than the element's minimum and was
				# refused for it. `_arm_validates` walks the run (26.779).
				# A run a condition or a terminator ends is one too, and
				# had its first record validated here (26.785).
				if arm_placement.type_struct != NONE \
						and image.structs[
							arm_placement.type_struct].measurable \
						and arm_placement.size_code == NONE \
						and arm_placement.array_count == NONE \
						and arm_placement.repeat_code == NONE \
						and arm_placement.located_code == NONE \
						and not arm_placement.since \
						and arm not in image.delimiters:
					# Nor one only later versions have, which is absent
					# from an older message and none of its bytes: `_arm_held`
					# asks the version and then the arm, as the C walker has
					# it (26.1790).
					#
					# Not one placed by `at`, which is not where the variant
					# is: `_arm_validates` places it from the message
					# (26.1044).
					#
					# THE VARIANT'S offset and span, not the arm's, which
					# is `_arm_bits`' own rule: "the arm starts where the
					# variant does ... and asking `offset_bits` for the
					# arm would walk the variant whose extent is this".
					# The first version of this check asked for the arm's,
					# got `Refused: placement 52 is not a member of this
					# struct` -- a bookkeeping answer, not a bounds one --
					# and turned it into BOUNDS, refusing three schemas C
					# accepts. A variant's extent IS its selected arm's,
					# so the member this struct owns is the one to ask.
					try:
						at = view.at + offset_bits(view, index) // 8
						wide = size_bits(view, index) // BITS_PER_BYTE
					except Unplaceable:
						break
					except Refused:
						return fail(ERR_BOUNDS, index)
					# The arm's reach first, as the four ask it: a struct that
					# states more than the frame holds is short, and what
					# its members say is not read. This clamped instead,
					# so a wrong `quantity` in a Modbus write cut at its
					# `values` answered CONSTRAINT where they say BOUNDS.
					if at + wide > view.limit:
						return fail(ERR_BOUNDS, index)
					inner_struct = arm_placement.type_struct
					floor = image.structs[inner_struct].size_min_bits
					# Named on the variant, as every refusal of an arm is
					# (26.1740).
					if floor != NONE and wide * BITS_PER_BYTE < floor:
						return fail(ERR_BOUNDS, index)
					# What follows the variant, before the arm's own
					# checks, as the four order it: a variant they cannot
					# measure has the fixed members after it held to the
					# frame arm by arm (26.779) before a nested arm is
					# validated, so `edges.hands_on_arms` with `after`
					# past the frame is BOUNDS there, and was VERSION here
					# from an error arm inside the arm (26.1163). Only
					# such a variant: one they measure has its arm
					# validated first (26.1236).
					trailing = _fixed_tail_bits(image, view.struct, index) \
						if _variant_unmeasured(image, index) else None
					if trailing is not None and \
							(at + wide) * BITS_PER_BYTE + trailing \
							> view.limit * BITS_PER_BYTE:
						return fail(ERR_BOUNDS, index)
					# Not to the frame's end where the variant states
					# its size: that is the arm's window (26.1040).
					ends = (view.limit if image.structs[inner_struct].to_the_end
					        and image.placements[index].size_code == NONE
					        else min(view.limit, at + wide))
					verdict = _validate(
						image, View(image, view.buffer, inner_struct,
						            at, ends, child_args(view, arm)),
						inner_struct, found)
					if verdict:
						return verdict

		# A nibble above nine, which the getter decodes regardless and so
		# only a check can see -- the backends ask it after the member's
		# enum and before its bounds, whether or not it has any. Neither
		# walker asked: DS1307's `year` holding 0xff was clean here and in
		# C's walk while all four refused it (26.1138).
		try:
			if not bcd_valid(view, index):
				return fail(ERR_CONSTRAINT, index)
		except Refused:
			return fail(ERR_BOUNDS, index)

		held = image.constraints.get(index)
		if not held:
			continue

		# `fits_frame` is about a run and the rest are about a value, so
		# reading one out of the other is how this asked a byte array for
		# a scalar and called the refusal BOUNDS. A run of records asked
		# its terminator before its elements, above.
		if placement.type_struct == NONE \
				and any(check == TERMINATED for check, _ in held):
			try:
				if not scan(view, index)[1]:
					return fail(ERR_CONSTRAINT, index, TERMINATED)
			except Refused:
				return fail(ERR_BOUNDS, index, TERMINATED)

		for check, against in held:
			if check != ARM_SELECTED:
				continue
			before  = len(found) if found is not None else 0
			verdict = _arm_selects(image, view, index, bool(against), found)
			# None is an element this image cannot validate (26.790), which
			# is no answer at all rather than a clean one.
			if verdict is None:
				return None
			# A refusal the arm's own walk named stands; one it answered
			# with a bare code -- no arm selected, an arm past the frame --
			# is this variant's, as the C walker records it (26.1237).
			if verdict:
				if found is not None and len(found) == before:
					return fail(verdict, index, ARM_SELECTED
					            if verdict == ERR_VERSION else NONE)
				return verdict

		# A text number, in the runtime's own order: the spelling before
		# the value. `situ_digits_minimal` is what this mirrors, including
		# the part that is easy to miss -- above radix ten an upper-case
		# digit is the second spelling too, and `A` and `a` are one number
		# written two ways.
		for check, against in held:
			if check != DIGITS_MINIMAL:
				continue
			try:
				digits = digits_of(view, index)
			except Refused:
				return fail(ERR_CONSTRAINT, index, DIGITS_MINIMAL)
			# A leading `-` belongs to the spelling of a signed number and
			# is skipped before the question is asked, exactly as
			# `situ_digits_minimal` skips it: `-042` is non-minimal for the
			# same reason `042` is.
			if not spelled(digits, against, bool(placement.signed)):
				return fail(ERR_CONSTRAINT, index, DIGITS_MINIMAL)

		for check, against in held:
			if check != DIGITS_VALID:
				continue
			# CONSTRAINT and not BOUNDS, even where the frame is what ran
			# out: C reaches this through the getter, whose `_ptr` and
			# `_len` clamp, so a text number nobody can read is a field
			# that is not a number rather than a field that is not there.
			# A scaled member takes the other parse. Without this the walk
			# ran the INTEGER one over `12.5` and refused a frame all four
			# backends accept -- and the differential did not catch it,
			# because random bytes almost never spell a valid decimal and
			# the two agreed on refusing everything else (0056).
			try:
				if placement.text_flags & SCALED:
					value, _ = parse_scaled_digits(view, index)
				else:
					value = parse_digits(view, index)
			except Refused:
				return fail(ERR_CONSTRAINT, index, DIGITS_VALID)
			# The row carries the ceiling. A signed text number's floor is
			# derived from it rather than packed beside it: in two's
			# complement the two are one number, and a second field would
			# be a second thing to be wrong.
			# And an unsigned ceiling is read unsigned: `decimal u64` over an
			# unbounded span reaches 2**64 - 1, which the row holds as its
			# two's complement (26.1083).
			floor = -(against + 1) if placement.signed else 0
			if not placement.signed:
				against &= (1 << 64) - 1
			if value > against or value < floor:
				return fail(ERR_CONSTRAINT, index, DIGITS_VALID)

		# The byte-run checks: a terminator inside the field, an
		# encoding the bytes are actually in, and a reserved run that is
		# all zero. Each reads the member's whole span rather than a
		# value, which is what separates them from the comparisons below
		# -- and why the capacity is the member's own size and not
		# something the constraint has to carry.
		# The pad's length against its bounds, before the byte-run checks:
		# a pad of the wrong length is wrong whatever its bytes are.
		#
		# Measured the way the four backends measure it -- what is left of
		# the frame from where the pad starts -- rather than from
		# `size_bits`. A `[remaining]` run carries no size program, so
		# `size_bits` answers the static MINIMUM, which for this member is
		# one of the bounds being checked: comparing a bound against itself
		# accepted every pad of every length.
		if any(pair[0] in (PAD_LENGTH_MIN, PAD_LENGTH_MAX) for pair in held):
			start = view.at + at // BITS_PER_BYTE
			length = max(0, view.limit - start)
			for check, against in held:
				if check == PAD_LENGTH_MIN and length < against:
					return fail(ERR_CONSTRAINT, index, check)
				if check == PAD_LENGTH_MAX and length > against:
					return fail(ERR_CONSTRAINT, index, check)

		# The class, whole: its four quarters joined back into the table the
		# packer split, so a byte's bit is found exactly as every backend
		# finds it (26.1099).
		quarters = {check: against for check, against in held
		            if check in CHARS}
		if quarters:
			if len(quarters) != len(CHARS):
				raise Refused(f"placement {index}: {len(quarters)} of the "
				              "four [chars] rows")
			# `admitted`: `table` is a tuple further up this function.
			admitted = b"".join(
				(quarters[check] & (2**64 - 1)).to_bytes(8, "little")
				for check in CHARS)
			try:
				data = _span_bytes(image, view, index)
			except Refused:
				return fail(ERR_BOUNDS, index)
			if any(not (admitted[b >> 3] >> (b & 7)) & 1 for b in data):
				return fail(ERR_CONSTRAINT, index, CHARS[0])

		# A grammar's DFA over the same span (26.1473).
		for check, against in held:
			if check != MATCHES:
				continue
			try:
				data = _span_bytes(image, view, index)
			except Refused:
				return fail(ERR_BOUNDS, index)
			if not grammar_accepts(image, against, data):
				return fail(ERR_CONSTRAINT, index, MATCHES)

		span = [pair for pair in held
		        if pair[0] in (NUL_TERMINATED, ENCODED_AS, ZERO_RUN,
		                       PINNED_RUN, ENCODED_FROM)]
		if span:
			try:
				data = _span_bytes(image, view, index)
			except Refused:
				return fail(ERR_BOUNDS, index)
			for check, against in span:
				if check == NUL_TERMINATED and 0 not in data:
					return fail(ERR_CONSTRAINT, index, NUL_TERMINATED)
				if check == ZERO_RUN and data.count(against) != len(data):
					return fail(ERR_CONSTRAINT, index,
					            MUST_BE_ONE if against else ZERO_RUN)
				# `against` is the row rather than the bytes: a byte run
				# packed into an `i64` would have an endianness the literal
				# does not (0052). The length was checked against the run at
				# compile time, so a mismatch here is the message's.
				if check == PINNED_RUN:
					arms = image.pinned_runs.get(index, [])
					# `against` is how many the packer wrote. A different
					# number here means this walk misread the section, which
					# is not the same as the message being wrong -- so it is
					# an error about the image rather than a refusal.
					if len(arms) != against:
						raise Refused(
							f"placement {index}: {against} pinned run(s) "
							f"declared, {len(arms)} found")
					# Folded where the member is case-insensitive, which
					# for a token set is a property of the SET rather than
					# of the member's attributes (0055). Without it this
					# refused `helo` where all four backends take it, and
					# a fifth description disagreeing wrongly is exactly
					# what the differential exists to surface.
					if placement.text_flags & CASE_INSENSITIVE:
						if data.lower() not in [arm.lower() for arm in arms]:
							return fail(ERR_CONSTRAINT, index, PINNED_RUN)
						continue
					if data not in arms:
						return fail(ERR_CONSTRAINT, index, PINNED_RUN)
					continue
				if check == ENCODED_FROM:
					# `[encoding = from(f)]` (0058): the encoding is not the
					# schema's to state, so `against` is where the message
					# states it. The source is earlier in placement order and
					# carries the set's own membership check, so by the time
					# this runs an unmatched source has already been refused
					# -- which is why an arm that matches nothing here is a
					# silence rather than a verdict, exactly as C's `default:`
					# arm is.
					try:
						said = _span_bytes(image, view, against)
					except Refused:
						return fail(ERR_BOUNDS, against)
					code = _arm_encoding(image, against, said)
					if code is None:
						continue
					if not _encoded_ok(data, code):
						return fail(ERR_CONSTRAINT, index, ENCODED_FROM)
					continue
				if check != ENCODED_AS:
					continue
				if not _encoded_ok(data, against):
					return fail(ERR_CONSTRAINT, index, ENCODED_AS)


		value_checks = [pair for pair in held
		                if pair[0] not in (FITS_FRAME, TERMINATED,
		                                   ARM_SELECTED, DIGITS_VALID,
		                                   DIGITS_MINIMAL, NUL_TERMINATED,
		                                   ENCODED_AS, ZERO_RUN,
		                                   PINNED_RUN, ENCODED_FROM,
		                                   ENCODING_ARM, PAD_LENGTH_MIN,
		                                   PAD_LENGTH_MAX, ENUM_EACH, *CHARS,
		                                   MATCHES, ELEMENTS_MAX, IS_FLOAT)]
		if not value_checks:
			continue
		try:
			asked = _compared(view, index, held)
		except Refused:
			return fail(ERR_BOUNDS, index)
		for check, against in value_checks:
			# A bound written over a field: the row holds its program.
			if check in BOUND_BY:
				check = BOUND_BY[check]
				try:
					against = _evaluate(view, against)
				except Refused:
					return fail(ERR_BOUNDS, index)
			if check == MUST_EQ and asked != against:
				return fail(ERR_CONSTRAINT, index, check)
			if check == MINIMUM and asked < against:
				return fail(ERR_CONSTRAINT, index, check)
			if check == MAXIMUM and asked > against:
				return fail(ERR_CONSTRAINT, index, check)
			if check == MUST_BE_ZERO and asked != 0:
				return fail(ERR_CONSTRAINT, index, check)
			if check == MUST_BE_ONE and asked != against:
				return fail(ERR_CONSTRAINT, index, check)
			if check == ENUM_KNOWN \
					and asked not in image.enum_values.get(against, set()):
				return fail(ERR_CONSTRAINT, index, check)
			if check == FITS_FRAME:
				continue		# handled above, before the value is read

	# Last, after every member check, and the four backends put theirs in
	# the same place. A `when` is a predicate over the whole struct, so a
	# member that is wrong is the more specific answer and order decides
	# which code comes back -- five descriptions agreeing about the verdict
	# and not about the order would disagree on any frame that trips both.
	#
	# `refuse` only. `warn` and `note` say something about a message that
	# conforms (0051), and the sibling reports all three.
	for refusal in image.messages:
		if refusal.owner != struct_index or refusal.severity != REFUSE:
			continue
		try:
			if _evaluate(view, refusal.code):
				return fail(ERR_CONSTRAINT, BY_MESSAGE_INDEX)
		except (Refused, vm.VmError):
			# The packer clears `validatable` for a struct whose `refuse`
			# it could not encode, so reaching here means a program that
			# was encodable and would not run on these bytes. Saying OK
			# would be the partial verdict this function's own docstring
			# refuses.
			return None
	return OK


#: What `failed_check` answers with when a struct validates, and when the
#: image cannot say. Distinguished, because "nothing failed" and "this
#: walker cannot tell you" are the two states invariant 154 is about.
CLEAN, CANNOT_SAY = "clean", "cannot-say"

#: What `failed_check` answers when a `when` refused rather than a check
#: (0051). Neither of the two above: the walk made the refusal and there is
#: no member behind it.
BY_MESSAGE = "by-message"


#: What each severity means to a verdict. `refuse` makes a message
#: malformed; the other two say something about one that is well formed.
SEVERITIES = ("refuse", "warn", "note")



def messages(image: Image, view: View,
		struct_index: int) -> list[tuple[str, str, str]]:
	"""Every `when` this struct states whose predicate holds (0051).

	`(severity, name, text)` per message, in declaration order. The NAME is
	what a consumer keys on and the text is a default rendering it may
	replace -- both are returned because a caller with no catalogue needs
	the second and one with a catalogue needs the first.

	All three severities, and no short circuit. `validate` stops at the
	first failure "because the first failure is the answer", which is right
	for a verdict and wrong for collecting messages: a caller asking what a
	message says wants everything it says. That is why 0051 puts this beside
	`validate` rather than inside it.

	A predicate that cannot be evaluated is dropped rather than reported.
	The image says what it can answer -- `situc pack` records the rest as
	unencodable -- and a message inferred from a program that did not run
	would be the compiler speaking with more authority than it has.
	"""
	found: list[tuple[str, str, str]] = []
	for held in image.messages:
		if held.owner != struct_index:
			continue
		try:
			if not _evaluate(view, held.code):
				continue
		except (Refused, vm.VmError):
			continue
		found.append((SEVERITIES[held.severity]
		              if held.severity < len(SEVERITIES) else "note",
		              _string_at(image.strings, held.name),
		              _string_at(image.strings, held.text)))
	return found


def failed_check(image: Image, view: View,
		struct_index: int) -> tuple[str, str] | str:
	"""Which check refused this struct, as `(member, check)`.

	`CLEAN` where it validates and `CANNOT_SAY` where the image was packed
	without every check this struct states -- the same two answers
	`_validate` already separates, kept apart here for the reason it keeps
	them apart there.

	**The verdict is unchanged and this is a second question about it.**
	`validate` returns a code and short-circuits, "because the first failure
	is the answer"; this names that same first failure. Nothing re-runs: the
	walk records the identity on its way out, so the two cannot disagree
	about which check answered (0051, 26.231).
	"""
	found: list[tuple[int, int]] = []
	verdict = _validate(image, view, struct_index, found)
	if verdict is None:
		return CANNOT_SAY
	if verdict == OK:
		return CLEAN
	if not found:
		return CANNOT_SAY
	index, check = found[-1]
	if index == BY_MESSAGE_INDEX:
		# A third answer, and not a shade of the other two. `CANNOT_SAY`
		# means the image was packed without every check this struct
		# states; this walk HAS the refusal and ran it, and there is simply
		# no member to name -- `messages` is what names one of these.
		return BY_MESSAGE
	member = _local(image, index) if index != NONE else "?"
	return member, CHECK_NAMES.get(check, "bounds")


#: `image_check`, by name, for a reader. The numbers are the packer's and
#: the names are what a consumer keys on -- 0051's split between an identity
#: that is the contract and a rendering that is not.
CHECK_NAMES = {
	MUST_EQ: "must_eq", MINIMUM: "min", MAXIMUM: "max",
	MUST_BE_ZERO: "must_be_zero", MUST_BE_ONE: "must_be_one",
	ENUM_KNOWN: "enum_known", FITS_FRAME: "fits_frame",
	TERMINATED: "terminated", NUL_TERMINATED: "nul_terminated",
	ENCODED_AS: "encoding", ZERO_RUN: "zero_run", PINNED_RUN: "must_eq",
	DIGITS_VALID: "digits", DIGITS_MINIMAL: "digits_minimal",
	ARM_SELECTED: "arm_selected",
	# `[encoding = from(f)]` (0058) and `pad_random(min, max)` (0045). Named
	# late: each was added as a kind without a name here, so a refusal
	# reported "bounds" -- the fallback, which is what an UNNAMED kind and a
	# refusal with no identity both render as. The completeness test below
	# is what stops a third one doing it.
	ENCODED_FROM: "encoding", ENCODING_ARM: "encoding",
	PAD_LENGTH_MIN: "pad_min", PAD_LENGTH_MAX: "pad_max",
	19: "must_eq", 20: "min", 21: "max",
	ASCENDING: "ascending",
	ENUM_EACH: "enum_each",
	**{one: "chars" for one in CHARS},
	MATCHES: "matches",
	FOLLOW: "follow",
	ELEMENTS_MAX: "max",
	IS_FLOAT: "is_float",
}


def grammar_accepts(image: Image, at: int, data: bytes) -> bool:
	"""Whether `data` is a word of the grammar recorded at `at` in the
	image's grammar section (26.1473): the DFA run byte by byte, as every
	backend runs the same table."""
	blob = image.grammars
	if at < 0 or at + 264 > len(blob):
		raise Refused(f"no grammar at {at} in a section of {len(blob)}")
	states, classes, dead = _struct.unpack_from("<HHi", blob, at)
	klass = blob[at + 8:at + 264]
	bits_at = at + 264
	bits = (states + 7) // 8
	table_at = bits_at + bits + bits % 2
	if states == 0 or classes == 0 \
			or table_at + 2 * states * classes > len(blob):
		raise Refused(f"the grammar at {at} runs past its section")
	state = 0
	for byte in data:
		state = _struct.unpack_from(
			"<H", blob, table_at + 2 * (state * classes + klass[byte]))[0]
		if state >= states:
			raise Refused(f"the grammar at {at} names state {state}")
		if state == dead:
			return False
	return bool((blob[bits_at + (state >> 3)] >> (state & 7)) & 1)


#: Every `image_check` kind this module knows, so a kind added without a name
#: is a failure here rather than a refusal that renders as `bounds`.
ALL_CHECKS = frozenset({
	MUST_EQ, MINIMUM, MAXIMUM, MUST_BE_ZERO, MUST_BE_ONE, ENUM_KNOWN,
	FITS_FRAME, TERMINATED, ARM_SELECTED, DIGITS_VALID, DIGITS_MINIMAL,
	NUL_TERMINATED, ENCODED_AS, ZERO_RUN, PINNED_RUN, ENCODED_FROM,
	ENCODING_ARM, PAD_LENGTH_MIN, PAD_LENGTH_MAX, *BOUND_BY, ASCENDING,
	ENUM_EACH, *CHARS, MATCHES, FOLLOW, ELEMENTS_MAX, IS_FLOAT,
})


def _compared(view: View, index: int,
		held: list[tuple[int, int]]) -> int | float:
	"""The value a member's bounds are asked of: a float where its bits are
	one, which as an integer said 2.6e-9 is above 5 (26.1843)."""
	value = read_scalar(view, index)
	if not any(check == IS_FLOAT for check, _ in held):
		return value
	wide = view.image.placements[index].element_bits == 64
	return float(_struct.unpack("<d" if wide else "<f", _struct.pack(
		"<Q" if wide else "<I", value & (2**64 - 1 if wide else 2**32 - 1)))[0])


def _arm_selects(image: Image, view: View, index: int,
		permissive: bool = False,
		found: list[tuple[int, int]] | None = None) -> int | None:
	"""Whether the discriminant names an arm, and whether that arm validates.

	`default: error` is the refusal the first half asks about: a value naming
	no arm is a message this build cannot read, which is `VERSION` and not
	`CONSTRAINT`. The distinction is the schema's -- 14.5 makes refusing an
	unknown discriminant the default rather than a choice.

	`permissive` says the schema wrote `default: <member>`, so no value can
	be wrong. **That is a statement about the first half only.** The arm the
	discriminant selects still carries its own constraints, and the packer
	used to omit this check entirely for that shape -- dropping the second
	job with the first. json is that shape: its `yes` arm carries
	`[must_eq = "rue"]` and the walk accepted `txyz`, silently, for as long
	as the file has existed. Invisible while the literal arms were rare in a
	random draw, and constant the moment `default:` became the arm almost
	every draw takes.
	"""
	selects, arms = image.arms.get(index, (NONE, []))
	if selects == NONE:
		return OK
	try:
		value = (remaining_at(view, index) if selects == REMAINING
		         else discriminant(view, selects))
	except Refused:
		return ERR_BOUNDS
	fallback = next((chosen for case, chosen, flags in arms if flags & 1),
	                None)

	for case, chosen, flags in arms:
		if flags & 1:
			continue		# the default arm names no case
		if case != value:
			continue
		if flags & 2:
			return ERR_VERSION	# `case X: error` (26.1911)
		# The arm the discriminant selects has to fit the frame. The
		# accessor clamps; this is where a message that does not fit is
		# called malformed, and it is BOUNDS rather than VERSION -- the
		# discriminant was fine and the bytes behind it were not. One
		# copy of that, shared with the default arm below: this path kept
		# its own, and a run in an arm was fixed in one of the two first
		# (26.689).
		return _arm_held(image, view, index, chosen, found)

	# No `case` matched. Where the schema wrote `default: <member>` that is
	# not a refusal, and the member it selects is the one that has to
	# validate -- the same descent as above, through the arm this value
	# actually reaches.
	if permissive and fallback is not None:
		# `default: opaque` selects no member, so nothing below asks whether
		# the variant's own length fits: a `[len]` naming more bytes than the
		# frame holds is BOUNDS, as every backend says (26.1100).
		if fallback == NONE:
			try:
				end = offset_bits(view, index) + size_bits(view, index)
			except Refused:
				return ERR_BOUNDS
			if end > (view.limit - view.at) * BITS_PER_BYTE:
				return ERR_BOUNDS
		return _arm_held(image, view, index, fallback, found)

	return ERR_VERSION


def _arm_held(image: Image, view: View, index: int, chosen: int,
		found: list[tuple[int, int]] | None) -> int | None:
	"""The chosen arm's verdict, where the message's version reaches it.

	An arm carrying `[since]` is absent from a message older than that, in
	exactly the sense an unselected arm is, so it is nothing to check rather
	than something that failed (26.424): a field that is not there is not a
	field that is wrong. The backends fold this into the discriminant test,
	so their accessor answers VERSION for both reasons at once. Asked of the
	`default` arm as of a `case`, which it was not (26.1758).
	"""
	since = image.placements[chosen].since if chosen != NONE else 0
	if since:
		carries = image.versions.get(view.struct)
		if carries is None:
			return OK	# the packer should not have said yes
		try:
			if read_scalar(view, carries) < since:
				return OK
		except Refused:
			return ERR_BOUNDS
	said = _arm_validates(image, view, index, chosen, found)
	if said == OK and chosen in image.orderings:
		try:
			if not _ascends(image, view, chosen):
				return ERR_CONSTRAINT
		except (Unplaceable, Refused):
			if image.placements[chosen].located_code != NONE:
				return ERR_BOUNDS
			return None
	return said


def _arm_constraints(image: Image, view: View, chosen: int) -> int:
	"""The selected SCALAR arm's own constraints (26.418).

	Reached only from `_arm_selects`, and only for the arm the discriminant
	actually chose. That gate is the whole of why reading the arm's bytes
	here is safe: every arm of a variant is placed at the same offset, so
	the readers answer for an unselected arm exactly as readily as for a
	selected one -- and answer nonsense. Measured on `signed_kind`, whose
	arms are a two-byte `marker` and a one-byte `flag`: with `kind = 2` the
	marker's span reads the flag and the trailer as `b'\\x05\\t'`, and with
	`kind = 1` the flag reads `marker`'s first byte as 66. Neither is a
	value the message states, and checking either would refuse frames all
	four backends accept.

	**What the four backends check on an arm, and no more.** A pinned span,
	a run's span checks (26.425), a delimited arm's delimiter and encoding
	(26.423), the value comparisons, and an enum's membership. An arm shape outside those gets no
	check in any backend either; 26.410 records that rather than this
	half-answering it, because a fifth description refusing what the other
	four accept is the disagreement the differential exists to find.

	The examples that sentence used to name have all moved, which is why it
	no longer names any: a run of wide values and a delimited arm are
	checked (26.422, 26.423), an arm behind `[since]` is gated (26.424), and
	a varint arm is refused outright, no backend having ever emitted the
	length accessor all four called (26.433).

	The list grows from the backend side, and this sentence has twice been
	the thing that was stale: it said "the two families ... and no more"
	while the backends had learned a third. So read it as a claim about what
	the emitters do, and check the emitters rather than the sentence.
	"""
	held = image.constraints.get(chosen)
	if not held:
		return OK

	placement = image.placements[chosen]

	for check, against in held:
		if check != PINNED_RUN:
			continue
		try:
			data = _span_bytes(image, view, chosen)
		except Refused:
			return ERR_BOUNDS
		arms = image.pinned_runs.get(chosen, [])
		# `against` is how many the packer wrote, and a different number
		# here means this walk misread the section rather than that the
		# message is wrong -- an error about the image, as the member path
		# spells it.
		if len(arms) != against:
			raise Refused(
				f"placement {chosen}: {against} pinned run(s) declared, "
				f"{len(arms)} found")
		# Case folding belongs to the SET rather than to the member (0055),
		# so an arm of that set folds for the same reason a member does.
		if placement.text_flags & CASE_INSENSITIVE:
			if data.lower() not in [one.lower() for one in arms]:
				return ERR_CONSTRAINT
		elif data not in arms:
			return ERR_CONSTRAINT

	# An arm's `[chars]` (26.1105): its four rows joined back into the class's
	# table, as the member path joins them, over the selected arm's span.
	quarters = {check: against for check, against in held if check in CHARS}
	if quarters:
		if len(quarters) != len(CHARS):
			raise Refused(f"placement {chosen}: {len(quarters)} of the "
			              "four [chars] rows")
		table = b"".join((quarters[check] & (2**64 - 1)).to_bytes(8, "little")
		                 for check in CHARS)
		try:
			data = _span_bytes(image, view, chosen)
		except Refused:
			return ERR_BOUNDS
		if any(not (table[b >> 3] >> (b & 7)) & 1 for b in data):
			return ERR_CONSTRAINT

	# And its `[matches]` (26.1473).
	for check, against in held:
		if check != MATCHES:
			continue
		try:
			data = _span_bytes(image, view, chosen)
		except Refused:
			return ERR_BOUNDS
		if not grammar_accepts(image, against, data):
			return ERR_CONSTRAINT

	# The member path's list, kept whole rather than trimmed to what the
	# packer writes today -- which for an arm is `must_eq`, `min` and `max`
	# and nothing else, the three C's own `arm_constraints` switch accepts.
	# The other three are therefore unreachable here and are left in so that
	# this stays one copy of the member path's decision rather than a second
	# one that has to be kept in step with it.
	#
	# ENUM_KNOWN was the interesting ABSENCE and is now simply read. This
	# comment used to say no schema with an enum-typed scalar arm could
	# exist, one not compiling in C++ at all (26.411), so the corpus could
	# not carry the case and the differential could not pose it. **All three
	# clauses have since stopped being true**: 26.420 made the construct
	# buildable, 26.421 taught the image to carry the row, and
	# `edges.typed_kind` is the case. Measured 2026-09-19 -- four placements
	# in `edges` carry an ENUM_KNOWN row, and a minimal enum arm compiles in
	# all four backends with no errors.
	#
	# The C walk's own comment had the corrected story and this one did not,
	# which is the two-copies failure: `situ_walk.c` says exactly what
	# 26.420 and 26.421 changed, a few lines above the same dispatch.
	# A DELIMITED arm's delimiter is THERE (26.423). The member path asks
	# this with the same scan a few hundred lines above; an arm had no row
	# to read and no reader for it, so a frame whose arm ran to the end of
	# the buffer was reported by its FOLLOWING member's bounds rather than
	# by this one's missing delimiter -- `walker: 1  C: 2`.
	#
	# Before the span checks below, and before the value ones, because that
	# is the order C emits: the terminator decides whether there is a
	# content span to ask anything else about.
	if any(check == TERMINATED for check, _ in held):
		try:
			if not scan(view, chosen)[1]:
				return ERR_CONSTRAINT
		except Refused:
			return ERR_BOUNDS

	# A RUN arm's span checks -- a terminator, a declared encoding
	# (26.425). Read over the ARM's own span, which is safe here for the
	# reason the whole function is: the discriminant selected this arm.
	# `ZERO_RUN` joins the two: a PAD inside an arm is a reserved RUN, and
	# the member path reads it from this same span a few hundred lines
	# above (26.848's other half). The scalar families below cannot answer
	# it -- a scalar read of a three-byte pad takes one byte, which is the
	# accessor 26.853 declined for the same reason.
	span = [pair for pair in held
	        if pair[0] in (NUL_TERMINATED, ENCODED_AS, ZERO_RUN)]
	if span:
		try:
			data = _span_bytes(image, view, chosen)
		except Refused:
			return ERR_BOUNDS
		for check, against in span:
			if check == NUL_TERMINATED and 0 not in data:
				return ERR_CONSTRAINT
			if check == ZERO_RUN and data.count(against) != len(data):
				return ERR_CONSTRAINT
			if check == ENCODED_AS and not _encoded_ok(data, against):
				return ERR_CONSTRAINT

	# A fixed-width TEXT NUMBER arm's spelling and digits (26.850). The
	# member path's own two scans, over the arm's span, which is safe here
	# for the reason the whole function is: the discriminant selected this
	# arm. The spelling first and the digits second, which is the order C
	# emits and the order the ANSWERS have to keep -- a field of
	# non-digits that is also padded is a `[minimal]` failure before it is
	# a parse failure.
	for check, against in held:
		if check != DIGITS_MINIMAL:
			continue
		try:
			digits = digits_of(view, chosen)
		except Refused:
			return ERR_CONSTRAINT
		if not spelled(digits, against, bool(placement.signed)):
			return ERR_CONSTRAINT

	for check, against in held:
		if check != DIGITS_VALID:
			continue
		# CONSTRAINT and not BOUNDS where the parse is what failed, which
		# is the member path's rule and is what the four backends answer:
		# a text number nobody can read is a field that is not a number
		# rather than a field that is not there. An arm answered BOUNDS
		# until this did, which is a verdict that is red for the wrong
		# reason -- and the C walk had to learn the same distinction in
		# its own read-failure arm.
		try:
			if placement.text_flags & SCALED:
				value, _ = parse_scaled_digits(view, chosen)
			else:
				value = parse_digits(view, chosen)
		except Refused:
			return ERR_CONSTRAINT
		floor = -(against + 1) if placement.signed else 0
		# Read unsigned for an unsigned member, as the member path does:
		# an arm's `decimal u64` row is its two's complement (26.1439).
		if not placement.signed:
			against &= (1 << 64) - 1
		if value > against or value < floor:
			return ERR_CONSTRAINT

	values = [pair for pair in held
	          if pair[0] in (MUST_EQ, MINIMUM, MAXIMUM, MUST_BE_ZERO,
	                         MUST_BE_ONE, ENUM_KNOWN, *BOUND_BY)]
	if not values:
		return OK
	try:
		asked = _compared(view, chosen, held)
	except Refused:
		# A text number's read IS its parse, so a failure here is the
		# digits failing and the loops above have already answered. Any
		# other member's read failing is the frame, which is BOUNDS.
		if any(pair[0] in (DIGITS_VALID, DIGITS_MINIMAL) for pair in held):
			return ERR_CONSTRAINT
		return ERR_BOUNDS
	for check, against in values:
		if check in BOUND_BY:
			check = BOUND_BY[check]
			try:
				against = _evaluate(view, against)
			except Refused:
				return ERR_BOUNDS
		if check == MUST_EQ and asked != against:
			return ERR_CONSTRAINT
		if check == MINIMUM and asked < against:
			return ERR_CONSTRAINT
		if check == MAXIMUM and asked > against:
			return ERR_CONSTRAINT
		if check == MUST_BE_ZERO and asked != 0:
			return ERR_CONSTRAINT
		if check == MUST_BE_ONE and asked != against:
			return ERR_CONSTRAINT
		if check == ENUM_KNOWN \
				and asked not in image.enum_values.get(against, set()):
			return ERR_CONSTRAINT
	return OK


def _variant_unmeasured(image: Image, index: int) -> bool:
	"""Whether no backend measures this variant as one length.

	The four hold what follows a variant to the frame arm by arm, before
	the arm's own checks, only where they cannot measure the variant: where
	an arm holds a run of records that say no length, or a struct with no
	extent of its own (26.779, `_arm_tails`); a run of records that do is
	walked for the variant's (26.1877, 26.1914). Where they can -- every
	other variant in the corpus -- the arm is validated first and what
	follows is reached after it, like any member. Asked of every variant
	here, the tail came first in both walkers, and pcapng's `block` cut a
	byte short with a nonzero pad in its packet was BOUNDS here and
	CONSTRAINT in the four (26.1236).

	A variant stating its size is measured whatever its arms hold: the
	four hold the tail arm by arm only where it states none (26.1683), so
	a sized arm's unended `while` run was CONSTRAINT there and BOUNDS here
	beside an arm of unmeasurable records (26.1738)."""
	if image.placements[index].size_code != NONE:
		return False
	_selects, arms = image.arms.get(index, (NONE, []))
	for _value, selected, _flags in arms:
		if selected == NONE:
			continue
		arm = image.placements[selected]
		if arm.fixed or arm.type_struct == NONE:
			continue
		element = image.structs[arm.type_struct]
		if arm.array_count != NONE or arm.size_code != NONE \
				or arm.repeat_code != NONE or selected in image.delimiters:
			if element.size_bits == NONE and not element.measurable:
				return True
		elif not element.measurable:
			return True
	return False


def _fixed_tail_bits(image: Image, struct: int, index: int) -> int | None:
	"""How many bits the struct's own members after `index` take, where
	every one is fixed-size -- `traverse.fixed_tail_bytes`, which is what
	the backends hold to the frame after a variant (26.779) -- or None."""
	members = [one for one in image.members(image.structs[struct])
	           if image.region_owner.get(one, one) == one]
	if index not in members:
		return None
	bits = 0
	for one in members[members.index(index) + 1:]:
		placement = image.placements[one]
		if not placement.fixed or placement.size_bits == NONE:
			return None
		bits += placement.size_bits
	return bits


def _arm_validates(image: Image, view: View, index: int,
		chosen: int,
		found: list[tuple[int, int]] | None = None) -> int | None:
	"""The selected arm's own `validate`, through its own type.

	Split out because the matched and the default paths reach it the same
	way and a second copy would be a second thing to be wrong -- the rule
	being the one this file states above it: an arm whose type cannot be
	measured from its own bytes has no sub-view, so nothing asks whether it
	fits either.
	"""
	if chosen == NONE:
		return OK

	# Only a struct that cannot be measured is let off the fit check. A
	# scalar or byte-run arm returned here before it, so netlink's default
	# `opaque rest[nlmsg_len - 16]` claiming far more than the frame
	# validated clean -- the shortcut the C walk's `arm_validates` records
	# removing for `dnsname.label`, left behind on this side (26.777).
	arm_type = image.placements[chosen].type_struct
	if arm_type != NONE and not image.structs[arm_type].measurable:
		return OK

	# A `[remaining]` run of fixed elements wider than a byte is whole
	# elements, as 26.736 holds a struct's own such run to: its frame is
	# the variant's stated size (26.1164) or what is left. All six readers
	# accepted `body[3]` over one two-byte pair and a stray byte, and then
	# the same at the end of a frame (26.1534).
	held = image.placements[chosen]
	if held.size_code != NONE \
			and _sizes_in_bytes(image, held.size_code) \
			and held.element_bits != NONE and held.element_bits > 8 \
			and held.array_count == NONE:
		try:
			wide = size_bits(view, index)
		except (Refused, Unplaceable):
			return ERR_BOUNDS
		if wide % held.element_bits:
			return ERR_BOUNDS

	# AN ARM PLACED BY `at` (26.1044) is where the message puts it, not
	# where the variant sits: the variant measures it as nothing, and the
	# struct is validated over its own extent from that offset, bounded by
	# the message -- as a located nested member is (26.1043). This is how
	# a chain ends on a sentinel.
	if image.placements[chosen].located_code != NONE and arm_type != NONE:
		try:
			start = _evaluate(view, image.placements[chosen].located_code)
		except TooDeep:
			return None
		except (Refused, Unplaceable):
			return ERR_BOUNDS
		end = len(view.buffer)
		if start < 0 or start > end:
			return ERR_BOUNDS
		handed = child_args(view, chosen)
		try:
			reach = struct_extent(View(image, view.buffer, arm_type, start,
			                           end, handed))
		except TooDeep:
			return None
		except (Refused, Unplaceable):
			return ERR_BOUNDS
		floor = image.structs[arm_type].size_min_bits
		if start + reach > end \
				or (floor != NONE and reach * BITS_PER_BYTE < floor):
			return ERR_BOUNDS
		return _validate(image, View(image, view.buffer, arm_type, start,
		                             start + reach, handed), arm_type, found)

	# Measured through the variant *member*, not the arm: an arm is not in
	# the struct's member chain, so asking `offset_bits` for one refuses.
	try:
		at   = offset_bits(view, index)
		wide = size_bits(view, index)
	except Refused:
		return ERR_BOUNDS
	if view.at * 8 + at + wide > view.limit * 8:
		return ERR_BOUNDS
	if image.placements[index].size_code != NONE \
			and _past_its_window(view, chosen, wide):
		return ERR_BOUNDS
	if _past_max(view, chosen, at, view.limit
	             if image.placements[index].size_code == NONE
	             else view.at + (at + wide) // BITS_PER_BYTE):
		return ERR_BOUNDS

	if arm_type == NONE:
		return _arm_varint(image, view, chosen) \
			or _arm_constraints(image, view, chosen) \
			or _arm_each(image, view, chosen)
	# A RUN of records in the arm is not one record: it was validated as
	# its first element, and a later one overrunning the frame went
	# unseen while the variant's size, walked and clamped, still fit.
	# Every element is held to the frame instead, as the four backends'
	# `check` now walks it (26.689), and then validated through its own
	# type (26.790). A run of fixed-size records is held to the frame by
	# the variant's size above.
	run = image.placements[chosen]
	# A VARIANT THAT STATES ITS SIZE frames its arm (26.1040): the run ends
	# where the variant does, not where the view does. Walked to the view's
	# end, an element running past the variant read the bytes after it as
	# its own and validated clean, where the four backends now refuse it
	# (openmlx4's MFA MAP, 2026-11-19). The same struct, the same base,
	# with the limit brought in to the variant's end -- `wide` is the
	# variant's own size, which `size_bits` reads from its program.
	if image.placements[index].size_code != NONE:
		view = View(image, view.buffer, view.struct, view.at,
		            view.at + (at + wide) // BITS_PER_BYTE, view.args)
	if run.size_code != NONE or run.array_count != NONE:
		if run.element_bits == NONE \
				and not counted_run_fits(view, chosen, start_bits=at):
			return ERR_BOUNDS
		return _arm_elements_validate(view, index, chosen,
		                              _run_elements(view, chosen, at), found)
	# And a run that a condition or a terminator ends, which carries
	# neither a count nor a size program: it was validated as its first
	# record, so `kv kvs[] until "\n"` refused a cut `kv` as a missing
	# delimiter where the four hold only the run's reach to the frame --
	# which the variant's size above already did (26.785). Its elements are
	# validated through the run's own walk now (26.790).
	if run.repeat_code != NONE or chosen in image.delimiters:
		# And a frame that stops before its terminator cut it short (26.926).
		ends = next((against for check, against
		             in image.constraints.get(chosen, ())
		             if check == TERMINATED), None)
		if ends is not None and not record_run_ended(view, chosen) \
				and not (ends == 1 and while_run_reaches_end(view, chosen)):
			return ERR_CONSTRAINT
		return _arm_elements_validate(view, index, chosen,
		                              _run_elements(view, chosen, at), found)
	# A variant stating its size is the arm's window (26.1040): `remaining`
	# inside it ends where the variant does, as in the four backends.
	# And one that states none is its struct's own extent, measured above
	# as the variant's size: the window a nested member gets (26.577) and
	# the one the C walker hands an arm. The rest of the parent's frame
	# was handed instead, so a `while ... | end` run in the arm's struct
	# met the parent's trailing bytes as junk, and this answered BOUNDS
	# for `01 01 43 2c 33 63` where the other five readers answer OK.
	limit = min(view.limit, view.at + (at + wide) // 8)
	inner = View(image, view.buffer, arm_type, view.at + at // 8, limit,
	             child_args(view, chosen))
	# Its verdict as it is: None is "cannot say", and `or OK` read it as a
	# pass -- an arm past this walker's ceiling (26.1043's rule, which this
	# path predated) validated clean, unjudged (26.1136).
	return _validate(image, inner, arm_type, found)


def _past_max(view: View, index: int, start_bits: int, limit: int) -> bool:
	"""Whether `[remaining] max N` leaves bytes before `limit` behind its N
	elements (26.1802). Elements of one size are measured, a struct's own such
	run by the byte cap its row states and only an arm's by this; the others
	are walked. False where an element does not measure: whether the run is
	whole elements is asked by itself."""
	image = view.image
	most  = next((against for check, against in image.constraints.get(index, ())
	              if check == ELEMENTS_MAX), None)
	if most is None:
		return False
	run = image.placements[index]
	at  = view.at + start_bits // BITS_PER_BYTE
	if index not in image.varints and (
			run.type_struct == NONE or image.structs[run.type_struct].fixed):
		return run.size_max_bits != NONE and \
			(limit - at) * BITS_PER_BYTE > run.size_max_bits
	for nth in range(most):
		if at >= limit:
			return False
		try:
			if index in image.varints:
				size, _raw = decode_varint(view, at,
				                           *image.varint_rules[index])
			else:
				size = struct_extent(View(image, view.buffer, run.type_struct,
				                          at, limit,
				                          child_args(view, index, nth)), 1)
		except (Unplaceable, Refused):
			return False
		if size == 0:
			break
		if size > limit - at:
			return False
		at += size
	return at < limit


def _enum_each(image: Image, view: View, index: int, against: int) -> bool:
	"""Whether every element of an enum run is one of its members, read in
	the run's own byte order (26.1013)."""
	held   = image.placements[index]
	width  = held.element_bits // BITS_PER_BYTE
	start  = view.at + offset_bits(view, index) // BITS_PER_BYTE
	count  = size_bits(view, index) // BITS_PER_BYTE // max(width, 1)
	if width < 1 or start + count * width > view.limit:
		return True
	little = held.endian == LITTLE
	named  = image.enum_values.get(against, set())
	return all(int.from_bytes(bytes(view.buffer[at:at + width]),
	                          "little" if little else "big",
	                          signed=held.signed) in named
	           for at in range(start, start + count * width, width))


def _placed_to_be_read(image: Image, index: int) -> bool:
	"""Whether a member placed by `at` has a check that reads it, so that
	`validate` refuses a message which does not hold it (26.1842):
	`traverse.placed_check`, asked of the image. A run of packed decimal
	states none; its digits are asked for where it is."""
	placed = image.placements[index]
	single = placed.array_count == NONE and placed.size_code == NONE
	# That it is a float is a row, and asks nothing.
	return any(check != IS_FLOAT
	           for check, _ in image.constraints.get(index, ())) \
		or index in image.orderings \
		or bool(placed.text_flags & BCD) and single


def _ascends(image: Image, view: View, index: int) -> bool:
	"""Whether each key of an ordered run is above the one before, as the
	four backends compare it (26.985). A run past the frame is refused
	for that, and not here."""
	step, key_at, width, kind, little = image.orderings[index]
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	count = size_bits(view, index) // BITS_PER_BYTE // step
	if start + count * step > frame_end(view, index):
		# Placed by `at`, it was asked of no frame before this (26.1842).
		if image.placements[index].located_code != NONE:
			raise Refused(f"placement {index} is not all in the message")
		return True
	previous: bytes | int | None = None
	for one in range(count):
		at  = start + one * step + key_at
		raw = bytes(view.buffer[at:at + width])
		key: bytes | int = raw if kind == ORDER_BYTES \
			else int.from_bytes(raw, "little" if little else "big",
			                    signed=kind == ORDER_SIGNED)
		if previous is not None and not key > previous:  # type: ignore[operator]
			return False
		previous = key
	return True


def _arm_each(image: Image, view: View, chosen: int) -> int:
	"""An arm's elements, each held to what a member's of that type is: an
	enum's to its names, and packed decimal of whole bytes, one value or a
	run, to digits (26.1790)."""
	held = image.placements[chosen]
	try:
		for check, against in image.constraints.get(chosen, ()):
			if check == ENUM_EACH \
					and not _enum_each(image, view, chosen, against):
				return ERR_CONSTRAINT
		if (held.radix_digits or 0) * 4 == held.element_bits \
				and held.element_bits % BITS_PER_BYTE == 0 \
				and not bcd_valid(view, chosen):
			return ERR_CONSTRAINT
	except Refused:
		return ERR_BOUNDS
	return OK


def _arm_varint(image: Image, view: View, chosen: int) -> int:
	"""A varint an arm holds, or a run of them, asked what a member's is:
	every one whole inside the frame, and in its one spelling where it has
	one. Only a versioned member is such an arm (26.1792)."""
	if chosen not in image.varints:
		return OK
	try:
		if is_run(image, chosen):
			if not counted_run_fits(view, chosen):
				return ERR_BOUNDS
		else:
			varint(view, chosen)
	except Refused:
		return ERR_BOUNDS
	return OK if varint_spelled(view, chosen) else ERR_CONSTRAINT


def _past_its_window(view: View, chosen: int, wide: int) -> bool:
	"""Whether an arm takes more than the size its variant states (26.1573):
	a number, or a run of them however it is counted, or a counted run of
	records of one size (26.1916). One that runs to the frame's end takes what
	there is, and records that vary are walked for it."""
	image = view.image
	arm   = image.placements[chosen]
	counted = arm.size_code != NONE or arm.array_count != NONE
	if arm.type_struct != NONE \
			and not (counted and arm.element_bits != NONE) \
			or arm.repeat_code != NONE \
			or chosen in image.delimiters or chosen in image.varints \
			or arm.located_code != NONE or arm.since \
			or arm.kind not in (FIELD, RESERVED) \
			or arm.size_code != NONE and arm.array_count == NONE \
			and _sizes_in_bytes(image, arm.size_code):
		return False
	try:
		return size_bits(view, chosen) > wide
	except (Refused, Unplaceable):
		return False


def _arm_overruns(view: View, arm: int) -> bool:
	"""Whether an arm is in a variant that states a size too small for it, so
	that every backend's accessor refuses it (26.1573, 26.1900)."""
	variant = view.image.framed_by.get(arm)
	return variant is not None and variant not in view.image.region_owner \
		and _past_its_window(view, arm, size_bits(view, variant))


def _elements_validate(view: View, index: int,
		elements: list[tuple[int, int]] | None,
		found: list[tuple[int, int]] | None = None) -> int | None:
	"""Each element `_run_elements` found, through its own validator.

	The element's own MINIMUM against the extent the walk gave it first,
	which every backend's `check` asks and `_validate` does not for a
	variable struct -- the nested member's reason, 26.577.
	"""
	if elements is None:
		return OK
	image   = view.image
	element = image.placements[index].type_struct
	floor   = image.structs[element].size_min_bits
	# A table whose offsets count from the message reaches as far (26.1917).
	rooted  = image.indexes.get(index, (0, 0, 0))[2] == 1
	end     = len(view.buffer) if rooted else view.limit
	for nth, (at, size) in enumerate(elements):
		# Past the frame: only an indexed table's entry can point there,
		# the runs' own walks stopping at it (26.792).
		if at + size > end:
			return ERR_BOUNDS
		if floor != NONE and size * BITS_PER_BYTE < floor:
			return ERR_BOUNDS
		verdict = _validate(image, View(image, view.buffer, element,
		                                at, at + size,
		                                child_args(view, index, nth)), element,
		                    found)
		if verdict is None or verdict:
			return verdict
	return OK


def _arm_elements_validate(view: View, variant: int, run: int,
		elements: list[tuple[int, int]] | None,
		found: list[tuple[int, int]] | None) -> int | None:
	"""`_elements_validate` for the run an arm holds: a refusal names the
	variant, as the C walker's `arm_validates` records it and as a run
	outside an arm names the run (26.789, 26.790). The element's own
	identity was left standing, so the two walkers named different members
	for every refusal inside such a run -- DTLS's handshake fragment of an
	unknown type was `type` here and `body` there (26.1686)."""
	verdict = _elements_validate(view, run, elements, found)
	if verdict and found is not None:
		found.append((variant, NONE))
	return verdict


def _indexed_elements(view: View, index: int) -> list[tuple[int, int]] | None:
	"""Where each element an `indexed` region's table points at is.

	Each entry read in the region's own terms and measured from its base,
	then the element measured there -- what each backend's `_at` does. One
	the frame does not hold is listed as it stands, past the frame, and
	`_elements_validate` refuses it: BOUNDS, as an element of a counted run
	the frame does not hold is (26.676, 26.792).
	"""
	image   = view.image
	element = image.placements[index].type_struct
	entry_bits, count_code, measured_from = image.indexes[index]
	if entry_bits == NONE or count_code == NONE:
		return None
	shape = image.structs[element]
	if index not in image.arguments and any(
			image.placements[one].parameter for one in
			range(shape.first_placement,
			      shape.first_placement + shape.placement_count)):
		return None
	# What the offsets are measured from: the region (0), the message (1)
	# or a member (2), which the image names since 26.792.
	try:
		table = offset_bits(view, index)
		if measured_from == 0:
			base = table // BITS_PER_BYTE
		elif measured_from == 1:
			base = -view.at		# the message's start, not this frame's
		else:
			member = image.index_bases.get(index, NONE)
			if member == NONE:
				return None
			base = offset_bits(view, member) // BITS_PER_BYTE
		count = _evaluate(view, count_code, table // BITS_PER_BYTE)
	except Refused:
		return None
	end = len(view.buffer) if measured_from == 1 else view.limit
	found: list[tuple[int, int]] = []
	for i in range(max(count, 0)):
		try:
			start = view.at + base + _read_at(
				view, index, table + i * entry_bits, entry_bits)
		except Refused:
			return None		# the table's own check refused it already
		# At the end itself an element of no bytes is whole (26.1938).
		if start > end:
			found.append((start, end - start + 1))
			break
		if shape.fixed:
			size = shape.size_bits // BITS_PER_BYTE
		else:
			try:
				size = struct_extent(View(image, view.buffer, element,
				                          start, end,
				                          child_args(view, index, i)), 1)
			except Unplaceable:
				return None
			except Refused:
				found.append((start, end - start + 1))
				break
		found.append((start, size))
	return found


def _run_elements(view: View, index: int, start_bits: int | None = None
		) -> list[tuple[int, int]] | None:
	"""Where each element of a run of structs is, as `(at, size)` in bytes.

	None where the run is not one this validates the elements of: the four
	backends' `_element_validation` decline a recursive element, one taking
	arguments, and a run in a variant arm, and so does this. Each element is
	what the run's own walk steps over, at the extent that walk gives it, so
	a record the frame does not hold ends the list as it ends the run
	(26.680, 26.789).
	"""
	image     = view.image
	placement = image.placements[index]
	element   = placement.type_struct
	if element != NONE and index in image.indexes and start_bits is None:
		return _indexed_elements(view, index)
	if element == NONE or placement.kind != FIELD or index in image.varints:
		return None
	# An arm is a member of the variant, not of this struct's chain: the
	# arm's own path asks with the variant's start (26.790).
	if start_bits is None and any(
			chosen == index for _selects, arms in image.arms.values()
			for _case, chosen, _flags in arms):
		return None
	runs = (placement.repeat_code != NONE or index in image.delimiters
	        or placement.size_code != NONE or placement.array_count != NONE)
	if not runs:
		return None
	shape = image.structs[element]
	# An element taking parameters is walked with the arguments the run
	# hands it (0068), and only then.
	if index not in image.arguments and any(
			image.placements[one].parameter for one in
			range(shape.first_placement,
			      shape.first_placement + shape.placement_count)):
		return None

	def measure(at: int) -> int:
		if shape.fixed:
			return shape.size_bits // BITS_PER_BYTE
		return struct_extent(View(image, view.buffer, element, at,
		                          view.limit,
		                          child_args(view, index, len(found))), 1)

	try:
		first = view.at + (offset_bits(view, index) if start_bits is None
		                   else start_bits) // BITS_PER_BYTE
	except Refused:
		return None
	found: list[tuple[int, int]] = []
	at = first
	try:
		if placement.repeat_code != NONE:
			cap = placement.repeat_cap or 0xFFFF
			while len(found) < cap and at < view.limit:
				size = measure(at)
				if size <= 0 or at + size > view.limit:
					break
				sub = View(image, view.buffer, element, at, view.limit,
				           child_args(view, index, len(found)))
				found.append((at, size))
				at += size
				if not while_holds(sub, placement.repeat_code, size):
					break
		elif index in image.delimiters:
			# The run's own walk's guard and match (26.930): see
			# `walk._record_run_walk`, whose elements these must be.
			delims   = image.delimiters[index]
			consumed = image.delimiter_consumed.get(index, True)
			open_end = not consumed or not any(
				check == TERMINATED for check, _ in
				image.constraints.get(index, ()))
			room = len(delims[0]) if len(delims) == 1 \
				and (not open_end or len(delims[0]) == 1) else 1
			cap = image.delimiter_rules.get(index, (NONE, NONE, NONE))[2]
			end = view.limit if cap == NONE else min(view.limit, at + cap)
			while at + room <= end:
				past = element_lead(image, view.buffer, element, at,
				                    view.limit)
				if any(at + past + len(one) <= end
				       and view.buffer[at + past:at + past + len(one)] == one
				       for one in delims):
					break
				size = measure(at)
				if size <= 0 or at + size > end:
					break
				found.append((at, size))
				at += size
		elif _sizes_in_bytes(image, placement.size_code):
			while at < view.limit:
				size = measure(at)
				if size <= 0 or at + size > view.limit:
					break
				found.append((at, size))
				at += size
		else:
			count = (placement.array_count
			         if placement.array_count != NONE else
			         _evaluate(view, placement.size_code,
			                   lambda: first - view.at))
			for nth in range(min(max(count, 0), 0xFFFFFFFF)):
				if not element_starts(view, index, at):
					break
				size = measure(at)
				if size < 0 or not element_steps(view, index, at, size, nth):
					break
				found.append((at, size))
				at += size
	except Unplaceable:
		return None
	except Refused:
		pass
	return found


def _arm_lines(view: View, asked: list[tuple[int, int, int | None,
		frozenset[int]]], within: str = "") -> list[str]:
	"""Each scalar arm, `ok=` where the message chose it, by the name it has
	`within` a gate or on the struct."""
	image = view.image
	lines = []
	for arm, selects, case, named in asked:
		local = _local(image, arm).removeprefix(within)
		try:
			# And the message's version reaches it: an arm `[since]` gates
			# is absent from an older message, as every backend's accessor
			# answers VERSION for it (26.424, 26.947).
			held   = _switched_on(view, arm, selects)
			chosen = (held not in named if case is None else held == case) \
				and not _arm_predates(view, arm)
			chosen = chosen and not _arm_overruns(view, arm)
			value  = read_scalar(view, arm) if chosen else 0
		except Refused:
			# Not readable is not selected, as each driver answers it:
			# `ok=0 value=0` rather than no line, which left radiotap's
			# arms uncompared on every frame too short to hold them
			# (26.1073).
			lines.append(f"{local} ok=0 value=0")
			continue
		# The pattern the compiled drivers print: `%llu` makes a signed arm's
		# -60 into 2^64 - 60 there (26.889), and `_arm_values` reaches arms
		# behind a variable member now, where one is first asked (26.909).
		lines.append(f"{local} ok={1 if chosen else 0}"
		             f" value={value & 0xFFFFFFFFFFFFFFFF}")
	return lines


def _start_of(view: View, index: int) -> int:
	"""Where a struct of `view` starts: the frame's end where a length ahead
	of it is past that, as the four place it. One with no least size is a view
	of no bytes there, and `validate` refuses the message."""
	try:
		return view.at + offset_bits(view, index) // BITS_PER_BYTE
	except Unreached:
		return view.limit


def _members(image: Image, view: View, struct_index: int,
		prefix: bytes | None = None) -> list[str]:
	lines = []
	for index in _scalars(image, struct_index):
		local = _local(image, index)
		try:
			lines.append(f"{local} {read_scalar(view, index)}")
		except Refused:
			# The frame does not reach it. Every backend refuses too, and
			# says so in its own way; what is comparable is that the line
			# is absent rather than wrong, so nothing is printed.
			continue
	for region in _waived(image, struct_index):
		for index in _gated(image, region):
			try:
				lines.append(f"{_local(image, index)}"
				             f" {read_scalar(view, index)}")
			except Refused:
				continue

	for index in image.markers:
		if index not in image.members(image.structs[struct_index]):
			continue
		local = _local(image, index)
		try:
			# Read big-endian whatever the marker turns out to say: the
			# marker is what decides byte order, so it cannot be read in
			# the order it is about. The generated C reads `be` here too.
			start = view.at + offset_bits(view, index) // 8
			width = size_bits(view, index) // 8
			if start + width > view.limit:
				raise Refused("the frame does not reach the marker")
			held = int.from_bytes(view.buffer[start:start + width], "big")
		except Refused:
			continue
		little = 1 if says_little(image, index, held) else 0
		lines.append(f"{local} little={little}")

	for index in _nested(image, struct_index):
		local = _local(image, index)
		try:
			sub = View(image, view.buffer, image.placements[index].type_struct,
			           _start_of(view, index), view.limit,
			           child_args(view, index))
			extent = struct_extent(sub)
			if extent < 0 or sub.at + extent > view.limit:
				raise Refused("the frame does not hold the nested struct")
			# Fewer bytes than one can take is none: the view a backend
			# hands out holds the struct's bytes, and a struct at the
			# frame's end measures 0 (26.1466).
			# Its fixed members alone where something below takes an
			# argument, which the minimum was not told (26.1928).
			floor = _floor_bits(image, image.placements[index].type_struct)
			if floor != NONE and not sub.args and extent * 8 < floor:
				raise Refused("shorter than any of the nested struct")
			lines.append(f"{local} ok=1 extent={extent}")
		except (TooDeep, Uncarried):
			# This walker's ceiling, not the message's: no line, which is
			# `cannot-say`, as `_validate` answers the same bytes. cbor's
			# items cost three or four edges a level since c48decfe's
			# indefinite forms, so eight are two levels and the four
			# backends, at the schema's sixty-four, placed what this said
			# was not there.
			continue
		except Refused:
			# Every backend can refuse a sub-view now, and says so the same
			# way: the answer is `ok=0`, not an absent line.
			lines.append(f"{local} ok=0 extent=0")

	for index in _tags(image, struct_index):
		local = _local(image, index)
		try:
			# The LENGTH and the first byte as well as the presence, which
			# is where the bytes are rather than whether they verify. A tag
			# read at the wrong offset answers `present=1` in every reader,
			# so presence alone could not separate five descriptions that
			# disagreed about which bytes the tag IS -- and a tag's location
			# is what 26.448 got wrong one accessor away (26.450).
			#
			# `bytes=` and NOT `len=`: the dissector comparison harvests
			# `len=` from any line into `<name>#len` and compares it with
			# a Wireshark row's length, and its own docstring says why
			# that is the wrong question here -- "`present=` is a tag's
			# presence and not its bytes". Spelling this `len=` forced a
			# comparison that test deliberately does not make, and two
			# tags after a sealed region failed it: the walker calls them
			# unplaceable and the dissector shows a row.
			span = read_bytes(view, index)
			lines.append(f"{local} present=1 bytes={len(span)} "
			             f"first={span[0] if span else -1}")
		except Refused:
			lines.append(f"{local} present=0 bytes=0 first=-1")
		lines.extend(_covered(image, view, index, local))
		lines.extend(_sum(image, view, index, local, prefix))

	for index in _while_runs(image, struct_index):
		local = _local(image, index)
		try:
			lines.append(f"{local} count={while_count(view, index)}")
		except Refused:
			continue

	for index in _record_runs(image, struct_index):
		local = _local(image, index)
		try:
			lines.append(f"{local} count={record_run_count(view, index)}")
		except (Refused, Unplaceable):
			continue

	for index in _sized_runs(image, struct_index):
		local = _local(image, index)
		try:
			lines.append(f"{local} count={sized_run_count(view, index)}")
		except (Refused, Unplaceable):
			continue

	for index in _fixed_records(image, struct_index):
		try:
			lines.append(_local(image, index) + _last_record(view, index))
		except Unplaceable:
			continue

	for index in _tlv_runs(image, struct_index):
		local = _local(image, index)
		try:
			lines.append(f"{local} count={tlv_count(view, index)}")
		except (Refused, Unplaceable):
			continue

	for index in _indexed_runs(image, struct_index):
		local = _local(image, index)
		try:
			# `from_byte` is an offset within the view, which is what
			# `_evaluate` measures `remaining` from -- the same pairing
			# `_validate` makes for this section's bounds check.
			here = offset_bits(view, index) // BITS_PER_BYTE
		except (Refused, Unplaceable):
			continue
		try:
			count = _evaluate(view, image.indexes[index][1], here)
		except Refused:
			continue
		lines.append(f"{local} count={count}")

	for index in _varints(image, struct_index):
		local = _local(image, index)
		try:
			consumed, value = varint(view, index)
		except Refused:
			# A varint the frame cuts off has no value, and every driver
			# says so as `len=0 value=0` rather than with no line; wasm's
			# sizes and cbor's heads went uncompared on any short frame
			# (26.1073).
			lines.append(f"{local} len=0 value=0")
			continue
		try:
			varint_admissible(view, index)
		except Refused:
			# A padded encoding where the varint declares `minimal`: the
			# backends' `_len` answers its length and `_get` refuses it,
			# so their line is `len=3 value=0` for bitcoin's `fd f4 00`.
			# This printed the decoded 244 (found replaying the fuzz
			# corpora through the walker, 26.1134).
			value = 0
		lines.append(f"{local} len={consumed} value={value}")

	for index in _varint_runs(image, struct_index):
		local = _local(image, index)
		try:
			count = varint_run_count(view, index)
			# `reach` rather than `span`, which this function already has
			# as the BYTES of a delimited member further down. mypy caught
			# the shadow; naming it distinctly is what avoids it.
			reach = content_bits(view, index) // BITS_PER_BYTE
		except (Refused, Unplaceable):
			continue
		first = 0
		if count:
			try:
				first = varint_run_at(view, index, 0)
			except Refused:
				first = 0
		lines.append(f"{local} count={count} span={reach} [0]={first}")

	for index in _delimited(image, struct_index):
		local = _local(image, index)
		try:
			content, terminated, _took = scan(view, index)
			content = _trimmed(view, index, content)
		except Refused:
			continue
		lines.append(f"{local} len={content} term={1 if terminated else 0}")

	for index in _text_numbers(image, struct_index):
		lines.append(_text_line(image, view, index, _local(image, index)))

	for index in _gates(image, struct_index):
		local = _local(image, index)
		# The gate's whole claim, and the one every backend can answer: it
		# refuses a failed verification and admits a passed one (14.3). The
		# answer does not depend on the bytes, which is why it is comparable
		# without the walker running anybody's cipher -- situ guards the
		# bytes and the caller runs the transform.
		lines.append(f"{local} refused=1 opened=1")
		# The interior, read through the gate the line above opened. This is
		# the half a tag exists to protect, so it is the half worth
		# comparing -- and it is why the gate probe carries its scalars
		# rather than standing alone.
		for inside in _gated(image, index):
			# The name *inside* the gate: the member's local name with the
			# region's stripped, which is what three backends call it. C
			# spells it `sealed_inner_kind` for want of a scope to put it
			# in, and the driver strips the same prefix.
			inside_name = _local(image, inside)
			if inside_name.startswith(local + "_"):
				inside_name = inside_name[len(local) + 1:]
			try:
				lines.append(f"{inside_name} {read_scalar(view, inside)}")
			except Refused:
				continue
		for inside in _gated_bytes(image, index):
			inside_name = _local(image, inside)
			if inside_name.startswith(local + "_"):
				inside_name = inside_name[len(local) + 1:]
			try:
				raw = _run_bytes(view, inside)
			except Unplaceable:
				continue
			except Refused:
				raw = b""
			# The last byte and not the first, as the drivers print a gated
			# run: it is the one a length too long would read past the end.
			lines.append(f"{inside_name} len={len(raw)}"
			             f" last={raw[-1] if raw else -1}")
		lines.extend(_arm_lines(view, _arm_values(image, struct_index, index),
		                        local + "_"))

	for index in _versioned(image, struct_index):
		local = _local(image, index)
		try:
			value = 0 if _arm_predates(view, index) \
				else read_scalar(view, index)
			lines.append(f"{local} ok={0 if _arm_predates(view, index) else 1}"
			             f" value={value & 0xFFFFFFFFFFFFFFFF}")
		except Refused:
			lines.append(f"{local} ok=0 value=0")

	for index in _coded_regions(image, struct_index):
		try:
			start = view.at + offset_bits(view, index) // BITS_PER_BYTE
			width = size_bits(view, index) // BITS_PER_BYTE
		except Refused:
			continue			# nobody can say where it ends
		raw = bytes(view.buffer[start:min(start + width, view.limit)])
		lines.append(f"{_local(image, index)} len={len(raw)}"
		             f" first={raw[0] if raw else -1}")

	lines.extend(_arm_lines(view, _arm_values(image, struct_index)))
	for region in _waived(image, struct_index):
		lines.extend(_arm_lines(view, _arm_values(image, struct_index, region)))

	for arm, variant, selects, case, named in _struct_arms(image,
	                                                       struct_index):
		local = _local(image, arm)
		try:
			# `chosen_arm`, the walk's own answer to which arm a message
			# selects: a discriminant past the frame reads as zero there,
			# as in the four, so json's empty value is its default number
			# arm. Asking `_value_of` refused it, a second answer to the
			# question `chosen_arm` exists to answer once.
			chosen = chosen_arm(view, variant) == arm \
				and not _arm_predates(view, arm)
			if not chosen:
				raise Refused("not the arm the discriminant selects")
			arm_start = _start_of(view, arm)
			window = image.placements[variant].size_code
			if window != NONE:
				# `variant body[length]`: the arm's view is the window the
				# variant declares, whatever its struct measures -- mqtt's
				# SUBSCRIBE ends in `[remaining]` and reached the frame's
				# end here, where every backend refused a `length` the
				# frame does not hold.
				arm_extent = max(0, _evaluate(view, window))
				if arm_start + arm_extent > view.limit:
					raise Refused("the frame does not hold the window")
			else:
				arm_view = View(image, view.buffer,
				           image.placements[arm].type_struct, arm_start,
				           view.limit, child_args(view, arm))
				arm_extent = struct_extent(arm_view)
				if arm_extent < 0 or arm_view.at + arm_extent > view.limit:
					raise Refused("the frame does not hold the arm")
			arm_floor = _floor_bits(image, image.placements[arm].type_struct)
			if arm_floor != NONE and arm_extent * 8 < arm_floor:
				raise Refused("shorter than any of the arm's struct")
			lines.append(f"{local} ok=1 extent={arm_extent}")
		except (TooDeep, Uncarried):
			continue			# this walker's ceiling: cannot say
		except Refused:
			lines.append(f"{local} ok=0 extent=0")

	for arm, selects, asks, shape in _arm_runs(image, struct_index):
		local = _local(image, arm)
		try:
			# Reachability has to gate the READ, not merely the answer. The
			# bytes at an unselected arm's offset are the selected arm's,
			# and `_run_bytes` would hand them over without complaint -- so
			# a length taken first and discarded second is a length taken
			# from somebody else's member.
			# And the message's version reaches it: an arm `[since]` gates
			# is absent from an older message, as every backend's accessor
			# answers VERSION for it (26.424, 26.947).
			value  = _switched_on(view, arm, selects)
			chosen = (value not in asks if isinstance(asks, tuple)
			          else value == asks) \
				and not _arm_predates(view, arm) \
				and not _arm_overruns(view, arm)
			if shape == "delimited":
				# The same number `_delimited` renders for a plain member:
				# the scan's content, without the delimiter and under
				# whatever `max` caps it. Not the span -- `before ","`
				# leaves the comma out of the member and `until "\n"` puts
				# the newline in, and the four backends' pointer getter
				# hands back the content either way.
				held = _trimmed(view, arm, scan(view, arm)[0]) if chosen \
				       else 0
				line = f"{local} ok={1 if chosen else 0} len={held}"
			elif shape == "bytes":
				held = len(_run_bytes(view, arm)) if chosen else 0
				line = f"{local} ok={1 if chosen else 0} len={held}"
			elif shape == "records":
				count, held, last = arm_records(view, arm) if chosen \
					else (0, 0, 0)
				line = (f"{local} ok={int(chosen)} count={count}"
				        f" bytes={held} next={count} last={last}")
			elif shape == "bit_run":
				these = _bit_run(view, arm) if chosen else "count=0 of="
				line  = f"{local} ok={1 if chosen else 0} {these}"
			else:
				count = _run_count(view, arm, True) if chosen else 0
				line  = f"{local} ok={1 if chosen else 0} count={count}"
				if shape == "element":
					first = _element(view, arm, 0) if chosen and count else 0
					line += f" [0]={first}"
		except (Refused, Unplaceable):
			continue
		lines.append(line)

	for index, shape in _carried(image, struct_index):
		try:
			lines.append(_carried_line(image, view, index, shape))
		except (Refused, Unplaceable):
			continue

	for index, shape in _runs(image, struct_index):
		local = _local(image, index)
		try:
			lines.append(_run_line(view, index, local, shape))
			if shape in ("element", "run_element", "bit_run"):
				# The last too, as the drivers say it (26.1856).
				held = _run_count(view, index)
				last = _element(view, index, held - 1) if held > 0 else 0
				lines.append(f"{local}[last] {last}")
		except Unplaceable:
			# A question this image cannot answer -- a run behind a region
			# it cannot walk (26.1262) -- is no line at all, not the empty
			# answer a refusal is.
			continue
		except Refused:
			if shape == "located":
				# The refusal IS the answer here, and saying it as
				# `ok=0` is what the four drivers say.
				lines.append(f"{local} ok=0 len=0 first=-1")
			elif shape == "bytes":
				# A pointer accessor that refuses hands back NULL, and the
				# driver prints the empty answer rather than nothing. Saying
				# it the same way is the difference between agreeing and
				# being absent.
				lines.append(f"{local} len=0 first=-1")
	lines.extend(_lets(image, view, struct_index))
	return lines


def _lets(image: Image, view: View, struct_index: int) -> list[str]:
	"""`name <value>`: what each `let` assembles (26.1059), held to its
	width and sign as the backends' getter is -- the differential's `LET`.

	Nothing where a field it reads is not in the frame: the backends' getter
	answers there anyway, and a line this walk could not have computed is
	not a disagreement."""
	from walker.walk import _evaluate

	found: list[str] = []
	for held in image.lets:
		if held.owner != struct_index:
			continue
		try:
			value = _evaluate(view, held.code)
		except (Refused, vm.VmError):
			continue
		value &= (1 << held.bits) - 1
		if held.signed and value >> (held.bits - 1):
			value -= 1 << held.bits
		found.append(f"{_string_at(image.strings, held.name)} {value}")
	return found


#: How many elements of a bit run are shown: the differ's `BIT_RUN_SHOWN`.
BIT_RUN_SHOWN = 24


def _bit_run(view: View, index: int) -> str:
	"""A run of values that are no whole number of bytes: how many, and what
	they are (26.1837)."""
	count = _run_count(view, index)
	shown = ",".join(str(_element(view, index, one))
	                 for one in range(min(count, BIT_RUN_SHOWN)))
	return f"count={count} of={shown}"


def _run_line(view: View, index: int, local: str, shape: str) -> str:
	count = _run_count(view, index)
	if shape in ("bytes", "located"):
		raw = _run_bytes(view, index)
		first = raw[0] if raw else -1
		ok    = "ok=1 " if shape == "located" else ""
		return f"{local} {ok}len={len(raw)} first={first}"
	if shape == "bit_run":
		return f"{local} {_bit_run(view, index)}"
	if shape == "element":
		return f"{local}[0] {_element(view, index, 0)}"
	# `[0]=` is printed even for an empty run, as zero. The count and the
	# element are one line because the count is what says whether there is
	# an element at all, and the four backends spell "there is not" four
	# ways -- so the line has a fixed shape and a placeholder rather than a
	# shape that varies with the answer.
	first = _element(view, index, 0) if count > 0 else 0
	return f"{local} count={count} [0]={first}"


def _run_bytes(view: View, index: int) -> bytes:
	"""A byte run's bytes, under the rule the four backends settled on.

	The two shapes refuse differently and that is not an accident. A count
	the *schema* gives is a promise about the message: a frame that cannot
	hold it is malformed, the pointer accessor hands back NULL, and the
	length is zero. A count the *message* gives is a claim by an attacker,
	so it is clamped to what the frame actually holds -- which is 26.35's
	fix, after an accessor handed a caller fifty-five bytes out of a
	five-byte frame.
	"""
	placement = view.image.placements[index]
	start = offset_bits(view, index)
	if start % 8:
		raise Refused("a byte run that does not start on a byte")
	first = view.at + start // 8

	# A LOCATED run is refused, never clamped, and bounded by the MESSAGE
	# rather than by this frame. Both halves differ from the rule below and
	# both are what the four backends do: `n > size || at > size - n` in C,
	# C++ and Rust, and `at + n > len(buffer)` in Python, every one of them
	# against the message's size and every one of them an error.
	#
	# The clamp below is for a run whose offset is known good and whose
	# LENGTH is the attacker's (26.35). A located run is the other shape --
	# the OFFSET is the attacker's -- so clamping it reported an empty run
	# where all four refused, and the fifth column said `ok=1 len=0`
	# against their `ok=0 len=0`. Found by `Probe.LOCATED` on its first
	# run against the corpus (26.653).
	if placement.located_code != NONE:
		size = len(view.buffer)
		want = (placement.array_count if placement.array_count != NONE
		        else size_bits(view, index) // 8)
		if first > size or want > size - first:
			raise Refused("the message does not hold this located run")
		return bytes(view.buffer[first:first + want])

	if placement.array_count != NONE \
			or placement.kind == OPAQUE and placement.fixed:
		last = first + (placement.size_bits // 8 if placement.kind == OPAQUE
		                else placement.array_count)
		if last > view.limit:
			raise Refused("the frame does not hold the declared array")
		return bytes(view.buffer[first:last])

	# Copied for the reason `walk.byte_run` gives: a slice of a `bytearray`
	# is a `bytearray`, and this is handed out as a value.
	want = size_bits(view, index) // 8
	return bytes(view.buffer[first:min(first + want, view.limit)])


def _run_count(view: View, index: int, arm: bool = False) -> int:
	"""How many elements a run has, clamped the way the backends clamp.

	A count the message gives is a claim by whoever sent the bytes, so it is
	held to what the frame can actually hold -- the same rule as a byte run,
	one element wide instead of one byte. Reporting the declared count
	instead said 228 where C said 22, over a buffer with room for 22.

	A count the schema gives is held to it in an `arm`, which a view of the
	struct's least size does not answer for: `case 1: u16 f[2]` over two
	bytes was two elements here and one in every backend (26.1797).
	"""
	placement = view.image.placements[index]
	if placement.array_count != NONE and not arm:
		return placement.array_count

	if placement.element_bits % 8:
		# Values of no whole byte (26.1837): the run's last byte may hold
		# more than were counted, so the count is the message's own, and no
		# more than the run's bytes and those here have room for.
		start = view.at + offset_bits(view, index) // 8
		room  = min(max(0, view.limit - start) * 8, size_bits(view, index))
		return min(max(_count(view, index), 0),
		           room // placement.element_bits)

	width  = max(1, placement.element_bits) // 8
	want   = size_bits(view, index) // max(1, placement.element_bits)
	start  = view.at + offset_bits(view, index) // 8
	spare  = max(0, view.limit - start) // max(1, width)
	return min(want, spare)


#: `pack.THIS_ELEMENT`: a rule's read through an arm of the element it asks.
THIS_ELEMENT = 0xFFFFFFFE
#: `pack.ELEMENT_BEFORE`: one of the element before it (26.1571).
ELEMENT_BEFORE = 0xFFFFFFFD
#: `pack.ELEMENT_HOLDS`: through a run of its bytes that holds a struct
#: (26.2009).
ELEMENT_HOLDS = 0xFFFFFFFC


def _rule_value(view: View, row: int) -> int:
	"""A rule over a run's elements (26.1170), as the four backends value
	it: the run's own elements, each asked the row's body over its own
	view -- `any` and `all` 1 or 0, `count` how many, `unique` 1 where no
	two share the key. A run this cannot walk is one it cannot value."""
	from walker import walk
	image = view.image
	run, element, kind, body, key = image.run_rules[row]
	if kind in (6, 7, 10, 11):
		# The struct's own arm (26.1551): its member's value, or whether it
		# is there. Or what a run of its bytes holds (26.2009).
		got = _through_arm(view, body, run, element)
		return int(got is not None) if kind % 2 else got or 0
	if kind in (8, 9) and run == NONE and element < len(image.placements):
		# `after` (26.1569) and `sum` (26.1571): the run is where the
		# element's struct goes.
		run, element = element, image.placements[element].type_struct
	elif kind > 4:
		raise vm.VmError("a rule of a kind this walker does not know")
	# Where the bytes do not place the run, that is the answer, about the
	# bytes: `_run_elements` says None for it as for a run it cannot walk,
	# and PE's sections behind a short optional header read as a walker
	# lacking pair rules (26.1578).
	if run not in image.indexes:
		offset_bits(view, run)
	elements = _run_elements(view, run)
	if elements is None:
		raise vm.VmError("a rule over a run this walker does not walk")
	hits = 0
	stage = 0
	seen: list[object] = []
	# What the body reads of the enclosing struct, once, over its view
	# (26.1487); an element's by position absent makes the body false for
	# every element (26.1488).
	outer: list[int] = []
	present = True
	#: The slots read through an arm of each element in hand (26.1548).
	through: list[tuple[int, int, int, int]] = []
	#: And those kept from the element before, which the first has not.
	kept: list[tuple[int, int]] = []
	for code, outer_run, index, variant, arm in image.rule_outers.get(row, []):
		if outer_run == ELEMENT_BEFORE:
			kept.append((len(outer), code))
			outer.append(0)
			continue
		if outer_run in (THIS_ELEMENT, ELEMENT_HOLDS):
			if not index:
				through.append((len(outer), code, variant, arm))
			outer.append(0)
			continue
		value = (walk._evaluate(view, code) if outer_run == NONE
		         else _positional(view, code, outer_run, index, variant, arm))
		present = present and value is not None
		outer.append(value if value is not None else 0)
	for position, (at, size) in enumerate(elements):
		# `at` (26.1484) asks the element whose position its key word
		# holds, and no other.
		if kind == 4 and position != key:
			continue
		inner = View(image, view.buffer, element, at, at + size,
		             child_args(view, run, position))
		if kind == 3:
			# The C walker keeps 256 keys and declines past them, having
			# nowhere to put more; so does this, so the two agree.
			if len(seen) >= 256:
				raise vm.VmError("more keys than a walker keeps")
			if key in image.delimiters:
				# A delimited key is its content, the terminator not part
				# of it: a name ended by a space and the same name at the
				# end are one name, as each backend compares them.
				start = inner.at + offset_bits(inner, key) // BITS_PER_BYTE
				held: object = bytes(view.buffer[
					start:start + walk.scan(inner, key)[0]])
			elif walk.is_run(image, key):
				start = inner.at + offset_bits(inner, key) // BITS_PER_BYTE
				held = bytes(view.buffer[
					start:start + size_bits(inner, key) // BITS_PER_BYTE])
			else:
				held = walk._value_of(inner, key)
			if held in seen:
				return 0
			seen.append(held)
			continue
		for slot, code, variant, arm in through:
			got = _through_arm(inner, code, variant, arm)
			outer[slot]     = 0 if got is None else got
			outer[slot + 1] = int(got is not None)
		said = walk._evaluate(inner, body, outer = outer) \
			if present and (position or not kept) else 0
		for slot, code in kept:
			outer[slot] = walk._evaluate(inner, code)
		if kind == 9:
			hits += said
		elif kind == 8:
			# Each stage is asked of the elements behind the one that met
			# the stage before.
			stage += stage < key and said >> stage & 1
		elif said:
			hits += 1
	if kind == 8:
		return int(stage == key)
	if kind == 0:
		return 1 if hits else 0
	if kind == 1:
		return 1 if hits + bool(kept) >= len(elements) else 0
	if kind == 9:
		return hits
	if kind in (2, 4):
		return hits
	return 1


def _positional(view: View, code: int, run: int, index: int, variant: int,
		arm: int) -> int | None:
	"""Element `index` of `run`'s member, read by `code` over the element,
	through `arm` where it is not NONE (26.1488) -- None where the run is
	shorter, the arm is not the one its variant chooses, or it does not
	hold one of its struct, as each backend's arm accessor refuses it."""
	from walker import walk
	image = view.image
	if run >= len(image.placements):
		raise vm.VmError("a rule reads what this walker is too old to know")
	elements = _run_elements(view, run)
	if elements is None:
		raise vm.VmError("a rule reads an element of a run this walker "
		                 "does not walk")
	if index >= len(elements):
		return None
	at, size = elements[index]
	element = image.placements[run].type_struct
	item = View(image, view.buffer, element, at, at + size,
	            child_args(view, run, index))
	return walk._evaluate(item, code) if arm == NONE \
		else _through_arm(item, code, variant, arm)


def _through_arm(item: View, code: int, variant: int, arm: int) -> int | None:
	"""What `code` reads over `arm` of the element `item`, or None where its
	variant chooses another or the element does not hold one. Where `arm` is
	its own variant it is a run of bytes that holds a struct (26.2009), as
	much of it as the element has, which is what its accessor hands out."""
	from walker import walk
	image = item.image
	holds = image.holds.get(arm) if variant == arm else None
	try:
		if holds is None and walk.chosen_arm(item, variant) != arm:
			return None
		start = offset_bits(item, arm)
		wide  = size_bits(item, arm)
		# Nor is it there where the size its variant states is too small for
		# it, or runs past the frame, as its accessor has it (26.2052).
		framed = image.framed_by.get(arm)
		window = wide if framed is None else size_bits(item, framed)
	except Refused:
		return None
	if framed is not None and (
			wide > window or start + window
			> (item.limit - item.at) * BITS_PER_BYTE):
		return None
	if holds is not None:
		wide = min(wide, max(
			0, (item.limit - item.at) * BITS_PER_BYTE - start))
	if start % BITS_PER_BYTE or wide % BITS_PER_BYTE \
			or item.at * BITS_PER_BYTE + start + wide \
			> item.limit * BITS_PER_BYTE \
			or _short_of_its_type(item, arm, wide):
		return None
	if holds is not None:
		floor = image.structs[holds].size_min_bits
		if floor != NONE and wide < floor:
			return None
	# The program reads the arm's own struct, over the arm.
	return walk._evaluate(View(
		image, item.buffer,
		image.placements[arm].type_struct if holds is None else holds,
		item.at + start // BITS_PER_BYTE,
		item.at + (start + wide) // BITS_PER_BYTE,
		child_args(item, arm) if holds is None else {}),
		code)


def _install_rule_value() -> None:
	from walker import walk
	walk.RULE_VALUE = _rule_value


_install_rule_value()

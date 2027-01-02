"""The Python runtime for generated situ accessors (section 26.17).

Python reaches people who would otherwise not describe their format at all,
which is the argument for the backend. It also enforces the least of the
lattice of any target situ has, and section 20.1 asks that a backend say so
rather than let a reader assume the C guarantees came along.

What holds here:

  * **Zero copy.** A view is a `memoryview` over the caller's buffer. Reading a
    field slices it; nothing is duplicated, and a write through a view is
    visible to whoever owns the bytes.
  * **Bounds.** Checked once at acquisition, as in C, and the slice enforces it
    thereafter.
  * **Invalidation (section 12.3), and this is the one backend where it holds
    end to end.** A view carries the generation its message had when it was
    taken, every access checks it, and a setter that can move a later member
    bumps it -- `traverse.invalidating_members` says which, one rule for four
    backends.

    All three halves are recent. Nothing here bumped the generation at all
    until 26.306, so the check ran on every access and could not fire, and
    this docstring claimed invalidation was "the one place Python is
    *stronger* than release-build C" while a sub-view held across a
    length-changing write read the bytes that used to be there. C and C++ bump
    it now and read it nowhere: `situ_view_check` needs the message and an
    ordinary getter takes a view, so their generation is written and unread.
    Rust needs none of it -- `&mut self` on a setter is the borrow checker
    refusing the other view.

    So the guarantee is real here, sound by construction in Rust, and an open
    question about accessor signatures in the other two.
  * **Constraints.** `validate()` raises rather than returning a code, because
    that is what a Python caller will actually handle.

What does not:

  * **`atomic`.** Python has no notion of a single-instruction access. The GIL
    is not a statement about bus transactions, and `AtomicWord` in the map
    means nothing here.
  * **`repr`.** A `ValueConverted` field costs a shift or a swap, and a
    property makes that look like an attribute lookup. The map is where the
    cost is recorded; the syntax cannot show it.
  * **The stage gate (section 14.3).** The gate below refuses to construct
    without a verification token, which is a real run-time check. It is not the
    C++ guarantee: nothing stops `object.__new__`, and Python has no access
    control to lean on. A determined caller can reach a sealed interior
    unverified, and no Python backend can prevent that.

Standard library only, matching `situc` itself: this vendors into a build with
nothing installed.
"""

from __future__ import annotations

#: What the readers accept. Generated code passes a `memoryview` over the
#: message and never a `bytes`, so annotating these `bytes` was wrong from
#: the first one -- it went unnoticed because `memoryview` was not generic
#: until recently and mypy could not tell the two apart.
Buffer = bytes | bytearray | memoryview

import enum
import struct
import sys
from typing import Any, Final, Literal, TypeVar

#: The enum a generated getter hands back, or the integer where the
#: value is not one the schema names (8.7).
EnumT = TypeVar("EnumT", bound=enum.Enum)

#: Whether *this* machine is big-endian, for `endian native` (8.3).
#:
#: Read here rather than decided by the compiler: situc runs on the machine
#: building the code and not on the machine running it, and a byte order
#: baked in by the generator is right only by coincidence on a cross build
#: (invariant 8). It is the reason this constant exists at all rather than
#: the emitter writing `big=True` or `big=False`.
#:
#: `endian native` read every field big-endian in this backend and in Rust,
#: silently, on every little-endian host -- no note, no diagnostic, the wrong
#: number. Nothing noticed because no schema in the repository used it.
NATIVE_BIG: Final = sys.byteorder == "big"


#: The id a refusal reports when it names no member. Distinguished from any
#: real id, because "nothing refused" and "something refused with no name"
#: are two different states (0051, 26.231's half).
NO_CHECK: Final = 0xFFFFFFFF


class SituError(Exception):
	"""Base for everything raised here, so a caller can catch one thing.

	`which` names the member a generated `validate` refused over, and is
	`NO_CHECK` where the refusal names none -- a frame shorter than the
	struct, or a `when` the schema states about the whole message.

	On the exception rather than in an out-parameter, which is where the
	other three backends put it: a Python caller does not pass one, and it
	already has to catch this to learn there was a refusal at all. Keyword
	only and defaulted, so the runtime's own raises -- and any a caller
	writes -- are unchanged.
	"""

	def __init__(self, *args: object, which: int = NO_CHECK) -> None:
		super().__init__(*args)
		self.which = which


class BoundsError(SituError):
	"""A view would not fit the buffer, or an index is past the end."""


class ConstraintError(SituError):
	"""A field holds a value the schema does not admit."""


class TruncatedError(SituError):
	"""The bytes so far are a valid prefix and more are needed.

	Not an error in the way the others are: a stream reader raises this on
	every partial read, which is why it is separate from `BoundsError` -- that
	one means a read went outside the buffer, a bug or an attack. Conflating
	them makes a receiver treat normal progress as hostile.

	`needed` is a lower bound on the total length, so a caller can size the
	next read instead of guessing.
	"""

	def __init__(self, message: str, needed: int) -> None:
		super().__init__(message)
		self.needed = needed


class StaleViewError(SituError):
	"""The message moved under this view (section 12.3).

	Raised rather than returned: a stale view is a bug in the caller, not a
	condition to branch on.
	"""


class VersionError(SituError):
	"""A member was reached in a message whose version does not carry it.

	Its own class rather than a `ConstraintError`, because the remedy is
	different in kind: a constraint failure means the message is malformed,
	and this means the message is fine and older than the field. A caller
	handling the two the same way would reject a peer it is supposed to
	interoperate with (section 19.4).
	"""


class DepthError(SituError):
	"""A recursive type nested deeper than this build will follow (0054).

	Its own class rather than a `ConstraintError`, and that is why `[limit]`
	is a second attribute rather than a smaller `[depth]`: a message deeper
	than the format's own `[depth]` is malformed, one deeper than `[limit]`
	is well formed and refused anyway. A receiver logging them alike reports
	its own configuration as an attack.
	"""


class StageError(SituError):
	"""A region's stage gate has not been passed (section 12.1).

	Distinct from `TagError`, which had been carrying both: a tag that fails
	to verify is a hostile or corrupt message, and reaching a sealed interior
	without opening the gate is a bug in the caller. A receiver that cannot
	tell them apart logs the second as an attack and the first as a typo.

	The C runtime has named the two separately since it was written; this one
	had six of the seven failure classes.
	"""


class ChecksumError(SituError):
	"""A checksum does not match the bytes it covers (0053).

	Its own class rather than a `TagError`, and the distinction is the one
	`StageError` already draws: a tag that fails to verify is a hostile or
	corrupt message, and a checksum mismatch is corruption or truncation.
	A receiver that cannot tell them apart logs a disk error as an attack.
	"""


class TagError(SituError):
	"""A sealed region was opened without a verified tag."""


class Sealing:
	"""What a builder hands the caller's seal (26.1192).

	situ never sees a key or runs a cipher (14.6): the primitive and the
	key are the caller's. What situ states is which bytes are which:
	`aad` is the tag's coverage before the region, `text` the plaintext to
	encrypt where it lies and `tag` the slot to write, both writable views
	of the message; `key_id` is the value of the field the region's
	`key =` names, or None; `key` is the key itself where the schema names
	one the caller holds, `parameter u8 k[32]`, at its stated width, or
	None (26.1512). A seal that raises refuses the build with `TagError`,
	and the region is zeroed."""

	__slots__ = ("key_id", "nonce", "aad", "text", "tag", "key")

	def __init__(self, key_id: int | None, nonce: bytes | None, aad: bytes,
			text: memoryview, tag: memoryview,
			key: bytes | None = None) -> None:
		self.key_id = key_id
		self.nonce = nonce
		self.aad = aad
		self.text = text
		self.tag = tag
		self.key = key


class Message:
	"""A buffer, and the generation that invalidates views of it."""

	__slots__ = ("buffer", "generation", "dirty")

	def __init__(self, buffer: bytearray | memoryview) -> None:
		# In bytes: a view of wider items counted them, so `len` and an
		# index were not a byte count and a byte (26.1212).
		view = memoryview(buffer)
		if view.format != "B" and view.c_contiguous:
			view = view.cast("B")
		self.buffer: Final = view
		self.generation = 0
		self.dirty      = 0

	def mark_dirty(self, bit: int) -> None:
		"""A covered write happened; what it invalidates is now stale.

		A tag or an invariant -- one word for both, because a message is
		either ready to send or it is not, and section 11.1 calls the axis
		"which obligation covers these bytes" for the same reason.
		"""
		self.dirty |= bit

	def clear_dirty(self, bit: int) -> None:
		self.dirty &= ~bit

	def transmittable(self) -> None:
		"""Raise unless every obligation is discharged (sections 14.2, 16.1)."""
		if self.dirty:
			raise TagError(
				f"a covered write left obligation bits {self.dirty:#x} stale; "
				f"recompute them before sending")

	def touch(self) -> None:
		"""Something moved. Every view taken before now is stale."""
		self.generation += 1


class Cursor:
	"""Where a walk over a run stands, for a run's `_next` (0060).

	A run whose elements have no single size is Sequential: `x(index)`
	reaches element `index` by walking every one before it, so a loop over
	it is quadratic. `x_next(cursor)` resumes from here instead. Start from
	`Cursor()`, and keep it with the view it walks.

	`at` is where the element `_next` last handed out begins and `n` how
	many it has handed out. `starts` is the run's own walk, taken once on
	the first call, where the run is one this backend walks in a pass;
	`total` is a counted run's count, read once on the first call, since
	reading it may walk another run (26.1221).
	"""

	__slots__ = ("at", "n", "starts", "total")

	def __init__(self) -> None:
		self.at = 0
		self.n  = 0
		self.starts: list[int] | None = None
		self.total: int | None = None


class View:
	"""A resolved base and extent over a message.

	Subclassed by every generated struct. The generation check on each access
	is what makes section 12.3 real here; it costs an integer compare, which is
	not a cost worth avoiding in Python.
	"""

	__slots__ = ("_msg", "_at", "_len", "_gen")

	SIZE_BYTES: int = 0
	SIZE_MIN: int   = 0

	def __init__(self, msg: Message, at: int, length: int) -> None:
		self._msg = msg
		self._at  = at
		self._len = length
		self._gen = msg.generation

	@property
	def bytes(self) -> memoryview:
		"""The bytes this view covers. Zero copy, and writable."""
		self._check()
		return self._msg.buffer[self._at:self._at + self._len]

	@property
	def _span(self) -> memoryview:
		"""The same bytes, under a name a schema member cannot take.

		`bytes` is an ordinary field name, and a member called that emits a
		property which *overrides* the one above -- so generated code reading
		`self.bytes` would get the member's few bytes rather than the view's.
		Nothing generated from a schema starts with an underscore, so this
		spelling cannot be captured. Generated code uses it; a caller reads
		`bytes` and gets what they asked for either way (26.80).
		"""
		self._check()
		return self._msg.buffer[self._at:self._at + self._len]

	def _check(self) -> None:
		if self._gen != self._msg.generation:
			raise StaleViewError(
				f"this view was taken at generation {self._gen}; the message "
				f"is at {self._msg.generation}. Something written since then "
				f"moved the bytes it points at.")

	def _read(self, offset: int, width: int, *, signed: bool,
			big: bool) -> int:
		self._check()
		start = self._at + offset
		if width == 1 and not signed:
			# A byte is an index, not a slice and a conversion (26.1212).
			buffer = self._msg.buffer
			return buffer[start] if 0 <= start < len(buffer) else 0
		return int.from_bytes(self._msg.buffer[start:start + width],
		                      "big" if big else "little", signed=signed)

	def _table(self, layout: str, offset: int, count: int,
			path: str) -> list[Any]:
		"""`count` fixed records at `offset`, each unpacked by `layout`."""
		self._check()
		size = struct.calcsize(layout) * count
		if offset < 0 or size > self._len - offset:
			raise BoundsError(f"{path}: outside the frame")
		start = self._at + offset
		return list(struct.iter_unpack(
			layout, self._msg.buffer[start:start + size]))

	def _write(self, offset: int, width: int, value: int, *, signed: bool,
			big: bool) -> None:
		self._check()
		start = self._at + offset
		self._msg.buffer[start:start + width] = value.to_bytes(
			width, "big" if big else "little", signed=signed)

	def _bits(self, offset_bits: int, width: int, *, msb: bool,
			signed: bool) -> int:
		"""A bit-packed field, read through the bytes it lives in.

		The bytes are assembled in the direction the bit numbering runs:
		big-endian where bit 0 is the most significant bit of the first
		byte, LITTLE-endian where it is the least significant one --
		"earlier bytes carry the less significant bits", which is what
		`situ_bits_get_lsb` says in C and what this did not do.

		It only shows on a field that CROSSES a byte, which is why it
		survived: within one byte the two assemblies are the same byte. A
		four-bit field at bit 7 of `15 EF` read 11 here and 14 in C, and
		the corpus had no `lsb_first` message for either differential to
		compare -- `example/register` is the one schema that declares the
		axis and a register is excluded from both by construction
		(26.223, 26.375).
		"""
		self._check()
		skip = offset_bits & 7
		if skip + width <= 8:
			# Within one byte, as most bit fields are: the two assemblies
			# below are that byte, so it is read by index (26.1212).
			at     = self._at + (offset_bits >> 3)
			buffer = self._msg.buffer
			raw    = buffer[at] if 0 <= at < len(buffer) else 0
			value  = (raw >> (8 - skip - width if msb else skip)) \
				& ((1 << width) - 1)
		else:
			first = offset_bits // 8
			last  = (offset_bits + width - 1) // 8
			span  = (last - first + 1) * 8
			raw   = int.from_bytes(
				self._msg.buffer[self._at + first:self._at + last + 1],
				"big" if msb else "little")
			shift = span - skip - width if msb else skip
			value = (raw >> shift) & ((1 << width) - 1)

		if signed and value >> (width - 1):
			value -= 1 << width
		return value

	def _set_bits(self, offset_bits: int, width: int, value: int, *,
			msb: bool) -> None:
		self._check()
		first = offset_bits // 8
		last  = (offset_bits + width - 1) // 8
		span  = (last - first + 1) * 8
		# Both ends of the same rule: a writer that assembled one way and
		# a reader the other would round-trip and still be wrong on the
		# wire, which is the shape 26.223 records for the walker.
		order: Literal["big", "little"] = "big" if msb else "little"
		raw   = int.from_bytes(
			self._msg.buffer[self._at + first:self._at + last + 1], order)

		skip  = offset_bits - first * 8
		shift = span - skip - width if msb else skip
		mask  = ((1 << width) - 1) << shift
		raw   = (raw & ~mask) | ((value & ((1 << width) - 1)) << shift)

		self._msg.buffer[self._at + first:self._at + last + 1] = \
			raw.to_bytes(last - first + 1, order)


def acquire(cls: type, msg: Message, at: int, length: int) -> View:
	"""The one bounds check. Everything after it trusts the extent."""
	if at < 0 or length < 0 or at + length > len(msg.buffer):
		raise BoundsError(
			f"{cls.__name__} needs {length} bytes at offset {at}; the message "
			f"is {len(msg.buffer)} bytes")
	return cls(msg, at, length)		# type: ignore[no-any-return]


class Gate:
	"""A sealed region's interior (section 14.3).

	Constructing one requires the token below, which only a verified open
	produces. That is a real run-time refusal and it is *not* the C++
	guarantee, where the type has no public constructor and forging one does
	not compile. Python has no access control to lean on: `object.__new__` will
	make one of these regardless, and nothing here can stop it.

	Stated plainly because a reader who has seen the C++ backend would
	otherwise assume the same strength carried over.
	"""

	__slots__ = ("_view",)

	class _Token:
		"""Unexported, unconstructible by accident, and the only key."""

	_KEY: Final = _Token()

	def __init__(self, view: View, token: _Token) -> None:
		if token is not Gate._KEY:
			raise StageError(
				"a sealed region's interior is reachable only through its "
				"verified open; see section 14.3")
		self._view = view


def open_gate(gate_class: type, view: View, verified: bool) -> Gate:
	"""Hand out a gate, and only once the tag has verified."""
	if not verified:
		raise TagError("the tag has not verified, so the sealed interior "
		               "stays closed (section 14.3)")
	return gate_class(view, Gate._KEY)	# type: ignore[no-any-return]


class Register:
	"""A memory-mapped register, over whatever the caller can address.

	Python cannot promise `volatile`: there is no way to tell the interpreter
	that a read has a side effect, and no bus transaction to order. So this is
	*not* a driver, and the module says so where a reader will look.

	What it is good for is the thing people actually reach for Python to do --
	bring-up scripts and test rigs, over an `mmap` of `/dev/mem`, a debug probe,
	or a simulator. The composition below is exact and the same arithmetic the
	C++ backend does; only the transport is the caller's.

	`read_word` and `write_word` are supplied by the caller because situ does
	not know what is on the other end.
	"""

	__slots__ = ("read_word", "write_word", "address")

	def __init__(self, read_word: object, write_word: object,
			address: int = 0) -> None:
		self.read_word  = read_word
		self.write_word = write_word
		self.address    = address


def compose(raw: int, value: int, shift: int, mask: int) -> int:
	"""Place `value` into `raw` at `shift`, clearing only its own bits.

	Reserved bits keep whatever the read gave them, which is what `[preserve]`
	asks for.
	"""
	return (raw & ~(mask << shift)) | ((value & mask) << shift)


def as_enum(cls: type[EnumT], raw: int) -> EnumT | int:
	"""The enum member, or the raw value when it is not one.

	A getter is not where a caller should discover a malformed field -- that is
	`validate`'s job, and section 8.7's `default = error` is a rule about
	parsing rather than about reading. Raising here would also make a getter
	fail on data a `default = pass` schema explicitly admits.

	Generic in the enum, because the generated getter is annotated
	`-> ether_type | int` and this returned `object`. Every enum field in every
	generated module was a type error to a caller who ran mypy over it, which
	is the only thing an annotation is for.
	"""
	try:
		return cls(raw)
	except ValueError:
		return raw


def known_enum(cls: type[enum.Enum], raw: int) -> bool:
	"""Whether `raw` names a member. What `default = error` asks on parse."""
	try:
		cls(raw)
	except ValueError:
		return False
	return True


def utf8_valid(data: memoryview | bytes) -> bool:
	"""Strict, as RFC 3629 requires: an overlong form or a surrogate half is a
	second spelling of a character that already has one."""
	try:
		bytes(data).decode("utf-8")
	except UnicodeDecodeError:
		return False
	return True


def ascii_valid(data: memoryview | bytes) -> bool:
	return all(byte <= 0x7F for byte in bytes(data))


def utf16le_valid(data: memoryview | bytes) -> bool:
	"""UTF-16LE, as strict as the utf8 check beside it (decision 0044): an odd
	byte count or a lone surrogate decodes to no character, and Python's strict
	decoder refuses exactly that set."""
	try:
		bytes(data).decode("utf-16-le")
	except UnicodeDecodeError:
		return False
	return True


def utf16be_valid(data: memoryview | bytes) -> bool:
	"""UTF-16BE; see `utf16le_valid`. The order is the encoding's, not the
	field's, which is why the two are separate names."""
	try:
		bytes(data).decode("utf-16-be")
	except UnicodeDecodeError:
		return False
	return True


def nul_len(data: memoryview | bytes, capacity: int) -> int:
	"""Content length of a nul-terminated field, bounded by its capacity."""
	raw = bytes(data)[:capacity]
	end = raw.find(0)
	return capacity if end < 0 else end


#: A byte position no byte occupies, for a format with no quote or escape.
NO_BYTE: Final = -1


#: The bound every leaf of a size expression is held to (14.2b).
#:
#: Python's integers do not overflow, so nothing here needs the bound for its
#: own sake -- it is here so this backend agrees with the three that do. A
#: varint a lying message set to 1.6e19 has to produce the same offset in all
#: four, and the only way to get that is to bound the leaves identically.
LEAF_MAX = 0x7FFFFFFF


def leaf(value: int) -> int:
	"""One leaf of a size expression, held to `LEAF_MAX`."""
	return max(-LEAF_MAX, min(value, LEAF_MAX))


def upto(most: int, value: int) -> int:
	"""`value`, and no more than `most`: a number of a size expression held to
	the bits it may have. Not the built-in `min`, which takes any type: one
	inside another inside another, mypy reads each as often again as the one
	around it (26.2113)."""
	return value if value < most else most


def nonneg(value: int) -> int:
	"""A computed length: negative reads as zero, and a result past `u32`
	saturates rather than truncating (14.2b).

	A number where a comparison sized it: `count` was `True` (26.1981)."""
	if value <= 0:
		return 0
	return 0xFFFFFFFF if value > 0xFFFFFFFF else +value


def sum_run(data: memoryview, count: int, width: int, big: bool,
		room: int) -> int:
	"""`sum(lens)` (26.896): `situ_sum_run`, saturating at 32 bits with it."""
	total = 0
	for at in range(min(count, max(room, 0) // width)):
		piece = bytes(data[at * width:(at + 1) * width])
		total += int.from_bytes(piece, "big" if big else "little")
	return min(total, 0xFFFFFFFF)


def element_at(data: memoryview, index: int, count: int, stride: int,
		first: int, width: int, big: bool, room: int) -> int:
	"""One element of a run, read by index in what sizes or places a member
	(26.1895): `situ_element_u64`."""
	if not 0 <= index < min(count, room // stride):
		return 0
	start = index * stride + first
	return int.from_bytes(data[start:start + width], "big" if big else "little")


def lookup(table: tuple[int, ...], index: int) -> int:
	"""One number of a table, and 0 past its last (26.2038)."""
	return table[index] if 0 <= index < len(table) else 0


def advance(at: int, by: int, limit: int) -> int:
	"""Advance an offset by a length the message chose, and stop at the end.

	A member placed after a variable-length region has an offset that is a sum
	of lengths an attacker fills in: `example/packet` with `hdr.length =
	0xffff` puts its tag 65581 bytes into a 62-byte message. Python cannot read
	out of bounds -- a `memoryview` slice past the end is short rather than
	unsafe -- so what this buys here is not safety but *agreement*: the four
	backends have to answer the same question with the same number, and C's
	answer is this one (26.27).
	"""
	room = limit - at if limit > at else 0

	return at + (by if by < room else room)


def align_up(at: int, n: int, limit: int) -> int:
	"""`pad_to(n)` (decision 0043): the next multiple of n, clamped to the
	view the way `advance` is -- the aligned offset may sit past a short
	message, and `validate` reports that rather than a short slice hiding it.

	`n` is positive, which `pad_to(n)`'s parser enforces by refusing a
	non-positive literal. Here that is a `ZeroDivisionError` rather than the
	undefined behaviour C's `at % 0` would be, so this states the
	precondition for agreement with `situ.h` rather than for safety
	(26.592).
	"""
	return advance(at, pad_to(at, n), limit)


def pad_to(at: int, n: int) -> int:
	"""`pad_to(n)`'s padding on its own, UNCLAMPED: how many bytes from
	`at` to the next multiple of `n`.

	`align_up` clamps its result to the view, because an accessor asks
	which bytes are in the frame. `required` asks how many a whole one
	needs and must never clamp: a pad term capped at what had arrived
	dragged the total down to exactly that, and a message with a trailing
	pad was reported COMPLETE three bytes short (26.730).

	Split out rather than inlined at both call sites so the clamped and
	unclamped forms cannot drift -- which is how `situ.h` has always had
	it, `situ_align_up_u32` being built out of `situ_pad_to_u32`.
	"""
	return (n - at % n) % n


def skip_run(data: "memoryview | bytes", limit: int,
		lead: tuple[int, ...]) -> int:
	"""How many leading bytes of `data` are in `lead`.

	The lead a `skip` member owns. The inverse question to `scan`, and it
	needs its own function rather than a delimiter list because it is a
	MEMBERSHIP test repeated -- while the next byte is one of these -- where
	a scan matches a sequence.

	A lead that runs to the end of the buffer returns `limit` rather than
	failing: whitespace to the end of a message is a message with no member
	after it, which the member's own bounds check reports.
	"""
	raw = memoryview(data)[:limit]
	for i, byte in enumerate(raw):
		if byte not in lead:
			return i
	return len(raw)


def scan_any_relaxed(data: "memoryview | bytes", limit: int,
		delims: tuple[bytes, ...], quote: int = NO_BYTE,
		escape: int = NO_BYTE) -> tuple[int, int]:
	"""`scan_any` with `scan`'s quote and escape state (26.955).

	One quote flag over the whole scan: each alternative is tried only
	outside a quoted run and never at a byte an escape made content.
	Earliest first, longest second, and `(limit, 0)` where none matched --
	the loop of `situ_scan_any_relaxed` in the C runtime, byte for byte.
	"""
	raw    = memoryview(data)[:limit]
	quoted = False
	i      = 0
	while i < limit:
		byte = raw[i]
		if escape != NO_BYTE and byte == escape:
			i += 2
			continue
		if quote != NO_BYTE and byte == quote:
			quoted = not quoted
			i += 1
			continue
		if not quoted:
			best = 0
			for one in delims:
				if one and len(one) > best and i + len(one) <= limit \
						and raw[i:i + len(one)] == one:
					best = len(one)
			if best:
				return i, best
		i += 1
	return limit, 0


def scan_any(data: memoryview | bytes, limit: int,
		delims: tuple[bytes, ...]) -> tuple[int, int]:
	"""Where the first of ANY of `delims` is, and how long it was.

	A scalar in a text format usually ends at whichever of a set comes first
	-- a JSON number at `,`, `]`, `}` or a space. `until "," | "]" | "}"` is
	that, and this is the scan it compiles to.

	Returns `(offset, took)`, with `took` the length of the alternative that
	matched and 0 where none did. The caller needs both because a delimited
	member's span includes its delimiter, so which one matched decides where
	the next member starts.

	Earliest offset wins, and the LONGEST match at that offset. Two
	alternatives can match in the same place -- `\r` and `\r\n` -- and
	taking the shorter would leave the newline as the next member's first
	byte.
	"""
	return _first_of(data, limit, delims)


#: The first window `_first_of` reads; it grows fourfold until it decides.
_WINDOW: Final = 64


def _first_of(data: memoryview | bytes, limit: int,
		delims: tuple[bytes, ...]) -> tuple[int, int]:
	"""`scan_any`'s answer, reading no further than it has to (26.1231).

	A member's view runs to the end of the message, so `limit` is the rest
	of it: copying all of it to find a comma two bytes on made a JSON array
	of numbers quadratic, 28 s for 373 kB. So the search reads a window and
	widens it only while the answer could still change -- no match yet, or
	one a longer alternative, or an earlier one running past the window's
	edge, could still displace: a match at `found` is final once every
	alternative starting at or before it fits inside the window.
	"""
	whole   = memoryview(data)
	longest = max((len(one) for one in delims), default=0)
	size    = _WINDOW
	while True:
		size  = min(size, limit)
		raw   = bytes(whole[:size])
		found = size
		took  = 0
		for one in delims:
			if not one or len(one) > size:
				continue
			at = raw.find(one)
			if at < 0 or at > found:
				continue
			if at < found or len(one) > took:
				found, took = at, len(one)
		if took and (found + longest <= size or size == limit):
			return found, took
		if size == limit:
			return limit, 0
		size *= 4


def scan(data: memoryview | bytes, limit: int, delim: bytes,
		quote: int = NO_BYTE, escape: int = NO_BYTE) -> int:
	"""Where a delimited member's content stops (section 8.6.1).

	The offset of the first occurrence of `delim` within `limit` bytes, or
	`limit` where it is not there. The caller distinguishes the two: a member
	whose delimiter is absent is truncated rather than empty, and a getter is
	not the place to decide what to do about that.

	`quote` toggles -- inside a quoted run the delimiter is content -- and
	`escape` applies to the byte after it, including a quote byte and
	including itself. A quoted run left open finds no delimiter, which is the
	same answer as one that is not there and the right one, since the content
	has not been terminated.
	"""
	if not delim or len(delim) > limit:
		return limit

	# `bytes.find` is C and this loop is not, so the common case takes the
	# fast path. The relaxed one cannot: whether a match counts depends on
	# state built up by walking every byte before it. Neither copies the
	# rest of the message to look two bytes on (26.1231).
	if quote == NO_BYTE and escape == NO_BYTE:
		return _first_of(data, limit, (delim,))[0]

	raw = memoryview(data)[:limit]

	quoted = False
	i      = 0
	while i + len(delim) <= limit:
		byte = raw[i]
		if escape != NO_BYTE and byte == escape:
			i += 2
			continue
		if quote != NO_BYTE and byte == quote:
			quoted = not quoted
			i += 1
			continue
		if not quoted and raw[i:i + len(delim)] == delim:
			return i
		i += 1
	return limit


def parse_uint(data: memoryview | bytes, radix: int, limit: int) -> int | None:
	"""A number written as digits, or None where it is not one.

	`None` rather than an exception, because every caller has something to do
	with it: a getter raises, and the offset arithmetic that cannot fail reads
	zero. Refused for the reasons a protocol cares about -- an empty run,
	because no digits is not the number zero; a byte that is not a digit in
	this base, including a trailing space; and a value outside the declared
	type.
	"""
	raw = bytes(data)
	if not raw:
		return None

	# `int` accepts a sign, whitespace and an `0x` prefix, none of which are
	# digits. Checking the bytes rather than trusting the parse keeps this the
	# same language the C runtime accepts, which is the point of having one
	# answer per schema rather than one per backend.
	if not all(chr(byte) in DIGITS[:radix] for byte in raw.lower()):
		return None

	# Without its leading zeros, and no longer than any limit can be: `int`
	# refuses a string of more than 4300 digits, so 4301 zeros and a 5 was
	# no number where the other readers read 5 (26.1647's worker found it).
	# 64 digits pass 2^64 in every base this takes.
	significant = raw.lstrip(b"0") or b"0"
	if len(significant) > 64:
		return None
	try:
		value = int(significant.decode("ascii"), radix)
	except ValueError:
		return None

	return value if 0 <= value <= limit else None


def _from_the_top(data: memoryview | bytes, radix: int) -> bytes:
	"""The bytes of a `number`, the high one first: 257 says it is last."""
	raw = bytes(data)
	return raw[::-1] if radix == 257 else raw


def parse_bytes(data: memoryview | bytes, radix: int,
		limit: int) -> int | None:
	"""`number u32 n[size]` (26.1983): one integer in as many bytes as there
	are, None where it is past `limit`. No bytes are 0."""
	value = int.from_bytes(_from_the_top(data, radix), "big")
	return value if value <= limit else None


def parse_signed_bytes(data: memoryview | bytes, radix: int,
		limit: int) -> int | None:
	"""The same in two's complement, from `-limit - 1`."""
	value = int.from_bytes(_from_the_top(data, radix), "big", signed=True)
	return value if -limit - 1 <= value <= limit else None


def bytes_minimal(data: memoryview | bytes, radix: int) -> bool:
	"""`[minimal]`: no byte the value does not need, so 0 is no bytes."""
	return _from_the_top(data, radix)[:1] != b"\0"


def signed_bytes_minimal(data: memoryview | bytes, radix: int) -> bool:
	"""And of a signed one a byte: DER's INTEGER is this."""
	top = _from_the_top(data, radix)[:2]
	return len(top) == 1 or \
		len(top) == 2 and 0x80 <= int.from_bytes(top, "big") < 0xFF80


def padded_digits(data: "memoryview | bytes") -> bytes:
	"""The digits of a `[padded]` field, or no bytes where it is malformed.

	The digits stop at the first NUL or space, and every byte from there to
	the end of the width must be a NUL or a space (26.948). A field with no
	terminator is all digits. A field that is all padding is zero, which is
	how GNU tar writes a ustar `devmajor` it has nothing to say in and how
	every tar reader takes it -- so it answers `0`. A malformed one answers
	no bytes, which every parser refuses as no digits, so the caller needs
	one test, not two.
	"""
	raw = bytes(data)
	stop = next((at for at, byte in enumerate(raw) if byte in (0, 0x20)),
	            len(raw))
	if any(byte not in (0, 0x20) for byte in raw[stop:]):
		return b""
	return raw[:stop] if stop else b"0"


def parse_uint_padded(data: "memoryview | bytes", radix: int,
		limit: int) -> int | None:
	"""`parse_uint` over the digits a `[padded]` field holds (26.948).

	The same signature, so a generated call site changes its name and
	nothing else.
	"""
	return parse_uint(padded_digits(data), radix, limit)


def parse_int(data: "memoryview | bytes", radix: int,
		low: int, high: int) -> int | None:
	"""A signed text number: an optional leading `-`, then digits.

	A separate function rather than a flag on `parse_uint`, so every schema
	written before signed text numbers existed calls exactly what it called
	before.

	`-` and never `+`, and no `-0`. Both are the rule `[minimal]` already
	states about leading zeros: `+5` and `5` are two spellings of one value,
	and so are `-0` and `0`. Refusing them keeps a signed text number
	`Canonical`, which the unsigned form is (8.6.2).
	"""
	raw = bytes(data)
	if not raw:
		return None

	negative = raw[:1] == b"-"
	if negative:
		raw = raw[1:]

	# The magnitude reaches one further down than up, and `-low` is the
	# bound to use rather than `abs`, which says the same thing less
	# obviously about the end that is not symmetric.
	ceiling = -low if negative else high
	value = parse_uint(raw, radix, ceiling)
	if value is None or (negative and value == 0):
		return None

	return -value if negative else value



def parse_scaled(data: "memoryview | bytes",
		low: int, high: int) -> tuple[int, int] | None:
	"""A decimal that may carry a point and an exponent (0056).

	EXACT, and never a float: returns a significand and a power of ten, so
	the value is `significand * 10**exponent`. `12.5e3` is `(125, 2)`;
	`-0.004` is `(-4, -3)`; `1.50` is `(150, -2)`.

	The pair reflects the bytes rather than the value, which is why `1.50`
	and `1.5` differ here and are the same number. Normalising would make a
	reading of the bytes into a rewriting of them.

	`float()` here is correctly rounded and is still not what this does. The
	C runtime has no correctly-rounded parser it can reach -- `strtod` is
	locale-dependent and absent from a freestanding build -- and a construct
	meaning one thing in three backends and another in the fourth is what
	the four-way differential exists to prevent.

	The grammar:

	    [ "-" ] digit+ [ "." digit+ ] [ ("e" | "E") [ "+" | "-" ] digit+ ]

	`-0` is accepted where `parse_int` refuses it: that refusal buys the
	integer form `Canonical`, and `1.50` against `1.5` means this form
	cannot have it whatever the sign does.

	Written as a scan rather than through `decimal.Decimal`, which would
	accept spellings this grammar does not -- `Infinity`, `NaN`, a leading
	`+`, surrounding space -- and would have to be narrowed afterwards by a
	second set of rules nobody could check against the other three
	backends.
	"""
	raw = bytes(data)
	if not raw:
		return None

	negative = raw[:1] == b"-"
	if negative:
		raw = raw[1:]

	at = 0
	magnitude = 0
	fraction = 0

	# The integer part. At least one digit: a leading point is refused for
	# the reason an empty run is, that no digits is not the number zero.
	start = at
	while at < len(raw) and 0x30 <= raw[at] <= 0x39:
		magnitude = magnitude * 10 + (raw[at] - 0x30)
		at += 1
	if at == start:
		return None

	# The fraction moves the point rather than the value: each digit is one
	# more digit of the significand and one less power of ten.
	if at < len(raw) and raw[at] == 0x2E:
		at += 1
		first = at
		while at < len(raw) and 0x30 <= raw[at] <= 0x39:
			magnitude = magnitude * 10 + (raw[at] - 0x30)
			fraction += 1
			at += 1
		if at == first:
			return None

	# The exponent, with its own sign. `+` is allowed here where the
	# significand's is not: `1e+3` is what a great many formats write.
	exponent = 0
	if at < len(raw) and raw[at] in (0x65, 0x45):
		at += 1
		down = False
		if at < len(raw) and raw[at] in (0x2B, 0x2D):
			down = raw[at] == 0x2D
			at += 1
		first = at
		while at < len(raw) and 0x30 <= raw[at] <= 0x39:
			# Bounded where the other three bound it, so all four refuse
			# the same spellings. Python would carry the integer happily
			# and then disagree with C about `1e99999999999999999999`.
			if exponent > 1_000_000_000:
				return None
			exponent = exponent * 10 + (raw[at] - 0x30)
			at += 1
		if at == first:
			return None
		if down:
			exponent = -exponent

	if at != len(raw):
		return None		# a byte the grammar does not have

	value = -magnitude if negative else magnitude
	if value < low or value > high:
		return None

	scale = exponent - fraction
	if scale < -0x80000000 or scale > 0x7FFFFFFF:
		return None

	return value, scale


DIGITS: Final = "0123456789abcdef"


#: What `[trim]` removes where a schema states nothing: HTTP's OWS, space
#: and horizontal tab. Not `str.strip`, which also takes CR, LF, VT and FF,
#: three of which are framing in the protocols this default is for.
#:
#: A default rather than the answer. `whitespace` states the set and the
#: generated code passes it, so a format that calls CR and LF whitespace --
#: JSON does, by RFC 8259 section 2 -- gets them trimmed. This constant is
#: what a schema saying nothing means, which is every schema written before
#: the directive existed.
OWS: Final = b" \t"


def trim(data: "memoryview | bytes", chars: bytes = OWS) -> bytes:
	"""The value with the optional whitespace at either end removed.

	The set is the caller's, because it is the schema's: five copies of
	"what does `[trim]` remove" used to sit in the three runtimes, the
	walker and the C header, and the walker's own comment said that a
	second copy is how two readers of one attribute start disagreeing.
	"""
	return bytes(data).strip(chars)


def ascii_ci_eq(a: memoryview | bytes, b: memoryview | bytes) -> bool:
	"""ASCII case folding, and only ASCII.

	`str.lower` is Unicode: it maps `KELVIN SIGN` to `k` and the Turkish
	dotless forms in ways a protocol token never means. Folding exactly A-Z
	is what the formats specify.
	"""
	fold = bytes.maketrans(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	                       b"abcdefghijklmnopqrstuvwxyz")
	return bytes(a).translate(fold) == bytes(b).translate(fold)


def digit_of(byte: int, radix: int) -> bool:
	"""Whether a byte is a digit in `radix`: what makes a `0` before it a
	leading zero, so a scaled `0.5` keeps its zero (26.1205)."""
	char = chr(byte)
	return char.isascii() and char.isalnum() and int(char, 36) < radix


def digits_minimal(data: memoryview | bytes, radix: int) -> bool:
	"""Whether digits are the one spelling of their value (section 8.6.2).

	A leading zero is another spelling of the same number, and above base ten
	so is a change of case. `[minimal]` is what asks for this; without it the
	field is NonCanonical and the map says so, which is the honest default --
	most formats do permit `007`.

	A leading `-` is skipped before the question is asked. It belongs to the
	spelling of a signed text number, so `-042` is non-minimal for the same
	reason `042` is -- and it can only reach here from a signed field, an
	unsigned one refusing the byte at the parse. All six implementations skip
	it identically, which is what keeps them naming the same check when a
	frame is refused.
	"""
	raw = bytes(data)
	if raw[:1] == b"-":
		raw = raw[1:]
	if not raw:
		return False
	if len(raw) > 1 and raw[0:1] == b"0" and digit_of(raw[1], radix):
		return False
	return radix <= 10 or not any(b"A"[0] <= byte <= b"F"[0] for byte in raw)


#: The spelling rules `digits_spelled` takes (26.1166).
SPELL_NO_ZERO, SPELL_LOWER, SPELL_UPPER = 1, 2, 4
#: The sign spellings `parse_int_signs` admits beyond situ's own (26.1166).
SIGN_PLUS, SIGN_NEG_ZERO = 1, 2


def digits_spelled(data: memoryview | bytes, radix: int, rules: int) -> bool:
	"""Whether digits follow the schema's spelling rules (26.1166): a
	leading zero, an upper-case digit and a lower-case one, each refused
	only where its bit is set. A leading `-` or `+` is skipped first."""
	raw = bytes(data)
	if raw[:1] in (b"-", b"+"):
		raw = raw[1:]
	if not raw:
		return False
	if rules & SPELL_NO_ZERO and len(raw) > 1 and raw[0:1] == b"0" \
			and digit_of(raw[1], radix):
		return False
	if radix <= 10:
		return True
	if rules & SPELL_LOWER and any(0x41 <= byte <= 0x46 for byte in raw):
		return False
	return not (rules & SPELL_UPPER and any(0x61 <= byte <= 0x66
	                                         for byte in raw))


def parse_uint_plus(data: memoryview | bytes, radix: int,
		limit: int) -> int | None:
	"""`parse_uint`, with a leading `+` admitted (26.1166)."""
	raw = bytes(data)
	if len(raw) > 1 and raw[0:1] == b"+" and raw[1:2] not in (b"+", b"-"):
		return parse_uint(raw[1:], radix, limit)
	return parse_uint(data, radix, limit)


def parse_int_signs(data: "memoryview | bytes", radix: int, low: int,
		high: int, signs: int) -> int | None:
	"""`parse_int`, admitting a leading `+` and `-0` where the schema says
	so (26.1166)."""
	raw = bytes(data)
	if signs & SIGN_PLUS and len(raw) > 1 and raw[0:1] == b"+" \
			and raw[1:2] not in (b"+", b"-"):
		return parse_int(raw[1:], radix, low, high)
	if signs & SIGN_NEG_ZERO and len(raw) > 1 and raw[0:1] == b"-" \
			and set(raw[1:]) == {0x30}:
		return 0
	return parse_int(data, radix, low, high)


def float_from_bits(bits: int, width: int) -> float:
	"""The IEEE 754 value a 32- or 64-bit pattern carries (8.1, 26.1350)."""
	import struct
	form = "<f" if width == 32 else "<d"
	return float(struct.unpack(form, bits.to_bytes(width // 8, "little"))[0])


def float_to_bits(value: float, width: int) -> int:
	"""The bit pattern of `value` as an IEEE 754 float of `width` bits."""
	import struct
	form = "<f" if width == 32 else "<d"
	return int.from_bytes(struct.pack(form, value), "little")


def bcd_decode(packed: int, digits: int) -> int:
	value = 0
	for i in range(digits - 1, -1, -1):
		value = value * 10 + ((packed >> (4 * i)) & 0xF)
	return value


def bcd_encode(value: int, digits: int) -> int:
	packed = 0
	for i in range(digits):
		packed |= (value % 10) << (4 * i)
		value //= 10
	return packed


def bcd_valid(packed: int, digits: int) -> bool:
	return all(((packed >> (4 * i)) & 0xF) <= 9 for i in range(digits))


def varint_get(data: Buffer, at: int, max_bytes: int) -> tuple[int, int] | None:
	"""Decode one varint at `at`: the value, and the bytes it occupied.

	None where the buffer ends mid-value or the value needs more than
	`max_bytes`. A primitive, not a format -- what a `tlv` region does with the
	number is its own grammar's business (section 9.5), which the generated
	walk carries rather than this file.
	"""
	acc   = 0
	shift = 0

	for i in range(max_bytes):
		if at + i >= len(data):
			return None
		byte = data[at + i]
		# Held to 64 bits as the other three hold it: C's `uint64_t` and
		# Rust's `u64` keep the low bits of a tenth group shifted to 63, and
		# Python's integer kept all seven, so a malformed ten-byte number
		# read past 2^64 here and nowhere else (26.942).
		if shift < 64:
			acc = (acc | ((byte & 0x7F) << shift)) & 0xFFFFFFFFFFFFFFFF
		shift += 7
		if not byte & 0x80:
			return acc, i + 1

	return None


def varint_len(value: int) -> int:
	"""The number of bytes `value` needs, encoded minimally.

	What a `minimal` varint type is held to: a longer encoding of the same
	value is a second encoding, and a schema declaring `minimal` does not admit
	one.
	"""
	n = 1
	while value >= 0x80:
		value >>= 7
		n += 1
	return n


def format_uint(out: bytearray, at: int, length: int, radix: int,
		value: int) -> bool:
	"""Digits filling `length` bytes at `at`: False where they do not fit.

	Upper case and zero padded, as `situ_format_uint`, which is the one
	spelling `canonical` accepts.
	"""
	for i in range(length - 1, -1, -1):
		value, digit = divmod(value, radix)
		out[at + i] = (0x30 + digit if digit < 10 else 0x41 + digit - 10)
	return value == 0


def format_int(out: bytearray, at: int, length: int, radix: int,
		value: int) -> bool:
	"""`format_uint` with `-` for a negative value, and never `+` or `-0`.

	`length` is the whole field, sign included.
	"""
	if value >= 0:
		return format_uint(out, at, length, radix, value)
	if length < 2:
		return False
	out[at] = 0x2D
	return format_uint(out, at + 1, length - 1, radix, -value)


def varint_put(out: bytearray, at: int, value: int) -> int:
	"""Encode one varint minimally at `at`: bytes written, 0 if no room."""
	n = varint_len(value)
	if n > len(out) - at:
		return 0
	for i in range(n - 1):
		out[at + i] = (value & 0x7F) | 0x80
		value >>= 7
	out[at + n - 1] = value & 0x7F
	return n


def zigzag_decode(raw: int) -> int:
	"""ZigZag, as protobuf's sint32 and sint64 use it: a small magnitude stays
	short whether it is positive or negative."""
	return (raw >> 1) ^ -(raw & 1)


def zigzag_encode(value: int) -> int:
	return (value << 1) ^ (value >> 63) if value < 0 else value << 1


def varint_sleb_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""Signed LEB128, DWARF's and WebAssembly's: bit six of the last group is
	the sign. A signed value reaches an accessor in the zigzag form, so this
	hands that over. None where it is cut short, too long, or a tenth byte says
	anything but the sign."""
	acc = 0
	for i in range(min(max_bytes, len(data) - at)):
		byte  = data[at + i]
		group = byte & 0x7F
		shift = 7 * i
		if shift >= 64 or (shift == 63 and group not in (0, 0x7F)):
			return None
		acc |= group << shift
		if not byte & 0x80:
			if byte & 0x40:
				acc |= -1 << min(shift + 7, 64)
			acc &= (1 << 64) - 1
			return zigzag_encode(acc - (1 << 64) if acc >> 63 else acc), i + 1
	return None


def varint_sleb_len(raw: int) -> int:
	"""The shortest encoding under `varint_sleb_get`, of the zigzag form."""
	return 1 + (raw >> 1).bit_length() // 7


def varint_sleb_put(out: bytearray, at: int, raw: int) -> int:
	"""Encode signed LEB128 minimally: bytes written, 0 for want of room."""
	total = varint_sleb_len(raw)
	if at + total > len(out):
		return 0
	held = zigzag_decode(raw)
	for i in range(total):
		out[at + i] = (held & 0x7F) | (0x80 if i + 1 < total else 0)
		held >>= 7
	return total


def _ebml_width(first: int) -> int:
	"""How wide an EBML number is, from its first byte: 0 for a zero byte."""
	return 9 - first.bit_length() if first else 0


def varint_ebml_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""EBML's number, RFC 8794 section 4: the marker bit says the width, and
	what follows it is the value, high byte first. All value bits set is the
	reserved "unknown" of a size, and reads as that number."""
	if at >= len(data):
		return None
	n = _ebml_width(data[at])
	if n == 0 or n > max_bytes or at + n > len(data):
		return None
	return int.from_bytes(data[at:at + n], "big") & ((1 << (7 * n)) - 1), n


def varint_ebml_len(value: int) -> int:
	"""The shortest encoding: all ones at a width is the reserved value, so it
	takes the next, and the widest holds the "unknown" a writer means."""
	return next((n for n in range(1, 8) if value < (1 << (7 * n)) - 1), 8)


def varint_ebml_put(out: bytearray, at: int, value: int) -> int:
	"""Encode an EBML number minimally: bytes written, 0 for want of room or a
	value past fifty-six bits."""
	n = varint_ebml_len(value)
	if at + n > len(out) or value >= 1 << 56:
		return 0
	out[at:at + n] = value.to_bytes(n, "big")
	out[at] |= 0x80 >> (n - 1)
	return n


def varint_ebml_id_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""An EBML element ID: the same bytes with the marker kept."""
	if at >= len(data):
		return None
	n = _ebml_width(data[at])
	if n == 0 or n > max_bytes or at + n > len(data):
		return None
	return int.from_bytes(data[at:at + n], "big"), n


def varint_ebml_id_len(value: int) -> int:
	"""How wide an ID is, or 0 where its top byte's marker does not stand where
	the value's width puts it."""
	n = max(1, (value.bit_length() + 7) // 8)
	return n if n <= 8 and _ebml_width(value >> (8 * (n - 1))) == n else 0


def varint_ebml_id_put(out: bytearray, at: int, value: int) -> int:
	"""Encode an EBML ID: bytes written, 0 for want of room or for no ID."""
	n = varint_ebml_id_len(value)
	if n == 0 or at + n > len(out):
		return 0
	out[at:at + n] = value.to_bytes(n, "big")
	return n


def varint_utf8_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""A number written as UTF-8 writes a code point, to FLAC's seven bytes and
	thirty-six bits. None where it is cut short, says more than `max_bytes`, or
	a byte is not what its place needs."""
	if at >= len(data):
		return None
	first = data[at]
	if first < 0x80:
		return first, 1
	n = 8 - (first ^ 0xFF).bit_length()
	if not 2 <= n <= 7 or n > max_bytes or at + n > len(data):
		return None
	acc = first & (0x7F >> n)
	for byte in data[at + 1:at + n]:
		if byte & 0xC0 != 0x80:
			return None
		acc = (acc << 6) | (byte & 0x3F)
	return acc, n


def varint_utf8_len(value: int) -> int:
	"""The shortest encoding, or 0 for a value past thirty-six bits."""
	if value < 0x80:
		return 1
	return next((n for n in range(2, 8) if value < 1 << (5 * n + 1)), 0)


def varint_utf8_put(out: bytearray, at: int, value: int) -> int:
	"""Encode one minimally: bytes written, 0 if it cannot be."""
	n = varint_utf8_len(value)
	if n == 0 or at + n > len(out):
		return 0
	if n == 1:
		out[at] = value
		return 1
	for i in range(n - 1, 0, -1):
		out[at + i] = 0x80 | (value & 0x3F)
		value >>= 6
	out[at] = ((0xFF00 >> n) & 0xFF) | value
	return n


def varint_bijective_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""Base-128 where a following group adds one first, so no number has two
	spellings: git's offset of a delta's base, and Bitcoin Core's VARINT."""
	acc = 0
	for i in range(min(max_bytes, len(data) - at)):
		byte = data[at + i]
		if i:
			acc += 1
		acc = (acc << 7) | (byte & 0x7F)
		if acc >> 64:
			return None
		if not byte & 0x80:
			return acc, i + 1
	return None


def varint_bijective_len(value: int) -> int:
	"""Its only encoding's length."""
	n = 1
	while value >= 0x80:
		value = (value >> 7) - 1
		n += 1
	return n


def varint_bijective_put(out: bytearray, at: int, value: int) -> int:
	"""Encode one: bytes written, 0 for want of room."""
	total = varint_bijective_len(value)
	if at + total > len(out):
		return 0
	i = at + total - 1
	out[i] = value & 0x7F
	while value >= 0x80:
		value = (value >> 7) - 1
		i -= 1
		out[i] = 0x80 | (value & 0x7F)
	return total


def varint_lacing_get(data: Buffer, at: int,
		max_bits: int) -> tuple[int, int] | None:
	"""Bytes that add up, each 255 but the last: LZ4's longer lengths, H.264's
	SEI type and size, Xiph's lacing."""
	acc = 0
	for i in range(at, len(data)):
		byte = data[i]
		acc += byte
		if acc >> max_bits:
			return None
		if byte != 0xFF:
			return acc, i + 1 - at
	return None


def varint_lacing_len(value: int) -> int:
	"""Its only encoding's length."""
	return value // 0xFF + 1


def varint_lacing_put(out: bytearray, at: int, value: int) -> int:
	"""Encode one: bytes written, 0 for want of room."""
	total = varint_lacing_len(value)
	if at + total > len(out):
		return 0
	out[at:at + total] = b"\xFF" * (total - 1) + bytes((value % 0xFF,))
	return total


def varint_lebprefix_get(data: Buffer, at: int, prefix: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""Base-128, low group first, whose first group is the low `prefix` bits of
	a byte shared with fields: git's pack entry. The top bit is the continuation
	as in any other, and only the bits between are the fields'."""
	if at >= len(data) or max_bytes == 0:
		return None
	acc = data[at] & ((1 << prefix) - 1)
	if not data[at] & 0x80:
		return acc, 1
	shift = prefix
	for i in range(1, min(max_bytes, len(data) - at)):
		byte = data[at + i]
		acc |= (byte & 0x7F) << shift
		shift += 7
		if acc >> 64:
			return None
		if not byte & 0x80:
			return acc, i + 1
	return None


def varint_lebprefix_len(value: int, prefix: int) -> int:
	"""The shortest encoding under `varint_lebprefix_get`."""
	return 1 + ((value >> prefix).bit_length() + 6) // 7


def varint_lebprefix_put(out: bytearray, at: int, value: int,
		prefix: int) -> int:
	"""Encode one minimally, keeping the bits between the continuation and the
	prefix: bytes written, 0 for want of room."""
	total = varint_lebprefix_len(value, prefix)
	if at + total > len(out):
		return 0
	mask = (1 << prefix) - 1
	out[at] = (out[at] & 0x7F & ~mask) | (value & mask) \
		| (0x80 if total > 1 else 0)
	rest = value >> prefix
	for i in range(1, total):
		out[at + i] = (rest & 0x7F) | (0x80 if i + 1 < total else 0)
		rest >>= 7
	return total


#: A marked integer's tables: `(direct, first, widths, big, mask)`. A first byte
#: under `mask` below `direct` is the value, and marker `first + i` says
#: `widths[i]` bytes hold it. Bits above `mask` are another field's.
_Marked      = tuple[int, int, tuple[int, ...], bool, int]
_DER         = (0x80, 0x81, (1, 2, 3, 4, 5, 6, 7, 8), True, 0xFF)
_COMPACTSIZE = (0xFD, 0xFD, (2, 4, 8), False, 0xFF)
_LENENC      = (0xFB, 0xFC, (2, 3, 8), False, 0xFF)
_CBOR        = (24, 24, (1, 2, 4, 8), True, 0x1F)
_WEBSOCKET   = (126, 126, (2, 8), True, 0x7F)


def _marked_get(form: _Marked, data: Buffer,
		at: int, max_bytes: int) -> tuple[int, int] | None:
	"""Decode one marked integer, or None where it is cut short, no marker, or
	longer than `max_bytes`."""
	direct, first, widths, big, mask = form
	if at >= len(data):
		return None
	byte = data[at] & mask
	if byte < direct:
		return byte, 1
	if not 0 <= byte - first < len(widths):
		return None
	n = widths[byte - first]
	if n + 1 > max_bytes or at + 1 + n > len(data):
		return None
	held = bytes(data[at + 1:at + 1 + n])
	return int.from_bytes(held, "big" if big else "little"), n + 1


def _marked_len(form: _Marked, value: int) -> int:
	"""The shortest encoding of `value`, 0 past the widest."""
	if value < form[0]:
		return 1
	return next((n + 1 for n in form[2] if value < 1 << (8 * n)), 0)


def _marked_put(form: _Marked, out: bytearray, at: int, value: int) -> int:
	"""Encode one marked integer minimally: bytes written, 0 for want of room."""
	_, first, widths, big, mask = form
	total = _marked_len(form, value)
	if total == 0 or at + total > len(out):
		return 0
	if total == 1:
		out[at] = (out[at] & ~mask & 0xFF) | value
		return 1
	out[at] = (out[at] & ~mask & 0xFF) | (first + widths.index(total - 1))
	out[at + 1:at + total] = value.to_bytes(total - 1,
	                                        "big" if big else "little")
	return total


def _prefixed_get(data: Buffer, at: int, prefix: int, big: bool,
		max_bytes: int) -> tuple[int, int] | None:
	"""An integer in the low `prefix` bits of a byte, where all of them set
	says base-128 groups follow: high first and alone the value under `big`, a
	BER tag number; low first and added to the prefix otherwise, HPACK's. None
	where it is cut short, too long, or past sixty-four bits."""
	mask = (1 << prefix) - 1
	if at >= len(data):
		return None
	if data[at] & mask != mask:
		return data[at] & mask, 1
	acc = 0
	for i in range(1, min(max_bytes, len(data) - at)):
		byte = data[at + i]
		acc  = (acc << 7) | (byte & 0x7F) if big \
			else acc | ((byte & 0x7F) << (7 * (i - 1)))
		if acc >> 64:
			return None
		if not byte & 0x80:
			if not big:
				acc += mask
			return (acc, i + 1) if not acc >> 64 else None
	return None


def _prefixed_len(value: int, prefix: int, big: bool) -> int:
	"""The shortest encoding of `value`."""
	mask = (1 << prefix) - 1
	if value < mask:
		return 1
	rest = value if big else value - mask
	return 1 + max(1, (rest.bit_length() + 6) // 7)


def _prefixed_put(out: bytearray, at: int, value: int, prefix: int,
		big: bool) -> int:
	"""Encode one minimally: bytes written, 0 for want of room. The first
	byte's bits above the prefix are another field's, and stay."""
	mask  = (1 << prefix) - 1
	total = _prefixed_len(value, prefix, big)
	if at + total > len(out):
		return 0
	if total == 1:
		out[at] = (out[at] & ~mask & 0xFF) | value
		return 1
	out[at] |= mask
	rest   = value if big else value - mask
	groups = [(rest >> (7 * i)) & 0x7F for i in range(total - 1)]
	if big:
		groups.reverse()
	for i, group in enumerate(groups):
		out[at + 1 + i] = group | (0x80 if i + 2 < total else 0)
	return total


def varint_hpack_get(data: Buffer, at: int, prefix: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""HPACK's integer (RFC 7541, 5.1)."""
	return _prefixed_get(data, at, prefix, False, max_bytes)


def varint_hpack_len(value: int, prefix: int) -> int:
	"""The shortest encoding under `varint_hpack_get`."""
	return _prefixed_len(value, prefix, False)


def varint_hpack_put(out: bytearray, at: int, value: int, prefix: int) -> int:
	"""Encode HPACK's integer minimally."""
	return _prefixed_put(out, at, value, prefix, False)


def varint_bertag_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""A BER tag number (X.690, 8.1.2)."""
	return _prefixed_get(data, at, 5, True, max_bytes)


def varint_bertag_len(value: int) -> int:
	"""The shortest encoding under `varint_bertag_get`."""
	return _prefixed_len(value, 5, True)


def varint_bertag_put(out: bytearray, at: int, value: int) -> int:
	"""Encode a BER tag number minimally."""
	return _prefixed_put(out, at, value, 5, True)


def varint_cbor_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""CBOR's head (RFC 8949, 3): the low five bits of the first byte."""
	return _marked_get(_CBOR, data, at, max_bytes)


def varint_cbor_len(value: int) -> int:
	"""The shortest encoding under `varint_cbor_get`."""
	return _marked_len(_CBOR, value)


def varint_cbor_put(out: bytearray, at: int, value: int) -> int:
	"""Encode CBOR's head minimally, keeping the major type."""
	return _marked_put(_CBOR, out, at, value)


def varint_websocket_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""A WebSocket payload length (RFC 6455, 5.2): the low seven bits of
	the first byte, beside the mask flag."""
	return _marked_get(_WEBSOCKET, data, at, max_bytes)


def varint_websocket_len(value: int) -> int:
	"""The shortest encoding under `varint_websocket_get`."""
	return _marked_len(_WEBSOCKET, value)


def varint_websocket_put(out: bytearray, at: int, value: int) -> int:
	"""Encode a WebSocket payload length minimally, keeping the mask flag."""
	return _marked_put(_WEBSOCKET, out, at, value)


def varint_der_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""A definite length, X.690 8.1.3."""
	return _marked_get(_DER, data, at, max_bytes)


def varint_der_len(value: int) -> int:
	"""The shortest encoding under `varint_der_get`."""
	return _marked_len(_DER, value)


def varint_der_put(out: bytearray, at: int, value: int) -> int:
	"""Encode a definite length at `at`."""
	return _marked_put(_DER, out, at, value)


def varint_compactsize_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""Bitcoin's CompactSize."""
	return _marked_get(_COMPACTSIZE, data, at, max_bytes)


def varint_compactsize_len(value: int) -> int:
	"""The shortest encoding under `varint_compactsize_get`."""
	return _marked_len(_COMPACTSIZE, value)


def varint_compactsize_put(out: bytearray, at: int, value: int) -> int:
	"""Encode a CompactSize at `at`."""
	return _marked_put(_COMPACTSIZE, out, at, value)


def varint_lenenc_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""MySQL's length-encoded integer."""
	return _marked_get(_LENENC, data, at, max_bytes)


def varint_lenenc_len(value: int) -> int:
	"""The shortest encoding under `varint_lenenc_get`."""
	return _marked_len(_LENENC, value)


def varint_lenenc_put(out: bytearray, at: int, value: int) -> int:
	"""Encode a length-encoded integer at `at`."""
	return _marked_put(_LENENC, out, at, value)


def varint_quic_get(data: Buffer, at: int,
		max_bytes: int) -> tuple[int, int] | None:
	"""Decode one QUIC varint (RFC 9000, section 16).

	The top two bits of the first byte say one, two, four or eight bytes and
	the rest is the value, high byte first.
	"""
	if at >= len(data):
		return None
	n = 1 << (data[at] >> 6)
	if n > max_bytes or at + n > len(data):
		return None
	acc = data[at] & 0x3F
	for i in range(1, n):
		acc = (acc << 8) | data[at + i]
	return acc, n


def varint_quic_len(value: int) -> int:
	"""The shortest encoding of `value` under `varint_quic_get`."""
	if value < 1 << 6:
		return 1
	if value < 1 << 14:
		return 2
	return 4 if value < 1 << 30 else 8


def varint_quic_put(out: bytearray, at: int, value: int) -> int:
	"""Encode one QUIC varint minimally at `at`: bytes written, 0 if it cannot
	be, for want of room or a value past sixty-two bits."""
	n = varint_quic_len(value)
	if at + n > len(out) or value >= 1 << 62:
		return 0
	out[at:at + n] = value.to_bytes(n, "big")
	out[at] |= (n.bit_length() - 1) << 6
	return n


def varint_be_get(data: Buffer, at: int, max_bytes: int,
		terminal_bits: int) -> tuple[int, int] | None:
	"""Decode one big-endian base-128 varint: the high group first.

	ASN.1's identifier octets, MIDI's delta times and SQLite's record varints
	are all this. `terminal_bits` is what the last permitted byte carries;
	where that is eight there is no spare bit for a continuation flag, so the
	byte is read whole and ends the value whatever its high bit says.
	"""
	acc = 0

	for i in range(max_bytes):
		if at + i >= len(data):
			return None
		byte = data[at + i]

		if terminal_bits == 8 and i + 1 == max_bytes:
			return ((acc << 8) | byte) & 0xFFFFFFFFFFFFFFFF, i + 1

		# 64 bits, as `varint_get` above and for its reason.
		acc = ((acc << 7) | (byte & 0x7F)) & 0xFFFFFFFFFFFFFFFF
		if not byte & 0x80:
			return acc, i + 1

	return None


def varint_be_put(out: bytearray, at: int, value: int, max_bytes: int,
		terminal_bits: int) -> int:
	"""Encode one be128 varint at `at`: bytes written, 0 if it cannot be.

	A value too wide for the format is a refusal rather than a truncated
	encoding: `varint_be_len` clamps to `max_bytes`, so the high bits would
	otherwise be dropped and a different number written.
	"""
	n = varint_be_len(value, max_bytes, terminal_bits)
	if n > len(out) - at or n > max_bytes:
		return 0
	rest = value
	if terminal_bits == 8 and n == max_bytes:
		out[at + n - 1] = rest & 0xFF
		rest >>= 8
	else:
		out[at + n - 1] = rest & 0x7F
		rest >>= 7
	for i in range(n - 1, 0, -1):
		out[at + i - 1] = (rest & 0x7F) | 0x80
		rest >>= 7
	return n if rest == 0 else 0


def varint_be_len(value: int, max_bytes: int, terminal_bits: int) -> int:
	"""The bytes `value` needs under `varint_be_get`'s rules."""
	n = 1
	while value >= 0x80:
		value >>= 7
		n += 1
	if terminal_bits == 8 and n > max_bytes:
		n = max_bytes
	return n

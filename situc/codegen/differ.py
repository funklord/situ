"""One question, asked of four backends, about the same bytes.

The suite compares backends on well-formed buffers, and that comparison has
never failed. Every disagreement this project has found was about a *malformed*
message: an offset the message chose sent C out of bounds, C++ past its buffer,
Rust into a panic and Python into a silent clamp, and a frame shorter than the
minimum was a view in two backends and an error in the other two (26.27). Four
answers to one question, in the one place nothing was asking.

`test/unit/test_backends_agree_under_random_bytes.py` asked it for one schema
with four hand-written drivers. This derives them, so the question is asked of
every schema in the repository and of every construct the probe list below
covers.

**Why the four emitters live in one file.** What matters is that the output
text is identical, line for line, in four languages -- a diff is the whole
test. Splitting the renderers into the four backend packages would put the
thing that has to agree in four files that have already been shown to drift
apart when they answer separately (26.32). The probe list is chosen once, by
`traverse.classify`, and each language spells the same probes.

**Not a CLI command**, unlike `gen-fuzz` and `gen-checks`. Those are artifacts a
*user* wants over their own schema; this one is only useful to somebody holding
all four backends at once, which is this repository. If that changes, it is a
subcommand and a line in section 21.

What is probed is a subset, and the subset is the thing to grow. Now: scalars,
byte arrays, delimited members and delimited text numbers, tags, endian
markers, varints, the counts of runs and of `tlv` and `indexed` regions, a
variant's arms, members present only from a given version, the framing of a
coded region, a sealed region's stage gate *and* the scalars behind it, the
first element of an array of wide scalars, the count and first element of a
run of them, and a nested struct's sub-view -- plus `validate`.

That second-to-last one is what the subset costs when it is short. An array of
wide scalars was probed only where the *schema* gives the count, and the same
array with the count in the message was skipped for having no byte pointer to
read -- so the shape three backends answered with raw bytes, and C with the
first element and no way to ask for a second, was compared by nothing (26.47).

Not yet, and each for a stated reason rather than for want of writing it:

  * an enum-typed field -- C and C++ hand back the value in an enum type, Rust
    an `Option` that is `None` for a value the schema does not name, and Python
    the member or the raw integer. Three answers to "what does this byte say",
    all defensible, and no single line to diff. The underlying integer would
    compare, and no backend exposes it;
  * a fixed-width text number's *value*, a byte run inside a gate, and a coded
    region's decoded contents.

A versioned member needed no new probe shape at all: "is this member in *this*
message?" is the question a variant's arm answers, asked of the version field
instead of a discriminant, and all four spell it the same way. A coded region
is asked where it ends and not what it holds, the decode being C's to run and
absent from Python by decision (0017). A nested struct is the opposite case and
is why it is still missing -- C bounds-checks the sub-view and the other three
cannot fail, so there is no shared answer to compare until three of them grow
one (26.31).

The gate is the probe worth having for its own sake. Section 14.3 claims a
sealed interior cannot be reached before its tag verifies, and the four say
that in four shapes: an out-parameter and an error in C, a callback in C++ --
so that no expression names a gate outside the verified branch -- a `Result` in
Rust, a raise in Python. What they can all answer is whether a failed check is
refused and a passed one admitted, which is the claim itself, and then what the
interior *says* once it is open, which is the half a tag exists to protect.

C++ made that second half awkward in a way worth keeping: its interior is read
during the open, inside the callback, so printing there put the interior ahead
of the summary line the other three print first. Same numbers, different order,
and a diff sees an order. The values are captured and printed after.

A variant's arms are asked the reachability question rather than the value
one: which arm the discriminant selects, and how long it is or what it holds.
Three shapes met there -- an out-parameter and an error in C and C++, a
`Result` in Rust, a property that raises in Python -- and they agree, which is
worth knowing rather than assuming.

**What is skipped, and where it says so.** A struct that takes a `parameter`
is read with arguments this file picks (`argued`, 26.1051 and 26.1057) and is
neither written nor framed, since the driver's whole input is one hex string
and there is nothing in it to hand the view constructor (0050). Every driver
prints a line naming each, and `structs_of` refuses a schema whose every acquirable struct takes one
-- a differential that shrinks to nothing goes green having compared nothing,
which is what `c/fuzz.py`'s filter comment records paying for (26.402).

Adding a kind is cheap and pays immediately. The four spellings have to be
looked up once, and looking them up is itself the check: `tlv` counts were a
method in Python and a property everywhere else in that same backend, and a
varint's total-value accessor was public in three languages and private in
Python -- so the number every length in the struct derives from was the one
thing a Python caller could not ask for. Neither is a crash; both are one
question with two answers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from situc import ast, traverse
from situc.codegen import arguments
from situc.codegen.c.frame import framed_structs
from situc.codegen.c.names import bare_name, c_name, ident, macro
from situc.codegen.cpp.names import type_word
from situc.codegen.rust.emit import _composed as rust_composed
from situc.codegen.rust.emit import _ident as rust_ident
from situc.codegen.python.emit import py_name
from situc.codegen.rust.emit import _pascal
from situc.capability import Axis
from situc.types import ScalarKind, WidthError, lookup
from situc.diagnostics import SituError, error
from situc.holders import start_of
from situc.layout import BITS_PER_BYTE, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (
	a_variant_chosen_inside, carried_arm,
	bit_addressed_tag, located_value, covered_run, invalidating_members,
	Member, arm_members, arm_of, classify, containment_order, data_sized,
	bit_run, has_computable_extent, indexed_elements, not_written_from_here,
	is_recursive, keeps_its_accessors,
	length_is_transform_output, own_variant_of, steps_over,
	is_varint_run, local_name, offset_unresolvable, own_entries, own_members,
	length_read_inside, matched_values, unmeasurable_inside,
	not_the_gates_to_read, opaque_as_bytes,
)
from situc.versions import HELD


class Probe(Enum):
	"""What to ask about a member. One line of output each."""

	#: `name <integer>`
	SCALAR    = "scalar"
	#: `name <integer>` -- an `f32` or `f64` as its bit pattern, unsigned:
	#: exact, and the form both walkers print, whose image has no float and
	#: reads one as the unsigned integer of its width -- so they are its
	#: fifth and sixth readers. No driver printed a float, and C and C++
	#: read 1.5 as 4.6e18 unseen (26.1349, 26.1352).
	FLOAT     = "float"
	#: An arm that is one, or a `[since]` one: `ok=` and its bits, as an
	#: arm's number is asked. C and C++ fill a `float`, so nobody asked
	#: until 26.1843, and Rust read `1.5` as 1069547520.
	ARM_FLOAT = "arm_float"
	#: `name <integer>` -- an enum-typed member, as its raw number. Each
	#: language's enum is its own type, so none was printed, and every
	#: enum field in the corpus was read by four backends nobody held to
	#: one answer (26.1371).
	ENUM      = "enum"
	#: `name len=<n> first=<byte|->`
	BYTES     = "bytes"
	#: `name len=<n> term=<0|1>`
	DELIMITED = "delimited"
	#: `name present=<0|1>`
	TAG       = "tag"
	#: `name count=<n>`
	COUNT     = "count"
	#: `name:<identity> numbers=<a,b,c>` -- every item's identity in order,
	#: where a `tlv` region's identity is a value carried from one item to
	#: the next.
	#:
	#: The label carries the identity's name because every comparison of
	#: these outputs keys ONE line per member -- `_by_member` in the walker
	#: suite, and the write replay through it -- so a second line under the
	#: member's own name is not a second question, it silently replaces the
	#: first. Measured: the walker answered `options count=2` where C's
	#: dict had been overwritten with `options numbers=4,9,` and the two
	#: were reported as disagreeing about a count neither had got wrong.
	#:
	#: A count cannot see one: the accumulator changes which item a `known`
	#: key finds and not how many there are, so a backend seeding it wrong,
	#: or carrying the delta instead of the sum, answers every count
	#: correctly. The asks are narrow on purpose -- only a region with a
	#: `tag_running` value, because that is the half with no witness.
	IDENTITIES = "identities"
	#: `name little=<0|1>` -- an endian marker, whose answer every field it
	#: governs depends on.
	MARKER    = "marker"
	#: `name len=<n> value=<v>` -- a varint, both numbers off the wire.
	VARINT    = "varint"
	#: `name count=<n> span=<s> [0]=<v>` -- a RUN of varints, whose three
	#: quantities are not the single one's two: there is no stride, so the
	#: span is the sum of the elements' own lengths and an element is
	#: reached by walking (26.683).
	#:
	#: A kind of its own rather than a wider `VARINT`, because the run has
	#: no `_len` and no `_value` and the single one has no count. Asking
	#: the first shape of the second emitted a driver naming
	#: `situ_varint_run_v_len`, which nothing defines -- the differ being
	#: the fifth consumer of this classification and the one nobody wired.
	VARINT_RUN = "varint_run"
	#: `name ok=<0|1> len=<n>` -- a variant's byte-run arm, reachable only
	#: when the discriminant selects it.
	ARM_BYTES = "arm_bytes"
	#: `name ok=<0|1> value=<v>` -- a variant's scalar arm.
	ARM_VALUE = "arm_value"
	#: `name ok=<0|1> value=<v>` -- a TEXT number, whose getter has the same
	#: shape as an arm's: fallible, out-parameter, error where the digits are
	#: not digits or the value is outside the declared domain.
	#:
	#: Excluded until now, silently, in the same line as the marker: "an enum
	#: is a different type in each language; a marker resolves byte order
	#: rather than holding a value" -- neither of which is a reason about a
	#: radix. So the four backends' agreement about `[min = 200, max = 599]`
	#: on HTTP's status code, cpio's thirteen hex fields per header and
	#: SMTP's reply code was compared by nothing: the drivers ask a text
	#: number for `len=` and `term=` and never for the number.
	TEXT_VALUE = "text_value"
	#: `name ok=<0|1> count=<n> [0]=<v>` -- a variant's arm that is a run of
	#: values wider than a byte, which is reached by index like any other.
	ARM_ELEMENT = "arm_element"
	#: `name ok=<0|1> count=<n>` -- a `[since]` run of structs or varints,
	#: whose count an older message has not got (26.1792).
	ARM_COUNT = "arm_count"
	#: `name ok=<0|1> count=<n> bytes=<n> next=<n> last=<n>` -- a run of
	#: records in an arm (26.2064): how many, the bytes of those `_next` hands
	#: out and how many they are, and the bytes of the last by its number.
	ARM_RECORDS = "arm_records"
	#: `name refused=<0|1> opened=<0|1>` -- a sealed region's stage gate,
	#: asked to open on a failed check and then on a passed one.
	SEALED    = "sealed"
	#: `name <integer>` -- a scalar *inside* a gate, read through it.
	GATED     = "gated"
	#: `name[0] <integer>` -- the first element of an array of wide scalars,
	#: which is reached by index rather than by pointer.
	ELEMENT   = "element"
	#: `name count=<n> [0]=<integer>` -- the same array with its count in the
	#: message. Asked together because the count is what says whether there is
	#: an element to read, and the four spell "there is not" four ways.
	RUN_ELEMENT = "run_element"
	#: `name count=<n> of=<v>,<v>,...` -- a run of values that are no whole
	#: number of bytes, up to `BIT_RUN_SHOWN` of them. All rather than the
	#: first: the first nibble is right in a reader that has no stride, and
	#: every index of one read it (26.1837).
	BIT_RUN   = "bit_run"
	#: `name ok=<0|1> count=<n> of=<v>,...` -- the same run as a variant's arm.
	ARM_BIT_RUN = "arm_bit_run"
	#: `name ok=<0|1> extent=<n>` -- a nested struct's sub-view, which every
	#: backend can now refuse.
	NESTED    = "nested"
	#: `name <- <integer>` -- a *write*, and then the buffer, which is the
	#: half of every backend's surface nothing compared.
	WRITE     = "write"
	#: `name_value ok=<0|1> value=<integer>` -- a scalar placed by `at`, read
	#: as the number its type declares through `<name>_value` (26.959).
	LOCATED_VALUE = "located_value"
	#: `name <- <integer> dirty=<0|1>` -- a write to a member a tag covers,
	#: which has to leave the tag stale (14.2). The claim is the security
	#: model's, and four backends spell the marking four ways.
	COVERED   = "covered"
	#: The RANGE a tag says it authenticates, read back through `_covered`.
	#: Not `COVERED`, which writes a scalar INSIDE a covered region and
	#: prints the dirty bit -- a probe with the right name asking a
	#: different question, and the reason nobody noticed this one was
	#: missing. `edges.covered_tail.mac_covered()` returned an inverted
	#: range in three backends and refused every message, uncaught, because
	#: grepping for "covered" finds the write probe and stops (26.449).
	COVERED_RANGE = "covered_range"
	#: `name.sum <n>` or `name.sum refused` -- what the tag's own
	#: `_compute` makes of the bytes it covers, where every backend has
	#: one: a derived codec all three code generators write (26.1058).
	#: The stored value says what the sender computed; this says whether
	#: the four compute alike, which nothing asked before.
	SUM = "sum"
	#: `name <n>` -- a value the struct's fields assemble, through each
	#: backend's getter (26.1059); signed where the `let` is.
	LET = "let"
	#: `name ok=<0|1> len=<n> first=<byte|-1>` -- a byte run whose POSITION
	#: comes from a field, so its bytes are at an offset in the MESSAGE
	#: rather than in this frame.
	#:
	#: Four interfaces for one question, which is why this was a gap with a
	#: reason rather than a one-line probe (26.643): C fills a
	#: `situ_view_t` out-parameter and takes the message,
	#: `situ_bitmap_file_pixels_view(&msg, view, &out)`; C++ fills a
	#: `::situ::rt::bytes` and takes `msg.raw()`; Rust returns
	#: `Result<&[u8]>` over the raw slice; Python is a `memoryview`
	#: property that raises. So the probe is shaped like `ARM_BYTES`' --
	#: fallible, with the length and the first byte -- and each driver
	#: reaches it its own way.
	#:
	#: Where four independent clamps over an attacker-chosen offset are
	#: most likely to differ, and the one place this corpus has them.
	LOCATED   = "located"
	#: `name ok=<0|1> extent=<n>` -- a STRUCT whose offset the data gives,
	#: in the nested struct's words: whether one can be made there, and how
	#: many bytes it covers (26.1374).
	LOCATED_STRUCT = "located_struct"
	#: `name[i] ok=<0|1>` -- the last record of a run the schema counts,
	#: which the struct's minimum covers unless a version brings the run
	#: (26.1853): there Rust sliced past the message.
	RECORD = "record"
	#: `name[last] <integer>` -- the last value of a run reached by index,
	#: 0 where the message has none: an enum's number and a float's bits too,
	#: of which nothing asked any. The first is the first in a reader that
	#: takes the index for an argument (26.1854, 26.1856).
	LAST = "last"


#: How many elements of a bit run a driver prints: more than eight, after
#: which the bits an element starts at repeat.
BIT_RUN_SHOWN = 24


@dataclass(frozen=True)
class Ask:
	probe: Probe
	local: str
	#: A fixed byte count, where the member has one. `BYTES` needs it in C,
	#: which has a macro rather than a length accessor for a counted array.
	count: int | None = None
	#: The width of a scalar arm's out-parameter, which is the field's own
	#: type rather than a wide one: C types the parameter exactly.
	bits: int = 0
	signed: bool = False
	#: For `SEALED`: the plain scalars inside the region, read through the gate
	#: once it opens. The interior is the half a tag exists to protect, so
	#: reading it is the half worth comparing.
	inside: tuple[str, ...] = ()
	#: For `SEALED`: the byte runs inside it, answered as `len=` and the last
	#: byte. `_gated`'s docstring said for a long time that these are "spelled
	#: four ways that have not been checked against each other yet", and the
	#: first time they were, C++ answered 60000 where the other three answered
	#: 33 -- an unclamped span over a wire-declared length, and a heap
	#: overflow to read (26.320).
	#
	#: Each with its declared count where the run is fixed, which C answers
	#: as a constant: it emits `_ptr` and no `_len` for a fixed run, gated
	#: or not, as its framed `BYTES` probe already knows (26.752).
	inside_bytes: tuple[tuple[str, int | None], ...] = ()
	#: For `SEALED`: the variant arms inside it, each with its width, read
	#: through the gate the way `ARM_VALUE` reads a plain one -- `ok=` and
	#: the value. They were plain scalars here, read whatever the
	#: discriminant said, and C read one past the frame (26.760).
	inside_arms: tuple[tuple[str, int, bool], ...] = ()
	#: For `NESTED`: the member's type, which C++ needs to declare the
	#: out-parameter the accessor fills in.
	inner: str = ""
	#: `scaled` (0056): the value is a significand AND a power of ten, so
	#: the getter takes two out-parameters and the printed line carries two
	#: numbers. A flag rather than a probe of its own, because everything
	#: else about the ask -- the name, the width, the signedness -- is the
	#: text number's and only the arity differs.
	#:
	#: LAST in the field order, and deliberately: several call sites build
	#: an `Ask` positionally, so a field inserted in the middle silently
	#: shifts every argument after it. Adding it here put `inside`'s tuple
	#: into this flag and the type checker is what said so.
	scaled: bool = False
	#: For `NESTED`: the type can contain itself, so a sub-view's length is
	#: not what its own `extent` says: it was measured a level down, and a
	#: message past `[depth]` measures differently from there (26.904).
	recursive: bool = False
	#: For `COVERED_RANGE` and `SUM`: the tag `covers(before)`, so its span
	#: is the message's and Rust, whose views hold none, is handed it
	#: (`_covered_in(&raw)`, 26.1050, 26.1062).
	before: bool = False
	#: For `SUM`: the size of the pseudo-header a `prefix(...)` checksum
	#: also sums, 0 for none. Each driver hands it `handed_prefix(prefix)`
	#: and both walkers are handed the same bytes (26.1066).
	prefix: int = 0
	#: For `NESTED`: the arm of a variant that states its own size, whose
	#: view is that many bytes and not its struct's. Rust's driver cannot
	#: see a view's slice, and printed the struct's size as a constant: an
	#: mqtt PUBREL of 73 bytes was 2 there and 73 in the other three.
	windowed: bool = False


#: Whether to ask a run of STRUCTS for its count. **On.** It was held
#: back on two findings and both are closed, which is the record worth
#: keeping rather than the flag.
#:
#: It was called `HELD_BACK`, and the name asserted the opposite of the
#: value: the guard reads `HELD_BACK and ...`, so `False` was what held
#: the ask back and `True` was what let it through. Harmless while
#: nobody touched it and actively misleading the moment somebody did --
#: a comment saying the probe is on, above `HELD_BACK = True`, reads as
#: a contradiction. Named for what it does now.
#:
#: The walker had no count for five such runs: closed by
#: `walker/report.py`'s `_sized_runs` and `walk.sized_run_count`, so
#: ble's reports, message's recs, mqtt's two filter lists and edges'
#: segments.parts are counted from the EXTENT -- `size_code` means
#: elements for a counted run and bytes for a `[remaining]` one
#: (26.642).
#:
#: And the generated backends disagreed about such a count wherever a
#: message lied about it, because 14.2b's leaf bound was absent from
#: every branch of `_count_expression` but one. Closed in 26.645 and
#: 26.646: the function is `_count_read` plus one clamp at the exit
#: now, in all four.
#:
#: What the probe then found is the argument for having kept it: the
#: bare-reference count path, which nothing else could see -- with this
#: off, nothing asks a struct run for its count, so a prediction read
#: out of the generated C was unfalsifiable by any instrument in the
#: tree (26.646).
ASKS_STRUCT_RUN_COUNT = True


#: The codecs whose sum every backend computes, set by `generate` for the
#: schema at hand: a `derived` implementation whose kernel C, Rust and
#: Python all write (26.1058). Empty elsewhere, so `asks` called on its own
#: -- as the walker comparison does -- asks no sum.
_COMPUTABLE: frozenset[str] = frozenset()


#: Each struct's `let`s as `(name, bits, signed)`, set by `generate` for the
#: schema at hand (26.1059). A named value is not in `struct.members` -- it
#: occupies no bytes -- so `asks` cannot find it in the resolved struct.
_LETS: dict[str, tuple[tuple[str, int, bool], ...]] = {}

#: The schema's enums, set while a harness is rendered (26.1371).
_ENUMS: frozenset[str] = frozenset()


def handed_prefix(size: int) -> bytes:
	"""The pseudo-header every reader is handed for a `prefix(...)` sum.

	No message holds one (14.2a), so the differential supplies it: the same
	bytes to the four drivers and the two walkers, which is all a comparison
	needs. Not zeros, which would let a reader that skipped the prefix agree
	with one that summed it -- a zero word adds nothing to RFC 1071's sum
	(26.1066).
	"""
	return bytes((0x0A + 0x3B * i) & 0xFF for i in range(size))


def prefix_size(placement: Placement,
		structs_by_name: dict[str, ResolvedStruct]) -> int | None:
	"""The fixed size of the struct a tag's `prefix(...)` names, if any."""
	held = structs_by_name.get(placement.tag_prefix or "")
	if held is None or not held.layout.is_fixed_size:
		return None
	return held.layout.size_bytes


def schema_prefix(resolved: ResolvedSchema) -> bytes | None:
	"""The one pseudo-header this schema's sums are compared over.

	The first fixed-size prefix any tag names, in declaration order. A
	walker takes one prefix per message, so a sum whose prefix is another
	size is not asked at all rather than compared against a refusal that
	says only that the harness chose a length (26.1066).
	"""
	size = _schema_prefix_size(resolved.structs)
	return None if size is None else handed_prefix(size)


def _schema_prefix_size(structs_by_name: dict[str, ResolvedStruct]
		) -> int | None:
	for struct in structs_by_name.values():
		for entry in own_entries(struct):
			if entry.placement.tag_prefix is not None:
				size = prefix_size(entry.placement, structs_by_name)
				if size is not None:
					return size
	return None


def lets_of(schema: ast.Schema) -> dict[str, tuple[tuple[str, int, bool], ...]]:
	"""What `_LETS` holds for `schema` (26.1059)."""
	found: dict[str, tuple[tuple[str, int, bool], ...]] = {}
	for decl in schema.structs():
		held = []
		for let in decl.lets:
			scalar = let.type_ref.scalar
			assert scalar is not None
			held.append((let.name, scalar.bits, scalar.signed))
		if held:
			found[decl.name] = tuple(held)
	return found


def computable(schema: ast.Schema) -> frozenset[str]:
	"""The codecs `_COMPUTABLE` holds for `schema` (26.1058)."""
	from situc.codegen.c import derived as c_kernels
	from situc.codegen.python import derived as py_kernels
	from situc.codegen.rust import derived as rs_kernels
	derived = {impl.codec for impl in schema.impls()
	           if impl.kind is ast.ImplKind.DERIVED}
	return frozenset(
		decl.name for decl in schema.codecs()
		if decl.name in derived and decl.kernel is not None
		and all(kernels._for_kernel(decl, "situ") is not None
		        for kernels in (c_kernels, rs_kernels, py_kernels)))


def asks(struct: ResolvedStruct, structs: set[str],
		structs_by_name: dict[str, ResolvedStruct] | None = None) -> list[Ask]:
	"""Which members this struct can be asked about, in declaration order.

	`traverse.classify` decides what kind a member is, so the four drivers ask
	about exactly the same members -- the alternative is four lists that agree
	today.
	"""
	found: list[Ask] = []
	structs_by_name = structs_by_name or {}

	# Nothing after a region whose interior has to be walked. Such a region
	# has no computable extent (see `traverse.region_extent`), so no backend
	# can place what follows it -- and asking anyway named accessors that four
	# backends had each, correctly, declined to emit.
	stop = len(struct.entries) + 1
	for index, entry in enumerate(own_entries(struct)):
		# A `sealed` region as well as a `coded` one: both are measured by
		# the same rule and both refuse it for the same interiors.
		if entry.placement.kind in ("coded", "sealed") \
				and _region_walks(struct, entry.placement, structs_by_name) \
				or _cannot_be_measured(entry.placement, structs_by_name):
			stop = index + 1
			break

	for index, entry in enumerate(own_entries(struct)):
		if index >= stop:
			break
		placement = entry.placement
		# A `parameter` occupies no bytes and has no accessor in any
		# backend; it is what the driver hands the view (26.1057).
		if placement.parameter:
			continue
		# How many the frame holds is how many can be stepped over.
		if placement.sized_by == "remaining" \
				and _cannot_be_measured(placement, structs_by_name):
			continue
		kind      = classify(struct, placement, structs)
		local     = c_name(local_name(struct, placement))

		# The gate, which is the security claim of 14.3: the interior cannot
		# be had without a verification token. What every backend can answer
		# is whether it refuses a failed check and admits a passed one.
		#
		# Before the `sealed_by` skip below, because a sealed region names
		# itself there -- the region is `sealed_by` the region -- so asking
		# that question first skipped the one member this probe exists for.
		if placement.kind == "sealed":
			# ...unless the schema waived it. `[allow_unverified_read]` is
			# the one construct whose purpose is to give up this guarantee
			# (14.3), and then there is no gate type and no `_open` to call:
			# the driver named both and did not compile, for the first schema
			# to write the waiver down.
			if placement.unverified_ok:
				# ...and then the interior is read on the plain view, like
				# any other member. It was skipped here and skipped again by
				# the `sealed_by` test below, whose reason -- "the interior
				# is asked about there" -- is true of a gate and false of a
				# waiver, because this branch asked nothing. So the one
				# construct in the language whose purpose is to give up a
				# guarantee had the one interior no backend was ever
				# compared against another on (26.319).
				for inside in _interior_scalars(struct, placement):
					scalar = inside.scalar
					if scalar is None:
						continue
					found.append(Ask(
						Probe.SCALAR,
						c_name(local_name(struct, inside)),
						bits=max(8, scalar.bits), signed=scalar.signed))
				# ...and its arms as arms, which the plain view guards
				# the way it guards a top-level variant's (26.760).
				for name, bits, signed in _gated_arms(struct, placement,
				                                      waived=True):
					found.append(Ask(Probe.ARM_VALUE, name, None, bits,
					                 signed))
				continue
			found.append(Ask(Probe.SEALED, local, None, 0, False,
			                 _gated(struct, placement),
			                 inside_bytes=_gated_bytes(struct, placement),
			                 inside_arms=_gated_arms(struct, placement)))
			continue

		# A member *inside* a sealed region is reached through the gate, which
		# the probe above opens; the interior is asked about there.
		if placement.sealed_by:
			continue

		# A coded region is asked the framing question and not the value one:
		# the bytes are the transform's output, and Python emits no decode at
		# all (0017). Where it ends is still a scan over attacker bytes, and
		# that all four do answer.
		#
		# A region with no delimiter is asked the same question the other way:
		# how many bytes it occupies, which is its interior's extent through
		# the codec's expansion. Only the delimited form was asked, so the
		# other one -- where every backend returned the region's *minimum*,
		# zero, for a region the data sizes -- was compared by nothing
		# (26.35).
		if placement.codec is not None:
			if placement.delimiters:
				found.append(Ask(Probe.DELIMITED, local))
			elif placement.kind == "coded" \
					and placement.size_max_bits is not None \
					and not placement.expansion_open \
					and not _region_walks(struct, placement, structs_by_name):
				# ...and only where the region has a length to hand back. Its
				# extent is its interior's put through the codec's expansion,
				# and an interior that has to be *walked* has none: the walk
				# would read the codec's output as though it were the
				# plaintext. Four backends decline the region there, and this
				# asked for its bytes anyway.
				found.append(Ask(Probe.BYTES, local))
			continue

		# NOTHING CAN PLACE THIS MEMBER, so no backend emits an accessor and
		# a driver naming one is a compile error rather than a comparison.
		# The `since` branch below already guards its own narrower case and
		# says why; this is the general one, asked of `traverse` so the four
		# backends and this generator cannot disagree about it. Two `edges`
		# structs reached it at once and four drivers stopped compiling
		# (26.689).
		if offset_unresolvable(structs_by_name, struct, placement):
			continue

		scalar = placement.scalar

		# A member present only from a given version answers exactly the way a
		# variant's arm does -- an out-parameter and an error in C and C++, a
		# `Result` in Rust, a property that raises in Python -- because it is
		# the same question: is this member in *this* message? The version
		# field is the message's own, so a hostile one decides it.
		if placement.since is not None:
			# Reserved bytes have a check and no accessor (26.1756).
			if placement.kind == "reserved":
				continue
			# ...and exactly one value of it. Whether a member is in this
			# message and whether it is one value or many are two questions,
			# and only the first was being asked: a versioned `u16 data[n]`
			# got the scalar probe, whose `get(view, &held)` is not the
			# indexed `get(view, index)` the emitters wrote, and a versioned
			# `[remaining]` got it for a member that has no value getter at
			# all. Invariant 86 in the one place that reads the layout rather
			# than emitting from it.
			if placement.array_count is not None or data_sized(placement) \
					or placement.sized_by is not None \
					or placement.delimiters:
				continue

			# ...and only at a constant offset. 19.4 says a versioned member
			# has one -- append-only means nothing before it moves -- and the
			# composed space builds structs where that is false anyway, by
			# putting a variable-length run in front. There C and C++ may
			# emit no accessor at all, and a driver naming one is a compile
			# error rather than a comparison. The build still covers those
			# cells; only the value comparison is given up, and only for a
			# shape the language says should not arise.
			if placement.offset_bits is None:
				continue
			if placement.type_name in ("f32", "f64") and scalar is not None:
				found.append(Ask(Probe.ARM_FLOAT, local, bits=scalar.bits))
			elif scalar is not None and not scalar.is_bit_packed \
					and _one_integer(placement.type_name):
				found.append(Ask(Probe.ARM_VALUE, local, None,
				                 max(8, scalar.bits), scalar.signed))
			continue

		# `classify` has no kind for a variant: it has no accessor of its own,
		# and the emitters key on the placement. Its *arms* do have accessors,
		# and which one is reachable is a question about a discriminant the
		# message chose.
		if placement.kind == "variant":
			found.extend(_arms(struct, placement, structs_by_name))
			late = carried_arm(struct, placement)
			if late is not None and _fixed_records(late, structs_by_name):
				found.append(Ask(Probe.RECORD, local, late.array_count,
				                 inner=c_name(late.type_name or "")))
			continue

		if (kind is Member.ARRAY and placement.array_count
		    or kind is Member.VARIABLE) and indexed_elements(placement) \
				and scalar is not None:
			named = placement.type_name in _ENUMS
			if named or not bit_run(placement) and (
					scalar.is_bcd or scalar.kind is ScalarKind.FLOAT
					or _one_integer(placement.type_name)):
				found.append(Ask(
					Probe.LAST, local, placement.array_count,
					max(8, scalar.bits), scalar.signed,
					inner="enum" if named else
					"float" if placement.type_name in ("f32", "f64") else ""))

		if kind is Member.OPAQUE:
			# Asked by nobody until 26.1835, and handed out past the frame.
			found.append(Ask(Probe.BYTES, local))
			continue

		if kind is Member.SCALAR:
			if placement.type_name in ("", None) or scalar is None:
				continue
			# An enum is a different type in each language. A member a
			# marker GOVERNS is not one: it holds a value like any scalar,
			# read in the order the marker states. `placement.marker` names
			# the marker on every member it governs, so this excluded all of
			# them -- every value a TIFF header or a pcap file holds was
			# compared by no differential, which is how a dissector that
			# ignored the marker went unseen (26.963, 26.974).
			if placement.radix is not None:
				continue
			if placement.type_name in ("f32", "f64"):
				found.append(Ask(Probe.FLOAT, local, bits=scalar.bits))
				continue
			if placement.type_name in _ENUMS:
				found.append(Ask(Probe.ENUM, local, bits=max(8, scalar.bits),
				                 signed=scalar.signed))
				continue
			if not _one_integer(placement.type_name):
				continue
			found.append(Ask(Probe.SCALAR, local,
			                 bits=max(8, scalar.bits), signed=scalar.signed))
		elif _fixed_records(placement, structs_by_name):
			found.append(Ask(Probe.RECORD, local, placement.array_count,
			                 inner=c_name(placement.type_name or "")))
		elif kind is Member.ARRAY and scalar is not None \
				and placement.array_count is not None:
			if scalar.bits == BITS_PER_BYTE:
				found.append(Ask(Probe.BYTES, local, placement.array_count))
			elif bit_run(placement) and _one_integer(placement.type_name):
				found.append(Ask(Probe.BIT_RUN, local, placement.array_count,
				                 max(8, scalar.bits), scalar.signed))
			elif not scalar.is_bit_packed \
					and (scalar.is_bcd or _one_integer(placement.type_name)) \
					and placement.array_count > 0:
				# An element wider than a byte is `ValueConverted`, so there is
				# no pointer into it and the accessor takes an index. The first
				# element is always there -- the count is the schema's, not the
				# message's -- so this needs no bounds question, which is what
				# keeps it askable where Rust returns a `Result` and C does
				# not.
				found.append(Ask(Probe.ELEMENT, local,
				                 bits=max(8, scalar.bits),
				                 signed=scalar.signed))
		elif kind is Member.VARIABLE and indexed_elements(placement) \
				and scalar is not None \
				and (scalar.is_bcd or _one_integer(placement.type_name)):
			# Not an enum, for the reason the fixed-count probe above and
			# this module's header give: four languages, four types. It
			# reached Rust's getter as `held as i64` over an `Option`, which
			# did not compile once that getter declared what it returns
			# (26.1013).
			# A run of values the message counts. Not asked for its whole life,
			# and every backend answered it differently: C decoded the values,
			# the other three handed back the raw bytes, and the arithmetic
			# spelling of the count reached C's *scalar* branch and returned
			# the first element with no way to ask for a second.
			found.append(Ask(
				Probe.BIT_RUN if bit_run(placement) else Probe.RUN_ELEMENT,
				local, bits=max(8, scalar.bits), signed=scalar.signed))
		elif kind is Member.VARIABLE and scalar is not None \
				and scalar.bits == BITS_PER_BYTE:
			# Whether a FIELD gives the length or arithmetic over several
			# does. This asked only the first, because "a member sized by
			# arithmetic over other fields -- `u8 data[(len + 1) * 8 - 2]`
			# -- gets no `_len` accessor in C, the count being an expression
			# the caller can evaluate, so there is no fourth spelling to
			# compare". C emits one: `situ_udp_header_payload_len` is right
			# there, and the other three hand back a slice whose length is
			# the same question.
			#
			# What that left uncompared is the worst half of the two. The
			# arithmetic is over ATTACKER bytes and it underflows --
			# `length - 8` on a UDP header declaring 0, `(ihl - 5) * 4` on
			# an IPv4 header declaring 0 -- so the members nothing compared
			# are exactly the ones where four independent clamps could
			# disagree.
			found.append(Ask(Probe.BYTES, local))
		elif (ASKS_STRUCT_RUN_COUNT and kind is Member.VARIABLE
				and placement.type_name in structs
				and placement.array_count is None):
			# A run of STRUCTS the message sizes, which reached no branch
			# at all: `indexed_elements` is false for it and `scalar` is
			# None, so neither of the two above fired and nothing asked
			# it anything. Both of the corpus's `[remaining]` runs of
			# structs are this -- mqtt's `subscribe_body.filters` and
			# `unsubscribe_body.filters` -- so the four backends' walks
			# over them had never been compared.
			#
			# What that cost is measured: the same classification covers
			# a run whose elements are one FIXED size, where the count is
			# a division rather than a walk, and there C answered zero
			# while Python answered None and the other two declined to
			# emit the accessor. The differential reported the cell as
			# `agreed` throughout, because agreement about nothing is
			# what it compares when nobody asks (26.639).
			#
			# `array_count is None` because a count the SCHEMA states is
			# not a number the message chose, which is the sentence the
			# three probes below are written on. C emits it as a macro
			# rather than an accessor, so asking for one named `_count`
			# failed to compile on `edges.pieces.two[2]` -- the first
			# thing this probe did, and the suite caught it.
			found.append(Ask(Probe.COUNT, local))
		elif kind is Member.NESTED and placement.type_name in structs \
				and _nested_is_measurable(placement, structs_by_name):
			# A fixed-size nested struct measures its own constant; a
			# variable one is asked. The count carries which.
			inner_struct = structs_by_name.get(placement.type_name or "")
			fixed = (inner_struct.layout.size_bytes
			         if inner_struct is not None
			         and inner_struct.layout.is_fixed_size else None)
			found.append(Ask(Probe.NESTED, local, fixed,
			                 inner=c_name(placement.type_name or ""),
			                 recursive=is_recursive(
			                     structs_by_name,
			                     placement.type_name or "")))
		elif kind is Member.DELIMITED:
			found.append(Ask(Probe.DELIMITED, local))
			# ...and, where it is a NUMBER, for the number as well. This
			# asked the framing question only, because "its value accessor
			# returns an error in three languages and raises in the fourth,
			# which are four shapes rather than one answer" -- and that is
			# exactly the shape `ARM_VALUE` above already reduces to one
			# line, having been built for a variant's arm. The reason was
			# true when it was written and the machinery arrived later, so
			# nothing compared HTTP's `[min = 200, max = 599]`, SMTP's reply
			# code or any of it across the four.
			if placement.radix is not None and scalar is not None:
				found.append(Ask(Probe.TEXT_VALUE, local, None,
				                 max(8, scalar.bits), scalar.signed,
				                 scaled=placement.scaled))
		elif kind is Member.TEXT_NUMBER:
			# The fixed-width form, which reached no branch at all: cpio's
			# header is thirteen of these and the drivers asked about none
			# of them.
			if scalar is not None:
				found.append(Ask(Probe.TEXT_VALUE, local, None,
				                 max(8, scalar.bits), scalar.signed,
				                 scaled=placement.scaled))
		elif kind is Member.TAG:
			# A sub-byte checksum is one value and every backend reads it
			# with its own bit load, so the driver COMPARES it rather than
			# asking whether a pointer is null: the TAG probe reads `_ptr`,
			# which none of the four emits for a five-bit field (26.371).
			if bit_addressed_tag(placement) and scalar is not None:
				found.append(Ask(Probe.SCALAR, local,
				                 bits=max(8, scalar.bits),
				                 signed=scalar.signed))
			else:
				found.append(Ask(Probe.TAG, local, placement.array_count))
			# And what it says it covers, where it covers a contiguous
			# run -- which is exactly when the four emit `_covered`.
			# Asked of the tag rather than inferred from the layout,
			# because the whole point is that the four disagreed about
			# it while agreeing with the layout they were built from.
			if placement.tag_before or placement.tag_after \
					or placement.tag_message:
				# The message ahead of the tag (26.1050), or its twins after
				# this struct and the whole message (26.1117): a range all
				# four answer from the MESSAGE -- Rust from the bytes it is
				# handed, which is what `before` asks of a driver -- and a
				# sum the two walkers compute (26.1062).
				found.append(Ask(Probe.COVERED_RANGE, local, before=True))
				if placement.tag_codec in _COMPUTABLE \
						and not (placement.size_bits or 0) % 8:
					found.append(Ask(Probe.SUM, local, before=True))
			elif covered_run(struct, placement) is not None:
				found.append(Ask(Probe.COVERED_RANGE, local))
				# A sum over a pseudo-header too, handed the same bytes in
				# all six readers (26.1066) -- where its size is fixed and
				# is the one the schema's walkers are handed.
				ahead = 0
				if placement.tag_prefix is not None:
					ahead = prefix_size(placement, structs_by_name) or 0
					if not ahead \
							or ahead != _schema_prefix_size(structs_by_name):
						ahead = -1
				if placement.tag_codec in _COMPUTABLE and ahead >= 0 \
						and not (placement.size_bits or 0) % 8:
					found.append(Ask(Probe.SUM, local, prefix=ahead))
		elif kind is Member.MARKER:
			found.append(Ask(Probe.MARKER, local))
		elif kind is Member.VARINT:
			# `signed` from the placement, which carries the transform now.
			# This generator takes a resolved schema and no `ast`, so it
			# could not look the declaration up -- and printed a `svar`
			# with `%llu` where the walker printed a signed integer. The
			# two agreed about -39's bits and disagreed about -39
			# (26.687).
			found.append(Ask(Probe.VARINT_RUN if is_varint_run(placement)
			                 else Probe.VARINT, local,
			                 signed=placement.varint_signed))
		elif kind is Member.LOCATED:
			if scalar is not None and scalar.bits == BITS_PER_BYTE:
				found.append(Ask(Probe.LOCATED, local))
			# A struct there, which all four hand back as a run of bytes
			# beside its own view. Both walkers answered it and nothing
			# asked the four, in the construct whose `check` did not
			# compile until 26.1360 and whose bytes Rust read from the
			# wrong place until 26.1362 (26.1374).
			elif placement.type_name in structs \
					and placement.array_count is None \
					and placement.sized_by is None \
					and not data_sized(placement) \
					and not placement.delimiters \
					and placement.repeat_while is None \
					and _nested_is_measurable(placement, structs_by_name):
				found.append(Ask(Probe.LOCATED_STRUCT, local))
			# And its value, which every backend reads since 26.959.
			if located_value(placement):
				assert scalar is not None
				found.append(Ask(Probe.LOCATED_VALUE, local, bits=scalar.bits,
				                 signed=scalar.signed))
		elif kind in (Member.RECORD_RUN, Member.REPEAT_WHILE, Member.TLV,
				Member.INDEXED):
			# Every count is a walk over numbers the message chose: a run's
			# elements, a `tlv` region's items, an `indexed` region's table.
			found.append(Ask(Probe.COUNT, local))
			grammar = placement.tlv_grammar
			if (grammar is not None and grammar.tag_running
					and grammar.identity is not None
					and any(one.name == grammar.identity
					        for one in grammar.tag_running)):
				found.append(Ask(Probe.IDENTITIES, local,
				                 inner = grammar.identity))

	for name, bits, signed in _LETS.get(struct.name, ()):
		found.append(Ask(Probe.LET, name, bits=bits, signed=signed))
	return found


def _nested_is_measurable(placement: Placement,
		structs_by_name: dict[str, ResolvedStruct]) -> bool:
	"""Whether a nested struct has a sub-view to hand back.

	One with no single size is measured from its own bytes, and a struct
	ending in `[remaining]` cannot be: where it ends is where the *frame*
	ends, which its own bytes do not say. Every backend declines the sub-view
	there; this asked for one anyway, which is a driver that does not compile
	and so a schema nobody compares.
	"""
	inner = structs_by_name.get(placement.type_name or "")
	if inner is None:
		return True		# not a struct this walk knows; the caller decides
	return (inner.layout.is_fixed_size
	        or has_computable_extent(structs_by_name, inner))


def _cannot_be_measured(placement: Placement,
		structs_by_name: dict[str, ResolvedStruct]) -> bool:
	"""A struct in the frame, or a run of them, that no backend can step
	over, so that nothing behind it is placed (26.1382)."""
	return placement.kind == "field" and placement.located is None \
		and not _nested_is_measurable(placement, structs_by_name)


def _region_walks(struct: ResolvedStruct, region: Placement,
		structs_by_name: dict[str, ResolvedStruct]) -> bool:
	"""Whether this region's interior puts the members after it out of reach.

	A walk is one way -- `unmeasurable_inside` -- and a SELF-DELIMITING
	interior member is the other (26.575). A varint inside the region
	occupies 1..9 bytes decided by its own bytes, which from outside the
	region are the codec's output, so the exact extent is unknowable and no
	backend places what follows: all four decline the tag and the member
	after it.

	`unmeasurable_inside` is deliberately NOT where this goes, though its
	docstring gives the same reason. That predicate is shared with
	`region_extent`, which answers a different question and answers it
	correctly: the extent IS computable as a BOUND -- `Bounded(3, 11)` for a
	varint plus a `u16` -- and that bound is honest and in the map. What is
	not computable is the exact number, which is why everything after the
	region is `offset=Dynamic`. Widening the shared predicate would have
	turned a true bound into a refusal.

	And a length READ from inside the region is a third way (26.440):
	`u8 n; u16 vals[n]` both sealed puts `n` behind the gate, and the
	arithmetic placing the tag runs on the plain view, where there is none.
	All four decline the tag and what follows it, and this asked for both,
	so the C driver did not compile (26.758). `length_read_inside` is the
	predicate `region_extent` asks, so the two cannot drift (26.759).
	"""
	prefix = region.path + "."
	inside = [entry.placement for entry in struct.entries
	          if entry.placement.path.startswith(prefix)
	          and "." not in entry.placement.path[len(prefix):]
	          and entry.placement.kind != "element"]
	return any(unmeasurable_inside(structs_by_name, placement)
	           or length_is_transform_output(placement)
	           or length_read_inside(struct, region, placement,
	                                 structs_by_name)
	           for placement in inside)


def _tag_accessors(struct: ResolvedStruct) -> dict[str, str]:
	"""Tag name -> the local name its accessors are spelled with.

	`covered_by` carries a tag's BARE name, which is what a tag this struct
	DECLARES is called. A tag contributed by a NESTED struct is not: it sits
	at `whole.piece.part_sig`, and a local name carrying a dot is how this
	pass tells the two apart (26.437).
	"""
	found: dict[str, str] = {}
	for entry in struct.entries:
		placement = entry.placement
		if placement.kind in ("tag", "checksum"):
			# NOT `c_name`d: the dot is the whole signal, and `c_name`
			# turns it into an underscore, which is how the first version
			# of this filter matched nothing.
			found[placement.name] = local_name(struct, placement)
	return found


def writes(struct: ResolvedStruct,
		structs_by_name: dict[str, ResolvedStruct] | None = None) -> list[Ask]:
	"""Which members this struct can be *written*, in declaration order.

	Every backend emits setters and nothing compared them: the drivers read,
	and a schema means the same thing in four languages only if it also means
	the same thing when written. A byte order reversed in one setter, a mask
	off by a bit, a bit-packed field written with a read-modify-write that
	clobbers its neighbour -- none of that is visible from a read pass over
	bytes nobody wrote (26.35).

	The subset is narrow on purpose, and each exclusion is a shape whose
	*probe* would differ rather than whose behaviour would:

	  * `mutate` other than `InPlaceFixed` has no setter at all, which the
	    capability map decides and every backend already obeys;
	  * a covered member's setter takes the message or a dirty word, so the
	    four signatures differ by design (14.2);
	  * a versioned one's refuses, and the read probe already asks that;
	  * an enum takes its own type in two languages and an integer in two;
	  * BCD and fixed point convert on the way in, so a pattern is not a
	    value they can hold.

	A signed member was on that list until 2026-09-04, for a reason that was
	about the pattern rather than the member: `_pattern` produced a value no
	signed field of that width could hold, and `rustc` refused
	`set_poll(239)` on an `i8` outright. It maps the same bits into range
	now, so the byte order still shows and the write is negative -- which is
	the half of the range the old pattern could never reach (26.225).
	"""
	# A field whose value decides where a later member starts writes through
	# a setter that takes the message and bumps its generation (12.3), so its
	# signature is not the ordinary one.
	#
	# The decision layer's answer, not a fourth private copy of it. This read
	# `sized_by` alone, which holds a path and holds nothing for `u8 data[len
	# - 8]`, so it round-tripped members whose setter had the other signature
	# the moment C stopped under-counting them too (26.306).
	drivers = invalidating_members(structs_by_name or {}).get(
		struct.name, set())

	found: list[Ask] = []
	# A tag a NESTED struct contributed is left out of the covered probe,
	# because the four backends do not agree where its dirty bit lives and
	# this pass may only assert agreement that exists. C puts it on the
	# parent as well as the child -- `situ_signed_whole_piece_part_sig_is_dirty`
	# beside `situ_signed_part_part_sig_is_dirty` -- while C++, Rust and
	# Python put it on the child's type alone. Recorded as 26.438; the write
	# is still probed, and the OUTER tag it stales is still asserted, so what
	# is given up here is one claim and not the case.
	named: dict[str, str] = _tag_accessors(struct)

	# The tags whose `_is_dirty` a driver may call. It belongs to the tag's
	# accessor family in all four backends, emitted with the tag's other
	# accessors or not at all, so it exists exactly where the read pass asks
	# the tag: where something can place it. Behind a variant with a run of
	# structs in an arm nothing can, and the drivers asked C for
	# `situ_s_crc_is_dirty` and C++ for `crc_is_dirty`, which neither
	# defines (26.1715). The setter is still there and still marks the bit,
	# so the write is asked and the claim about the bit is not.
	dirty_asked = {entry.placement.name for entry in struct.entries
	               if entry.placement.kind in ("tag", "checksum")
	               and not offset_unresolvable(structs_by_name or {}, struct,
	                                           entry.placement)}

	# Nothing after a region whose interior cannot be measured from outside
	# it: no backend can place what follows, and the read pass stops there
	# for the same reason.
	stop = len(struct.entries) + 1
	for index, entry in enumerate(own_entries(struct)):
		if entry.placement.kind in ("coded", "sealed") \
				and _region_walks(struct, entry.placement,
				                  structs_by_name or {}) \
				or _cannot_be_measured(entry.placement,
				                       structs_by_name or {}):
			stop = index + 1
			break

	for index, entry in enumerate(own_entries(struct)):
		if index >= stop:
			break
		placement = entry.placement
		scalar    = placement.scalar

		if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
			continue
		# A `parameter` is not a field: it occupies no bytes and the caller
		# supplies it, so there is no setter to call and never was one that
		# wrote the right byte. It arrives here with `offset_bits` 0 like
		# anything at the start of its struct, so this asked for
		# `situ_au_e_block_set` -- `entry`'s parameter, reached through a
		# transparent block -- and the C emitter obliged by storing at the
		# nested member's base. 26.818 stopped emitting it; this is the
		# same omission in the second of the two places that had it, and
		# the driver that called it is how the pair was found.
		if placement.parameter:
			continue
		# And where nothing can place the member, whatever `mutate` says.
		# The lattice weakens it to `Immutable` for a codec blocker and has
		# no signal for a variant arm nothing walks, so the read pass's own
		# guard is asked here too rather than trusted to the vector.
		if offset_unresolvable(structs_by_name or {}, struct, placement):
			continue
		if local_name(struct, placement) in drivers:
			continue
		if placement.since is not None:
			continue
		if placement.kind != "field" or scalar is None:
			continue
		# A member placed by `at` has bytes and a value to read and no
		# setter in any backend; writing one asked for `_set` nobody emits.
		if placement.located is not None:
			continue
		if placement.array_count is not None or data_sized(placement):
			continue
		if placement.marker is not None or placement.radix is not None:
			continue
		if scalar.is_bcd or scalar.is_fixed_point:
			continue
		# `_one_integer` and nothing else, packed or not: a bit-packed
		# *enum* is still an enum, and its setter takes the enum type in two
		# languages and an integer in the other two. `leap_indicator : u2`
		# is what caught the first version of this.
		if not _one_integer(placement.type_name):
			continue

		# A covered write is the same write plus a claim: the tag it covers
		# is stale afterwards, which is 14.2's whole point and which each
		# backend spells its own way -- the message in C, C++ and Python, a
		# dirty word in Rust.
		#
		# A *tag* only. `covered_by` also carries an invariant's obligation,
		# spelled `invariant total`, whose recompute is section 16.1's rather
		# than 14.2's and whose accessors are named after the invariant. One
		# question at a time.
		covers = [one for one in placement.covered_by
		          if " " not in one and "." not in named.get(one, one)]
		kind   = Probe.COVERED if covers else Probe.WRITE
		if placement.covered_by and not covers:
			continue		# an invariant's obligation, not a tag's
		found.append(Ask(kind, c_name(local_name(struct, placement)),
		                 _pattern(scalar.bits, scalar.signed), 0,
		                 scalar.signed,
		                 inside=tuple(one for one in covers
		                              if one in dirty_asked)))

	# And a covered field of a *nested* struct, which the loop above cannot
	# see: `own_entries` drops a dotted path. Its setter is on the parent in
	# all four backends -- it was on the parent in C alone until this probe
	# went looking (26.35) -- and the nested type's own setter marks nothing,
	# so this is the only path that keeps the tag honest.
	for entry in struct.entries:
		placement = entry.placement
		scalar    = placement.scalar
		covers    = [one for one in placement.covered_by
		             if " " not in one and "." not in named.get(one, one)]

		if "." not in local_name(struct, placement) or not covers:
			continue
		# Not a field of an *element* of a run. Its setter belongs to the
		# element type, reached through the walk; on the parent it would
		# write element zero under the run's name, which is why no backend
		# emits one any more (invariant 74). This asked for it in C.
		if "[]" in placement.path:
			continue
		# Nor a `parameter`, which occupies no bytes and has no setter
		# anywhere. It arrives with `offset_bits` 0 like anything at the
		# start of its struct, so this asked C for `situ_au_e_block_set` --
		# and C obliged, storing at the nested member's base. 26.818
		# stopped emitting it; this is the same omission in the second of
		# the two places that had it, and the driver asking for a function
		# that no longer exists is how the pair was found.
		if placement.parameter:
			continue
		# Nor a nested member's interior at a dynamic offset, for the
		# reason the `[]` test above gives in its special case: the parent
		# emits offset functions for ITS members, not for the interior of
		# one of them. A static interior it addresses with constants, which
		# is why the test is the offset and not the nesting (26.818).
		if not_written_from_here(struct, structs_by_name or {}, placement):
			continue
		if scalar is None or placement.kind != "field":
			continue
		# A sealed region's interior is reached through the gate, whose type
		# every accessor on it takes. The `SEALED` probe opens one and reads
		# what is inside; writing through a gate is a question of its own.
		if placement.sealed_by:
			continue
		if placement.array_count is not None or placement.sized_by is not None:
			continue
		if not _one_integer(placement.type_name):
			continue
		if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
			continue

		found.append(Ask(Probe.COVERED, c_name(local_name(struct, placement)),
		                 _pattern(scalar.bits, scalar.signed), 0,
		                 scalar.signed,
		                 inside=tuple(one for one in covers
		                              if one in dirty_asked)))

	return found


def _fixed_records(placement: Placement,
		structs: "dict[str, ResolvedStruct]") -> bool:
	"""Whether this is a run of so many records of one size, each reached by
	its index."""
	element = structs.get(placement.type_name or "")
	return element is not None and element.layout.is_fixed_size \
		and bool(placement.array_count) and placement.located is None


def _pattern(bits: int, signed: bool = False) -> int:
	"""A value that fits `bits` and shows a byte order when it does not.

	`0x0123456789ABCDEF` truncated: a `u32` written little end first lands as
	`EF CD AB 89` and big end first as `89 AB CD EF`, and the two are not each
	other reversed by accident.

	**The same bits, read as two's complement, for a signed field.** `0xEF`
	is -17 in an `i8`, and storing -17 lays down `0xEF` -- so the byte-order
	property the pattern exists for is untouched, and the write is a negative
	one, which is the half of the signed range a positive pattern never
	reaches. Signed members were excluded from this pass outright until
	2026-09-04 on the ground that "a signed one needs a value in range";
	that is true of the *pattern*, not of the member, and mapping it is a
	line (26.225).
	"""
	raw = 0x0123456789ABCDEF & ((1 << bits) - 1)
	if signed and raw >= (1 << (bits - 1)):
		return raw - (1 << bits)
	return raw


def _arms(struct: ResolvedStruct, variant: Placement,
		structs_by_name: dict[str, ResolvedStruct] | None = None) -> list[Ask]:
	"""A variant's arms: is this one the arm the discriminant selects?

	The reachability is the question. Every backend refuses the arm that is
	not present -- an error in three languages and an exception in the fourth
	-- and what has to agree is *which* arm each of them says is there, for a
	discriminant the message chose. `example/dnsname`'s label is the one
	variant in the tree, and its reserved forms are what a hostile name is
	made of.
	"""
	found: list[Ask] = []

	for _, member in arm_members(struct, variant):
		# `default: error` names no member: there is no arm to reach, and the
		# refusal is `validate`'s to report.
		if member is None:
			continue

		member = opaque_as_bytes(member)
		local  = c_name(local_name(struct, member))
		scalar = member.scalar
		if member.name.startswith(HELD) \
				and keeps_its_accessors(structs_by_name or {}, member) \
				and member.radix is None:
			# Its member's own accessors, each asking the version. A count
			# the schema fixes is a constant in each, and not asked.
			if member.array_count is not None:
				continue
			found.append(
				Ask(Probe.ARM_VALUE, local, None, 64, member.varint_signed)
				if member.varint is not None and not is_varint_run(member)
				else Ask(Probe.ARM_COUNT, local))
			continue
		if scalar is None:
			# A struct arm, asked what a nested member is: whether a
			# sub-view can be made, and how many bytes it holds. Asked by
			# nobody until the walkers could answer it, so the four
			# split on mqtt's SUBSCRIBE arm with no one to see (26.1502).
			# Not a recursive arm, where the four still disagree and
			# the split is not attributed (26.1466's open half); not
			# one taking arguments, which the probe hands no struct.
			inner = (structs_by_name or {}).get(member.type_name or "")
			# Nor an empty one, mqtt's `nothing`: it holds no bytes, and
			# what it was asked was where a member after an overrun
			# sits, which C saturates on purpose (26.27).
			# And one struct, not a run of them: edges' `piece recs[n]`
			# has no view in any backend, and asking named one.
			one = (member.array_count is None and member.sized_by is None
			       and not data_sized(member) and not member.delimiters
			       and member.repeat_while is None)
			# Nor one placed by `at`, whose view is the message's and
			# takes it, which this probe does not hand: C's driver did
			# not compile (26.1607).
			if inner is not None and one and not member.arguments \
					and member.located is None \
					and not (inner.layout.is_fixed_size
					         and inner.layout.size_bytes == 0) \
					and not arguments(inner) \
					and _nested_is_measurable(member, structs_by_name or {}) \
					and not is_recursive(structs_by_name or {},
					                     member.type_name or ""):
				fixed = (inner.layout.size_bytes
				         if inner.layout.is_fixed_size else None)
				found.append(Ask(Probe.NESTED, local, fixed,
				                 inner=c_name(member.type_name or ""),
				                 windowed=variant.sized_by is not None
				                 or variant.size_expr is not None
				                 or variant.size_ast is not None))
			elif inner is not None and not one and not member.arguments \
					and not arguments(inner) and member.located is None \
					and own_variant_of(struct, member) is not None \
					and not (inner.layout.is_fixed_size
					         and inner.layout.size_bytes == 0) \
					and (inner.layout.is_fixed_size or steps_over(
						structs_by_name or {}, member, inner)):
				found.append(Ask(Probe.ARM_RECORDS, local,
				                 inner.layout.size_bytes
				                 if inner.layout.is_fixed_size else None,
				                 inner=c_name(member.type_name or "")))
			continue
		# `data_sized` as well as the two spellings that name a count, or the
		# arithmetic form of a byte run falls past this to the scalar probe --
		# which asks a getter that takes an out-parameter of a member whose
		# accessor is a pointer and a length. The same missing spelling, in
		# the file whose job is to ask four backends one question.
		# A DELIMITED arm, at ANY element width, and before the clauses
		# below because it is not a question about width (26.423, 26.431).
		# Every backend gives such an arm the same span-shaped accessors --
		# `_len`, `_span`, `_terminated` and a pointer-and-length getter --
		# whether it is `u8 line[] until "\n"` or `decimal u32 code[]
		# until " "`, because what the scan finds is bytes either way.
		#
		# It named no count at all, so it fell past every clause here to
		# the scalar probe and the driver asked for a `_get` taking an
		# out-parameter of a member whose accessor is a pointer and a
		# length. It did not compile, which is the good outcome; what it
		# means is that the four backends were never asked about a
		# delimited arm at all, and the differential that would have caught
		# the arm answering ONE BYTE could not run.
		#
		# The width gate this used to sit behind was wrong for the same
		# reason the clause it was bolted onto is about runs with a count:
		# a delimited arm HAS no count, so neither test describes it.
		# A `pad_to(n)` ARM has no accessor in any backend (26.848), and
		# asking for one named a function nothing defines -- which is
		# f2be5841's failure in another construct. Before that it was
		# worse: the four DID emit one, reading one byte of a span they
		# bounds-checked whole, and this probe compared it and found them
		# agreed.
		if member.pad_to is not None:
			continue

		# A `[since]` number written as text has its member's accessor, which
		# refuses an older message (26.1792).
		if member.radix is not None and member.name.startswith(HELD):
			found.append(Ask(Probe.TEXT_VALUE, local, None,
			                 max(8, scalar.bits), scalar.signed,
			                 scaled=member.scaled))
			continue

		if member.delimiters:
			found.append(Ask(Probe.ARM_BYTES, local))
			continue

		# A FIXED-WIDTH text number arm, which is the delimited one above
		# with a width instead of a scan -- and the only thing the two have
		# in common here. All four backends decline it in words, "`code` is
		# not a shape this backend reaches into yet", emitting just the
		# infallible `_value` helper that the offset arithmetic AFTER the
		# arm needs. There is no member accessor to ask.
		#
		# It fell past every clause to the scalar probe, so the driver named
		# a getter nothing defines and did not compile: measured on
		# `case 1: decimal u32 code[3] [min = 200, max = 599]`, where cc
		# refused `situ_arms_body_code_get` and helpfully offered
		# `situ_arms_body_other_get` instead. Not compiling is the good
		# outcome; what it means is that the construct cannot be compared
		# four ways AT ALL, so a differential could not have caught
		# anything about it -- which is how 26.850's gap in six readers got
		# to stay invisible.
		#
		# Nothing in the corpus changes: its one text-number arm,
		# `edges.wide_delim_arm.held.code`, is delimited and is taken by
		# the branch above.
		if member.radix is not None:
			continue

		if scalar.bits == BITS_PER_BYTE \
				and (member.sized_by is not None
				     or member.array_count is not None
				     or data_sized(member)):
			found.append(Ask(Probe.ARM_BYTES, local))
		elif member.type_name in ("f32", "f64"):
			if member.array_count is None and not data_sized(member):
				found.append(Ask(Probe.ARM_FLOAT, local, bits=scalar.bits))
		elif indexed_elements(member) \
				and (member.array_count is not None or data_sized(member)):
			# An arm that is a *run* of wide values. This asked it the scalar
			# question -- a getter with no index -- so the driver named a
			# function no backend emits and did not compile, for a shape no
			# schema here had. All four declined the arm itself as well, two
			# of them silently.
			if bit_run(member):
				if _one_integer(member.type_name):
					found.append(Ask(Probe.ARM_BIT_RUN, local, None,
					                 max(8, scalar.bits), scalar.signed))
				continue
			# Rust hands an enum's element back as its name or none, so no
			# number of it is compared: how many there are.
			found.append(Ask(Probe.ARM_COUNT, local)
			             if member.type_name in _ENUMS else
			             Ask(Probe.ARM_ELEMENT, local, None,
			                 max(8, scalar.bits), scalar.signed))
		elif not scalar.is_bit_packed and _one_integer(member.type_name):
			found.append(Ask(Probe.ARM_VALUE, local, None,
			                 max(8, scalar.bits), scalar.signed))
		elif not scalar.is_bit_packed and member.type_name in _ENUMS:
			# `inner` names the enum: C and C++ write it through a pointer
			# or a reference of its own type (26.1371).
			found.append(Ask(Probe.ARM_VALUE, local, None,
			                 max(8, scalar.bits), scalar.signed,
			                 inner=member.type_name or ""))

	return found


def _interior_scalars(struct: ResolvedStruct,
		region: Placement) -> list[Placement]:
	"""Plain scalars inside a region, in declaration order.

	Only the scalars: a `[secret]` member has no debug accessor at all by
	design (14.6). A byte run inside a gate is `inside_bytes`, asked
	separately and answered by all four.

	This sentence said from 2026-08-02 to 2026-09-25 that the four spellings
	"have not been checked against each other yet". They were checked on
	2026-09-09, by the commit that added `inside_bytes` -- which quoted this
	wording in that field's own comment and left this copy standing.

	Split out from `_gated` when a second caller appeared. A waived region has
	no gate to read its interior through, and its members are read on the
	plain view instead -- a different probe over the same set, which is
	exactly the shape that ends with two lists disagreeing about what "the
	interior" means if each has its own copy of these filters.
	"""
	found: list[Placement] = []

	# Nothing after a SELF-DELIMITING interior member (26.575). A varint
	# inside the region occupies 1..9 bytes its own bytes decide, so every
	# member after it sits at an offset no backend resolves and all four
	# decline it -- asking anyway named `situ_<s>_<region>_<member>_get`,
	# which the headers do not declare, and the four-way driver is
	# compiled. `asks` stops at the region for the same reason one level
	# out; this is that stop inside it.
	stop = False
	past = False

	for entry in struct.entries:
		placement = entry.placement
		if placement.sealed_by != region.name:
			continue
		past = past or a_variant_chosen_inside(struct, placement)
		if placement.kind != "field":
			continue
		if stop:
			continue
		if length_is_transform_output(placement):
			stop = True
			continue
		past = past or _no_way_past(struct, region, placement)
		if past and placement.offset_bits is None:
			continue
		# Not a field of an *element* of a run: that belongs to the element
		# type, and the accessor three backends emitted for it on the gate
		# read element zero under the run's name. They stopped emitting it;
		# this stopped asking.
		if "[]" in placement.path:
			continue
		# `data_sized` as well as the two spellings that name a count: a run
		# sized by arithmetic is neither, so `u16 run[n + 1]` inside a gate
		# reached this list and the probe called its indexed getter with no
		# index. The same missing spelling `traverse.data_sized` was written
		# for, in the one file whose whole job is to ask four backends the
		# same question.
		if placement.scalar is None or placement.array_count is not None \
				or placement.sized_by is not None or data_sized(placement):
			continue
		if placement.scalar.is_bit_packed or placement.scalar.is_bcd:
			continue
		if not _one_integer(placement.type_name):
			continue
		if any(attr.name == "secret" for attr in placement.attrs):
			continue
		# An ARM is asked as one, by `_gated_arms`: its accessor refuses
		# when another arm is present, which a plain read cannot print.
		if arm_of(struct, placement) is not None \
				or not_the_gates_to_read(struct, placement):
			continue
		# ...and so is a member present from a version (26.764).
		if placement.since:
			continue

		found.append(placement)

	return found


def _named_inside(struct: ResolvedStruct, region: Placement,
		placement: Placement) -> bool:
	"""Whether what counts this run is itself inside the region.

	Resolved where the run is, which is not always the region: a run in a
	NESTED struct inside it names its own struct's field, and checking
	`<region>.len` for `p.body[len]` found nothing and asked a run C
	declines (26.761). `remaining` is the frame's."""
	names = ({placement.sized_by} if placement.sized_by is not None
	         else set(re.findall(r"[A-Za-z_][\w.]*",
	                             placement.size_expr or "")))
	parent = placement.path.rsplit(".", 1)[0]
	inside = {entry.placement.path for entry in struct.entries
	          if entry.placement.sealed_by == region.name}
	return any(f"{parent}.{name}" in inside
	           or f"{struct.name}.{region.name}.{name}" in inside
	           for name in names - {"remaining"})


def _no_way_past(struct: ResolvedStruct, region: Placement,
		placement: Placement) -> bool:
	"""Whether a gate may not know what follows this member: a nested struct
	of no one size, which no backend measures through the gate (26.1830), and
	a run counted inside the region, which C does not, nor on the
	plain view of one waived (26.1833)."""
	if _named_inside(struct, region, placement):
		return True
	return placement.scalar is None and placement.varint is None \
		and placement.type_name is not None and not placement.is_fixed_size \
		and arm_of(struct, placement) is None \
		and not not_the_gates_to_read(struct, placement)


def _gated_arms(struct: ResolvedStruct, region: Placement,
		waived: bool = False) -> tuple[tuple[str, int, bool], ...]:
	"""The scalar arms inside a sealed region, as the names they carry on
	the gate -- or on the view, where the gate is `waived` -- with their
	width and sign.

	The shape each backend's `_gated_arm` emits a guarded accessor for: a
	scalar at a constant offset, with no `[since]`, in a variant whose
	arm has a test to write (26.760). Anything else is declined by all
	four in words, and so not asked. A scalar present from a version is
	asked the same way, being the same question about a member that may
	not be there (26.764).
	"""
	found: list[tuple[str, int, bool]] = []
	for entry in struct.entries:
		placement = entry.placement
		scalar    = placement.scalar
		if placement.sealed_by != region.name or placement.kind != "field":
			continue
		held = arm_of(struct, placement)
		if scalar is None:
			continue
		if held is not None:
			variant, arm = held
			if arm.value is None and not matched_values(variant):
				continue
			if placement.since or not_the_gates_to_read(struct, placement):
				continue
		elif not placement.since or not placement.version_field \
				or not_the_gates_to_read(struct, placement):
			continue
		if placement.offset_bits is None \
				or placement.array_count is not None \
				or placement.sized_by is not None or data_sized(placement) \
				or placement.delimiters:
			continue
		if scalar.is_bit_packed or scalar.is_bcd \
				or not _one_integer(placement.type_name):
			continue
		if any(attr.name == "secret" for attr in placement.attrs):
			continue
		# On the gate the region's name is the gate's; a waived region's
		# members are the view's own, and keep it.
		local = c_name(local_name(struct, placement))
		found.append((local if waived else local[len(c_name(region.name)) + 1:],
		              max(8, scalar.bits), scalar.signed))
	return tuple(found)


def _gated_bytes(struct: ResolvedStruct,
		region: Placement) -> tuple[tuple[str, int | None], ...]:
	"""Byte runs inside a region, as the names they carry on the gate, each
	with its count where the schema fixes one.

	The length is the comparable answer and the last byte is what catches an
	offset that disagrees while the length happens to match. Secrets are out
	for the reason they are out of `_interior_scalars`: 14.6 emits no reader
	for one at all.

	**Every run all four read** (26.750, 26.752): a fixed one, one sized by
	fields outside the region -- by one field or an expression, like
	`fragment[length - 24]` in dtls -- and a `[remaining]` one. A run sized
	from a field INSIDE the region is declined by C, so it is not asked.
	26.750 left out the fixed and `[remaining]` runs because Python declined
	the first and C++ the second; both read them now.
	"""
	found: list[tuple[str, int | None]] = []
	past = False
	for entry in struct.entries:
		placement = entry.placement
		scalar    = placement.scalar
		if placement.sealed_by != region.name:
			continue
		past = past or a_variant_chosen_inside(struct, placement)
		if placement.kind != "field":
			continue
		past = past or length_is_transform_output(placement) \
			or _no_way_past(struct, region, placement)
		if (past and placement.offset_bits is None) or "[]" in placement.path:
			continue
		# An arm, or a member of one, has no plain gated reader (26.763).
		if arm_of(struct, placement) is not None \
				or not_the_gates_to_read(struct, placement):
			continue
		if scalar is None or scalar.bits != BITS_PER_BYTE:
			continue
		if placement.array_count is None and not data_sized(placement):
			continue
		if any(attr.name == "secret" for attr in placement.attrs):
			continue
		if _named_inside(struct, region, placement):
			continue

		found.append((c_name(local_name(struct, placement))
		              [len(c_name(region.name)) + 1:], placement.array_count))

	return tuple(found)

def _gated(struct: ResolvedStruct, region: Placement) -> tuple[str, ...]:
	"""Those scalars as the names they carry ON THE GATE.

	Which is the member's local name with the region's stripped:
	`packet.sealed.inner_kind` is `inner_kind` on the gate in three backends,
	and `sealed_inner_kind` only in C, where there are no scopes to put it in.
	The caller spells that difference.
	"""
	return tuple(c_name(local_name(struct, placement))
	             [len(c_name(region.name)) + 1:]
	             for placement in _interior_scalars(struct, region))


def _word(bits: int) -> int:
	"""The C integer an accessor hands a value of this width out in: a
	`u24` arm was asked for a `uint24_t` (26.1378)."""
	return next(wide for wide in (8, 16, 32, 64) if bits <= wide)


def _one_integer(name: str | None) -> bool:
	"""Whether a type is one integer in every backend, and in both walkers.

	Asked of the type table. It was a list of names here, and what a list
	forgets is compared by nothing: BCD until 26.222, floats until 26.1352,
	fixed point until 26.1358, and `u1` -- its range began at two -- `bool`
	and `byte` until 26.1372, which were 78 members of the corpus. An enum
	is no scalar's name and has a probe of its own; an `f32` or `f64` is not
	an integer and has another."""
	try:
		scalar = lookup(name or "")
	except WidthError:
		return False
	return scalar is not None and not (
		scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64))


def _acquirable(resolved: ResolvedSchema) -> list[ResolvedStruct]:
	"""Every struct a driver could acquire, before asking what it needs.

	Split out of `structs_of` so that what the harness COMPARES and what it
	DECLINES are two halves of one population rather than two lists built
	from two conditions. A struct held out here was never in the harness at
	all -- a register is a bus transaction rather than bytes off a wire, and
	a zero-length struct is every buffer at once -- so it is not something
	the harness skipped, and no note below names it.
	"""
	order = containment_order(resolved.structs, sorted(resolved.structs))
	return [resolved.structs[name] for name in order
	        if resolved.structs[name].layout.register is None
	        and resolved.structs[name].layout.is_byte_sized
	        and not (resolved.structs[name].layout.is_fixed_size
	                 and resolved.structs[name].layout.size_bytes == 0)]


def skipped_of(resolved: ResolvedSchema) -> list[ResolvedStruct]:
	"""The acquirable structs this harness reads with arguments of its own
	(`argued`) and otherwise declines, in the same order.

	A driver's whole input is one hex string on argv. A `parameter` is a
	fact the caller supplies and the message does not carry (0050), so
	there is nothing in that hex string to hand the view constructor, and an
	invented argument is a view over the wrong bytes reported confidently.

	Per struct, where `traverse.parameters` is per schema -- which is the
	whole difference between declining a file and skipping a struct. The
	question stays local because a struct kept here reaches one held out
	only as a member naming its arguments (0068), which the struct's own
	accessors hand on.

	Skipped rather than the file declined, which is the shape `c/fuzz.py`
	already uses for the structs it cannot handle (26.402). What is still
	left out is the write pass and `required` over prefixes, and the drivers
	print that so the gap is in the harness's own output rather than in
	nobody's.
	"""
	return [struct for struct in _acquirable(resolved)
	        if arguments(struct)]


def structs_of(resolved: ResolvedSchema) -> list[ResolvedStruct]:
	"""Every struct this harness compares over a whole buffer.

	`_acquirable` less `skipped_of`, and the refusal below is why the
	subtraction is guarded HERE rather than in `generate`. An empty result
	used to mean one thing -- this schema has no struct a driver can
	acquire, which is `std/codecs.situ` -- and `fourway.build` turns that
	into "nothing to compare, carry on". With a skip in the way it could
	also mean "everything it had was skipped", and the caller cannot tell
	the two apart: it would report a schema swept over a harness that had
	been emptied. `generate` is never reached for such a schema, so a guard
	there would not fire.

	The precedent is `c/fuzz.py`'s filter, and so is the warning its comment
	carries: `example/protobuf` was filtered out of fuzzing entirely, and
	the harness still compiled, still ran under the smoke test, and
	exercised nothing -- 16 million executions at coverage 1. A per-struct
	skip that can empty the artifact has to fail rather than shrink.

	The line is drawn at the struct population rather than at a probe count,
	because a struct that is kept always compares something: `no-view` or
	`validate`, in four languages, whatever else it has.
	"""
	acquirable = _acquirable(resolved)
	kept       = [struct for struct in acquirable
	              if not arguments(struct)]
	if acquirable and not kept:
		raise _nothing_to_compare(acquirable)
	return kept


def _nothing_to_compare(acquirable: list[ResolvedStruct]) -> SituError:
	"""The refusal `structs_of` raises when the skip empties the harness.

	Blames the first parameter of the first struct, which is where
	`codegen.refuse_parameters` pointed while this generator declined the
	whole file -- so a reader who met that refusal and meets this one is
	sent to the same member.
	"""
	struct = acquirable[0]
	held   = arguments(struct)[0]
	return error(
		f"`parameter {held.name}` in `{struct.name}`: every struct this "
		f"harness could compare takes an argument",
		held.span,
		"nothing would be left to compare",
		[
			"the four-way driver's whole input is one hex string on argv, "
			"so it has no argument to hand a view constructor "
			"(decision 0050)",
			"a struct that takes one is skipped and the drivers say which, "
			"but a harness with every struct skipped compiles, runs, and "
			"compares nothing -- which a sweep reports as a pass "
			"(project.md 26.402)",
			"`situc build` does take its arguments; what declines here is "
			"the cross-backend differential, which builds calls of its own",
		])


def _skip_notes(resolved: ResolvedSchema) -> list[str]:
	"""One line per skipped struct, printed by every driver before its
	first section.

	Printed rather than only left as a comment in the source, and that is
	the load-bearing half: what this harness IS is a diff of four outputs,
	so a note in the output is read by whoever reads the harness at all,
	while a comment is read by whoever opens the generated file -- nobody,
	while the sweep is green.

	The four spell it from this one list, so their agreeing about WHICH
	structs is construction rather than evidence. What the diff does catch
	is a renderer that learned the filter and forgot the note.

	`-- ` because that is what a line ABOUT a struct looks like here --
	`-- frame`, `-- write frame` -- and a member is free to be called
	`skipped`, whose probe line would otherwise read as this one.
	"""
	return [f"-- skipped {struct.name}: takes a parameter (0050);"
	        f" read with {_shown(argued(struct))}, neither written nor framed"
	        for struct in skipped_of(resolved)]


def argued(struct: ResolvedStruct) -> list[tuple[str, int]]:
	"""The arguments every driver hands a struct that takes them, so its
	`validate` is compared at least (26.1051).

	One value per argument, the same in all four: its `[min]` where it
	states one, else 1, held under its `[max]`. Invented, which the note
	says -- and a verdict over invented arguments is still a verdict four
	readers have to agree on. What this caught first: Rust checked a
	parameter's own bound against the byte at its nominal offset, which
	is the next member's, and Python against a property that does not
	exist, while C and C++ checked nothing, as 26.805 settled.
	"""
	found: list[tuple[str, int]] = []
	for held in arguments(struct):
		value, ceiling = 1, None
		for attr in held.attrs:
			if isinstance(attr.value, ast.IntLiteral):
				if attr.name == "min":
					value = attr.value.value
				elif attr.name == "max":
					ceiling = attr.value.value
		if ceiling is not None:
			value = min(value, ceiling)
		found.append((held.name, value))
	return found


def _shown(values: list[tuple[str, int]]) -> str:
	return ", ".join(f"{name} = {value}" for name, value in values)


def generate(schema: ast.Schema, resolved: ResolvedSchema, target: str,
		prefix: str = "situ") -> str:
	"""A driver in `target` that prints what this schema says about a buffer.

	Argv is one hex string. Every struct this harness compares gets a
	section: a header line naming it, then one line per probe, or `no-view`
	where the frame is refused. The four drivers print the same text for the
	same bytes, or one of them is wrong.

	Ahead of the first section, a `-- skipped <name>` line for each struct
	it declines -- so what it did NOT compare is in the same output as what
	it did.
	"""
	# The C++ and Rust drivers spell a member as their accessors do.
	from situc.codegen import mangle
	mangle.use(schema, resolved)
	# A struct taking a `parameter` is SKIPPED rather than the schema
	# declined: `structs_of` holds it out, each driver prints a line saying
	# which, and a schema whose every acquirable struct takes one is refused
	# there rather than emitted as a harness that compares nothing (26.402).
	#
	# `schema` is unread and still taken. The signature is the one every
	# generator here has, three callers pass it positionally, and comparing
	# an argument -- which all four backends can now be handed -- needs it
	# back rather than needing it removed.

	global _COMPUTABLE, _LETS, _ENUMS
	_COMPUTABLE = computable(schema)
	_LETS = lets_of(schema)
	_ENUMS = frozenset(decl.name for decl in schema.enums())
	try:
		return _render(schema, resolved, target, prefix)
	finally:
		_COMPUTABLE = frozenset()
		_LETS = {}
		_ENUMS = frozenset()


def _render(schema: ast.Schema, resolved: ResolvedSchema, target: str,
		prefix: str) -> str:
	stated = {name: count for name in resolved.structs
	          if (count := len(traverse.messages(schema, name)))}
	if target == "c":
		return _with_argument_tails(_c(resolved, prefix, stated),
		                            _c_argument_tails(schema, resolved, prefix),
		                            resolved)
	renderer = {
		"cpp": _cpp, "rust": _rust, "python": _python,
	}[target]
	return renderer(resolved, prefix, stated)


def _c_argument_tails(schema: ast.Schema, resolved: ResolvedSchema,
		prefix: str) -> dict[str, list[str]]:
	"""Each generated C function that takes a struct's arguments, and their
	names in order (26.1057).

	Read off the header the C backend wrote rather than decided again here:
	C hands an argument only to the accessors whose bodies read one
	(`_argument_tail_in`), so whether a call takes the tail is a fact about
	the emitted text, and a second derivation of it is a second answer."""
	from situc.codegen.c import generate as generate_c
	built = generate_c(schema, resolved, "unit", prefix=prefix)
	text  = "\n".join(built.files().values())
	found: dict[str, list[str]] = {}
	for name, params in re.findall(
			rf"\b({re.escape(prefix)}_\w+)\(([^;{{()]*)\)\s*[;{{]", text,
			re.S):
		names = [re.split(r"[\s*]+", one.strip())[-1]
		         for one in params.split(",") if one.strip()]
		# Every parameter, not the trailing ones: an element getter takes
		# its arguments BEFORE the index -- `get(view, arg_n, index)` --
		# and a tail read from the end stopped at `index`, so a run of
		# numbers its struct's argument counts was called without it and
		# the driver did not compile (26.1345).
		if any(one.startswith("arg_") for one in names):
			found[name] = names
	return found


def _with_argument_tails(text: str, tails: dict[str, list[str]],
		resolved: ResolvedSchema) -> str:
	"""Every call to a function in `tails`, handed the argued values."""
	if not tails:
		return text
	values = {f"arg_{c_name(name)}": value
	          for struct in skipped_of(resolved)
	          for name, value in argued(struct)}
	pattern = re.compile(r"\b(" + "|".join(
		re.escape(name) for name in sorted(tails, key=len, reverse=True))
		+ r")\(")
	# Every closing parenthesis first, then the insertions from the end, so
	# a call inside another's arguments moves nothing still to be placed.
	edits: list[tuple[int, int, str]] = []
	for found in pattern.finditer(text):
		depth, end = 1, found.end()
		splits = []
		while depth:
			if text[end] == "(":
				depth += 1
			elif text[end] == ")":
				depth -= 1
			elif text[end] == "," and depth == 1:
				splits.append(end)
			end += 1
		inner = text[found.end():end - 1]
		bounds = [found.end(), *[at + 1 for at in splits], end]
		given = [text[bounds[at]:bounds[at + 1] - 1].strip()
		         for at in range(len(bounds) - 1)] if inner.strip() else []
		params = tails[found.group(1)]
		plain = [one for one in params if not one.startswith("arg_")]
		if len(given) != len(plain):
			continue		# already handed, or not a call of this shape
		handed = iter(given)
		rebuilt = ", ".join(str(values.get(one, 1)) if one.startswith("arg_")
		                    else next(handed) for one in params)
		edits.append((found.end(), end - 1, rebuilt))
	for start, close, rebuilt in sorted(edits, reverse=True):
		text = text[:start] + rebuilt + text[close:]
	return text


#: How many prefixes of the buffer each `required` line answers for: every
#: one from 0 to this, then the whole buffer if it is longer. A fuzz input
#: runs to kilobytes and every prefix walks the struct again, so all of
#: them would be the harness spending its budget on one quadratic loop.
FRAMING_PREFIXES = 64


def framed(resolved: ResolvedSchema) -> set[str]:
	"""The structs whose `required` every driver asks, over prefixes.

	26.725 measured that this file -- the corpus differential, and the
	source of the C++ fuzz harness -- mentioned neither `required` nor
	`framed`, so the framing layer, with seven records against it in two
	weeks, was compared across the four by nothing that runs over the
	corpus. `test_four_backends_frame_alike.py` did it from probes of its
	own; this puts it where every real message and every fuzz input goes.

	`frame.framed_structs` decides, because it is what the frame layer's
	Reader is built from and what C's `_required` asks first (26.729); a
	struct taking a `[stream]` argument takes it on `required` too, and
	calling one would mean inventing a value the schema says is
	negotiated. Measured when written: over the corpus this is every
	struct the four emit a bytes-only `required` for and the differ
	compares, 222 of them, and the four emit it for the same ones. 221
	since 26.745 stopped framing a run whose condition reads `remaining`.

	The line opens `required()`, which no member can be called: the walker
	comparison keys lines by their first word, and a member named
	`required` would otherwise be compared against this line.
	"""
	compared = {struct.name for struct in structs_of(resolved)}
	return {struct.name for struct in framed_structs(resolved)
	        if not arguments(struct) and struct.name in compared}


# -- C ---------------------------------------------------------------------


def _c_framing(prefix: str, name: str) -> list[str]:
	"""One `required` line: an answer per prefix, each in a buffer of
	exactly its own length, so a read past it is a sanitizer's finding
	rather than a read of the slack behind it (26.725)."""
	required = ident(prefix, name, "required")
	return [
		"\t{",
		"\t\tuint32_t k;",
		'\t\tprintf("required()");',
		"\t\tfor (k = 0u; k <= n; k++) {",
		"\t\t\tuint8_t   *part;",
		"\t\t\tuint32_t   need = 0u;",
		"\t\t\tsitu_err_t got;",
		"",
		f"\t\t\tif (k > {FRAMING_PREFIXES}u && k != n) {{",
		"\t\t\t\tcontinue;",
		"\t\t\t}",
		"\t\t\tpart = (uint8_t *)malloc(k != 0u ? k : 1u);",
		"\t\t\tif (part == NULL) { return 3; }",
		"\t\t\tmemcpy(part, raw, k);",
		f"\t\t\tgot = {required}(part, k, &need);",
		"\t\t\tfree(part);",
		"\t\t\tif (got == SITU_OK) {",
		'\t\t\t\tprintf(" *%u", (unsigned)need);',
		"\t\t\t} else if (got == SITU_ERR_TRUNCATED) {",
		'\t\t\t\tprintf(" %u", (unsigned)need);',
		"\t\t\t} else {",
		'\t\t\t\tprintf(" x");',
		"\t\t\t}",
		"\t\t}",
		'\t\tprintf("\\n");',
		"\t}",
	]


def _c_messages(prefix: str, name: str, stated: dict[str, int]) -> list[str]:
	"""Which of a struct's `when`s hold, asked beside its verdict and whatever
	that is. A rule reads through accessors of its own, and where the verdict
	fails first nothing of them was compared: Python opened a struct over
	fewer bytes than one takes, and C read past the message (26.2010)."""
	if name not in stated:
		return []
	return [
		f"\t\t\tuint32_t held[{stated[name]}];",
		"\t\t\tsize_t   count = 0u;",
		"",
		f"\t\t\t{ident(prefix, name, 'messages')}(view, held,"
		f" {stated[name]}u, &count);",
		'\t\t\tprintf("messages");',
		"\t\t\tfor (size_t k = 0u; k < count; k++) {",
		'\t\t\t\tprintf(" %u", (unsigned)held[k]);',
		"\t\t\t}",
		'\t\t\tprintf("\\n");',
	]


def _c(resolved: ResolvedSchema, prefix: str,
		stated: dict[str, int]) -> str:
	lines = [
		"/* Generated by situc: what this schema says about a buffer. */",
		"#include <stdio.h>",
		"#include <stdlib.h>",
		"#include <string.h>",
		"",
		'#include "unit.h"',
		"",
		"int main(int argc, char **argv)",
		"{",
		"\tuint8_t *raw;",
		"\tuint32_t n = 0;",
		"\tsitu_msg_t msg;",
		"",
		"\tif (argc != 2) { return 2; }",
		"",
		"\t/* Exactly the message, not a buffer with the message at the",
		"\t * front. A `static uint8_t raw[4096]` holding a 40-byte draw",
		"\t * gives an accessor 4056 bytes of slack to run into, and a read",
		"\t * past the frame that lands there is a valid read of a valid",
		"\t * object -- invisible to a sanitizer as well as to a segfault.",
		"\t * The fuzz harnesses had the same buffer and the same blind",
		"\t * spot; this is the other instrument (26.317). */",
		"\tn   = (uint32_t)(strlen(argv[1]) / 2u);",
		"\traw = (uint8_t *)malloc(n != 0u ? n : 1u);",
		"\tif (raw == NULL) { return 3; }",
		"\tfor (n = 0; argv[1][n * 2] != '\\0'; n++) {",
		"\t\tchar pair[3] = { argv[1][n * 2], argv[1][n * 2 + 1], '\\0' };",
		"\t\traw[n] = (uint8_t)strtoul(pair, NULL, 16);",
		"\t}",
		"\tsitu_msg_init(&msg, raw, n);",
		"",
	]

	notes = _skip_notes(resolved)
	if notes:
		lines.extend([
			"\t/* What this harness does not compare, said out loud: a",
			"\t * differential that quietly compares fewer structs goes",
			"\t * green having compared less (26.402). */",
			*(f'\tprintf("{note}\\n");' for note in notes),
			"",
		])

	framing = framed(resolved)
	for struct in structs_of(resolved):
		name   = struct.name
		view   = ident(prefix, name, "view")
		fixed  = struct.layout.is_fixed_size
		lines.extend([
			"\t{",
			"\t\tsitu_view_t view;",
			f'\t\tprintf("-- {name}\\n");',
			f"\t\tif ({view}(&msg, 0{'' if fixed else ', n'}, &view)"
			" != SITU_OK) {",
			'\t\t\tprintf("no-view\\n");',
			"\t\t} else {",
		])
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			lines.extend(_c_ask(prefix, name, ask))
		lines.extend([
			f'\t\t\tprintf("validate %d\\n",'
			f' (int){ident(prefix, name, "validate")}(view));',
			*_c_messages(prefix, name, stated),
			"\t\t}",
			"\t}",
		])
		if name in framing:
			lines.extend(_c_framing(prefix, name))

	for struct in skipped_of(resolved):
		name  = struct.name
		fixed = struct.layout.is_fixed_size
		# The arguments reach each call through `_with_argument_tails`,
		# which reads off the header which calls take them (26.1057).
		lines.extend([
			"\t{",
			"\t\tsitu_view_t view;",
			f'\t\tprintf("-- argued {name}\\n");',
			f"\t\tif ({ident(prefix, name, 'view')}(&msg, 0"
			f"{'' if fixed else ', n'}, &view) != SITU_OK) {{",
			'\t\t\tprintf("no-view\\n");',
			"\t\t} else {",
		])
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			lines.extend(_c_ask(prefix, name, ask))
		lines.extend([
			f'\t\t\tprintf("validate %d\\n",'
			f" (int){ident(prefix, name, 'validate')}(view));",
			*_c_messages(prefix, name, stated),
			"\t\t}",
			"\t}",
		])

	lines.extend(_c_writes(resolved, prefix))
	lines.extend(["\treturn 0;", "}"])
	return "\n".join(lines) + "\n"


def _c_writes(resolved: ResolvedSchema, prefix: str) -> list[str]:
	"""The write pass, and then the bytes.

	Every struct's writable members, then the buffer, once. What has to agree
	is the buffer: a setter that reverses a byte order or clobbers a
	neighbouring bit field shows there and nowhere else.
	"""
	lines: list[str] = []
	any_write = False

	for struct in structs_of(resolved):
		asked = writes(struct, resolved.structs)
		if not asked:
			continue
		any_write = True
		view  = ident(prefix, struct.name, "view")
		fixed = struct.layout.is_fixed_size
		lines.extend([
			"\t{",
			"\t\tsitu_view_t view;",
			f'\t\tprintf("-- write {struct.name}\\n");',
			f"\t\tif ({view}(&msg, 0{'' if fixed else ', n'}, &view)"
			" == SITU_OK) {",
		])
		for ask in asked:
			setter = ident(prefix, struct.name, ask.local, "set")
			getter = ident(prefix, struct.name, ask.local, "get")
			if ask.probe is Probe.COVERED:
				# No read-back: a covered *nested* field has its setter on
				# the parent and its getter on the nested view, which is the
				# right split -- the write has to mark a bit that lives in
				# the message and the read does not. The buffer at the end
				# is what says the bytes landed.
				lines.append(f"\t\t\t{setter}(&msg, view, {ask.count}u);")
				# No tag to ask where none can be placed (26.1715).
				if not ask.inside:
					lines.append(f'\t\t\tprintf("{ask.local} <- {ask.count}\\n");')
					continue
				tag = ask.inside[0]
				lines.extend([
					f'\t\t\tprintf("{ask.local} <- {ask.count} dirty=%d\\n",',
					f"\t\t\t\t{ident(prefix, struct.name, tag, 'is_dirty')}"
					"(&msg) ? 1 : 0);",
				])
				continue
			# `%llu` on a negative value prints its unsigned
			# reinterpretation, and Python and Rust print theirs signed --
			# a disagreement in the *probe* rather than in the backends,
			# which is what kept signed members out of this pass at all
			# (26.225).
			if ask.signed:
				lines.extend([
					f"\t\t\t{setter}(view, {ask.count});",
					f'\t\t\tprintf("{ask.local} <- %lld\\n",'
					f' (long long){getter}(view));',
				])
				continue
			lines.extend([
				f"\t\t\t{setter}(view, {ask.count}u);",
				f'\t\t\tprintf("{ask.local} <- %llu\\n",'
				f' (unsigned long long){getter}(view));',
			])
		lines.extend(["\t\t}", "\t}"])

	# Freed on both paths: a schema with nothing to write left its buffer
	# allocated, harmless in a process that exits and a leak in-process,
	# where the C walker differential runs this driver (26.1152).
	if not any_write:
		return lines + ["\tfree(raw);"]

	return lines + [
		"\t{",
		"\t\tuint32_t i;",
		"",
		'\t\tprintf("buffer ");',
		"\t\tfor (i = 0; i < n; i++) {",
		'\t\t\tprintf("%02x", raw[i]);',
		"\t\t}",
		'\t\tprintf("\\n");',
		"\t}",
		"\tfree(raw);",
	]


def _c_prefix(ask: Ask, byte: str) -> tuple[list[str], str]:
	"""The pseudo-header a C or C++ `SUM` hands `_compute`, and the
	arguments naming it -- nothing for a tag without one (26.1066)."""
	if not ask.prefix:
		return [], ""
	held = ", ".join(f"0x{b:02x}u" for b in handed_prefix(ask.prefix))
	return ([f"\t\t\t\tstatic const {byte} ahead[{ask.prefix}] ="
	         f" {{ {held} }};"],
	        f" ahead, {ask.prefix}u,")


def _c_ask(prefix: str, struct: str, ask: Ask) -> list[str]:
	# The stem, with the suffix left to `format`. Built from the parts rather
	# than by handing `ident` a `{}` to flatten: `c_name` maps anything that
	# is not an identifier character to an underscore -- which is what keeps a
	# hyphenated file name out of an include guard -- and a format placeholder
	# is exactly that. It came back as `situ_s_n___`.
	call = ident(prefix, struct, ask.local) + "_{}"
	if ask.probe is Probe.ENUM:
		form, cast = (("%lld", "long long") if ask.signed or ask.bits < 64
		              else ("%llu", "unsigned long long"))
		return [f'\t\t\tprintf("{ask.local} {form}\\n",'
		        f' ({cast}){call.format("get")}(view));']
	if ask.probe is Probe.ARM_FLOAT:
		held = "float" if ask.bits == 32 else "double"
		return ["\t\t\t{",
		        f"\t\t\t\t{held} held = 0;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('get')}"
		        "(view, &held);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d value=%llu\\n",'
		        " e == SITU_OK ? 1 : 0,",
		        "\t\t\t\t\t(unsigned long long)(e == SITU_OK ?"
		        f" situ_f{ask.bits}_to_bits(held) : 0));",
		        "\t\t\t}"]
	if ask.probe is Probe.FLOAT:
		return [f'\t\t\tprintf("{ask.local} %llu\\n", (unsigned long long)'
		        f'situ_f{_word(ask.bits)}_to_bits({call.format("get")}(view)));']
	if ask.probe is Probe.SCALAR:
		# `%llu` for an unsigned member, and this narrowed everything to a
		# signed 64-bit word. Exact for every width but one: a `u64` above
		# 2^63 came out negative here and positive in Python, so the four
		# would have reported a disagreement about a value they agree on.
		# The corpus has no unsigned 64-bit field at all -- five `i64` and
		# not one `u64` -- which is the only reason it never fired.
		if ask.signed or ask.bits < 64:
			return [f'\t\t\tprintf("{ask.local} %lld\\n",'
			        f' (long long){call.format("get")}(view));']
		return [f'\t\t\tprintf("{ask.local} %llu\\n",'
		        f' (unsigned long long){call.format("get")}(view));']
	if ask.probe is Probe.DELIMITED:
		return [f'\t\t\tprintf("{ask.local} len=%u term=%d\\n",'
		        f' {call.format("len")}(view),'
		        f' {call.format("terminated")}(view) ? 1 : 0);']
	if ask.probe is Probe.COUNT:
		return [f'\t\t\tprintf("{ask.local} count=%u\\n",'
		        f' {call.format("count")}(view));']
	if ask.probe is Probe.IDENTITIES:
		item = ident(prefix, struct, ask.local, "item_t")
		return ["\t\t\t{",
		        f"\t\t\t\t{item} item;",
		        f"\t\t\t\tsitu_err_t walked ="
		        f" {call.format('first')}(view, &item);",
		        "",
		        f'\t\t\t\tprintf("{ask.local}:{ask.inner} numbers=");',
		        "\t\t\t\twhile (walked == SITU_OK) {",
		        f'\t\t\t\t\tprintf("%u,", item.{c_name(ask.inner)});',
		        f"\t\t\t\t\twalked = {call.format('next')}(&item);",
		        "\t\t\t\t}",
		        '\t\t\t\tprintf("\\n");',
		        "\t\t\t}"]
	if ask.probe is Probe.TAG:
		return ["\t\t\t{",
		        f"\t\t\t\tconst uint8_t *held = {call.format('ptr')}(view);",
		        f"\t\t\t\tconst uint32_t len = held == NULL ? 0u"
		        f" : {ask.count or 0}u;",
		        "",
		        f'\t\t\t\tprintf("{ask.local} present=%d bytes=%u'
		        ' first=%d\\n",',
		        "\t\t\t\t\theld == NULL ? 0 : 1, len,",
		        "\t\t\t\t\tlen == 0u ? -1 : (int)held[0]);",
		        "\t\t\t}"]
	if ask.probe is Probe.LET:
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		return [f'\t\t\tprintf("{ask.local} {form}\\n",'
		        f" ({cast}){call.format('get')}(view));"]
	if ask.probe is Probe.SUM:
		ahead, handed = _c_prefix(ask, "uint8_t")
		return ["\t\t\t{",
		        "\t\t\t\tuint32_t sum = 0u;",
		        *ahead,
		        f"\t\t\t\tif ({call.format('compute')}(view,{handed} &sum)"
		        " == SITU_OK) {",
		        f'\t\t\t\t\tprintf("{ask.local}.sum %u\\n", (unsigned)sum);',
		        "\t\t\t\t} else {",
		        f'\t\t\t\t\tprintf("{ask.local}.sum refused\\n");',
		        "\t\t\t\t}",
		        "\t\t\t}"]
	if ask.probe is Probe.COVERED_RANGE:
		# The refusal is part of the answer, not a reason to print
		# nothing: three backends refused every message here while C
		# answered, and a probe that skipped the refusal would have
		# printed one line in one column and compared nothing.
		return ["\t\t\t{",
		        "\t\t\t\tuint32_t at = 0u, len = 0u;",
		        f"\t\t\t\tconst situ_err_t e ="
		        f" {call.format('covered')}(view, &at, &len);",
		        "",
		        "\t\t\t\tif (e == SITU_OK) {",
		        f'\t\t\t\t\tprintf("{ask.local}.covered %u+%u\\n",'
		        " at, len);",
		        "\t\t\t\t} else {",
		        f'\t\t\t\t\tprintf("{ask.local}.covered refused\\n");',
		        "\t\t\t\t}",
		        "\t\t\t}"]
	if ask.probe is Probe.ELEMENT:
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		return [f'\t\t\tprintf("{ask.local}[0] {form}\\n",'
		        f' ({cast}){call.format("get")}(view, 0u));']
	if ask.probe is Probe.RUN_ELEMENT:
		return ["\t\t\t{",
		        f"\t\t\t\tconst uint32_t n = {call.format('count')}(view);",
		        "",
		        # Unsigned where the element is: a `u64` past 2^63 printed
		        # negative here and in C++ and Rust, against Python's value,
		        # as a varint's did (26.954, 26.1445).
		        f'\t\t\t\tprintf("{ask.local} count=%u'
		        f' [0]={"%lld" if ask.signed else "%llu"}\\n", n,',
		        f"\t\t\t\t\tn == 0u ? 0{'LL' if ask.signed else 'ULL'} :"
		        f" ({'long long' if ask.signed else 'unsigned long long'})"
		        f"{call.format('get')}(view, 0u));",
		        "\t\t\t}"]
	if ask.probe is Probe.LOCATED_VALUE:
		# The getter's own type, which `ask.bits` carries: the out-parameter
		# is `uint16_t *` for a `u16`, and a wider one is a pointer of
		# another type.
		held = f"{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t"
		form = "%lld" if ask.signed else "%llu"
		cast = "long long" if ask.signed else "unsigned long long"
		return ["\t\t\t{",
		        f"\t\t\t\t{held} value = 0;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('value')}"
		        "(&msg, view, &value);",
		        "",
		        f'\t\t\t\tprintf("{ask.local}_value ok=%d value={form}\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0,",
		        f"\t\t\t\t\te == SITU_OK ? ({cast})value : 0);",
		        "\t\t\t}"]
	if ask.probe is Probe.LOCATED_STRUCT:
		return ["\t\t\t{",
		        "\t\t\t\tsitu_view_t held;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('view')}"
		        "(&msg, view, &held);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d extent=%u\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0,"
		        " e == SITU_OK ? held.limit : 0u);",
		        "\t\t\t}"]
	if ask.probe is Probe.LOCATED:
		# `&msg` as well as the view: the offset is the MESSAGE's, which is
		# the whole of what makes this member a different kind. Every other
		# read probe here needs only the view.
		return ["\t\t\t{",
		        "\t\t\t\tsitu_view_t held;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('view')}"
		        "(&msg, view, &held);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d len=%u first=%d\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0,",
		        "\t\t\t\t\te == SITU_OK ? held.limit : 0u,",
		        "\t\t\t\t\te == SITU_OK && held.limit > 0u"
		        " ? (int)situ_base(held)[0] : -1);",
		        "\t\t\t}"]
	if ask.probe is Probe.LAST:
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		counts = ([] if ask.count is not None else
		          [f"\t\t\t\tconst uint32_t n = {call.format('count')}(view);", ""])
		read = (f"{call.format('get')}(view, "
		        + (f"{ask.count - 1}u" if ask.count is not None else "n - 1u")
		        + ")")
		if ask.inner == "float":
			read = f"situ_f{ask.bits}_to_bits({read})"
		return ["\t\t\t{", *counts,
		        f'\t\t\t\tprintf("{ask.local}[last] {form}\\n",'
		        + ("" if ask.count is not None else " n == 0u ? 0 :")
		        + f" ({cast}){read});",
		        "\t\t\t}"]
	if ask.probe is Probe.RECORD:
		last = (ask.count or 1) - 1
		return ["\t\t\t{",
		        "\t\t\t\tsitu_view_t sub;",
		        "",
		        f'\t\t\t\tprintf("{ask.local}[{last}] ok=%d\\n",'
		        f" {call.format('at')}(view, {last}u, &sub) == SITU_OK);",
		        "\t\t\t}"]
	if ask.probe is Probe.NESTED:
		return ["\t\t\t{",
		        "\t\t\t\tsitu_view_t sub;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('view')}"
		        "(view, &sub);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d extent=%u\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0,"
		        " e == SITU_OK ? sub.limit : 0u);",
		        "\t\t\t}"]
	if ask.probe is Probe.MARKER:
		return [f'\t\t\tprintf("{ask.local} little=%d\\n",'
		        f' {call.format("is_little")}(view) ? 1 : 0);']
	if ask.probe is Probe.SEALED:
		gate = ident(prefix, struct, ask.local, "t")
		return ["\t\t\t{",
		        f"\t\t\t\t{gate} held;",
		        f"\t\t\t\tconst situ_err_t refused ="
		        f" {call.format('open')}(view, 0, &held);",
		        f"\t\t\t\tconst situ_err_t opened ="
		        f" {call.format('open')}(view, 1, &held);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} refused=%d opened=%d\\n",',
		        "\t\t\t\t\trefused == SITU_OK ? 0 : 1,",
		        "\t\t\t\t\topened == SITU_OK ? 1 : 0);",
		        "\t\t\t\tif (opened == SITU_OK) {",
		        *[f'\t\t\t\t\tprintf("{one} %lld\\n", (long long)'
		          f"{ident(prefix, struct, ask.local, one, 'get')}(held));"
		          for one in ask.inside],
		        # A fixed run's length is its count, and its `_ptr` is NULL
		        # unless the whole run fits -- the framed probe's own rule
		        # (`len = held == NULL ? 0 : COUNT`). Without the NULL test
		        # the constant read `ptr[n - 1]` off a NULL pointer, and the
		        # driver died on a gated run past the frame (26.752).
		        *[line for one, count in ask.inside_bytes for line in (
			        "\t\t\t\t\t{",
			        f"\t\t\t\t\t\tconst uint8_t *bytes ="
			        f" {ident(prefix, struct, ask.local, one, 'ptr')}(held);",
			        f"\t\t\t\t\t\tconst uint32_t n = bytes == NULL ? 0u"
			        f" : {count}u;"
			        if count is not None else
			        f"\t\t\t\t\t\tconst uint32_t n ="
			        f" {ident(prefix, struct, ask.local, one, 'len')}(held);",
			        "",
			        f'\t\t\t\t\t\tprintf("{one} len=%u last=%d\\n", n,',
			        "\t\t\t\t\t\t\tn != 0u ? (int)bytes[n - 1u] : -1);",
			        "\t\t\t\t\t}",
		        )],
		        *[line for one, bits, signed in ask.inside_arms for line in (
			        "\t\t\t\t\t{",
			        f"\t\t\t\t\t\t{'int' if signed else 'uint'}{_word(bits)}_t"
			        " value = 0;",
			        f"\t\t\t\t\t\tconst situ_err_t e ="
			        f" {ident(prefix, struct, ask.local, one, 'get')}"
			        "(held, &value);",
			        "",
			        f'\t\t\t\t\t\tprintf("{one} ok=%d value=%lld\\n",'
			        " e == SITU_OK ? 1 : 0,",
			        "\t\t\t\t\t\t\t(long long)(e == SITU_OK ? value : 0));",
			        "\t\t\t\t\t}",
		        )],
		        "\t\t\t\t}",
		        "\t\t\t}"]
	if ask.probe is Probe.VARINT:
		form = "%lld" if ask.signed else "%llu"
		cast = "long long" if ask.signed else "unsigned long long"
		return [f'\t\t\tprintf("{ask.local} len=%u value={form}\\n",'
		        f' {call.format("len")}(view),'
		        f' ({cast}){call.format("value")}(view));']
	if ask.probe is Probe.VARINT_RUN:
		return ["\t\t\t{",
		        f"\t\t\t\tconst uint32_t n = {call.format('count')}(view);",
		        # A signed run's element is an `int64_t` and prints signed,
		        # as Python's does: the driver passed a `uint64_t *` and
		        # printed -39 as 18446744073709551577 (26.954).
		        f"\t\t\t\t{'int64_t' if ask.signed else 'uint64_t'} first = 0;",
		        "",
		        f"\t\t\t\t(void){call.format('at')}(view, 0u, &first);",
		        f'\t\t\t\tprintf("{ask.local} count=%u span=%u'
		        f' [0]={"%lld" if ask.signed else "%llu"}\\n",',
		        f"\t\t\t\t\tn, {call.format('span')}(view),",
		        f"\t\t\t\t\t({'long long' if ask.signed else 'unsigned long long'})"
		        "(n ? first : 0));",
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_BYTES:
		return ["\t\t\t{",
		        "\t\t\t\tconst uint8_t *held = NULL;",
		        "\t\t\t\tuint32_t len = 0u;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('ptr')}"
		        "(view, &held, &len);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d len=%u\\n",'
		        " e == SITU_OK ? 1 : 0, e == SITU_OK ? len : 0u);",
		        "\t\t\t}"]
	if ask.probe is Probe.BIT_RUN:
		many = (f"{ask.count}u" if ask.count is not None
		        else f"{call.format('count')}(view)")
		return ["\t\t\t{",
		        f"\t\t\t\tconst uint32_t n = {many};",
		        "",
		        f'\t\t\t\tprintf("{ask.local} count=%u of=", n);',
		        f"\t\t\t\tfor (uint32_t i = 0u; i < n && i < {BIT_RUN_SHOWN}u;"
		        " i++) {",
		        '\t\t\t\t\tprintf("%s%lld", i ? "," : "", (long long)'
		        f"{call.format('get')}(view, i));",
		        "\t\t\t\t}",
		        '\t\t\t\tprintf("\\n");',
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_BIT_RUN:
		return ["\t\t\t{",
		        "\t\t\t\tuint32_t n = 0u;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('count')}"
		        "(view, &n);",
		        "",
		        "\t\t\t\tn = e == SITU_OK ? n : 0u;",
		        f'\t\t\t\tprintf("{ask.local} ok=%d count=%u of=",'
		        " e == SITU_OK ? 1 : 0, n);",
		        f"\t\t\t\tfor (uint32_t i = 0u; i < n && i < {BIT_RUN_SHOWN}u;"
		        " i++) {",
		        f"\t\t\t\t\t{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t"
		        " held = 0;",
		        "",
		        f"\t\t\t\t\t(void){call.format('get')}(view, i, &held);",
		        '\t\t\t\t\tprintf("%s%lld", i ? "," : "", (long long)held);',
		        "\t\t\t\t}",
		        '\t\t\t\tprintf("\\n");',
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_RECORDS:
		return ["\t\t\t{",
		        "\t\t\t\tsitu_cursor_t cursor = {0};",
		        "\t\t\t\tsitu_view_t one;",
		        "\t\t\t\tuint32_t n = 0u, bytes = 0u, last = 0u;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('count')}"
		        "(view, &n);",
		        "",
		        f"\t\t\t\twhile ({call.format('next')}(view, &cursor, &one)"
		        " == SITU_OK) {",
		        "\t\t\t\t\tbytes += one.limit;",
		        "\t\t\t\t}",
		        "\t\t\t\tif (e == SITU_OK && n > 0u &&"
		        f" {call.format('at')}(view, n - 1u, &one) == SITU_OK) {{",
		        "\t\t\t\t\tlast = one.limit;",
		        "\t\t\t\t}",
		        f'\t\t\t\tprintf("{ask.local} ok=%d count=%u bytes=%u next=%u'
		        ' last=%u\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0, n, bytes, cursor.n, last);",
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_COUNT:
		return ["\t\t\t{",
		        "\t\t\t\tuint32_t n = 0u;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('count')}"
		        "(view, &n);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d count=%u\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0, n);",
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_ELEMENT:
		held = f"{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t"
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		return ["\t\t\t{",
		        f"\t\t\t\t{held} held = 0;",
		        "\t\t\t\tuint32_t n = 0u;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('count')}"
		        "(view, &n);",
		        "",
		        "\t\t\t\tif (e == SITU_OK && n > 0u) {",
		        f"\t\t\t\t\t(void){call.format('get')}(view, 0u, &held);",
		        "\t\t\t\t}",
		        f'\t\t\t\tprintf("{ask.local} ok=%d count=%u [0]={form}\\n",',
		        "\t\t\t\t\te == SITU_OK ? 1 : 0, e == SITU_OK ? n : 0u,",
		        f"\t\t\t\t\t({cast})held);",
		        "\t\t\t}"]

	if ask.probe in (Probe.ARM_VALUE, Probe.TEXT_VALUE):
		if ask.scaled:
			return ["\t\t\t{",
			        f"\t\t\t\t{'int' if ask.signed else 'uint'}"
			        f"{_word(ask.bits)}_t held = 0;",
			        "\t\t\t\tint32_t power = 0;",
			        f"\t\t\t\tconst situ_err_t e = {call.format('get')}"
			        "(view, &held, &power);",
			        "",
			        f'\t\t\t\tprintf("{ask.local} ok=%d value=%lld'
			        ' exp=%d\\n",',
			        "\t\t\t\t\te == SITU_OK ? 1 : 0,",
			        "\t\t\t\t\t(long long)(e == SITU_OK ? held : 0),",
			        "\t\t\t\t\te == SITU_OK ? power : 0);",
			        "\t\t\t}"]
		held = (ident(prefix, ask.inner, "t") if ask.inner else
		        f"{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t")
		return ["\t\t\t{",
		        f"\t\t\t\t{held} held = 0;",
		        f"\t\t\t\tconst situ_err_t e = {call.format('get')}"
		        "(view, &held);",
		        "",
		        f'\t\t\t\tprintf("{ask.local} ok=%d value=%llu\\n",'
		        " e == SITU_OK ? 1 : 0,",
		        "\t\t\t\t\t(unsigned long long)(e == SITU_OK ? held : 0));",
		        "\t\t\t}"]

	length = (f"{macro(prefix, struct, ask.local, 'COUNT')}"
	          if ask.count is not None else f"{call.format('len')}(view)")
	return ["\t\t\t{",
	        f"\t\t\t\tconst uint8_t *held = {call.format('ptr')}(view);",
	        f"\t\t\t\tconst uint32_t len = held == NULL ? 0u : {length};",
	        "",
	        f'\t\t\t\tprintf("{ask.local} len=%u first=%d\\n", len,',
	        "\t\t\t\t\tlen == 0u ? -1 : (int)held[0]);",
	        "\t\t\t}"]


# -- C++ -------------------------------------------------------------------


def _cpp_framing(name: str) -> list[str]:
	"""C's `required` line: each prefix copied into a vector of exactly its
	length, which is the edge this backend reads past silently where Rust
	panics and Python raises."""
	return [
		"\t{",
		'\t\tstd::printf("required()");',
		"\t\tfor (std::uint32_t k = 0u; k <= n; k++) {",
		f"\t\t\tif (k > {FRAMING_PREFIXES}u && k != n) {{",
		"\t\t\t\tcontinue;",
		"\t\t\t}",
		"\t\t\tstd::vector<std::uint8_t> part(raw, raw + k);",
		"\t\t\tstd::uint32_t need = 0u;",
		"\t\t\tconst ::situ::rt::err got = ::situ::"
		f"{type_word(name)}::required(part.empty() ? empty : part.data(), k,"
		" need);",
		"",
		"\t\t\tif (got == ::situ::rt::err::ok) {",
		'\t\t\t\tstd::printf(" *%u", static_cast<unsigned>(need));',
		"\t\t\t} else if (got == ::situ::rt::err::truncated) {",
		'\t\t\t\tstd::printf(" %u", static_cast<unsigned>(need));',
		"\t\t\t} else {",
		'\t\t\t\tstd::printf(" x");',
		"\t\t\t}",
		"\t\t}",
		'\t\tstd::printf("\\n");',
		"\t}",
	]


def _cpp_messages(name: str, stated: dict[str, int]) -> list[str]:
	"""`_c_messages`, of C++."""
	if name not in stated:
		return []
	return [
		f"\t\t\tstd::uint32_t held[{stated[name]}];",
		f"\t\t\tconst std::size_t count = view.messages(held, {stated[name]}u);",
		"",
		'\t\t\tstd::printf("messages");',
		"\t\t\tfor (std::size_t k = 0u; k < count; k++) {",
		'\t\t\t\tstd::printf(" %u", static_cast<unsigned>(held[k]));',
		"\t\t\t}",
		'\t\t\tstd::printf("\\n");',
	]


def _cpp(resolved: ResolvedSchema, prefix: str,
		stated: dict[str, int]) -> str:
	lines = [
		"/* Generated by situc: what this schema says about a buffer. */",
		"#include <cstdio>",
		"#include <cstdlib>",
		"#include <cstring>",
		"#include <string>",
		"#include <vector>",
		"",
		'#include "unit.hpp"',
		"",
		"/* The body both entry points share: `main` below, and the",
		" * libFuzzer target at the end of the file. libFuzzer brings its",
		" * own `main`, so the driver cannot be one. */",
		"static int situ_driver(int argc, char **argv)",
		"{",
		"\tstd::uint32_t n = 0;",
		"",
		"\tif (argc != 2) { return 2; }",
		"",
		"\t/* Exactly the message, for the reason the C driver gives: a",
		"\t * fixed buffer with the draw at the front hands every accessor",
		"\t * a tail of slack, and a read past the frame that lands in it",
		"\t * is a valid read of a valid object. This backend is the one",
		"\t * where that matters most -- Rust panics and Python raises,",
		"\t * and C++ reads on quietly (26.317). */",
		"\tstd::vector<std::uint8_t> whole(std::strlen(argv[1]) / 2u);",
		"\tstd::uint8_t *raw = whole.empty() ? nullptr : whole.data();",
		"\tstatic std::uint8_t empty[1];",
		"",
		"\tif (raw == nullptr) { raw = empty; }",
		"\tfor (n = 0; argv[1][n * 2] != '\\0'; n++) {",
		"\t\tchar pair[3] = { argv[1][n * 2], argv[1][n * 2 + 1], '\\0' };",
		"\t\traw[n] = static_cast<std::uint8_t>("
		"std::strtoul(pair, nullptr, 16));",
		"\t}",
		"\t::situ::rt::message msg(raw, n);",
		"",
	]

	notes = _skip_notes(resolved)
	if notes:
		lines.extend([
			"\t/* What this harness does not compare, said out loud: a",
			"\t * differential that quietly compares fewer structs goes",
			"\t * green having compared less (26.402). */",
			*(f'\tstd::printf("{note}\\n");' for note in notes),
			"",
		])

	framing = framed(resolved)
	for struct in structs_of(resolved):
		name  = struct.name
		fixed = struct.layout.is_fixed_size
		lines.extend([
			"\t{",
			f"\t\t::situ::{type_word(name)} view;",
			f'\t\tstd::printf("-- {name}\\n");',
			f"\t\tif (::situ::{type_word(name)}::at(msg, 0{'' if fixed else ', n'},"
			" view) != ::situ::rt::err::ok) {",
			'\t\t\tstd::printf("no-view\\n");',
			"\t\t} else {",
		])
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			lines.extend(_cpp_ask(ask))
		lines.extend([
			'\t\t\tstd::printf("validate %d\\n",'
			" static_cast<int>(view.validate()));",
			*_cpp_messages(name, stated),
			"\t\t}",
			"\t}",
		])
		if name in framing:
			lines.extend(_cpp_framing(name))

	for struct in skipped_of(resolved):
		name  = struct.name
		fixed = struct.layout.is_fixed_size
		handed = "".join(f"{value}, " for _, value in argued(struct))
		lines.extend([
			"\t{",
			f'\t\tstd::printf("-- argued {name}\\n");',
			f"\t\t::situ::{type_word(name)} view;",
			f"\t\tif (::situ::{type_word(name)}::at(msg, 0"
			f"{'' if fixed else ', n'}, {handed}view)"
			" != ::situ::rt::err::ok) {",
			'\t\t\tstd::printf("no-view\\n");',
			"\t\t} else {",
		])
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			lines.extend(_cpp_ask(ask))
		lines.extend([
			'\t\t\tstd::printf("validate %d\\n",'
			" static_cast<int>(view.validate()));",
			*_cpp_messages(name, stated),
			"\t\t}",
			"\t}",
		])

	lines.extend(_cpp_writes(resolved))
	lines.extend([
		"\treturn 0;",
		"}",
		"",
		"#ifndef SITU_FUZZ",
		"int main(int argc, char **argv)",
		"{",
		"\treturn situ_driver(argc, argv);",
		"}",
		"#endif",
	])

	# The same body as a libFuzzer target, because C++ is the one
	# memory-unsafe backend with no fuzz harness of its own. The generated
	# accessors have had one each since phase 22 and the walker since
	# today; C++ has the property that makes a harness worth having and
	# none of the coverage -- this backend "reads past it silently", in
	# `test_codegen_cpp`'s own words, where Rust panics and Python raises.
	#
	# Under a macro rather than in a second generator: the driver already
	# names every accessor and prints every answer, so a fuzz entry point
	# is the same walk with the bytes coming from somewhere else. Two
	# generators would be two lists of accessors to keep in step, which is
	# the mistake this file exists to avoid one level down.
	#
	# `stdout` goes nowhere under the fuzzer: printing a line per probe at
	# a million executions is the harness spending its budget on write().
	lines.extend([
		"",
		"#ifdef SITU_FUZZ",
		"/* The driver above, over bytes libFuzzer chose. */",
		"extern \"C\" int LLVMFuzzerTestOneInput(const std::uint8_t *data,",
		"                                      std::size_t size);",
		"",
		"extern \"C\" int LLVMFuzzerTestOneInput(const std::uint8_t *data,",
		"                                      std::size_t size)",
		"{",
		"\tstatic char *quiet;",
		"\tstd::string hex;",
		"",
		"\tif (size > 4096u) { return 0; }",
		"\tif (quiet == nullptr) {",
		"\t\tquiet = std::getenv(\"SITU_FUZZ_LOUD\");",
		"\t\tif (quiet == nullptr && std::freopen(\"/dev/null\", \"w\",",
		"\t\t                                    stdout) == nullptr) {",
		"\t\t\treturn 0;",
		"\t\t}",
		"\t\tquiet = const_cast<char *>(\"\");",
		"\t}",
		"\tfor (std::size_t i = 0; i < size; i++) {",
		"\t\tchar pair[3];",
		"",
		"\t\tstd::snprintf(pair, sizeof pair, \"%02x\", data[i]);",
		"\t\thex += pair;",
		"\t}",
		"\t{",
		"\t\tchar  name[] = \"driver\";",
		"\t\tchar *argv[3];",
		"",
		"\t\targv[0] = name;",
		"\t\targv[1] = const_cast<char *>(hex.c_str());",
		"\t\targv[2] = nullptr;",
		"\t\t(void)situ_driver(2, argv);",
		"\t}",
		"\treturn 0;",
		"}",
		"#endif /* SITU_FUZZ */",
	])
	return "\n".join(lines) + "\n"


def _cpp_writes(resolved: ResolvedSchema) -> list[str]:
	"""The write pass, and then the bytes."""
	lines: list[str] = []
	any_write = False

	for struct in structs_of(resolved):
		asked = writes(struct, resolved.structs)
		if not asked:
			continue
		any_write = True
		fixed = struct.layout.is_fixed_size
		lines.extend([
			"\t{",
			f"\t\t::situ::{type_word(struct.name)} view;",
			f'\t\tstd::printf("-- write {struct.name}\\n");',
			f"\t\tif (::situ::{type_word(struct.name)}::at(msg,"
			f" 0{'' if fixed else ', n'}, view) == ::situ::rt::err::ok) {{",
		])
		for ask in asked:
			call = bare_name(ask.local)
			if ask.probe is Probe.COVERED:
				name = c_name(struct.name)
				lines.append(f"\t\t\tview.set_{call}(msg, {ask.count});")
				if not ask.inside:
					lines.append(f'\t\t\tstd::printf("{ask.local} <- '
					             f'{ask.count}\\n");')
					continue
				lines.extend([
					f'\t\t\tstd::printf("{ask.local} <- {ask.count}'
					' dirty=%d\\n",',
					f"\t\t\t\t::situ::{name}::"
					f"{bare_name(ask.inside[0])}_is_dirty(msg)"
					" ? 1 : 0);",
				])
				continue
			# The same signed/unsigned split C makes next door, and for
			# the same reason (26.225).
			if ask.signed:
				lines.extend([
					f"\t\t\tview.set_{call}({ask.count});",
					f'\t\t\tstd::printf("{ask.local} <- %lld\\n",',
					f"\t\t\t\tstatic_cast<long long>(view.{call}()));",
				])
				continue
			lines.extend([
				f"\t\t\tview.set_{call}({ask.count});",
				f'\t\t\tstd::printf("{ask.local} <- %llu\\n",',
				f"\t\t\t\tstatic_cast<unsigned long long>"
				f"(view.{call}()));",
			])
		lines.extend(["\t\t}", "\t}"])

	if not any_write:
		return lines

	return lines + [
		"\t{",
		"\t\tstd::printf(\"buffer \");",
		"\t\tfor (std::uint32_t i = 0; i < n; i++) {",
		'\t\t\tstd::printf("%02x", raw[i]);',
		"\t\t}",
		'\t\tstd::printf("\\n");',
		"\t}",
	]


def _cpp_ask(ask: Ask) -> list[str]:
	# The accessor's name, which is the schema's unless C++ could not spell
	# it. The printed label stays the schema's either way -- four drivers
	# whose labels disagree are four outputs that cannot be compared, and
	# comparing them is the whole point of this file.
	call = bare_name(ask.local)

	if ask.probe is Probe.ENUM:
		form, cast = (("%lld", "long long") if ask.signed or ask.bits < 64
		              else ("%llu", "unsigned long long"))
		return [f'\t\t\tstd::printf("{ask.local} {form}\\n",'
		        f" static_cast<{cast}>(view.{call}()));"]
	if ask.probe is Probe.ARM_FLOAT:
		held = "float" if ask.bits == 32 else "double"
		return ["\t\t\t{",
		        f"\t\t\t\t{held} held{{}};",
		        f"\t\t\t\tconst auto e = view.{call}(held);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d value=%llu\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\tstatic_cast<unsigned long long>(",
		        "\t\t\t\t\t\te == ::situ::rt::err::ok ?"
		        f" situ_f{ask.bits}_to_bits(held) : 0));",
		        "\t\t\t}"]
	if ask.probe is Probe.FLOAT:
		return [f'\t\t\tstd::printf("{ask.local} %llu\\n",'
		        f" static_cast<unsigned long long>("
		        f"situ_f{_word(ask.bits)}_to_bits(view.{call}())));"]
	if ask.probe is Probe.SCALAR:
		if ask.signed or ask.bits < 64:
			return [f'\t\t\tstd::printf("{ask.local} %lld\\n",'
			        f" static_cast<long long>(view.{call}()));"]
		return [f'\t\t\tstd::printf("{ask.local} %llu\\n",'
		        f" static_cast<unsigned long long>(view.{call}()));"]
	if ask.probe is Probe.DELIMITED:
		return [f'\t\t\tstd::printf("{ask.local} len=%u term=%d\\n",'
		        f" view.{call}_len(),"
		        f" view.{call}_terminated() ? 1 : 0);"]
	if ask.probe is Probe.COUNT:
		return [f'\t\t\tstd::printf("{ask.local} count=%u\\n",'
		        f" view.{call}_count());"]
	if ask.probe is Probe.IDENTITIES:
		return ["\t\t\t{",
		        f"\t\t\t\tdecltype(view)::{call}_item item{{}};",
		        f"\t\t\t\t::situ::rt::err e = view.{call}_first(item);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local}:{ask.inner} numbers=");',
		        "\t\t\t\twhile (e == ::situ::rt::err::ok) {",
		        f'\t\t\t\t\tstd::printf("%u,", item.{c_name(ask.inner)});',
		        f"\t\t\t\t\te = view.{call}_next(item);",
		        "\t\t\t\t}",
		        '\t\t\t\tstd::printf("\\n");',
		        "\t\t\t}"]
	if ask.probe is Probe.TAG:
		return ["\t\t\t{",
		        f"\t\t\t\tconst auto held = view.{call}();",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} present=%d bytes=%u'
		        ' first=%d\\n",',
		        "\t\t\t\t\theld.empty() ? 0 : 1,",
		        "\t\t\t\t\tstatic_cast<std::uint32_t>(held.size()),",
		        "\t\t\t\t\theld.empty() ? -1 : static_cast<int>(held[0]));",
		        "\t\t\t}"]
	if ask.probe is Probe.LET:
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		return [f'\t\t\tstd::printf("{ask.local} {form}\\n",'
		        f" static_cast<{cast}>(view.{call}()));"]
	if ask.probe is Probe.SUM:
		ahead, handed = _c_prefix(ask, "std::uint8_t")
		return ["\t\t\t{",
		        "\t\t\t\tstd::uint32_t sum = 0u;",
		        *ahead,
		        f"\t\t\t\tif (view.{call}_compute({handed.lstrip()}"
		        f"{' ' if handed else ''}sum) == ::situ::rt::err::ok) {{",
		        f'\t\t\t\t\tstd::printf("{ask.local}.sum %u\\n",'
		        " static_cast<unsigned>(sum));",
		        "\t\t\t\t} else {",
		        f'\t\t\t\t\tstd::printf("{ask.local}.sum refused\\n");',
		        "\t\t\t\t}",
		        "\t\t\t}"]
	if ask.probe is Probe.LOCATED_VALUE:
		held = f"std::{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t"
		form = "%lld" if ask.signed else "%llu"
		cast = "long long" if ask.signed else "unsigned long long"
		return ["\t\t\t{",
		        f"\t\t\t\t{held} value = 0;",
		        f"\t\t\t\tconst auto e = view.{call}_value(msg.raw(), value);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local}_value ok=%d value={form}\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        f"\t\t\t\t\te == ::situ::rt::err::ok ? static_cast<{cast}>(value) : 0);",
		        "\t\t\t}"]
	if ask.probe is Probe.LOCATED_STRUCT:
		return ["\t\t\t{",
		        "\t\t\t\t::situ::rt::bytes held;",
		        f"\t\t\t\tconst auto e = view.{call}(msg.raw(), held);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d extent=%u\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\te == ::situ::rt::err::ok"
		        " ? static_cast<unsigned>(held.size()) : 0u);",
		        "\t\t\t}"]
	if ask.probe is Probe.LOCATED:
		# `msg.raw()`: the accessor takes the C message, because the offset
		# is the message's rather than this frame's.
		return ["\t\t\t{",
		        "\t\t\t\t::situ::rt::bytes held;",
		        f"\t\t\t\tconst auto e = view.{call}(msg.raw(), held);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d len=%u'
		        ' first=%d\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\te == ::situ::rt::err::ok"
		        " ? static_cast<unsigned>(held.size()) : 0u,",
		        "\t\t\t\t\te == ::situ::rt::err::ok && !held.empty()"
		        " ? static_cast<int>(held.data()[0]) : -1);",
		        "\t\t\t}"]
	if ask.probe is Probe.COVERED_RANGE:
		return ["\t\t\t{",
		        "\t\t\t\tstd::uint32_t at = 0, len = 0;",
		        f"\t\t\t\tconst auto e = view.{call}_covered(at, len);",
		        "",
		        "\t\t\t\tif (e == ::situ::rt::err::ok) {",
		        f'\t\t\t\t\tstd::printf("{ask.local}.covered %u+%u\\n",'
		        " at, len);",
		        "\t\t\t\t} else {",
		        f'\t\t\t\t\tstd::printf("{ask.local}.covered refused\\n");',
		        "\t\t\t\t}",
		        "\t\t\t}"]
	if ask.probe is Probe.ELEMENT:
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		return [f'\t\t\tstd::printf("{ask.local}[0] {form}\\n",'
		        f" static_cast<{cast}>(view.{call}(0)));"]
	if ask.probe is Probe.RUN_ELEMENT:
		return ["\t\t\t{",
		        f"\t\t\t\tconst std::uint32_t count = view.{call}_count();",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} count=%u'
		        f' [0]={"%lld" if ask.signed else "%llu"}\\n", count,',
		        f"\t\t\t\t\tcount == 0 ? 0{'LL' if ask.signed else 'ULL'} :"
		        f" static_cast<{'long long' if ask.signed else 'unsigned long long'}>"
		        f"(view.{call}(0)));",
		        "\t\t\t}"]
	if ask.probe is Probe.LAST:
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		counts = ([] if ask.count is not None else
		          [f"\t\t\t\tconst std::uint32_t many = view.{call}_count();", ""])
		read = (f"view.{call}("
		        + (f"{ask.count - 1}u" if ask.count is not None else "many - 1u")
		        + ")")
		if ask.inner == "float":
			read = f"situ_f{ask.bits}_to_bits({read})"
		return ["\t\t\t{", *counts,
		        f'\t\t\t\tstd::printf("{ask.local}[last] {form}\\n",'
		        + ("" if ask.count is not None else " many == 0u ? 0 :")
		        + f" static_cast<{cast}>({read}));",
		        "\t\t\t}"]
	if ask.probe is Probe.RECORD:
		last = (ask.count or 1) - 1
		return ["\t\t\t{",
		        f"\t\t\t\t::situ::{type_word(ask.inner)} held;",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local}[{last}] ok=%d\\n",'
		        f" view.{call}({last}u, held) == ::situ::rt::err::ok);",
		        "\t\t\t}"]
	if ask.probe is Probe.NESTED:
		return ["\t\t\t{",
		        f"\t\t\t\t::situ::{type_word(ask.inner)} held;",
		        f"\t\t\t\tconst auto e = view.{call}(held);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d extent=%u\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\te == ::situ::rt::err::ok ? held.limit() : 0u);",
		        "\t\t\t}"]
	if ask.probe is Probe.MARKER:
		return [f'\t\t\tstd::printf("{ask.local} little=%d\\n",'
		        f" view.{call}_is_little() ? 1 : 0);"]
	if ask.probe is Probe.SEALED:
		# A callback rather than a returned gate, which is the whole of what
		# C++ adds here: there is no expression that names one outside the
		# verified branch. The answer is the same either way.
		# The interior is captured rather than printed inside the callback:
		# C++ reads it *during* the open, so printing there put the interior
		# ahead of the summary line the other three print first. Same answers,
		# different order, and the diff sees an order.
		return ["\t\t\t{",
		        *[f"\t\t\t\tlong long {bare_name(one)} = 0;"
		          for one in ask.inside],
		        *[line for one, _count in ask.inside_bytes for line in (
			        f"\t\t\t\tlong long {bare_name(one)}_len = 0;",
			        f"\t\t\t\tlong long {bare_name(one)}_last = -1;",
		        )],
		        *[line for one, _bits, _signed in ask.inside_arms for line in (
			        f"\t\t\t\tint {bare_name(one)}_ok = 0;",
			        f"\t\t\t\tlong long {bare_name(one)} = 0;",
		        )],
		        f"\t\t\t\tconst auto refused = view.with_{call}("
		        "false, [](auto) {});",
		        f"\t\t\t\tconst auto opened = view.with_{call}("
		        "true, [&](auto gate) {",
		        *[f"\t\t\t\t\t{bare_name(one)} ="
		          f" static_cast<long long>(gate.{bare_name(one)}());"
		          for one in ask.inside],
		        *[line for one, _count in ask.inside_bytes for line in (
			        "\t\t\t\t\t{",
			        f"\t\t\t\t\t\tconst auto held ="
			        f" gate.{bare_name(one)}();",
			        "",
			        f"\t\t\t\t\t\t{bare_name(one)}_len ="
			        " static_cast<long long>(held.size());",
			        f"\t\t\t\t\t\t{bare_name(one)}_last ="
			        " held.size() == 0 ? -1",
			        "\t\t\t\t\t\t\t: static_cast<long long>"
			        "(held[held.size() - 1]);",
			        "\t\t\t\t\t}",
		        )],
		        *[line for one, bits, signed in ask.inside_arms for line in (
			        "\t\t\t\t\t{",
			        f"\t\t\t\t\t\tstd::{'int' if signed else 'uint'}{_word(bits)}_t"
			        " held = 0;",
			        f"\t\t\t\t\t\tconst auto e = gate.{bare_name(one)}(held);",
			        "",
			        f"\t\t\t\t\t\t{bare_name(one)}_ok ="
			        " e == ::situ::rt::err::ok ? 1 : 0;",
			        f"\t\t\t\t\t\t{bare_name(one)} ="
			        f" {bare_name(one)}_ok ? static_cast<long long>(held) : 0;",
			        "\t\t\t\t\t}",
		        )],
		        "\t\t\t\t\t(void)gate;",
		        "\t\t\t\t});",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} refused=%d opened=%d\\n",',
		        "\t\t\t\t\trefused == ::situ::rt::err::ok ? 0 : 1,",
		        "\t\t\t\t\topened == ::situ::rt::err::ok ? 1 : 0);",
		        "\t\t\t\tif (opened == ::situ::rt::err::ok) {",
		        *[f'\t\t\t\t\tstd::printf("{one} %lld\\n",'
		          f" {bare_name(one)});"
		          for one in ask.inside],
		        *[f'\t\t\t\t\tstd::printf("{one} len=%lld last=%lld\\n",'
		          f" {bare_name(one)}_len, {bare_name(one)}_last);"
		          for one, _count in ask.inside_bytes],
		        *[f'\t\t\t\t\tstd::printf("{one} ok=%d value=%lld\\n",'
		          f" {bare_name(one)}_ok, {bare_name(one)});"
		          for one, _bits, _signed in ask.inside_arms],
		        "\t\t\t\t}",
		        "\t\t\t}"]
	if ask.probe is Probe.VARINT:
		form = "%lld" if ask.signed else "%llu"
		cast = "long long" if ask.signed else "unsigned long long"
		return [f'\t\t\tstd::printf("{ask.local} len=%u value={form}\\n",'
		        f" view.{call}_len(),"
		        f" static_cast<{cast}>(view.{call}_value()));"]
	if ask.probe is Probe.VARINT_RUN:
		return ["\t\t\t{",
		        f"\t\t\t\tconst std::uint32_t count = view.{call}_count();",
		        # Signed where the run is: its `_at` takes `std::int64_t &`,
		        # and a `std::uint64_t` did not compile (26.954).
		        f"\t\t\t\tstd::{'int64_t' if ask.signed else 'uint64_t'} first = 0;",
		        "",
		        f"\t\t\t\t(void)view.{call}_at(0u, first);",
		        f'\t\t\t\tstd::printf("{ask.local} count=%u span=%u'
		        f' [0]={"%lld" if ask.signed else "%llu"}\\n",',
		        f"\t\t\t\t\tcount, view.{call}_span(),",
		        f"\t\t\t\t\tstatic_cast<{'long long' if ask.signed else 'unsigned long long'}>"
		        "(count ? first : 0));",
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_BYTES:
		return ["\t\t\t{",
		        "\t\t\t\t::situ::rt::bytes held;",
		        f"\t\t\t\tconst auto e = view.{call}(held);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d len=%u\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\te == ::situ::rt::err::ok"
		        " ? static_cast<std::uint32_t>(held.size()) : 0u);",
		        "\t\t\t}"]
	if ask.probe is Probe.BIT_RUN:
		many = (f"{ask.count}u" if ask.count is not None
		        else f"view.{call}_count()")
		return ["\t\t\t{",
		        f"\t\t\t\tconst std::uint32_t count = {many};",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} count=%u of=", count);',
		        "\t\t\t\tfor (std::uint32_t i = 0; i < count"
		        f" && i < {BIT_RUN_SHOWN}; i++) {{",
		        '\t\t\t\t\tstd::printf("%s%lld", i ? "," : "",'
		        f" static_cast<long long>(view.{call}(i)));",
		        "\t\t\t\t}",
		        '\t\t\t\tstd::printf("\\n");',
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_BIT_RUN:
		return ["\t\t\t{",
		        "\t\t\t\tstd::uint32_t count = 0;",
		        "\t\t\t\tconst bool there ="
		        f" view.{call}_count(count) == ::situ::rt::err::ok;",
		        "",
		        "\t\t\t\tcount = there ? count : 0;",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d count=%u of=",'
		        " there ? 1 : 0, count);",
		        "\t\t\t\tfor (std::uint32_t i = 0; i < count"
		        f" && i < {BIT_RUN_SHOWN}; i++) {{",
		        f"\t\t\t\t\tstd::{'int' if ask.signed else 'uint'}"
		        f"{_word(ask.bits)}_t held = 0;",
		        "",
		        f"\t\t\t\t\t(void)view.{call}(i, held);",
		        '\t\t\t\t\tstd::printf("%s%lld", i ? "," : "",'
		        " static_cast<long long>(held));",
		        "\t\t\t\t}",
		        '\t\t\t\tstd::printf("\\n");',
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_RECORDS:
		return ["\t\t\t{",
		        "\t\t\t\t::situ::rt::cursor cursor{};",
		        f"\t\t\t\t::situ::{type_word(ask.inner)} one;",
		        "\t\t\t\tstd::uint32_t count = 0, bytes = 0, last = 0;",
		        f"\t\t\t\tconst auto e = view.{call}_count(count);",
		        "",
		        f"\t\t\t\twhile (view.{call}_next(cursor, one)"
		        " == ::situ::rt::err::ok) {",
		        "\t\t\t\t\tbytes += one.limit();",
		        "\t\t\t\t}",
		        "\t\t\t\tif (e == ::situ::rt::err::ok && count > 0 &&"
		        f" view.{call}(count - 1, one) == ::situ::rt::err::ok) {{",
		        "\t\t\t\t\tlast = one.limit();",
		        "\t\t\t\t}",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d count=%u bytes=%u'
		        ' next=%u last=%u\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0, count, bytes,"
		        " cursor.n, last);",
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_COUNT:
		return ["\t\t\t{",
		        "\t\t\t\tstd::uint32_t count = 0;",
		        f"\t\t\t\tconst auto e = view.{call}_count(count);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d count=%u\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0, count);",
		        "\t\t\t}"]
	if ask.probe is Probe.ARM_ELEMENT:
		held = f"std::{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t"
		form, cast = (("%lld", "long long") if ask.signed
		              else ("%llu", "unsigned long long"))
		return ["\t\t\t{",
		        f"\t\t\t\t{held} held{{}};",
		        "\t\t\t\tstd::uint32_t count = 0;",
		        f"\t\t\t\tconst auto e = view.{call}_count(count);",
		        "",
		        "\t\t\t\tif (e == ::situ::rt::err::ok && count > 0) {",
		        f"\t\t\t\t\t(void)view.{call}(0, held);",
		        "\t\t\t\t}",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d count=%u'
		        f' [0]={form}\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\te == ::situ::rt::err::ok ? count : 0,",
		        f"\t\t\t\t\tstatic_cast<{cast}>(held));",
		        "\t\t\t}"]

	if ask.probe in (Probe.ARM_VALUE, Probe.TEXT_VALUE):
		if ask.scaled:
			return ["\t\t\t{",
			        f"\t\t\t\tstd::{'int' if ask.signed else 'uint'}"
			        f"{_word(ask.bits)}_t held = 0;",
			        "\t\t\t\tstd::int32_t power = 0;",
			        f"\t\t\t\tconst auto e = view.{call}(held, power);",
			        "",
			        f'\t\t\t\tstd::printf("{ask.local} ok=%d value=%lld'
			        ' exp=%d\\n",',
			        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
			        "\t\t\t\t\tstatic_cast<long long>(",
			        "\t\t\t\t\t\te == ::situ::rt::err::ok ? held : 0),",
			        "\t\t\t\t\te == ::situ::rt::err::ok ? power : 0);",
			        "\t\t\t}"]
		held = (f"::situ::{type_word(ask.inner)}" if ask.inner else
		        f"std::{'int' if ask.signed else 'uint'}{_word(ask.bits)}_t")
		return ["\t\t\t{",
		        f"\t\t\t\t{held} held{{}};",
		        f"\t\t\t\tconst auto e = view.{call}(held);",
		        "",
		        f'\t\t\t\tstd::printf("{ask.local} ok=%d value=%llu\\n",',
		        "\t\t\t\t\te == ::situ::rt::err::ok ? 1 : 0,",
		        "\t\t\t\t\tstatic_cast<unsigned long long>(",
		        f"\t\t\t\t\t\te == ::situ::rt::err::ok ? held : {held}{{}}));",
		        "\t\t\t}"]

	return ["\t\t\t{",
	        f"\t\t\t\tconst auto held = view.{call}();",
	        "",
	        f'\t\t\t\tstd::printf("{ask.local} len=%u first=%d\\n",',
	        "\t\t\t\t\tstatic_cast<std::uint32_t>(held.size()),",
	        "\t\t\t\t\theld.empty() ? -1 : static_cast<int>(held[0]));",
	        "\t\t\t}"]


# -- Rust ------------------------------------------------------------------


def _rust_framing(name: str) -> list[str]:
	"""C's `required` line, over slices of the one buffer: a slice carries
	its own length, so its edge is real without a copy."""
	return [
		"\t{",
		'\t\tlet mut line = String::from("required()");',
		"\t\tfor k in 0..=raw.len() {",
		f"\t\t\tif k > {FRAMING_PREFIXES} && k != raw.len() {{",
		"\t\t\t\tcontinue;",
		"\t\t\t}",
		f"\t\t\tmatch unit::{_pascal(name)}::required(&raw[..k]) {{",
		"\t\t\t\tsitu_rt::Framing::Complete(at) =>"
		' line.push_str(&format!(" *{}", at)),',
		"\t\t\t\tsitu_rt::Framing::Need(at) =>"
		' line.push_str(&format!(" {}", at)),',
		'\t\t\t\tsitu_rt::Framing::Refused(_) => line.push_str(" x"),',
		"\t\t\t}",
		"\t\t}",
		'\t\tprintln!("{}", line);',
		"\t}",
	]


def _rust_messages(name: str, stated: dict[str, int]) -> list[str]:
	"""`_c_messages`, of Rust."""
	if name not in stated:
		return []
	return [
		f"\t\t\t\tlet mut held = [0u32; {stated[name]}];",
		"\t\t\t\tlet count = view.messages(&mut held);",
		'\t\t\t\tprint!("messages");',
		'\t\t\t\tfor one in &held[..count] { print!(" {}", one); }',
		"\t\t\t\tprintln!();",
	]


def _rust(resolved: ResolvedSchema, prefix: str,
		stated: dict[str, int]) -> str:
	lines = [
		"// Generated by situc: what this schema says about a buffer.",
		"mod situ_rt;",
		"mod unit;",
		"",
		"fn main() {",
		"\tlet hex: Vec<String> = std::env::args().collect();",
		"\tlet raw: Vec<u8> = hex[1].as_bytes().chunks(2)",
		"\t\t.map(|pair| u8::from_str_radix("
		"std::str::from_utf8(pair).unwrap(), 16).unwrap())",
		"\t\t.collect();",
		"",
	]

	notes = _skip_notes(resolved)
	if notes:
		lines.extend([
			"\t// What this harness does not compare, said out loud: a",
			"\t// differential that quietly compares fewer structs goes",
			"\t// green having compared less (26.402).",
			*(f'\tprintln!("{note}");' for note in notes),
			"",
		])

	framing = framed(resolved)
	for struct in structs_of(resolved):
		name = struct.name
		lines.extend([
			"\t{",
			f'\t\tprintln!("-- {name}");',
			f"\t\tmatch unit::{_pascal(name)}::new(&raw) {{",
			"\t\t\tErr(_) => println!(\"no-view\"),",
			"\t\t\tOk(view) => {",
		])
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			lines.extend(_rust_ask(ask))
		lines.extend([
			'\t\t\t\tprintln!("validate {}", match view.validate() {',
			"\t\t\t\t\tOk(())                          => 0,",
			"\t\t\t\t\tErr(situ_rt::Error::Bounds)     => 1,",
			"\t\t\t\t\tErr(situ_rt::Error::Constraint) => 2,",
			"\t\t\t\t\tErr(situ_rt::Error::Version)    => 3,",
			"\t\t\t\t\tErr(_)                          => 9,",
			"\t\t\t\t});",
			*_rust_messages(name, stated),
			"\t\t\t}",
			"\t\t}",
			"\t}",
		])
		if name in framing:
			lines.extend(_rust_framing(name))

	# A holder's start is an address in Rust and an offset in the others
	# (26.1601): the same offset into this message, as Rust is handed it.
	starts = {start_of(one) for one in resolved.structs}
	for struct in skipped_of(resolved):
		name = struct.name
		handed = "".join(f", raw.as_ptr() as u64 + {value}" if arg in starts
		                 else f", {value}" for arg, value in argued(struct))
		lines.extend([
			"\t{",
			f'\t\tprintln!("-- argued {name}");',
			f"\t\tmatch unit::{_pascal(name)}::new(&raw{handed}) {{",
			"\t\t\tErr(_) => println!(\"no-view\"),",
			"\t\t\tOk(view) => {",
		])
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			lines.extend(_rust_ask(ask))
		lines.extend([
			'\t\t\t\tprintln!("validate {}", match view.validate() {',
			"\t\t\t\t\tOk(())                          => 0,",
			"\t\t\t\t\tErr(situ_rt::Error::Bounds)     => 1,",
			"\t\t\t\t\tErr(situ_rt::Error::Constraint) => 2,",
			"\t\t\t\t\tErr(situ_rt::Error::Version)    => 3,",
			"\t\t\t\t\tErr(_)                          => 9,",
			"\t\t\t\t});",
			*_rust_messages(name, stated),
			"\t\t\t}",
			"\t\t}",
			"\t}",
		])

	lines.extend(_rust_writes(resolved))
	lines.extend(["}"])
	return "\n".join(lines) + "\n"


def _rust_writes(resolved: ResolvedSchema) -> list[str]:
	"""The write pass, and then the bytes.

	A mutable view is its own type here -- `XMut` over `&mut [u8]` -- which is
	how this backend spells section 12.3's invalidation rule: a write while a
	read view is outstanding does not compile. So the buffer is copied once
	and the writes happen against the copy, which is the same bytes the other
	three mutate in place.
	"""
	asked_any = [(struct, writes(struct, resolved.structs))
	             for struct in structs_of(resolved)]
	asked_any = [(struct, asked) for struct, asked in asked_any if asked]
	if not asked_any:
		return []

	lines = ["\tlet mut raw = raw;",
	         "\tlet mut dirty = situ_rt::Dirty::default();",
	         "\tlet _ = &dirty;", ""]

	for struct, asked in asked_any:
		lines.extend([
			"\t{",
			f'\t\tprintln!("-- write {struct.name}");',
			f"\t\tif let Ok(mut view) ="
			f" unit::{_pascal(struct.name)}Mut::new(&mut raw) {{",
		])
		for ask in asked:
			if ask.probe is Probe.COVERED:
				lines.append(
					f"\t\t\tview.{rust_composed('set_' + ask.local)}"
					f"(&mut dirty, {ask.count});")
				if not ask.inside:
					lines.append(f'\t\t\tprintln!("{ask.local} <- '
					             f'{ask.count}");')
					continue
				lines.extend([
					f'\t\t\tprintln!("{ask.local} <- {ask.count}'
					' dirty={}",',
					f"\t\t\t\tif unit::{_pascal(struct.name)}::"
					f"{rust_composed(ask.inside[0] + '_is_dirty')}(&dirty)"
					" { 1 } else { 0 });",
				])
				continue
			lines.extend([
				f"\t\t\tview.{rust_composed('set_' + ask.local)}({ask.count});",
				f'\t\t\tprintln!("{ask.local} <- {{}}",'
				f" view.as_ref().{rust_ident(ask.local)}());",
			])
		lines.extend(["\t\t}", "\t}"])

	return lines + [
		"\t{",
		"\t\tlet shown: String = raw.iter()"
		'.map(|b| format!("{:02x}", b)).collect();',
		'\t\tprintln!("buffer {}", shown);',
		"\t}",
	]


def _rust_ask(ask: Ask) -> list[str]:
	call = rust_ident(ask.local)
	if ask.probe is Probe.ENUM:
		held = "i64" if (ask.signed or ask.bits < 64) else "u64"
		return [f'\t\t\t\tprintln!("{ask.local} {{}}",'
		        f" view.{rust_composed(ask.local + '_bits')}() as {held});"]
	if ask.probe is Probe.ARM_FLOAT:
		return [f"\t\t\t\tmatch view.{call}() {{",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
		        ' value={}", held.to_bits()),',
		        f'\t\t\t\t\tErr(_)   =>'
		        f' println!("{ask.local} ok=0 value=0"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.FLOAT:
		return [f'\t\t\t\tprintln!("{ask.local} {{}}",'
		        f' view.{call}().to_bits());']
	if ask.probe is Probe.SCALAR:
		held = "i64" if (ask.signed or ask.bits < 64) else "u64"
		return [f'\t\t\t\tprintln!("{ask.local} {{}}",'
		        f' view.{call}() as {held});']
	if ask.probe is Probe.DELIMITED:
		return [f'\t\t\t\tprintln!("{ask.local} len={{}} term={{}}",'
		        f" view.{rust_composed(ask.local + '_len')}(),"
		        f" if view.{rust_composed(ask.local + '_terminated')}()"
		        " { 1 } else { 0 });"]
	if ask.probe is Probe.LOCATED_VALUE:
		return ["\t\t\t\tmatch view." + call + "_value(&raw) {",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local}_value ok=1 value={{}}", held),',
		        f'\t\t\t\t\tErr(_) => println!("{ask.local}_value ok=0 value=0"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.LOCATED_STRUCT:
		return [f"\t\t\t\tmatch view.{call}(&raw) {{",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
		        ' extent={}", held.len()),',
		        f'\t\t\t\t\tErr(_) => println!("{ask.local} ok=0'
		        ' extent=0"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.LOCATED:
		# `&raw`: the bytes are at an offset in the message, and the
		# message is the slice this driver was handed.
		return ["\t\t\t\tmatch view." + call + "(&raw) {",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
		        ' len={} first={}", held.len(),',
		        "\t\t\t\t\t\tif held.is_empty() { -1i32 }"
		        " else { i32::from(held[0]) }),",
		        f'\t\t\t\t\tErr(_) => println!("{ask.local} ok=0 len=0'
		        ' first=-1"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.COUNT:
		return [f'\t\t\t\tprintln!("{ask.local} count={{}}",'
		        f" view.{rust_composed(ask.local + '_count')}());"]
	if ask.probe is Probe.IDENTITIES:
		first = rust_composed(ask.local + "_first")
		nxt   = rust_composed(ask.local + "_next")
		return ["\t\t\t\t{",
		        f"\t\t\t\t\tlet mut held = view.{first}();",
		        f'\t\t\t\t\tprint!("{ask.local}:{ask.inner} numbers=");',
		        "\t\t\t\t\twhile let Ok(item) = held {",
		        f'\t\t\t\t\t\tprint!("{{}},",'
		        f" item.{rust_ident(ask.inner)});",
		        f"\t\t\t\t\t\theld = view.{nxt}(&item);",
		        "\t\t\t\t\t}",
		        '\t\t\t\t\tprintln!();',
		        "\t\t\t\t}"]
	if ask.probe is Probe.TAG:
		return ["\t\t\t\t{",
		        f"\t\t\t\t\tlet held = view.{call}();",
		        "",
		        f'\t\t\t\t\tprintln!("{ask.local} present={{}} bytes={{}}'
		        ' first={}",',
		        "\t\t\t\t\t\tif held.is_empty() { 0 } else { 1 },"
		        " held.len(),",
		        "\t\t\t\t\t\tif held.is_empty() { -1i32 }"
		        " else { held[0] as i32 });",
		        "\t\t\t\t}"]
	if ask.probe is Probe.LET:
		return [f'\t\t\t\tprintln!("{ask.local} {{}}", view.{call}());']
	if ask.probe is Probe.SUM:
		handed = "_in(&raw)" if ask.before else "()"
		if ask.prefix:
			handed = ("(&[" + ", ".join(f"0x{b:02x}u8" for b in
			                            handed_prefix(ask.prefix)) + "])")
		return [f"\t\t\t\tmatch view.{call}_compute{handed} {{",
		        f'\t\t\t\t\tOk(sum) => println!("{ask.local}.sum {{}}", sum),',
		        f'\t\t\t\t\tErr(_) => println!("{ask.local}.sum refused"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.COVERED_RANGE:
		handed = "_in(&raw)" if ask.before else "()"
		return [f"\t\t\t\tmatch view.{call}_covered{handed} {{",
		        f'\t\t\t\t\tOk((at, len)) => println!("{ask.local}'
		        '.covered {}+{}", at, len),',
		        f'\t\t\t\t\tErr(_) => println!("{ask.local}'
		        '.covered refused"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.LAST:
		held = "i64" if ask.signed else "u64"
		many = (str(ask.count) if ask.count is not None else
		        f"view.{rust_composed(ask.local + '_count')}()")
		get  = (rust_composed(ask.local + "_bits") if ask.inner == "enum"
		        else call)
		bits = "held.to_bits()" if ask.inner == "float" else "held"
		return ["\t\t\t\t{",
		        f"\t\t\t\t\tlet n: usize = {many};",
		        f'\t\t\t\t\tprintln!("{ask.local}[last] {{}}",'
		        f" view.{get}(n.wrapping_sub(1))",
		        f"\t\t\t\t\t\t.map(|held| {bits} as {held}).unwrap_or(0));",
		        "\t\t\t\t}"]
	if ask.probe is Probe.RECORD:
		last = (ask.count or 1) - 1
		return [f'\t\t\t\tprintln!("{ask.local}[{last}] ok={{}}",'
		        f" i32::from(view.{call}({last}).is_ok()));"]
	if ask.probe is Probe.NESTED:
		# How far it reaches in `view`, as the other three say it. Asked of
		# the sub-view, an element cut short by the frame measured again
		# within that view, and one byte longer (26.1865).
		measure = (f"view.{call}_extent()" if ask.count is None
		           or ask.recursive or ask.windowed else str(ask.count))
		return [f"\t\t\t\tmatch view.{call}() {{",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
		        f' extent={{}}", {measure}),',
		        f'\t\t\t\t\tErr(_) => println!("{ask.local} ok=0'
		        ' extent=0"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.ELEMENT:
		# `Result`, where C and C++ return the value: the index is the
		# caller's own and the count is the schema's, so the first element is
		# always there and the two shapes agree about it.
		return [f'\t\t\t\tprintln!("{ask.local}[0] {{}}",'
		        f" view.{call}(0).map(|held| held as"
		        f" {'i64' if ask.signed else 'u64'}).unwrap_or(0));"]
	if ask.probe is Probe.RUN_ELEMENT:
		# The count is the message's here, so there may be no first element:
		# Rust says that with `Err(Bounds)` where C returns zero, and the
		# count is what makes the two comparable.
		return ["\t\t\t\t{",
		        f"\t\t\t\t\tlet n = view.{rust_composed(ask.local + '_count')}();",
		        f'\t\t\t\t\tprintln!("{ask.local} count={{}} [0]={{}}", n,',
		        f"\t\t\t\t\t\tif n == 0 {{ 0{'i64' if ask.signed else 'u64'} }} else"
		        f" {{ view.{call}(0).map(|held| held as"
		        f" {'i64' if ask.signed else 'u64'}).unwrap_or(0) }});",
		        "\t\t\t\t}"]
	if ask.probe is Probe.MARKER:
		return [f'\t\t\t\tprintln!("{ask.local} little={{}}",'
		        f" if view.{rust_composed(ask.local + '_is_little')}()"
		        " { 1 } else { 0 });"]
	if ask.probe is Probe.SEALED:
		opener = rust_composed(f"open_{ask.local}")
		return [f'\t\t\t\tprintln!("{ask.local} refused={{}} opened={{}}",',
		        f"\t\t\t\t\tif view.{opener}(false).is_err()"
		        " { 1 } else { 0 },",
		        f"\t\t\t\t\tif view.{opener}(true).is_ok()"
		        " { 1 } else { 0 });",
		        *([] if not (ask.inside or ask.inside_bytes
		                     or ask.inside_arms) else [
			        f"\t\t\t\tif let Ok(gate) = view.{opener}(true) {{",
			        *[f'\t\t\t\t\tprintln!("{one} {{}}",'
			          f" gate.{rust_ident(one)}() as i64);"
			          for one in ask.inside],
			        *[line for one, _count in ask.inside_bytes for line in (
				        "\t\t\t\t\t{",
				        f"\t\t\t\t\t\tlet held ="
				        f" gate.{rust_ident(one)}();",
				        "",
				        f'\t\t\t\t\t\tprintln!("{one} len={{}} last={{}}",',
				        "\t\t\t\t\t\t\theld.len(),",
				        "\t\t\t\t\t\t\tif held.is_empty() { -1i64 }"
				        " else { held[held.len() - 1] as i64 });",
				        "\t\t\t\t\t}",
			        )],
			        *[line for one, _bits, _signed in ask.inside_arms
			          for line in (
				        f"\t\t\t\t\tmatch gate.{rust_ident(one)}() {{",
				        f'\t\t\t\t\t\tOk(held) => println!("{one} ok=1'
				        ' value={}", held as i64),',
				        f'\t\t\t\t\t\tErr(_)   => println!("{one} ok=0'
				        ' value=0"),',
				        "\t\t\t\t\t}",
			        )],
			        "\t\t\t\t}",
		        ])]
	if ask.probe is Probe.VARINT:
		return [f'\t\t\t\tprintln!("{ask.local} len={{}} value={{}}",'
		        f" view.{rust_composed(ask.local + '_len')}(),"
		        f" view.{rust_composed(ask.local + '_value')}());"]
	if ask.probe is Probe.VARINT_RUN:
		return ["\t\t\t\t{",
		        f"\t\t\t\t\tlet n = view"
		        f".{rust_composed(ask.local + '_count')}();",
		        f'\t\t\t\t\tprintln!("{ask.local} count={{}} span={{}}'
		        ' [0]={}", n,',
		        f"\t\t\t\t\t\tview.{rust_composed(ask.local + '_span')}(),",
		        f"\t\t\t\t\t\tif n == 0 {{ 0{'i64' if ask.signed else 'u64'} }} else {{",
		        f"\t\t\t\t\t\t\tview.{rust_composed(ask.local + '_at')}(0)",
		        f"\t\t\t\t\t\t\t\t.map(|held| held as {'i64' if ask.signed else 'u64'})"
		        ".unwrap_or(0)",
		        "\t\t\t\t\t\t});",
		        "\t\t\t\t}"]
	if ask.probe is Probe.ARM_BYTES:
		return [f"\t\t\t\tmatch view.{call}() {{",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
		        ' len={}", held.len()),',
		        f'\t\t\t\t\tErr(_)   => println!("{ask.local} ok=0 len=0"),',
		        "\t\t\t\t}"]
	if ask.probe is Probe.ARM_RECORDS:
		extent = "one.extent()" if ask.count is None else str(ask.count)
		held   = "one" if ask.count is None else "_one"
		return ["\t\t\t\t{",
		        "\t\t\t\t\tlet mut cursor = situ_rt::Cursor::default();",
		        "\t\t\t\t\tlet mut bytes = 0;",
		        f"\t\t\t\t\tlet counted = view.{rust_composed(ask.local + '_count')}();",
		        "\t\t\t\t\tlet n = *counted.as_ref().unwrap_or(&0);",
		        f"\t\t\t\t\twhile let Ok({held}) = view.{rust_composed(ask.local + '_next')}(&mut cursor) {{",
		        f"\t\t\t\t\t\tbytes += {extent};",
		        "\t\t\t\t\t}",
		        "\t\t\t\t\tlet last = if n == 0 { 0 } else {"
		        f" view.{call}(n - 1).map(|{held}| {extent}).unwrap_or(0) }};",
		        f'\t\t\t\t\tprintln!("{ask.local} ok={{}} count={{}} bytes={{}}'
		        ' next={} last={}",',
		        "\t\t\t\t\t\tu8::from(counted.is_ok()), n, bytes, cursor.n, last);",
		        "\t\t\t\t}"]
	if ask.probe is Probe.ARM_COUNT:
		return [f"\t\t\t\tmatch view.{rust_composed(ask.local + '_count')}() {{",
		        f'\t\t\t\t\tOk(n) => println!("{ask.local} ok=1'
		        ' count={}", n),',
		        f'\t\t\t\t\tErr(_) => println!("{ask.local} ok=0 count=0"),',
		        "\t\t\t\t}"]
	if ask.probe in (Probe.BIT_RUN, Probe.ARM_BIT_RUN):
		counted = f"view.{rust_composed(ask.local + '_count')}()"
		many = (f"Ok::<usize, situ_rt::Error>({ask.count})"
		        if ask.count is not None else
		        counted if ask.probe is Probe.ARM_BIT_RUN else
		        f"Ok::<usize, situ_rt::Error>({counted})")
		shown = "" if ask.probe is Probe.BIT_RUN else " ok={}"
		first = "" if ask.probe is Probe.BIT_RUN else \
		        "if counted.is_ok() { 1 } else { 0 }, "
		return ["\t\t\t\t{",
		        f"\t\t\t\t\tlet counted = {many};",
		        "\t\t\t\t\tlet n = counted.unwrap_or(0);",
		        "\t\t\t\t\tlet held: Vec<String> = "
		        f"(0..n.min({BIT_RUN_SHOWN})).map(|i| view.{call}(i)"
		        ".map(|held| held as i64).unwrap_or(0).to_string())"
		        ".collect();",
		        f'\t\t\t\t\tprintln!("{ask.local}{shown} count={{}} of={{}}",'
		        f' {first}n, held.join(","));',
		        "\t\t\t\t}"]
	if ask.probe is Probe.ARM_ELEMENT:
		word = "i64" if ask.signed else "u64"
		return [f"\t\t\t\tmatch view.{rust_composed(ask.local + '_count')}() {{",
		        "\t\t\t\t\tOk(n) => println!(",
		        f'\t\t\t\t\t\t"{ask.local} ok=1 count={{}} [0]={{}}", n,',
		        f"\t\t\t\t\t\tif n == 0 {{ 0{word} }} else"
		        f" {{ view.{call}(0).map(|held| held as {word})"
		        ".unwrap_or(0) }),",
		        f'\t\t\t\t\tErr(_) => println!("{ask.local} ok=0 count=0'
		        ' [0]=0"),',
		        "\t\t\t\t}"]

	if ask.probe in (Probe.ARM_VALUE, Probe.TEXT_VALUE):
		if ask.scaled:
			return [f"\t\t\t\tmatch view.{call}() {{",
			        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
			        ' value={} exp={}", held.0 as i64, held.1),',
			        f'\t\t\t\t\tErr(_)   => println!("{ask.local} ok=0'
			        ' value=0 exp=0"),',
			        "\t\t\t\t}"]
		# An enum's getter hands back `Option<K>`; its number is `_bits`.
		getter = (rust_composed(ask.local + "_bits") if ask.inner else call)
		return [f"\t\t\t\tmatch view.{getter}() {{",
		        f'\t\t\t\t\tOk(held) => println!("{ask.local} ok=1'
		        ' value={}", held as u64),',
		        f'\t\t\t\t\tErr(_)   =>'
		        f' println!("{ask.local} ok=0 value=0"),',
		        "\t\t\t\t}"]

	return [f"\t\t\t\tlet held = view.{call}();",
	        f'\t\t\t\tprintln!("{ask.local} len={{}} first={{}}", held.len(),',
	        "\t\t\t\t\tif held.is_empty() { -1i32 } else { held[0] as i32 });"]


# -- Python ----------------------------------------------------------------


def _python_framing(name: str) -> list[str]:
	"""C's `required` line. An exception other than situ's own is left to
	end the driver, which the differential reports as the crash it is."""
	return [
		'line = ["required()"]',
		"for k in range(len(raw) + 1):",
		f"\tif k > {FRAMING_PREFIXES} and k != len(raw):",
		"\t\tcontinue",
		"\ttry:",
		f"\t\tline.append(f\"*{{unit.{py_name(name)}.required(bytes(raw[:k]))}}\")",
		"\texcept situ_runtime.TruncatedError as short:",
		"\t\tline.append(str(short.needed))",
		"\texcept situ_runtime.SituError:",
		'\t\tline.append("x")',
		'print(" ".join(line))',
	]


def _python_messages(name: str, stated: dict[str, int]) -> list[str]:
	"""`_c_messages`, of Python, which raising is no answer of."""
	if name not in stated:
		return []
	return ['print(" ".join(["messages", *map(str, view.messages())]))']


def _python(resolved: ResolvedSchema, prefix: str,
		stated: dict[str, int]) -> str:
	lines = [
		"# Generated by situc: what this schema says about a buffer.",
		"import sys",
		"",
		"import situ_runtime",
		"import unit",
		"",
		"raw = bytearray(bytes.fromhex(sys.argv[1]))",
		"msg = situ_runtime.Message(raw)",
		"",
	]

	notes = _skip_notes(resolved)
	if notes:
		lines.extend([
			"# What this harness does not compare, said out loud: a",
			"# differential that quietly compares fewer structs goes green",
			"# having compared less (26.402).",
			*(f'print("{note}")' for note in notes),
			"",
		])

	framing = framed(resolved)
	for struct in structs_of(resolved):
		name  = struct.name
		fixed = struct.layout.is_fixed_size
		lines.extend([
			f'print("-- {name}")',
			"try:",
			f"\tview = unit.{py_name(name)}.at(msg, 0"
			f"{'' if fixed else ', len(raw)'})",
			"except situ_runtime.BoundsError:",
			'\tprint("no-view")',
			"else:",
		])
		body: list[str] = []
		for ask in asks(struct, set(resolved.structs), resolved.structs):
			body.extend(_python_ask(ask))
		body.extend([
			"try:",
			"\tview.validate()",
			'\tprint("validate 0")',
			"except situ_runtime.BoundsError:",
			'\tprint("validate 1")',
			"except situ_runtime.ConstraintError:",
			'\tprint("validate 2")',
			"except situ_runtime.VersionError:",
			'\tprint("validate 3")',
			"except situ_runtime.SituError:",
			'\tprint("validate 9")',
			*_python_messages(name, stated),
		])
		lines.extend(f"\t{line}" for line in body)
		if name in framing:
			lines.extend(_python_framing(name))
		lines.append("")

	for struct in skipped_of(resolved):
		name  = struct.name
		fixed = struct.layout.is_fixed_size
		handed = "".join(f", arg_{c_name(arg)}={value}"
		                 for arg, value in argued(struct))
		lines.extend([
			f'print("-- argued {name}")',
			"try:",
			f"\tview = unit.{py_name(name)}.at(msg, 0"
			f"{'' if fixed else ', len(raw)'}{handed})",
			"except situ_runtime.BoundsError:",
			'\tprint("no-view")',
			"else:",
			*(f"\t{line}" for ask in asks(struct, set(resolved.structs),
			                              resolved.structs)
			  for line in _python_ask(ask)),
			"\ttry:",
			"\t\tview.validate()",
			'\t\tprint("validate 0")',
			"\texcept situ_runtime.BoundsError:",
			'\t\tprint("validate 1")',
			"\texcept situ_runtime.ConstraintError:",
			'\t\tprint("validate 2")',
			"\texcept situ_runtime.VersionError:",
			'\t\tprint("validate 3")',
			"\texcept situ_runtime.SituError:",
			'\t\tprint("validate 9")',
			*(f"\t{line}" for line in _python_messages(name, stated)),
			"",
		])

	lines.extend(_python_writes(resolved))
	return "\n".join(lines) + "\n"


def _python_writes(resolved: ResolvedSchema) -> list[str]:
	"""The write pass, and then the bytes."""
	lines: list[str] = []
	any_write = False

	for struct in structs_of(resolved):
		asked = writes(struct, resolved.structs)
		if not asked:
			continue
		any_write = True
		fixed = struct.layout.is_fixed_size
		lines.extend([
			f'print("-- write {struct.name}")',
			"try:",
			f"\tview = unit.{py_name(struct.name)}.at(msg, 0"
			f"{'' if fixed else ', len(raw)'})",
			"except situ_runtime.BoundsError:",
			"\tpass",
			"else:",
		])
		for ask in asked:
			call = py_name(ask.local)
			if ask.probe is Probe.COVERED:
				lines.append(f"\tview.set_{call}(msg, {ask.count})")
				if not ask.inside:
					lines.append(f'\tprint("{ask.local} <- {ask.count}")')
					continue
				lines.extend([
					f'\tprint("{ask.local} <- {ask.count}",',
					# Called, because this backend spells it as a method and
					# the bound method is truthy: this printed `dirty=1`
					# whatever the write did, so the one claim the covered
					# probe exists to make was never compared. It surfaced
					# only when C started *refusing* a write and printed the
					# zero Python could not (invariant 26).
					f'\t\t"dirty=%d" % (1 if view.{ask.inside[0]}_is_dirty()'
					" else 0))",
				])
				continue
			lines.extend([
				f"\tview.{call} = {ask.count}",
				f'\tprint("{ask.local} <-", view.{call})',
			])
		lines.append("")

	if not any_write:
		return lines

	return lines + ['print("buffer", raw.hex())', ""]


def _python_ask(ask: Ask) -> list[str]:
	# As in `_cpp_ask`: the attribute is spelled the way this language can
	# spell it, and the label is the schema's so that four outputs compare.
	call = py_name(ask.local)

	if ask.probe is Probe.ARM_FLOAT:
		form = "<f" if ask.bits == 32 else "<d"
		return ["try:",
		        f"\theld = view.{call}",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 value=0")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 value=%d" % int.from_bytes('
		        f'__import__("struct").pack("{form}", held), "little"))']
	if ask.probe is Probe.FLOAT:
		form = "<f" if ask.bits == 32 else "<d"
		return [f'print("{ask.local} %d" % int.from_bytes('
		        f'__import__("struct").pack("{form}", view.{call}), "little"))']
	if ask.probe is Probe.ENUM:
		return [f'print("{ask.local} %d" % int(view.{call}))']
	if ask.probe is Probe.SCALAR:
		return [f'print("{ask.local} %d" % view.{call})']
	if ask.probe is Probe.DELIMITED:
		return [f'print("{ask.local} len=%d term=%d"'
		        f" % (view.{call}_len,"
		        f" 1 if view.{call}_terminated else 0))"]
	if ask.probe is Probe.LOCATED_VALUE:
		return ["try:",
		        f"\theld = view.{call}_value",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local}_value ok=0 value=0")',
		        "else:",
		        f'\tprint("{ask.local}_value ok=1 value=%d" % held)']
	if ask.probe is Probe.LOCATED_STRUCT:
		return ["try:",
		        f"\theld = view.{call}",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 extent=0")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 extent=%d" % len(held))']
	if ask.probe is Probe.LOCATED:
		# A property rather than a call, and it raises rather than
		# returning an error -- the one backend where this member reads
		# like any other.
		return ["try:",
		        f"\theld = view.{call}",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 len=0 first=-1")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 len=%d first=%d"',
		        "\t\t% (len(held), -1 if len(held) == 0 else held[0]))"]
	if ask.probe is Probe.COUNT:
		return [f'print("{ask.local} count=%d" % view.{call}_count)']
	if ask.probe is Probe.IDENTITIES:
		return [f'print("{ask.local}:{ask.inner} numbers=%s"',
		        f'\t% "".join("%d," % item.{ask.inner}'
		        f" for item in view.{call}()))"]
	if ask.probe is Probe.TAG:
		return [f"held = view.{call}",
		        f'print("{ask.local} present=%d bytes=%d first=%d"',
		        "\t% (0 if len(held) == 0 else 1, len(held),",
		        "\t   -1 if len(held) == 0 else held[0]))"]
	if ask.probe is Probe.LET:
		return [f'print("{ask.local} %d" % view.{call})']
	if ask.probe is Probe.SUM:
		handed = (f'bytes.fromhex("{handed_prefix(ask.prefix).hex()}")'
		          if ask.prefix else "")
		return ["try:",
		        f'\tprint("{ask.local}.sum %d" % view.{call}_compute({handed}))',
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local}.sum refused")']
	if ask.probe is Probe.COVERED_RANGE:
		return ["try:",
		        f"\tat, length = view.{call}_covered()",
		        f'\tprint("{ask.local}.covered %d+%d" % (at, length))',
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local}.covered refused")']
	if ask.probe is Probe.ELEMENT:
		return [f'print("{ask.local}[0] %d" % view.{call}(0))']
	if ask.probe is Probe.RUN_ELEMENT:
		return [f"n = view.{call}_count",
		        f'print("{ask.local} count=%d [0]=%d"'
		        f" % (n, 0 if n == 0 else view.{call}(0)))"]
	if ask.probe is Probe.LAST:
		many = (str(ask.count) if ask.count is not None else
		        f"view.{call}_count")
		form = "<f" if ask.bits == 32 else "<d"
		read = f"view.{call}(n - 1)"
		read = (f'int.from_bytes(__import__("struct").pack("{form}", {read}),'
		        ' "little")' if ask.inner == "float" else f"int({read})")
		return [f"n = {many}",
		        f'print("{ask.local}[last] %d" % (0 if n == 0 else {read}))']
	if ask.probe is Probe.RECORD:
		last = (ask.count or 1) - 1
		return ["try:",
		        f"\tview.{call}({last})",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local}[{last}] ok=0")',
		        "else:",
		        f'\tprint("{ask.local}[{last}] ok=1")']
	if ask.probe is Probe.NESTED:
		return ["try:",
		        f"\theld = view.{call}",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 extent=0")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 extent=%d" % held._len)']
	if ask.probe is Probe.MARKER:
		return [f'print("{ask.local} little=%d"'
		        f" % (1 if view.{call}_is_little else 0))"]
	if ask.probe is Probe.SEALED:
		return ["refused = 0",
		        "try:",
		        f"\tview.open_{call}(False)",
		        "except situ_runtime.SituError:",
		        "\trefused = 1",
		        "opened = 0",
		        "gate = None",
		        "try:",
		        f"\tgate = view.open_{call}(True)",
		        "\topened = 1",
		        "except situ_runtime.SituError:",
		        "\tpass",
		        f'print("{ask.local} refused=%d opened=%d" % (refused, opened))',
		        "if gate is not None:",
		        *[f'\tprint("{one} %d" % gate.{py_name(one)})'
		          for one in ask.inside],
		        *[line for one, _count in ask.inside_bytes for line in (
			        f"\theld = gate.{py_name(one)}",
			        f'\tprint("{one} len=%d last=%d"'
			        " % (len(held), held[len(held) - 1] if held else -1))",
		        )],
		        *[line for one, _bits, _signed in ask.inside_arms for line in (
			        "\ttry:",
			        f"\t\tvalue = gate.{py_name(one)}",
			        "\texcept situ_runtime.SituError:",
			        f'\t\tprint("{one} ok=0 value=0")',
			        "\telse:",
			        f'\t\tprint("{one} ok=1 value=%d" % value)',
		        )],
		        "\tpass"]
	if ask.probe is Probe.VARINT:
		return [f'print("{ask.local} len=%d value=%d"'
		        f" % (view.{call}_len, view.{call}_value))"]
	if ask.probe is Probe.VARINT_RUN:
		return [f"n = view.{call}_count",
		        "try:",
		        f"\tfirst = view.{call}_at(0) if n else 0",
		        "except situ_runtime.SituError:",
		        "\tfirst = 0",
		        f'print("{ask.local} count=%d span=%d [0]=%d"'
		        f" % (n, view.{call}_span, first))"]
	if ask.probe is Probe.ARM_BYTES:
		return ["try:",
		        f"\theld = view.{call}",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 len=0")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 len=%d" % len(held))']
	if ask.probe is Probe.ARM_RECORDS:
		return ["cursor = situ_runtime.Cursor()",
		        "size = last = 0",
		        "try:",
		        f"\tn, ok = view.{call}_count, 1",
		        "except situ_runtime.SituError:",
		        "\tn, ok = 0, 0",
		        "while ok:",
		        "\ttry:",
		        f"\t\tsize += view.{call}_next(cursor)._len",
		        "\texcept IndexError:",
		        "\t\tbreak",
		        "if n:",
		        f"\tlast = view.{call}(n - 1)._len",
		        f'print("{ask.local} ok=%d count=%d bytes=%d next=%d last=%d"'
		        " % (ok, n, size, cursor.n, last))"]
	if ask.probe is Probe.ARM_COUNT:
		return ["try:",
		        f"\tn = view.{call}_count",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 count=0")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 count=%d" % n)']
	if ask.probe is Probe.BIT_RUN:
		many = (str(ask.count) if ask.count is not None
		        else f"view.{call}_count")
		return [f"n = {many}",
		        f"held = \",\".join(str(view.{call}(i))"
		        f" for i in range(min(n, {BIT_RUN_SHOWN})))",
		        f'print("{ask.local} count=%d of=%s" % (n, held))']
	if ask.probe is Probe.ARM_BIT_RUN:
		return ["try:",
		        f"\tn = view.{call}_count",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 count=0 of=")',
		        "else:",
		        f"\theld = \",\".join(str(view.{call}(i))"
		        f" for i in range(min(n, {BIT_RUN_SHOWN})))",
		        f'\tprint("{ask.local} ok=1 count=%d of=%s" % (n, held))']
	if ask.probe is Probe.ARM_ELEMENT:
		return ["try:",
		        f"\tn = view.{call}_count",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 count=0 [0]=0")',
		        "else:",
		        f'\tprint("{ask.local} ok=1 count=%d [0]=%d"'
		        f" % (n, 0 if n == 0 else view.{call}(0)))"]

	if ask.probe in (Probe.ARM_VALUE, Probe.TEXT_VALUE):
		if ask.scaled:
			return ["try:",
			        f"\theld = view.{call}",
			        "except situ_runtime.SituError:",
			        f'\tprint("{ask.local} ok=0 value=0 exp=0")',
			        "else:",
			        f'\tprint("{ask.local} ok=1 value=%d exp=%d"'
			        " % (held[0], held[1]))"]
		return ["try:",
		        f"\theld = view.{call}",
		        "except situ_runtime.SituError:",
		        f'\tprint("{ask.local} ok=0 value=0")',
		        "else:",
		        # The pattern the other three print: a signed arm is -60 here
		        # and 2^64 - 60 through their `%llu` (26.889).
		        f'\tprint("{ask.local} ok=1 value=%d"'
		        " % (int(held) & 0xFFFFFFFFFFFFFFFF))"]

	return [f"held = view.{call}",
	        f'print("{ask.local} len=%d first=%d"'
	        " % (len(held), -1 if len(held) == 0 else held[0]))"]

"""Code generation backends.

C is primary (project.md section 20.1). Rust is phase 11 and must not be
started before the C backend has proven the lattice.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import TYPE_CHECKING

from situc import ast, grammar, traverse
from situc.diagnostics import SituError, not_yet_implemented
from situc.expr import Env, evaluate
from situc.layout import BITS_PER_BYTE, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import own_members, reserved_constraint

if TYPE_CHECKING:		# a cycle at run time, a name at check time
	# `c.vectors` imports this module, so `Case` is a forward reference
	# here and the two predicates beside it are imported inside the
	# functions that need them.
	from situc.codegen.c.vectors import Case


def refuse_parameters(schema: ast.Schema,
		among: Collection[str] | None = None) -> None:
	"""Stop a build that would silently read a parameter off the buffer.

	One function for every generator that has not learned to pass an
	argument, for `traverse.parameters`' own reason: a copy of this refusal
	per generator is a copy to reword separately.

	It covered the four backends and the packer too until 2026-09-17, and
	those six now take their arguments (26.393 to 26.397). What is left are
	the generators that emit a SECOND artifact over a schema and build calls
	of their own: each would have to thread an argument through them, and
	none is on a `situc build` path, so what a parameter costs there is
	`situc gen-checks` and its siblings declining rather than a broken
	build.

	**Four call it**, and the list is kept here because this is where
	somebody checks whether a generator is covered: the C checks, fuzz and
	tamper harnesses, and the golden-vector suite. **It said seven and
	meant three** -- naming the differ and the three `derived` emitters,
	which decline by their own means or state that they read no struct or
	member and so need none -- while `c/vectors.py`, which genuinely needed
	it, was in neither the list nor the code and emitted C nobody could
	compile (26.707). A list that over-claims is worse than none in the one
	function that exists to be the single copy of this refusal.

	A whole-schema refusal rather than a note beside the parameter, because
	a note leaves every expression that READS it still emitting that read:
	`_over_fields` reads a member where it sits, and a parameter sits at the
	offset of the member after it. A size expression naming one compiles
	cleanly and measures the wrong byte, which is the shape 26.32 rates
	worst.

	`among` narrows it to the structs a vector file names. A golden vector
	acquires what it names and nothing else, and a parent handing its child
	an argument takes none itself, so a schema holding a parameter is no
	reason to decline `packet` (26.912). The checks and fuzz harnesses reach
	the same place by skipping such a struct one at a time.
	"""
	held = [one for one in traverse.parameters(schema)
	        if among is None or one[0] in among]
	if not held:
		return

	struct, member = held[0]
	raise not_yet_implemented(
		f"`parameter {member.name}` in `{struct}`", member.span, 12,
		[
			"a parameter is an argument the caller supplies, and this "
			"generator does not pass one -- so a read of it would come "
			"off the buffer at its offset, which is where the member "
			"after it begins (decision 0050)",
			"the four `situc build` backends DO take their arguments, so "
			"a view for this schema is available; what declines here is "
			"the second artifact this command emits, which builds calls "
			"of its own",
		])


def sized_shown(placement: Placement) -> str:
	"""How a reader should see what sizes this member.

	`placement.sized_by` holds a PATH and holds nothing for a member sized
	by arithmetic -- `size_expr` holds that -- so three backends printed
	`sized by `None`` into shipped source for every such member. The Lua
	dissector met the same bug and was fixed; `dissector.py` has carried the
	working spelling ever since and the other three never received it.

	Order matters and is the dissector's: the reader's form first, the
	compiler's parenthesised form second, the bare path last. A member with
	none of the three is sized by nothing a comment can name, and `?` says
	that rather than naming a Python object.
	"""
	return (placement.size_shown or placement.size_expr
	        or placement.sized_by or "?")


def arm_label(arm: object) -> str:
	"""What a variant arm selects, as a reader should see it.

	`arm.source or arm.value` reads like the whole answer and is not: a
	`default:` arm has NEITHER, so three backends printed the Python object
	into shipped source --

	    cpp/hpp:  present when the discriminant selects `None`.
	    c/h:      present when the discriminant selects `default`.

	-- from the same member of `example/json/json.situ`, which is committed.
	C was right because it tests `arm.value is None` on its way to building
	the guard and has the word to hand; the other three had only the
	expression, and an `or` chain cannot distinguish "no source spelling"
	from "no value either".

	Here rather than four times: what an arm selects is one fact about the
	schema, and 0017 asks a second backend to re-spell rather than
	re-derive. A `0` value is why this is not an `or` chain either.
	"""
	source = getattr(arm, "source", None)
	if source is not None:
		return str(source)
	value = getattr(arm, "value", None)
	return "default" if value is None else str(value)


def arguments(struct: ResolvedStruct) -> list[Placement]:
	"""The `parameter`s a struct takes, in declaration order (0050).

	Here rather than in each layer generator for `traverse.parameters`' own
	reason: seven files ask it, and seven copies of "which members are
	arguments" is seven things to be wrong. Scalars by construction --
	`wellformed.check_parameters` refuses a struct-typed one -- so a caller
	may ask for the member's width without a second guard for a case the
	front end has already closed.
	"""
	return [held for held in own_members(struct)
	        if held.parameter and held.scalar is not None]


def takes_arguments(struct: ResolvedStruct) -> bool:
	"""Whether a view of this struct cannot be built without being told
	something the message does not carry."""
	return bool(arguments(struct))


def refuse_only_arguments(schema: ast.Schema,
		resolved: ResolvedSchema) -> None:
	"""Refuse a schema whose every struct takes an argument, and no other.

	A generator skips such a struct one at a time, as `c/checks.py` and
	`c/fuzz.py` do, so a parameter in one corner does not take the suite of
	the rest. `example/mqtt` handing `publish_body` its QoS would otherwise
	have dropped MQTT's checks and fuzzing in three languages, as a skip and
	not a failure (26.912). An emptied suite stays a refusal, for the reason
	`c/fuzz.py` gives: it would compile, run and exercise nothing.
	"""
	if all(takes_arguments(struct) for struct in resolved.structs.values()):
		refuse_parameters(schema)


def argued_sides(relation: ast.Relation,
		resolved: ResolvedSchema) -> list[tuple[str, str]]:
	"""`(side, struct)` for each of a relation's two views whose struct takes
	an argument (0050).

	What rungs 3, 5 and 6 ask before emitting anything for a relation. They
	are not handed a message to acquire a view of -- the caller holds the
	views, or in C the raw `situ_view_t` -- so unlike `edit` and `frame`
	there is no call of theirs a value could arrive on without a second
	design deciding whose argument is whose.
	"""
	found = []
	for param in relation.params:
		struct = resolved.find_struct(param.type_name)
		if struct is not None and takes_arguments(struct):
			found.append((param.name, param.type_name))
	return found


#: Why rung 3 and rung 5 decline: they never acquire a view at all.
HANDED_VIEWS = ("this rung is handed views rather than the bytes to acquire "
                "them from, so there is no call of its own the caller's "
                "argument could arrive on")

#: Why a rung-6 driver declines. It DOES acquire one -- of every datagram it
#: receives -- which is the opposite half of the same gap, and a message that
#: said "handed views" here would be describing another rung's problem.
ACQUIRES_DATAGRAMS = ("this driver acquires a view of every datagram it "
                      "receives with nothing to tell it the argument that "
                      "view is built under")


def argued_refusal(relation: ast.Relation, resolved: ResolvedSchema,
		because: str = HANDED_VIEWS) -> str:
	"""Why this relation gets nothing at rungs 3, 5 and 6, in the sentence
	shape those rungs already print beside a key that does not fit.

	`because` is the rung's own half, because the two rungs decline for
	opposite reasons and one sentence for both would be wrong somewhere: a
	predicate never acquires a view and a driver acquires one per datagram.
	Empty where the relation takes no argued side, so a caller may use this
	as the test as well as the wording.
	"""
	sides = argued_sides(relation, resolved)
	if not sides:
		return ""
	names = ", ".join(f"`{side}: {struct}`" for side, struct in sides)
	verb  = "takes" if len(sides) == 1 else "take"
	return (f"{names} {verb} a `parameter`, and {because} (decision 0050). "
	        f"The view rung takes it: build the view with the argument and "
	        f"compare, match or drive by hand")


# ---------------------------------------------------------------------------
# What a golden vector says about one field, and whether a backend can say it
#
# Language-independent, and here for the reason `refuse_parameters` is above:
# the vector FILE is one file read by four emitters, so "can this expectation
# be compared" must have one answer. Putting it in `python/vectors.py` -- the
# first emitter to need it -- would have made the Rust one import the Python
# one, which is how a change to one backend breaks another.


#: An expectation's value, where it is an integer the three new targets can
#: splice. The trailing `[uUlL]*` is a C integer suffix and is stripped
#: rather than refused: `0xDEADBEEFu` is in `test/schema/header.vectors` and
#: is the same number without it. Allowing it moved the comparable share of
#: the corpus from 140 expectations to 142 -- small, and also two
#: expectations that would otherwise have gone silently uncompared.
#:
#: The leading sign is `example/ntp`'s `precision = -23`, an `i8`, and it
#: was the LAST expectation in the corpus that nothing compared -- one of
#: 197, found by asking which one remained rather than by assuming the tail
#: was empty. All four languages read `-23`.
#: The bytes a conformance check writes to ask what a field's bytes MEAN.
#:
#: Distinct, so any permutation of the field's bytes is a different value;
#: top bit set in the first, so a getter that forgot to sign-extend returns
#: something else.
#:
#: Shared because two backends now write it, and a probe pattern that
#: differed between them would make the same question two questions. The C
#: backend defined it first and this is that definition, moved.
PROBE_BYTES = (0x81, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF)


INT_LITERAL = re.compile(r"(-?0[xX][0-9a-fA-F]+|-?\d+)[uUlL]*\Z")


def enum_constants(schema: ast.Schema, prefix: str = "situ") -> dict[str, int]:
	"""Every enum member's C macro name against its value.

	A vectors file may give an expectation as the C constant the C backend
	emits -- `SITU_LEAP_INDICATOR_NONE` -- which is 18 of the corpus's 197
	expectations and was the largest class no target could compare. The
	other three languages spell the member differently, so splicing the name
	is not an option and resolving it to its NUMBER is, because the schema
	knows the number.

	Built by asking `macro` for the name rather than by taking the constant
	apart: that function is what the C backend emits with, so this inverts
	the actual rule. Guessing at `SITU_` plus an underscore split would
	break on an enum or member whose own name contains one, which is most of
	them -- `leap_indicator`, `last_minute_61`.
	"""
	from situc.codegen.c.names import macro

	found: dict[str, int] = {}
	for decl in schema.enums():
		for member in decl.members:
			value = getattr(member.value, "value", None)
			if isinstance(value, int):
				found[macro(prefix, decl.name, member.name)] = value
	return found


def enum_round_trip_member(resolved: ResolvedSchema,
		enum: str | None) -> tuple[str, int] | None:
	"""The member an `enum`-typed field is round-tripped with (26.1306):
	one whose value is not its position, so a setter writing the index
	rather than the value cannot pass, and the last where every value is
	its position. None for a name that is no enum of integer values."""
	values = resolved.layout.env.enums.get(enum or "")
	if not values:
		return None
	members = [(name, value) for name, value in values.items()
	           if isinstance(value, int)]
	if not members:
		return None
	return next(((name, value) for index, (name, value) in enumerate(members)
	             if value != index), members[-1])


def uses_local(lines: Iterable[str], name: str) -> bool:
	"""Whether generated code reads or writes the local `name`.

	As a word, and in code: a search for `pos` found it in the name of
	`post_offsets`, and in the comment naming it, and C++ and Rust declared
	a cursor nothing used -- a warning a consumer's `-Werror` stops at
	(26.1894).
	"""
	word = re.compile(rf"(?<![\w.]){re.escape(name)}(?![\w(])")
	return any(word.search(line) for line in lines
	           if not re.match(r"\s*(/\*|//|#|\*(\s|/|$))", line))


def unfixed_run(resolved: ResolvedSchema, struct: str,
		path: str) -> Placement | None:
	"""The member at `path`, where it is a run whose count the data decides.

	Sized by a field, by `remaining` or by a delimiter: no number, and
	`count` from the layout is None, so `_byte_run` cannot see it. C
	declined these since 26.1183 while the other three compared one as a
	NUMBER wherever its value looked like one -- `trailer = 99` against a
	memoryview in Python, never equal -- and declined it where it did not
	(26.1311). One predicate, so the four targets ask the same question.
	"""
	from situc.codegen.c.vectors import written

	found = written(resolved, f"{struct}.{path}")
	if found is None:
		return None
	placement = traverse.opaque_as_bytes(found.placement)
	if placement.array_count is not None or placement.radix is not None:
		return None
	if placement.delimiters or placement.sized_by or placement.size_expr:
		return placement
	return None


def unfixed_byte_run(resolved: ResolvedSchema, struct: str,
		path: str) -> bool:
	"""An `unfixed_run` of bytes, which every target's getter returns as a
	slice -- `::situ::rt::bytes`, `&[u8]`, a memoryview, `_ptr` and
	`_len` -- and so compares as bytes."""
	placement = unfixed_run(resolved, struct, path)
	return placement is not None and placement.scalar is not None \
		and placement.scalar.bits == BITS_PER_BYTE


def comparable(resolved: ResolvedSchema, case: "Case",
		path: str, value: str,
		constants: dict[str, int] | None = None,
		nested: bool = False, text: bool = False) -> str | None:
	"""The literal to compare this expectation against, or None.

	Measured over the corpus: of 197 expectations, **142 are a plain scalar
	against an integer**. The rest divide into four classes for four
	different reasons -- 22 name a field inside a nested struct, 18 give a C
	enum constant such as `SITU_LEAP_INDICATOR_NONE`, 11 are a byte run, and
	4 are a text number whose getter is fallible.

	Each of those four is its own piece of work, and what makes declining
	them safe is that the generated file says how many and why: a suite that
	compares 72 per cent of its input and does not say so reads as coverage
	of all of it.
	"""
	from situc.codegen.c.vectors import _byte_run, _nested_of, written

	# `nested` is the backend saying it can REACH a nested field, which is
	# not the same as the field being comparable. Python chains properties
	# -- `view.head.magic` -- so it passes True; Rust's accessor returns a
	# `Result` and C++'s takes an out-parameter, so each needs a block and
	# neither has one yet. The predicates below work on a dotted path
	# unchanged, `_byte_run` and `radix` both asking the leaf.
	if not nested and _nested_of(resolved, case.struct, path) is not None:
		return None
	if _byte_run(resolved, case.struct, path) is not None \
			or unfixed_run(resolved, case.struct, path) is not None:
		return None

	# A text number's getter is fallible, and what that costs differs by
	# backend: C takes an out-parameter and returns a code, so calling it as
	# a plain getter does not compile; Python makes it the one property that
	# can RAISE, which for a golden vector's valid digits is simply the
	# number. So `text` is a backend saying it can read one, the same shape
	# as `nested` above.
	found = written(resolved, f"{case.struct}.{path}")
	if not text and found is not None and found.placement.radix is not None:
		return None
	# One placed by `at` that no backend reads as a number: an enum's, a
	# float's, a text number's bytes are all it has (26.959).
	if found is not None and found.placement.located is not None \
			and not traverse.located_value(found.placement):
		return None

	match = INT_LITERAL.match(value)
	if match:
		return match.group(1)

	# A C enum constant, resolved to the number the schema gives it. Not
	# spliced by name: the other three languages spell the member
	# differently, and the number is the thing they agree on.
	if constants is not None and value in constants:
		return str(constants[value])
	return None


def byte_run(resolved: ResolvedSchema, case: "Case",
		path: str, value: str, nested: bool = False) -> bytes | None:
	"""The bytes this expectation names, where it names a byte run.

	11 of the corpus's 197 expectations are this shape, and they are the
	class that made `example/arp` -- twenty of its twenty-eight bytes
	addresses -- unable to state almost anything about itself before the C
	emitter grew the form (26.35).

	`_byte_run` for the count and `_hex` for the value, both the C emitter's:
	the count comes from the layout and the spelling is the vector file's,
	and both questions already have one answer. `_hex` is why
	`00:1A:2B:3C:4D:5E` and `C0 A8 01 0A` are the same kind of thing here.
	"""
	from situc.codegen.c.vectors import _byte_run, _hex, _nested_of

	# Nested first, exactly as the C emitter orders it. A byte run inside a
	# nested struct reads through that struct's own view, so the dotted path
	# is not a method name: asking the byte-run question first emitted
	# `view.header_magic()` for `cpio_entry.header.magic` and nothing
	# defines it. Caught by a count that did not match -- 13 comparisons
	# where the byte-run class measured 11 -- rather than by the compiler.
	if not nested and _nested_of(resolved, case.struct, path) is not None:
		return None

	count = _byte_run(resolved, case.struct, path)
	if count is None and not unfixed_byte_run(resolved, case.struct, path):
		return None

	try:
		raw = _hex(value)
	except ValueError:
		return None
	return raw if count is None or len(raw) == count else None


def declined_reason(resolved: ResolvedSchema, case: "Case",
		path: str, value: str,
		constants: dict[str, int] | None = None,
		nested: bool = False, text: bool = False) -> str:
	"""Why one expectation is not compared, in the words a reader needs.

	Four reasons rather than one count, because "37 not compared" tells a
	reader nothing about what to do and "22 are nested" tells them where the
	next piece of work is.
	"""
	from situc.codegen.c.vectors import _byte_run, _nested_of, written

	if not nested and _nested_of(resolved, case.struct, path) is not None:
		return "a field inside a nested struct, read through its own view"
	if _byte_run(resolved, case.struct, path) is not None:
		if byte_run(resolved, case, path, value) is None:
			return ("a byte run whose value is not that many bytes of hex, "
			        "so there is nothing to compare it against")
		return "a byte run, which compares as bytes rather than as a number"
	if unfixed_byte_run(resolved, case.struct, path):
		return ("a byte run whose value is not hex, so there is nothing "
		        "to compare it against")
	if unfixed_run(resolved, case.struct, path) is not None:
		return "a run of wider elements whose count the data decides"

	found = written(resolved, f"{case.struct}.{path}")
	if not text and found is not None and found.placement.radix is not None:
		return "a text number, whose getter is fallible"
	if constants is not None:
		return ("a value that is neither an integer literal nor an enum "
		        "constant this schema declares")
	return "a value that is not an integer literal, such as a C enum constant"


def tally(resolved: ResolvedSchema, cases: list["Case"],
		constants: dict[str, int] | None = None, nested: bool = False,
		text: bool = False) -> tuple[int, dict[str, int]]:
	"""How many expectations a backend compares, and why it declines the rest."""
	compared = 0
	declined: dict[str, int] = {}

	for case in cases:
		for path, value in case.expectations:
			if (comparable(resolved, case, path, value, constants,
			               nested, text) is not None
			    or byte_run(resolved, case, path, value, nested) is not None):
				compared += 1
			else:
				why = declined_reason(resolved, case, path, value, constants,
				                      nested, text)
				declined[why] = declined.get(why, 0) + 1

	return compared, declined


# -- what a constraint check must write, computed from the map -----------
#
# These six answer a question about VALUES and BYTE POSITIONS rather than
# about source text, so none of them is a backend's business. They were
# `--target c`'s, and they move here for `PROBE_BYTES`' reason: the second
# backend to need them would otherwise carry a second copy, and two copies
# of "what must this field hold for the struct to validate" is two answers
# to one question.
#
# What they are FOR is the baseline a constraint check needs -- a buffer
# satisfying every constraint before anything is broken -- without which a
# check is vacuous, a zeroed buffer already breaking `must_be_one` so the
# check would pass against a validator that did nothing.

#: The nine kinds of conformance check, named once.
#:
#: Each backend's generated file says which it emits and what each one
#: declines per member, and until this was shared the two lists had already
#: drifted: `--target cpp` called the sixth "`reserved` is enforced" and
#: `--target python` called it "`reserved` must be zero". One kind under
#: two names, which is the shape four of this day's fixes were about -- a
#: layout naming an arm's member `s.body.arm` where the placement is
#: `s.body.<reserved0>`, a tag's fixed-width flag read in one reader and
#: not the other, a struct's minimum read by one walker and not its pair.
#: A list is the cheapest instance of it and the easiest to prevent.
CHECK_KINDS = (
	"refuses a short buffer",
	"a field occupies its claimed bytes",
	"a field round-trips in place",
	"a field decodes a known encoding",
	"a nested member starts where the map says",
	"`reserved` must be zero",
	"`must_eq` is enforced",
	"an enum rejects a value no member names",
	"a framing reader reassembles across every boundary",
	# A register's: C's since phase 10, the other three since 26.1276;
	# the update's since 26.1277, the validate's since 26.1280.
	"a register field composes, an action or update leaves the others, "
	"and a word is held to its reserved bits",
	# C's since its relation and conversation rungs, the other three
	# since 26.1313.
	"a relation's predicate accepts a pair agreeing on its key and "
	"refuses one that does not",
	"a conversation table matches a reply to its request, forgets it "
	"once matched, and refuses a reply nobody asked for",
	# Since 26.1495, in all four. Last, as each is: the backends name a
	# kind by its place here.
	"a fixed `[chars]` run refuses a byte outside its class",
	# Since 26.1497, in all four.
	"a fixed `[matches]` run refuses one that is no word of its grammar",
)


#: The largest buffer a generated check declares. A struct whose maximum
#: is unbounded gets this much and no more, so a check is a check rather
#: than an allocation.
INSTANCE_CEILING = 64 * 1024


def buffer_size(layout: object) -> int | None:
	"""A buffer big enough for the worst case, or as much of it as fits.

	**The MAXIMUM and not the minimum**, which the constraint checks need
	rather than prefer. A baseline writes the value every driving member
	must hold, and a driving text number's smallest admitted value can
	still declare a length the minimum extent does not reach:
	`example/cpio` is thirteen text numbers around one pinned magic, and
	over its minimum the baseline's own `validate` refused with
	"`<reserved0>`: declared length does not fit" -- so the check's control
	arm failed before anything had been broken.

	`--target c` has used this rule since its checks were written, with a
	`buf[65536u]` in cpio's suite to show it. The other three backends took
	`layout.size_bytes` and met the same wall one struct at a time.

	`None` where neither a maximum nor a fixed size is known, so the caller
	declines rather than guessing an extent.
	"""
	maximum = getattr(layout, "size_max_bytes", None)
	if maximum is not None:
		return min(max(int(maximum), 1), INSTANCE_CEILING)
	minimum = getattr(layout, "size_bytes", 0)
	if getattr(layout, "is_fixed_size", False):
		return max(int(minimum), 1)
	return None


def message_offset(placement: Placement) -> int | None:
	"""Where a member starts in the message a check builds, in bits: its
	offset, unless that offset is its own struct's and the struct's start is
	not known. `t1.f12.f00` behind a run reads 0 from `f12`, and the
	baselines wrote its digits over byte 0 of the message (26.1460)."""
	return None if placement.frame_relative else placement.offset_bits


def worst_case(resolved: object, struct: object) -> int | None:
	"""`buffer_size`, or None for a struct a zeroed buffer of that size is no
	message of, holding more elements than a run's `max`: it is checked as
	one with no maximum is (26.1802)."""
	from situc.traverse import counts_a_cap
	if counts_a_cap(getattr(resolved, "structs"), getattr(struct, "name")):
		return None
	return buffer_size(getattr(struct, "layout"))


def checked_extent(resolved: object, struct: object) -> int:
	"""The buffer a check builds its baseline in: `buffer_size`, or where
	there is no maximum the larger of the minimum and what an all-zero
	message of the struct takes.

	The minimum alone was too small wherever zeros select something bigger
	than the smallest choice: `u8 k; variant v switch (k) { case 1: u8 x;
	default: t1 c; }` measures its smallest arm, and the zero baseline's
	discriminant picks `default`, so its `validate` refused the baseline
	with "the arm it selects is outside the frame" and the check failed
	before anything was broken, in C and Python (26.1453)."""
	from situc.codegen.instance import zero_bytes

	layout = getattr(struct, "layout")
	size = worst_case(resolved, struct)
	if size is not None:
		return size
	minimum = int(getattr(layout, "size_bytes", 0))
	zeros = zero_bytes(resolved, struct,  # type: ignore[arg-type]
	                   outermost=True)
	return max(minimum, zeros or 0)


#: Bytes over the least a struct takes, where what it takes of zeros depends
#: on an argument or on a walk.
UNMEASURED_ROOM = 256


def viewing_extent(resolved: object, struct: object) -> int:
	"""The buffer a check looks in for where a nested struct starts:
	`checked_extent`, with room to spare where zeros do not say how long the
	message is. Its least was too short for the nested struct whenever an
	argument or an element decides its length (26.2112)."""
	from situc.codegen.instance import zero_bytes

	extent = checked_extent(resolved, struct)
	if worst_case(resolved, struct) is None \
			and zero_bytes(resolved, struct,  # type: ignore[arg-type]
			               outermost=True) is None:
		return extent + UNMEASURED_ROOM
	return extent


def passes_unknown(schema: ast.Schema, name: str | None) -> bool:
	"""Whether this enum admits values no member names (section 8.7).

	`default = pass` is the escape hatch the section offers deliberately:
	IANA keeps assigning numbers, and a receiver refusing tomorrow's would
	refuse tomorrow's traffic. A check that demanded a rejection regardless
	of the policy failed a schema for using it.

	Shared for the reason the six below are: the second backend to ask
	would otherwise carry a second copy of one question.
	"""
	for decl in schema.enums():
		if decl.name == name:
			return decl.effective_default is ast.EnumDefault.PASS
	return False


def placed_bytes(offset_bits: int, bits: int, raw: int, endian: ast.Endian | None,
		bit_order: ast.BitOrder | None, packed: bool) -> dict[int, int] | None:
	"""Where `raw` lands in a zeroed buffer, from the map rather than the accessor.

	This is the whole point of the check: the expected bytes are derived here,
	from the offset and the declared order, by code that shares nothing with the
	emitter. An accessor and a check that agree because they were generated from
	the same expression would agree just as readily about a wrong answer.

	`None` when the encoding is not a fixed pattern -- `native` order depends on
	the machine that eventually runs the code, which is not knowable here.
	"""
	if endian is ast.Endian.NATIVE:
		return None

	if not packed:
		if offset_bits % BITS_PER_BYTE != 0 or bits % BITS_PER_BYTE != 0:
			return None
		first  = offset_bits // BITS_PER_BYTE
		count  = bits // BITS_PER_BYTE
		chunks = [(raw >> (BITS_PER_BYTE * i)) & 0xFF for i in range(count)]
		if endian is not ast.Endian.LITTLE:
			chunks.reverse()	# big endian: most significant byte lowest
		return {first + i: chunk for i, chunk in enumerate(chunks)}

	# Bit-packed: assemble the whole bytes the field touches, then place the
	# value within them the way the declared bit order numbers bits.
	first = offset_bits // BITS_PER_BYTE
	last  = (offset_bits + bits - 1) // BITS_PER_BYTE
	span  = (last - first + 1) * BITS_PER_BYTE
	skip  = offset_bits - first * BITS_PER_BYTE

	if bit_order is ast.BitOrder.LSB_FIRST:
		acc   = raw << skip
		order = range(first, last + 1)			# earlier byte, lower bits
	else:
		acc   = raw << (span - skip - bits)
		order = range(last, first - 1, -1)		# earlier byte, higher bits

	placed = {}
	for at in order:
		placed[at] = acc & 0xFF
		acc >>= BITS_PER_BYTE
	return placed


def required_run(placement: Placement, every: bool = False):	# type: ignore[no-untyped-def]
	"""The bytes a pinned byte RUN must hold, or None where it pins none.

	Three spellings reach one fact, and each of them is an array:
	`[must_eq = "WOZ2"]` on a `u8[4]`, a `preamble` (0052), and an enum
	whose members are byte runs. `required_pattern` next door answers for
	a scalar and cannot answer for these -- a run has no single integer to
	fold to, which is why the two are separate functions rather than one
	with a branch.

	The FIRST of several, where the schema admits several: `signature` is
	`BM` or `MZ` and either validates, so a baseline needs one that does
	rather than a rule about which.
	"""
	found: tuple[bytes, ...] = ()
	if placement.pinned_runs:
		found = placement.pinned_runs
	else:
		for attr in placement.attrs:
			if attr.name != "must_eq":
				continue
			held = getattr(attr.value, "value", None)
			if isinstance(held, str):
				found = (held.encode("latin-1"),)
			break

	if every:
		return found
	return found[0] if found else None


def class_run(placement: Placement) -> bytes | None:
	"""Bytes a fixed-count `[chars]` run validates with, for a baseline: its
	class's lowest byte, repeated (26.1099). A zeroed buffer holds zeros,
	which few classes admit, so a check built on it would assert SITU_OK
	about a buffer `validate` already refuses. None where the run is not
	counted by the schema -- a sized one is empty in a zeroed buffer, and
	an empty run holds no bad byte."""
	from situc import chars

	held = chars.of(placement.attrs)
	if held is None or not placement.array_count \
			or placement.element_bits != 8:
		return None
	return bytes([min(held)]) * placement.array_count


def grammar_run(placement: Placement,
		grammars: "Mapping[str, object]") -> bytes | None:
	"""Bytes a fixed-count `[matches]` run validates with, for a baseline:
	the grammar's smallest word of the run's length (26.1497). None where
	the run is not counted by the schema, carries a class as well -- whose
	own baseline then stands, or none does -- or the grammar has no word
	that long."""
	from situc import chars, grammar

	matched = grammar.of(placement.attrs, grammars)  # type: ignore[arg-type]
	if matched is None or not placement.array_count \
			or placement.element_bits != 8 \
			or chars.of(placement.attrs) is not None:
		return None
	return grammar.word_of_length(matched[1], placement.array_count)


def grammar_break(placement: Placement,
		grammars: "Mapping[str, object]") -> int | None:
	"""A first byte after which no word of the grammar has the run's
	length, for a check to see a fixed `[matches]` run refused (26.1497);
	None where the run has no baseline or every first byte leaves one."""
	from situc import grammar

	if grammar_run(placement, grammars) is None:
		return None
	matched = grammar.of(placement.attrs, grammars)  # type: ignore[arg-type]
	assert matched is not None and placement.array_count
	return grammar.breaking_byte(matched[1], placement.array_count)


def class_break(placement: Placement) -> int | None:
	"""A byte outside a fixed `[chars]` run's class -- the lowest -- which a
	check writes into the run's first byte to see it refused (26.1495).
	None where the run has no baseline (`class_run`) or the class admits
	every byte, where nothing could break it."""
	from situc import chars

	held = chars.of(placement.attrs)
	if held is None or class_run(placement) is None:
		return None
	return next((one for one in range(256) if one not in held), None)


def required_pattern(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> int | None:
	"""The value this member must hold for the struct to validate, if any."""
	# A marker is one of its two literals (26.964). The big one, because
	# a zeroed buffer read big-endian is what every other member's pattern
	# below is placed for: a marker's own `endian` is None, which
	# `placed_bytes` writes big.
	if placement.kind == "marker":
		held = resolved.markers.get(placement.type_name or "")
		return None if held is None else held[1]
	policy = reserved_policy(placement)
	if policy == "must_be_one":
		return (1 << placement.size_bits) - 1
	if policy == "must_be_zero":
		return 0

	# `must_eq` pins the value; `min` is the smallest that satisfies it, and
	# satisfies any `max` alongside it too. A field with only `max` is happy at
	# zero, which is where the buffer starts.
	from situc.expr import evaluate

	for name in ("must_eq", "min"):
		for attr in placement.attrs:
			if attr.name != name or attr.value is None:
				continue
			try:
				return int(evaluate(attr.value, resolved.layout.env))
			except Exception:	# noqa: BLE001 - not foldable, so not satisfiable
				return None

	# An enum with `default = error` admits its members and nothing else, so a
	# baseline that leaves one at zero is not valid unless zero is a member.
	values = resolved.layout.env.enums.get(placement.type_name or "")
	if values:
		return None if 0 in values.values() else min(values.values())
	return None


def enum_run_bytes(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> dict[int, int]:
	"""What a counted run of an enum holds in a fixture: its first member,
	in each element, where zero is none. Left zeroed, `validate` refused the
	message a check then breaks (26.1790). Nothing where there is no need."""
	if not placement.array_count or placement.sized_by is not None \
			or "[]" in placement.path or placement.scalar is None \
			or placement.offset_bits is None \
			or placement.type_name not in resolved.layout.env.enums:
		return {}
	value = required_pattern(resolved, struct, placement)
	if value is None:
		return {}
	width = placement.scalar.bits
	found: dict[int, int] = {}
	for index in range(placement.array_count):
		put = placed_bytes(placement.offset_bits + index * width, width, value,
		                   placement.endian, placement.bit_order,
		                   placement.scalar.is_bit_packed)
		for at, byte in (put or {}).items():
			found[at] = found.get(at, 0) | byte
	return found


def zero_is_no_message(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> bool:
	"""Whether a zeroed buffer holds no message, whatever it is sized to.

	Every fixture here starts from zeros, and in EBML a zero byte is no number
	at all. Nothing a check could write fixes that without knowing the format.
	"""
	for placement in (entry.placement
	                  for one in traverse.reached(resolved.structs, struct)
	                  for entry in one.entries):
		if placement.varint_needs_a_mark:
			return True
		# A run of records that must end by its own rule, where a zeroed
		# element does not end it: the zeros read as elements to the end of
		# the frame, which cut the run short (26.926, 26.927). flac's
		# `blocks[] while (last == 0)` and cbor's `chunks[] until "\xff"`.
		if placement.type_name in resolved.structs \
				and traverse.must_end(placement) \
				and not zero_ends_run(placement):
			return True
	return False


def record_open(placement: Placement) -> bool:
	"""Whether the frame may end a run of records rather than its terminator.

	`before` leaves the terminator to whatever follows, and whether anything
	follows is the enclosing structure's business; `| end` says so outright.
	An element in the frame's last bytes is then one of the run's, however
	short it is beside the terminator (26.930).
	"""
	return not placement.delimiter_consumed or placement.delimiter_or_end


def record_simple(delims: tuple[bytes, ...], open_end: bool) -> bool:
	"""Whether a record run's walk is the one-terminator walk it always was.

	One terminator that has room wherever an element could start: one that
	must be there, or one byte wide. Every other run guards each alternative
	by its own room and loops to the frame's end.
	"""
	return len(delims) == 1 and (not open_end or len(delims[0]) == 1)


def byte_set(placement: Placement) -> bool:
	"""Whether a delimited member's alternatives are single bytes and
	nothing quotes or escapes them, so that finding the end is finding the
	first byte of a set (`situ_scan_bytes`, 26.1230)."""
	return len(placement.delimiters) > 1 \
		and all(len(one) == 1 for one in placement.delimiters) \
		and placement.delimiter_quote is None \
		and placement.delimiter_escape is None


def zero_ends_run(placement: Placement) -> bool:
	"""Whether a run ends at an element that is all zeros.

	`until` where its terminator is zero bytes, which stand where the first
	element would. `while` where its condition is false with every field it
	names at zero. A condition naming anything else -- `remaining`, an enum
	member -- is not answered here, and False declines rather than guesses.
	"""
	if placement.repeat_while is None:
		return any(not any(delimiter) for delimiter in placement.delimiters)
	tree = placement.repeat_ast
	if tree is None:
		return False
	names: dict[str, int] = {}

	def gather(node: object) -> None:
		if isinstance(node, ast.NameRef):
			names[node.name] = 0
		elif isinstance(node, ast.Expr):
			for value in vars(node).values():
				gather(value)

	gather(tree)
	try:
		return evaluate(tree, Env(consts=names)) == 0
	except SituError:
		return False


#: Stands in a struct's generated lines where the walks over the runs in its
#: arms may go, with a variant's path behind it where they are that one's.
WALKS_HERE = "\0"


def walks_called(walks: Mapping[str, list[str]], text: list[str]) -> list[str]:
	"""The names of `walks` that `text` calls, by itself or through another of
	them, in the order written (26.1877)."""
	found: set[str] = set()
	while True:
		more = {name for name in walks if name not in found
		        and any(name in line and re.search(rf"\b{name}\(", line)
		                for line in text)}
		if not more:
			return [name for name in walks if name in found]
		found |= more
		text = [line for name in more for line in walks[name]]


def with_walks(lines: list[str],
		walks: Mapping[str, list[tuple[str, list[str]]]]) \
		-> tuple[list[str], dict[str, list[str]]]:
	"""`lines` with `walks` put in where they are called, and those that
	nothing calls (26.1877): a check in one pass, derived later, may call one.

	`walks` is each variant's: the name of a function, and its lines. Behind
	the variant where something before the unnamed marker is placed by one,
	which only C asks, and at that marker where only what follows it calls:
	the struct's own extent.
	"""
	named = {name: body for held in walks.values() for name, body in held}
	at    = lines.index(WALKS_HERE)
	early = walks_called(named, lines[:at]) if any(
		line.startswith(WALKS_HERE) for line in lines[:at]) else []
	late  = [name for name in walks_called(named, lines) if name not in early]
	kept: list[str] = []
	for line in lines:
		if line == WALKS_HERE:
			kept.extend(text for name in late for text in named[name])
		elif line.startswith(WALKS_HERE):
			kept.extend(text for name, body in walks[line[len(WALKS_HERE):]]
			            if name in early for text in body)
		else:
			kept.append(line)
	return kept, {name: body for name, body in named.items()
	              if name not in early and name not in late}


def arm_offset(struct: ResolvedStruct, placement: Placement,
		running: str | None, depth: str | None) -> str | None:
	"""The offset a variant's arms are measured from, where one is in hand.

	From an extent measured by cursor, whose depth says so, and only where
	the variant's offset is not a constant: the offset chains hand one too,
	and an arm has a `_from` only where that extent calls it.

	And to an arm that is only an `[align]` pad, which starts where the
	variant does and calls no `_from`. Without it the pad named an offset
	accessor C never emits for it, and the materialized offsets summed it
	as nothing before 26.928, placing radiotap's `channel` a byte early.
	"""
	if depth and placement.offset_bits is None:
		return running
	if running is None:
		return None
	members = [member for _arm, member in traverse.arm_members(struct, placement)
	           if member is not None]
	if any(member.pad_to is not None for member in members) and all(
			member.pad_to is not None or member.is_fixed_size
			for member in members):
		return running
	return None


def no_baseline_stands(resolved: ResolvedSchema, struct: ResolvedStruct,
		carried: set[str], extent: int) -> bool:
	"""Whether no zeroed buffer of `extent` bytes can be made to satisfy this struct.

	Three ways: a held struct it starves, a form with no zero, and a pin behind
	a variable member, which has no byte to write to from here and which zeros
	break: `example/wasm`'s `op [must_eq = 0x41]` behind a varint, so `validate`
	refused the fixture before a check had broken anything.
	"""
	from situc.codegen.instance import (ends_early, told_by_its_length,
	                                    zero_bytes)

	if held_struct_goes_short(resolved, struct, carried) \
			or zero_is_no_message(resolved, struct) \
			or rule_refuses_zeros(resolved, struct) \
			or ends_early(resolved, struct) \
			or _held_zero_rejects(resolved, struct, carried):
		return True
	# A struct placed by `at`, which `validate` reads where the message puts
	# it (26.967): a zeroed offset puts it over the bytes before it, which
	# are this fixture's own and nothing it chose. `tiff_file.first` at an
	# `ifd_offset` of zero read the header as a directory of 19789 entries.
	if any(entry.placement.located is not None
	       and entry.placement.type_name in resolved.structs
	       for entry in struct.entries):
		return True
	# Zeros do not ascend (26.2112).
	if any(one.array_count is not None and one.array_count > 1
	       and traverse.run_ordering(resolved.structs, one) is not None
	       for each in traverse.reached(resolved.structs, struct)
	       for one in traverse.members_in_scope(each)):
		return True
	# A variant over what is left, with no arm for another number: how much is
	# left behind a member zeros do not measure, nobody here can say (26.2112).
	if any(one.kind == "variant" and one.discriminant == "remaining"
	       and one.offset_bits is None
	       and not any(arm.value is None and (arm.member or arm.opaque)
	                   for arm in one.arm_cases)
	       for one in traverse.own_members(struct)) \
			and zero_bytes(resolved, struct, outermost=True) is None:
		return True
	# One such struct in a run, or in a member a later version brought, whose
	# room is the whole fixture's (26.2131).
	if any((one.array_count is not None or one.since is not None)
	       and one.type_name in resolved.structs
	       and told_by_its_length(resolved, resolved.structs[one.type_name])
	       for one in struct.layout.placements):
		return True
	# A run held to a grammar (26.1473) that refuses what zeros leave in it:
	# an empty run where its length is a field, its count of NULs where the
	# schema states one. zip's `cd_entry.name [matches = relative_path]`
	# is empty under a zeroed `name_len`, and a relative path is not.
	for entry in struct.entries:
		matched = grammar.of(entry.placement.attrs,
		                     resolved.layout.env.grammars)
		if matched is None:
			continue
		chosen = traverse.enclosing_arm(struct, entry.placement)
		if chosen is not None and chosen[1].member not in carried:
			continue
		# A fixed run with a word of its length has a baseline of it
		# (26.1497).
		if grammar_run(entry.placement, resolved.layout.env.grammars) \
				is not None:
			continue
		zeros = bytes(entry.placement.array_count or 0)
		dfa = matched[1]
		state = 0
		for byte in zeros:
			state = dfa.table[state * dfa.class_count + dfa.classes[byte]]
		if not (dfa.accepting[state >> 3] >> (state & 7)) & 1:
			return True
	# A variant stating its size (26.1040) holds its arm to the bytes a
	# field says, and a zeroed buffer says none: MQTT's CONNECT baseline
	# put twelve bytes of arm behind a length of four.
	if any(entry.placement.kind == "variant"
	       and entry.placement.size_expr is not None
	       for entry in struct.entries):
		return True
	# A member scanned to a delimiter zeros never spell: the scan runs off
	# the zeroed buffer, or past its `max`, and `validate` refuses the
	# fixture before a check has broken anything. `example/smtp`'s
	# `reply_line.text` ends at CRLF, and closing its separator (26.1204)
	# gave it its first constraint check, which asserted OK about a buffer
	# all four backends refused. A NUL terminator zeros do spell, and a
	# frame's end standing for the delimiter is reached.
	for entry in struct.entries:
		placement = entry.placement
		if not placement.delimiters or placement.delimiter_or_end \
				or "[]" in placement.path:
			continue
		chosen = traverse.enclosing_arm(struct, placement)
		if chosen is not None and chosen[1].member not in carried:
			continue
		if not any(delimiter and not any(delimiter)
		           for delimiter in placement.delimiters):
			return True
	# An arm the fixture has no room for: `kind.a`, the smallest value the
	# discriminant admits, chose a struct of seven bytes where the shortest
	# arm is a `u16` (26.1420).
	members = list(traverse.own_members(struct))
	for variant in members:
		if variant.kind != "variant":
			continue
		arms = traverse.arm_members(struct, variant)
		arm  = next((held for case, held in arms if case.member in carried),
		            None) or next((held for case, held in arms
		                           if case.value is None), None)
		# Where zero is `default: error`, the fixture writes the first
		# case instead (`traverse.selected_arm`), so that is the arm to
		# measure: a struct of fifteen bytes behind an eight-byte fixture
		# went unmeasured because the default it replaced holds nothing
		# (26.1453).
		if arm is None and not any(case.value == 0 for case, _ in arms) \
				and any(case.value is None and case.member is None
				        for case, _ in arms):
			arm = next((held for case, held in arms
			            if case.value is not None), None)
		if arm is not None and variant.offset_bits is not None \
				and variant.offset_bits + arm.size_bits \
				> extent * BITS_PER_BYTE:
			return True
		# An arm whose struct ends in a `[remaining]` run takes the rest of
		# the frame, so a member with bytes after the variant has none:
		# zeros choosing `default: t2 c` before `t0 f;` is no message,
		# though another arm's is (26.1455, 26.1458).
		closing = resolved.structs.get(arm.type_name or "") \
			if arm is not None else None
		if closing is not None \
				and closing.layout.closes_the_frame is not None \
				and any(after.size_bits and after.located is None
				        and not after.peek and after.from_end is None
				        for after in members[members.index(variant) + 1:]):
			return True
	# And one inside an element of a run that holds an element whatever the
	# bytes say: `line x[n + 1]` over zeros is a line with no end (26.1414).
	# At any depth the zeros reach (26.1460).
	for owner, placement in ((one, placement) for one in
	                         _held_at_zero(resolved, struct, carried)
	                         for placement in traverse.own_members(one)):
		element = resolved.structs.get(placement.type_name or "")
		if element is None or placement.array_count in (None, 0) \
				and (placement.size_ast is None
				     or _at_zero(placement.size_ast, resolved, owner) == 0):
			continue
		# Or digits, which zeros are not (26.1420): `t0 x[m + 1]` with a
		# `hex u8 n[2]` in `t0` (26.1458).
		if any(held.delimiters and not held.delimiter_or_end and not any(
				delimiter and not any(delimiter)
				for delimiter in held.delimiters)
				or held.radix is not None and not held.delimiters
				for one in traverse.reached(resolved.structs, element)
				for held in traverse.own_members(one)):
			return True
	for entry in struct.entries:
		placement = entry.placement
		if message_offset(placement) is not None \
				or not placement.size_bits or "[]" in placement.path:
			continue
		chosen = traverse.enclosing_arm(struct, placement)
		if (chosen is None or chosen[1].member in carried) \
				and (required_pattern(resolved, struct, placement)
				     or any(required_run(placement) or b"")
				     # Digits, which zeros are not (26.1420).
				     or placement.radix is not None
				     and not placement.delimiters):
			return True
	return False


def _held_zero_rejects(resolved: ResolvedSchema, struct: ResolvedStruct,
		carried: set[str]) -> bool:
	"""Whether a struct the zeroed fixture holds, below the one it builds,
	has a variant whose zero is `default: error`.

	The fixture writes the first case for its own struct's variants
	(`traverse.selected_arm`, 26.1186), and nothing for a nested one's:
	`t1 { t0 a; u8 k; variant v switch (k) { case 1: ... default: error; } }`
	held in the arm the fixture chose refused the baseline (26.1460).
	"""
	return any(_zero_rejects(one, placement)
	           for one in _held_at_zero(resolved, struct, carried)[1:]
	           for placement in traverse.own_members(one)
	           if placement.kind == "variant")


def _held_at_zero(resolved: ResolvedSchema, struct: ResolvedStruct,
		carried: set[str]) -> list[ResolvedStruct]:
	"""`struct`, then each struct its zeroed fixture holds, each once. A run
	zeros leave empty, or an arm they do not select, holds nothing."""
	found = [struct]
	queue: list[tuple[ResolvedStruct, bool]] = [(struct, True)]
	seen: set[str] = set()
	while queue:
		one, top = queue.pop()
		for placement in traverse.own_members(one):
			if placement.kind == "variant":
				arms = traverse.arm_members(one, placement)
				held = [member for case, member in arms
				        if case.member in carried] if top else []
				# Where its zero is `error` the fixture writes the first
				# case instead, as `selected_arm` says.
				if top and not held and _zero_rejects(one, placement):
					held = [next((member for case, member in arms
					              if case.value is not None), None)]
				held = held or [member for case, member in arms
				                if case.value == 0] \
					or [member for case, member in arms if case.value is None]
				inner = [resolved.structs[member.type_name] for member in held
				         if member is not None
				         and member.type_name in resolved.structs]
			else:
				nested = resolved.structs.get(placement.type_name or "")
				if nested is None or placement.delimiters \
						or placement.repeat_while is not None \
						or placement.sized_by is not None \
						or placement.array_count == 0 \
						or placement.size_ast is not None and not _at_zero(
							placement.size_ast, resolved, one):
					continue
				inner = [nested]
			for nested in inner:
				if nested.name not in seen:
					seen.add(nested.name)
					found.append(nested)
					queue.append((nested, False))
	return found


def _zero_rejects(struct: ResolvedStruct, variant: Placement) -> bool:
	"""Whether zeros send this variant's own discriminant to `error`."""
	if variant.discriminant is None:
		return False
	chooser = next((held for held in traverse.own_members(struct)
	                if held.name == variant.discriminant), None)
	if chooser is None or chooser.parameter or chooser.pinned_bits is not None:
		return False
	cases = variant.arm_cases
	return not any(arm.value == 0 for arm in cases) and any(
		arm.value is None and arm.member is None and not arm.opaque
		for arm in cases)


#: The operators `_at_zero` can answer, all of them total over integers.
_ZERO_OPS: dict[str, Callable[[int, int], int | bool]] = {
	"==": operator.eq, "!=": operator.ne, "<": operator.lt,
	"<=": operator.le, ">": operator.gt, ">=": operator.ge,
	"+": operator.add, "-": operator.sub, "*": operator.mul,
	"&": operator.and_, "|": operator.or_, "^": operator.xor,
	# 0 by zero, as every reader computes it (26.1056).
	"/": lambda left, right: left // right if right else 0,
	"%": lambda left, right: left % right if right else 0,
}


def rule_refuses_zeros(resolved: ResolvedSchema,
		struct: ResolvedStruct) -> bool:
	"""Whether a `refuse` rule may refuse the fixture a check starts from.

	A baseline writes what each member needs and leaves the rest zero, and
	`validate` applies the schema's `when ... refuse` rules (0051). ustar's
	checksum is one no field-at-a-time fixture keeps: the digits the
	baseline writes add up to something, and `chksum` reads 0. So each rule
	is evaluated over the baseline's values, three ways -- true, false, or
	not known here, a `sum` being the usual unknown -- and anything short of
	false means the baseline does not stand (26.949). cpio's rule opens
	`check != 0 &&`, false over zeros, so its checks keep their fixture.

	A nested struct's rules apply inside it, so they are asked too.
	"""
	return any(_at_zero(expr, resolved, one) is not False
	           for one in traverse.reached(resolved.structs, struct)
	           for expr in resolved.refusals.get(one.name, ()))


def _at_zero(expr: ast.Expr, resolved: ResolvedSchema,
		struct: ResolvedStruct) -> int | bool | None:
	"""An expression's value over a baseline fixture, or None if unknown."""
	from situc.invariant import paths_in

	if isinstance(expr, ast.IntLiteral):
		return expr.value
	if isinstance(expr, (ast.NameRef, ast.Access)):
		paths = paths_in(expr)
		found = resolved.find(paths[0]) if len(paths) == 1 else None
		if found is None:
			return None
		placement = found.placement
		if placement.radix is not None:
			return 0		# the baseline writes zeros as digits
		if placement.scalar is None or placement.array_count is not None:
			return None
		value = required_pattern(resolved, struct, placement)
		return 0 if value is None else value
	if isinstance(expr, ast.Unary):
		operand = _at_zero(expr.operand, resolved, struct)
		if operand is None:
			return None
		if expr.op == "!":
			return not operand
		if expr.op == "-":
			return -operand
		return ~operand if expr.op == "~" else None
	if isinstance(expr, ast.Binary):
		left  = _at_zero(expr.left, resolved, struct)
		right = _at_zero(expr.right, resolved, struct)
		if expr.op == "&&":
			if left is False or right is False:
				return False
			return True if left is True and right is True else None
		if expr.op == "||":
			if left is True or right is True:
				return True
			return False if left is False and right is False else None
		if left is None or right is None:
			return None
		known = _ZERO_OPS.get(expr.op)
		return None if known is None else known(int(left), int(right))
	return None


def held_struct_goes_short(resolved: ResolvedSchema, struct: ResolvedStruct,
		carried: set[str]) -> bool:
	"""Whether a baseline's zeroed buffer starves a struct this one holds.

	A baseline leaves a run's bytes zero, and where a length field sizes the
	run it leaves that zero as well. `validate` descends through `[holds]`
	(26.898), so a held struct with a minimum refuses the buffer before any
	check has broken anything: `tls.record` holds a `handshake` of at least
	four bytes. Writing the child in would mean sizing the parent's frame
	around it, and `extent` is the parent's alone; so the baseline says it
	cannot be satisfied, and the checks built on it decline.

	`carried` is the arms the message has. A member of another arm, or of an
	element in a run the baseline leaves empty, is not in this message.
	"""
	for entry in struct.entries:
		placement = entry.placement
		child = resolved.structs.get(traverse.holds_of(placement) or "")
		if child is None or not child.layout.size_bytes:
			continue
		if "[]" in placement.path:
			continue
		held = traverse.enclosing_arm(struct, placement)
		if held is None or held[1].member in carried:
			return True
	return False


def selected_arms(resolved: ResolvedSchema, struct: ResolvedStruct,
		chosen: str | None) -> set[str]:
	"""Which arms the message a baseline builds actually carries.

	One per variant, and never more: `chosen` where the check being built
	selects an arm of that variant itself, and otherwise whichever arm the
	discriminant's own baseline value happens to name. The second half is
	the part that is easy to forget -- a check about a member *outside*
	every variant still leaves the discriminant somewhere, and the arm it
	lands on has constraints of its own that the baseline has to satisfy or
	`validate` refuses the buffer the check calls valid.
	"""
	held: set[str] = set()

	for variant in own_members(struct):
		if variant.kind != "variant" or variant.discriminant is None:
			continue

		# A `[since]` member is in the message, which a baseline makes of
		# the newest version there is (26.1792).
		if traverse.carried_arm(struct, variant) is not None:
			held |= {arm.member for arm in variant.arm_cases
			         if arm.member is not None}
			continue

		arms = {arm.value: arm.member for arm in variant.arm_cases
		        if arm.value is not None and arm.member is not None}
		if chosen is not None and chosen in arms.values():
			held.add(chosen)
			continue

		disc = next((entry.placement for entry in struct.entries
		             if entry.placement.name == variant.discriminant), None)
		if disc is None:
			continue

		landed = arms.get(required_pattern(resolved, struct, disc) or 0)
		if landed is not None:
			held.add(landed)

	return held


def digit_pattern(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> bytes | None:
	"""The ASCII a text number must hold for the struct to validate.

	`None` for anything that is not a fixed-width text number. For one that
	is, the smallest value the field admits, spelled in its own radix and
	zero-padded to its own width -- which is what `[minimal]` would demand
	anyway and what every real header writes.

	Separate from `required_pattern` because that answers with a NUMBER,
	and a text number's constraint is on its bytes: 70701 as an integer put
	into six bytes is not `"070701"`, and the baseline has to write what a
	reader will parse.
	"""
	if placement.radix is None or placement.offset_bits is None \
			or placement.is_bytes:
		return None
	if "[]" in placement.path:
		return None		# its offset is in the element, and the run is empty
	if placement.offset_bits % BITS_PER_BYTE or placement.size_bits % BITS_PER_BYTE:
		return None
	if placement.delimiters:
		return None		# its width is the scan's, not the schema's

	width = placement.array_count or placement.size_bits // BITS_PER_BYTE
	if width <= 0:
		return None

	least = required_pattern(resolved, struct, placement) or 0
	# The digits in the field's own base: `X` for hex, which the runtime
	# writes upper, and `o` for octal (26.756).
	spelled = format(least, f"0{width}"
	                 + {10: "d", 16: "X", 8: "o"}[placement.radix or 10])
	if len(spelled) != width:
		return None		# the smallest admitted value does not fit its field

	return spelled.encode("ascii")


def reserved_want(placement: Placement) -> int | None:
	"""What a reserved member's own bits must hold, or None where no policy.

	`reserved_policy` below says WHICH policy; this says what a comparison
	has to compare against, which each of the four backends derives from
	the policy and the scalar's width at its own reserved branch.

	Here because the variant-arm branch needed a fifth derivation. A
	reserved FIELD arm -- `case 1: reserved u8 [must_be_zero];` -- was
	enforced by none of the four: the validate loop never reaches an arm's
	member, and `_arm_member_checks`, which does, asked the enum and the
	attribute bounds and not the policy. Section 8.8 calls reserved bits
	malleability control, so those bytes were free in every language situ
	generates (26.848). A fifth copy of one arithmetic is how four
	backends come to disagree about `must_be_one` on a four-bit field.
	"""
	scalar = placement.scalar
	policy = reserved_policy(placement)
	if scalar is None or policy is None:
		return None
	# **A PAD is not one of these**, and the first draft of this said it
	# was. A `pad_to(4)` is a reserved RUN the message sizes, and the
	# packer's member path already declines the scalar form for it in as
	# many words -- "the scalar `must_be_zero` reads a fixed byte and
	# would check one the empty pad does not own". Inside an arm the
	# accessor makes that concrete: `pad_to(4)` after one byte spans three
	# and `body_pad` reads ONE, bounds-checking three, so a comparison
	# through it catches a nonzero first byte and misses the other two --
	# a check that looks like one. Measured in all four backends on
	# `01000001`: every one answered OK.
	#
	# So a pad arm is declined here rather than half-checked, the run form
	# (the packer's kind 13, which scans the aligned span) being the shape
	# that would answer and its port to an arm being its own piece of
	# work. 26.848 records that, and the one-byte read beside it.
	if placement.pad_to is not None:
		return None
	return 0 if policy == "must_be_zero" else (1 << scalar.bits) - 1


def reserved_policy(placement: Placement) -> str | None:
	"""`must_be_zero` (the default) or `must_be_one`, for a reserved field.

	The policy itself is `traverse.reserved_constraint`, which three other
	backends also read; what stays here is the question this builder asks
	of a NON-reserved member, which is not a constraint either (26.658).
	"""
	if placement.kind != "reserved":
		return None
	return reserved_constraint(placement.attrs)


def measuring(lines: list[str], withheld: tuple[str, ...]) -> list[str]:
	"""A run's accessors without the functions named, comments and all.

	A run inside a sealed region is measured on the plain view, since its
	length places what follows the region, and the same emitters write what
	hands its elements out (26.1524). Each function is the lines from the
	comment above it to the brace, or the dedent, that ends it."""
	text = "\n".join(lines).split("\n")
	named = re.compile(r"\b(?:" + "|".join(map(re.escape, withheld)) + r")\(")
	kept: list[str] = []
	at = 0
	while at < len(text):
		end = at + 1
		base = len(text[at]) - len(text[at].lstrip("\t"))
		if text[at].strip():
			# A block: on to the next blank line at which a line of the same
			# depth, or a shallower one, begins again.
			while end < len(text) and not (
					not text[end].strip() and (
						end + 1 == len(text) or text[end + 1].strip()
						and len(text[end + 1])
						- len(text[end + 1].lstrip("\t")) <= base)):
				end += 1
			block = text[at:end]
			heads = [one for one in block
			         if len(one) - len(one.lstrip("\t")) == base
			         and not one.strip().startswith(("*", "/", "#", '"'))]
			if any(named.search(one) for one in heads):
				at = end
				continue
		kept.extend(text[at:end])
		at = end
	return kept

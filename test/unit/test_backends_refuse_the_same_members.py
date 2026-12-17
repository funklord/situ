"""What one backend refuses, all four refuse.

The fallthrough check next door guards the note that *lies* -- "not in the
static subset yet" for a construct the language has. It does not guard the note
that tells the truth. `packet.tag` regressed under an accurate refusal, "this
backend cannot resolve where the tag sits", and nothing caught it: the note was
correct, and C emitted the accessor anyway.

So this asks the other question. For every schema in the repository, which
members does each backend decline to give an accessor to? Where the four
disagree, one of them is ahead and the schema means different things in
different languages -- which is the one property every backend claims.

Three constructs were found this way before this file existed: a member after a
`coded` region, an array of wide scalars, and `opaque` regions. None was on
26.31's list.

It compares *which* members are refused, not the wording -- the wording differs
by design, four languages having four ways to write a comment.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from situc import ast, interior
from situc.codegen.c import generate as generate_c
from situc.codegen.c.names import c_name
from situc.codegen.cpp.names import class_name
from situc.codegen.rust.emit import _pascal
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.diagnostics import Source
from situc.layout import solve
from situc.parser import parse, parse_text
from situc.resolve import ResolvedSchema, resolve
from situc.traverse import offset_unresolvable

from every_schema import ROOT, SCHEMAS, ids

#: What a refusal reads like. Taken from the emitters rather than invented --
#: every one of these is a phrase some backend writes when it declines to emit
#: an accessor, and the test below pins that they are still written.
REFUSALS = (
	"cannot resolve",
	"not in the static subset",
	"not emitted by this backend",
	"not emitted yet",
	"has no fixed size",
	"has no extent",
	"no single size",
	"no length this",
	"not a struct",
	"No index for",
	"No offset cache",
	# Python and Rust wrote *nothing* for a variant arm whose type has no
	# computable extent, so their refusal sets were empty, the comparison
	# compared nothing, and the assertion passed -- a gate over an empty list
	# reporting success as loudly as a real pass. They say this now (26.190).
	#
	# Only this one was added. C's "cannot be measured" and C++'s "not a
	# shape this backend reaches into yet" are also unlisted, and adding them
	# reported divergences that are not there: the scoring takes any path
	# within 120 characters before a phrase, and those two notes name a
	# *type* rather than the member, so a neighbouring arm's path is swept in
	# -- `packet.body.puback` was reported as refused by C++ while C++ emits
	# two definitions for it. This phrase names its own member, so it cannot
	# bleed. What the gate still cannot see is recorded in 26.190 rather than
	# papered over by widening the window.
	"No accessor for",
	# "its offset cannot be resolved" -- which `"cannot resolve"` above does
	# NOT match, the two differing by a passive voice. It is the phrase C++,
	# Rust and Python all write for a member after something they cannot
	# measure, so the gate was blind to the commonest decline in three of
	# the four backends; it showed up the moment the corpus gained a member
	# after a region with no closed-form expansion, where C was reported as
	# the lone refuser and the other three as emitting an accessor that is
	# nowhere in their output (26.689).
	"cannot be resolved",
)

#: Phrases that name their member *after* themselves rather than before.
#:
#: The window below reaches 120 characters back and 40 forward, because a
#: note like "`x` cannot be measured" trails the path it is about. A note
#: that opens with the path -- "No accessor for `x`: ..." -- is the other
#: shape, and reading backwards from it sweeps in whatever member happened
#: to be emitted just above. That reported `nl_message.body.terminator` as
#: refused by Python while all four backends define it, and
#: `packet.body.puback` as refused by C++ while C++ defines two (26.190).
NAMES_ITS_MEMBER = frozenset({"No accessor for"})

#: `struct.member`, and the synthesised `<reservedN>` the compiler names an
#: unnamed field. Matched against the schema's own paths afterwards, because
#: generated code is full of dotted identifiers -- `self.DIRTY_TAG`,
#: `owner.clear_dirty` -- and the first version of this reported those as
#: members one backend had refused.
PATH = re.compile(r"\b([A-Za-z_]\w*\.(?:<\w+>|[A-Za-z_]\w*)(?:\.[A-Za-z_]\w*)*)")

#: Members one backend may refuse and another emit, with why. Each entry is a
#: divergence somebody argued for; the list being short is what makes a new one
#: something to think about rather than something to add.
EXEMPT = {
	# Decision 0017: the codec implementation is C's, and calling it from
	# Python means loading a shared object from a path this generator would
	# have to invent. The note names the symbol and the size instead.
	("python", "data_block.body"): "no decode: the codec is C's (0017)",

	# C exposes a varint inside a sealed region through the gate type and
	# the other three emit nothing for one (26.575). The key names C
	# because C is the odd one out, where the entry above names the backend
	# that refuses -- the backend in the key is documentation either way,
	# since only the member decides what the comparison skips.
	#
	# Not a defect in any of the four. C's accessors take
	# `situ_<region>_t gate`, so they cannot be reached before the tag
	# verifies (26.571), and nothing about them is unsound. Whether the
	# other three should have the same capability is a new public API in
	# two or three backends, which is why it is recorded rather than
	# decided: Python's gate admits a member with a `scalar` and a varint
	# has none, and C++ and Rust emit nothing and say so (26.574).
	("c", "sealed_self_sized.body.n"):
		"C reaches a gated varint, the other three emit nothing (26.575)",

	# The five arms whose type has no computable extent used to sit here:
	# C emitted an offset accessor and the other three emitted nothing, and
	# 26.190 left it exempt because "either C's offset accessor is a
	# capability the other three should have, or it is one C should not
	# offer". The capability map answers it -- `packet.body.publish` is
	# `offset=Dynamic` and its members are `FrameStatic` from there -- so
	# the other three emit it too now (26.209), and the exemption is gone
	# rather than reworded.
}


#: What opens a comment, per backend. `#` is a comment in Python and a
#: PREPROCESSOR DIRECTIVE in C, and conflating them cost a false finding
#: while this was being written: `#define SITU_PIECES_TWO_COUNT 2u` read as
#: a comment, joined a field header to the note under it, and reported
#: `pieces.two` as refused by C alone. One split over the whole corpus, and
#: it was the instrument.
OPENERS = {
	"c":      ("/*", "*", "//"),
	"cpp":    ("/*", "*", "//"),
	"rust":   ("//",),
	"python": ("#",),
}

#: One comment line, stripped of whatever opens and closes it.
COMMENT = re.compile(r"^\s*(?:/\*+|\*+/?|//+|#+)\s?(.*?)\s*(?:\*/)?\s*$")


def notes(text: str, opens: tuple[str, ...]) -> list[str]:
	"""Consecutive comment lines, joined into one note each.

	A note is the unit, and that is the whole of 26.574. Comments wrap, so a
	phrase and the path it names sit on different lines and the text has to
	be joined -- but joining the WHOLE output and scoring a window around
	each phrase lets a phrase and a path from two different notes share one
	window, and both of this detector's blind spots came from that:

	  - A `required` note sitting next to a tag refusal put "`required`" in
	    the tag note's window, so the exclusion below dropped a correct
	    refusal. Measured: all four backends wrote "cannot resolve where the
	    tag sits" for one member and this saw none of them.
	  - C's "No accessor for" names the BARE member where `PATH` needs a
	    dotted one, so six notes' worth of correct refusals were invisible.
	    Changing C to name the path was tried and withdrawn -- it broke the
	    test that pins that note's wording and turned a negative assertion
	    vacuous (26.571).

	Grouped by note, a window is not needed at all and neither blind spot is
	expressible.
	"""
	out: list[str] = []
	held: list[str] = []
	for line in text.splitlines():
		if not line.lstrip().startswith(opens):
			if held:
				out.append(" ".join(held))
				held = []
			continue
		found = COMMENT.match(line)
		held.append(found.group(1) if found else line.strip())
	if held:
		out.append(" ".join(held))
	return out


def refused(text: str, paths: set[str], backend: str = "c") -> set[str]:
	"""Members this output declines to give an accessor to.

	One note at a time, so a phrase can only name a path written beside it.
	`NAMES_ITS_MEMBER` is gone with the window it described: within a note
	it makes no difference whether the path precedes the phrase or follows
	it.
	"""
	found: set[str] = set()

	for note in notes(text, OPENERS[backend]):
		if not any(phrase in note for phrase in REFUSALS):
			continue

		# `required` declines to *frame the struct*, naming no member --
		# "one of its members has no length this can compute" (20.3). Its
		# own note is what has to be skipped, and asking whether THIS note
		# mentions it is exact where a character window was not.
		if "`required`" in note or "_required`" in note:
			continue

		found.update(name for name in PATH.findall(note) if name in paths)

	return found


#: A checksum whose coverage has no single byte range, and the same schema
#: with one. Two regions with a member between them, which no committed
#: schema has together with an `is <codec>` clause -- so nothing generated
#: this until 26.367 went looking.
GAPPED = """endian big;
bit_order msb_first;
codec ic { kernel = ones_complement(width = 16); }
impl ic derived;
struct S {
	authenticated one { u8 a; }
	u8 gap;
	authenticated two { u8 b; }
	checksum u8 c[2] covers(one, two) is ic;
}
"""

CONTIGUOUS = """endian big;
bit_order msb_first;
codec ic { kernel = ones_complement(width = 16); }
impl ic derived;
struct S {
	authenticated body { u8 a; u8 b; }
	checksum u8 c[2] covers(body) is ic;
}
"""


def four_ways(text: str) -> dict[str, str]:
	schema   = parse(Source("<gap>", text))
	resolved = resolve(schema, solve(schema))
	return {
		"c":      generate_c(schema, resolved, "u").header,
		"cpp":    generate_cpp(schema, resolved, "u").header,
		"python": generate_py(schema, resolved, "u").module,
		"rust":   generate_rs(schema, resolved, "u").module,
	}


def test_a_member_named_for_a_builtin_is_read_and_not_called() -> None:
	"""`min` and `max` are two-argument builtins AND legal field names, and
	the second half crashed two backends out of four.

	`over_fields` runs first and rewrites the field into the target's getter
	-- `this->min()` in C++, `self.min()` in Rust -- so `min(` is in the
	text by the time `expand_calls` reads it, with a word boundary right in
	front. It took the GETTER for the builtin and handed `c_spelling` one
	argument where it unpacks two:

	    ValueError: not enough values to unpack (expected 2, got 1)

	an uncaught traceback rather than a diagnostic. C and Python never met
	it, their reads being `situ_s_min_get(view)` and `self.min` -- neither
	spells `min(` -- so a legal schema generated cleanly in two backends and
	killed the compiler in the other two (26.696).

	The bare form `u8 b[min]` reads the same member (26.886).
	"""
	for name in ("min", "max"):
		held = four_ways("endian big;\n"
		                 f"struct s {{ u8 {name} [max = 4];"
		                 f" u8 b[{name} + 1]; u16 tail; }}\n")

		assert len(held) == 4, name
		for backend, text in held.items():
			# The read, not a call: nothing may pass the getter to a
			# two-argument spelling of the builtin.
			assert "core::cmp::min(self." not in text, (backend, name)
			assert f"?) ? (this->{name}()" not in text, (backend, name)


def test_a_real_builtin_call_still_expands() -> None:
	"""The control for the test above: the fix narrows what counts as a
	builtin call, so it has to be shown not to narrow it to nothing.

	`edges.situ` carries `u8 clamped[min(units, 3)]` for this reason, and its
	own comment says so -- *"an attribute name, being called"*.
	"""
	held = four_ways("endian big;\n"
	                 "struct s { u8 units [max = 9]; u8 clamped[min(units, 3)];"
	                 " u16 tail; }\n")

	assert "core::cmp::min(" in held["rust"]
	assert "situ_min_u32(" in held["c"] or " < " in held["c"]
	assert "min(" in held["python"]


#: A checksum over a codec, and the codec's name. Reed-Solomon is a
#: polynomial over an extension field: the parity is symbols rather than a
#: digest and it comes back, so it is a different code from a CRC.
#:
#: This was `crc7_mmc` when the guard was written and 26.369 implemented that
#: loop the next day, which is the hazard a fixture like this carries -- a
#: test whose subject acquires an implementation stops asking its question in
#: silence. The check below no longer depends on the fixture being
#: underivable: it asks each backend whether it CAN write the codec and holds
#: the output to that answer, so a backend that learns a family is covered
#: rather than being reported as a divergence.
CODEC_CASES = (
	("rs_255_223", """endian big;
bit_order msb_first;
codec rs_255_223 {
	kernel = polynomial(width = 8, poly = 0x11D, field = 256, n = 255, k = 223);
}
impl rs_255_223 derived;
struct S {
	authenticated body { u8 a; u8 b; }
	/* 255 - 223 symbols of parity, which is what this code produces and
	   what a field holding it has to be wide enough for (0067). It read
	   `c[2]` while nothing compared the two, and the subject here is
	   whether a backend names a kernel it declines to write. */
	checksum u8 c[32] covers(body) is rs_255_223;
}
"""),
	("crc16", """endian big;
bit_order msb_first;
codec crc16 { kernel = polynomial(width = 16, poly = 0x8005, reflect); }
impl crc16 derived;
struct S {
	authenticated body { u8 a; u8 b; }
	checksum u8 c[2] covers(body) is crc16;
}
"""),
)

#: Whose `_for_kernel` decides for each backend. C++ calls the C
#: implementation `gen-derived` emits, which is why it reads C's: the two
#: cannot disagree without C++ calling something no file defines.
WRITES_THE_KERNEL = {
	"c":      "situc.codegen.c.derived",
	"cpp":    "situc.codegen.c.derived",
	"python": "situc.codegen.python.derived",
	"rust":   "situc.codegen.rust.derived",
}


def test_a_backend_names_a_codec_only_if_it_writes_it() -> None:
	"""A checksum may only name a DERIVED codec -- wellformed refuses an
	`extern` one -- so a kernel a backend declines to write has no other
	provider, and naming it anyway is a call to nothing. Rust and Python
	crashed instead, on an `assert body is not None` whose message blamed
	the wrong thing; C and C++ declared the symbol and called it, which is a
	link error at the far end of somebody's build (26.368).

	Asked as a relationship rather than as two lists, because the backends
	genuinely differ: C writes every kernel family and Rust and Python write
	polynomial and ones-complement only. A fixture that is underivable
	everywhere does not exist, and one that is underivable *today* stops
	testing anything the day somebody implements it.
	"""
	from importlib import import_module

	for codec, source in CODEC_CASES:
		schema = parse(Source("<codec>", source))
		decl   = next(held for held in schema.codecs() if held.name == codec)

		for backend, text in four_ways(source).items():
			writes = import_module(WRITES_THE_KERNEL[backend])._for_kernel(
				decl, "situ") is not None
			named  = f"{codec}(" in text
			assert named == writes, (
				f"{backend} {'names' if named else 'does not name'} "
				f"`{codec}` and {'writes' if writes else 'does not write'} "
				f"it: a backend may name a codec only if it writes it")


def test_no_backend_calls_a_covered_accessor_it_did_not_emit() -> None:
	"""`compute` and `check` read the span through `_covered`, and all four
	emitted them whether or not that helper existed. The call is then to
	something nothing defines: C, C++ and Rust do not compile, and Python
	raises `AttributeError` the first time a caller asks.

	Both halves, because the first alone passes for a backend that emits
	nothing at all -- the contiguous schema is what says the four can write
	these helpers, and the gapped one that none of them writes half of them.
	"""
	for backend, text in four_ways(CONTIGUOUS).items():
		assert "c_covered" in text, (
			f"{backend} no longer emits a covered accessor, so the gapped "
			f"case below would pass for the wrong reason")

	for backend, text in four_ways(GAPPED).items():
		assert "c_covered" not in text, (
			f"{backend} names `c_covered` for a coverage with no single "
			f"range, and does not define it")


def emitted(path: Path) -> tuple[dict[str, str], set[str]]:
	"""Each backend's output, and every member path the schema declares."""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	name     = path.stem

	paths = {entry.placement.path
	         for struct in resolved.structs.values()
	         for entry in struct.entries}

	return {
		"c":      generate_c(schema, resolved, name).header,
		"cpp":    generate_cpp(schema, resolved, name).header,
		"python": generate_py(schema, resolved, name).module,
		"rust":   generate_rs(schema, resolved, name).module,
	}, paths


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_nothing_claimed_unplaceable_gets_an_accessor(path: Path) -> None:
	"""`traverse.offset_unresolvable` against what the backends actually do.

	The predicate exists so the shared consumers -- the differential's
	driver generator, the propagation table -- can skip a member no backend
	places, and it is only useful if it never claims one that IS placed: a
	skip is a comparison given up, silently.

	So the relationship rather than either side. A member the predicate
	calls unplaceable must be declined by every backend, and the first
	version of it was wrong in exactly this direction -- it called a
	counted run a blocker whatever its element was, naming six members all
	four emit, among them `pieces.after` and `segments.after` (26.689).

	The converse is deliberately not asserted: a backend declines for
	reasons of its own as well -- a sealed interior read from the plain
	view, an accessor family that has no walk -- and this predicate speaks
	only for the layout.
	"""
	texts, paths = emitted(path)
	sets  = {backend: refused(text, paths, backend)
	         for backend, text in texts.items()}

	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	for struct in resolved.structs.values():
		for entry in struct.entries:
			placement = entry.placement
			if not offset_unresolvable(resolved.structs, struct, placement):
				continue
			emitting = sorted(backend for backend, held in sets.items()
			                  if placement.path not in held)
			assert not emitting, (
				f"{placement.path}: the layout says nothing can place it, "
				f"and {emitting} emit an accessor for it")


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_backends_refuse_the_same_members(path: Path) -> None:
	texts, paths = emitted(path)
	sets  = {backend: refused(text, paths, backend)
	         for backend, text in texts.items()}
	known = {member for backend, member in EXEMPT}

	split: list[str] = []
	for member in sorted(set().union(*sets.values())):
		if member in known:
			continue
		refusing = sorted(b for b, held in sets.items() if member in held)
		if 0 < len(refusing) < len(sets):
			split.append(f"{member}: refused by {refusing}, emitted by "
			             f"{sorted(set(sets) - set(refusing))}")

	assert not split, (
		f"{path.name} means different things in different languages:\n  "
		+ "\n  ".join(split)
		+ "\n\nEvery backend claims to describe the same bytes. Where one "
		"emits an accessor and another declines, that claim is false for this "
		"schema -- emit it everywhere, or record the divergence in EXEMPT with "
		"the reason."
	)


def test_the_refusal_phrases_are_still_written() -> None:
	"""A phrase list that matches nothing makes this file pass forever.

	Checked against the emitters' own source: each phrase has to be one some
	backend still writes. A phrase nobody writes is either a construct that
	became reachable -- good, and the entry should go -- or a rewording that
	slipped past this file.
	"""
	sources = "\n".join(
		(ROOT / "situc" / "codegen" / backend / "emit.py").read_text(
			encoding="ascii")
		for backend in ("c", "cpp", "python", "rust"))

	# Adjacent string literals joined first: an emitter wraps a long note
	# across two of them, so `"...which is not" " a struct this..."` holds a
	# phrase that appears in no single line of the source. Grepping the source
	# unjoined reported it missing, which is the same wrapping problem the
	# reader above has and the reason both flatten first.
	joined = re.sub(r'"\s*\n\s*(?:f?")', "", sources)

	unused = [phrase for phrase in REFUSALS if phrase not in joined]
	assert not unused, (
		f"these refusal phrases are no longer written by any backend: "
		f"{unused}. Either a construct became reachable and the entry should "
		f"go, or a note was reworded and this file stopped seeing it."
	)


#: A schema whose coded region changes length, so no backend can compute the
#: region's encoded extent and none of them emits a decode. That is the case
#: where a consumer most needs to be told what to call.
UNDECODABLE = """target buffer;
endian big;
bit_order msb_first;
codec slip {
	kernel = stuffing(worst_case = 2, per = 1, unit = byte, code = slip);
}
impl slip derived;
struct frame { coded body(slip) { u8 payload[4]; } }
"""


def test_a_declined_decode_names_the_entry_point_in_every_backend() -> None:
	"""Refusing to decode is fine; refusing without naming the remedy is not.

	Measured before this existed: for a length-changing coded region the four
	backends gave three different answers about which entry point a consumer
	could reach. C declared the derived pair because C defines them, C++ and
	Rust declared the tier-1 symbol and not the derived one -- backwards,
	since the declared symbol is the one situ does not control -- and Python
	declared neither. A consumer of the Rust module got framing accessors and
	no way to use them.

	The symbol is decided once in `traverse.codec_entry_point`, so this asks
	each backend whether it says it. Naming it is the weakest thing all four
	can do; whether a module should also *declare* it is a question about the
	public shape of four APIs and is open.
	"""
	source   = Source("<undecodable>", UNDECODABLE)
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	outputs = {
		"c":      generate_c(schema, resolved, "u").header,
		"cpp":    generate_cpp(schema, resolved, "u").header,
		"python": generate_py(schema, resolved, "u").module,
		"rust":   generate_rs(schema, resolved, "u").module,
	}

	# The premise: nobody decodes this region, or the test is asking about a
	# case that does not arise and would pass for the wrong reason.
	for backend, text in outputs.items():
		assert "body_decode" not in text, (
			f"{backend} decodes the region after all, so this schema no "
			f"longer exercises a declined decode")

	silent = [backend for backend, text in outputs.items()
	          if "situ_slip_decode" not in text]
	assert not silent, (
		f"{silent}: declined to decode a coded region without naming "
		f"`situ_slip_decode`, so a consumer is told the decode is somebody "
		f"else's job and not whose")


#: A sealed region whose interior is sized by a field inside that region.
#: The driver's getter takes the GATE, and the arithmetic that places what
#: follows the region runs on the plain view, where there is none.
SEALED_LENGTH = """
target buffer;
endian big;

codec aead {
	tag_bytes   = 16;
	nonce_bytes = 12;
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
impl aead extern "x";

struct probe {
	u8 nonce[12];
	sealed(aead, nonce = nonce) {
		u8 len;
		u8 body[SPELLING];
	}
	tag u8[16];
}
"""


@pytest.mark.parametrize("spelling", ["len", "len + 1"])
def test_no_backend_invents_a_length_it_cannot_read(spelling: str) -> None:
	"""Both spellings failed, and differently, which is why both are here.

	C answered `situ_min_u32((uint32_t)0u, ...)` for the bare form -- zero
	for every message -- so the region measured `1u + ((uint32_t)0u)` and
	the tag after it was read from a fixed offset whatever `len` said. A
	wrong parser that compiles and runs, while C++, Rust and Python all
	declined the member. The arithmetic form raised `UnknownName` out of the
	renderer in all four instead (26.440).

	From outside the seal the interior is the codec's output, so this is not
	a plumbing gap: the bytes genuinely cannot be read there, and declining
	is the honest answer the other three already gave.
	"""
	source   = Source("<sealed>", SEALED_LENGTH.replace("SPELLING", spelling))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	outputs = {
		"c":      generate_c(schema, resolved, "u").header,
		"cpp":    generate_cpp(schema, resolved, "u").header,
		"python": generate_py(schema, resolved, "u").module,
		"rust":   generate_rs(schema, resolved, "u").module,
	}

	for backend, text in outputs.items():
		assert "body_len" not in text, (
			f"{backend} emits a length for `body`, whose driver sits inside "
			f"the sealed region and is not readable from this view")
		assert "cannot resolve" in text, (
			f"{backend} neither emits the length nor says it declined it")


#: A variant inside a sealed region, one of whose arms is the struct
#: itself. The recursion makes the variant's length inexpressible.
SEALED_RECURSION = """
target buffer;
endian big;

codec aead {
	tag_bytes   = 16;
	nonce_bytes = 12;
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
impl aead extern "x";

struct node [depth = 2] {
	u8 k;
	u8 nonce[12];
	sealed(aead, nonce = nonce) {
		variant b switch (k) { case 1: node child; default: u8 leaf; }
	}
	tag u8[16];
}
"""


def test_an_inexpressible_variant_length_is_declined_not_asserted() -> None:
	"""C raised `AssertionError: callers check _has_length first` (26.441).

	The caller that did not check was `_region_length`, reached from
	`_has_length` itself -- so the assertion fired while the question it
	guards was being answered. The other three build the same schema, so C
	was alone.

	Asked of `_variant_length` rather than of `_has_length`, which would
	re-enter `_region_length` for a recursive struct and not terminate. An
	assert reachable from schema text is not a diagnostic.
	"""
	source   = Source("<sealed-recursion>", SEALED_RECURSION)
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	# The premise: each of these must produce output at all. Before the fix
	# C raised out of the generator rather than returning a header.
	for name, built in (
			("c", generate_c(schema, resolved, "u").header),
			("cpp", generate_cpp(schema, resolved, "u").header),
			("python", generate_py(schema, resolved, "u").module),
			("rust", generate_rs(schema, resolved, "u").module)):
		assert built, f"{name} produced nothing for a recursive sealed arm"


def test_a_remaining_run_still_gets_its_length() -> None:
	"""The control, and it is the half that caught two wrong fixes.

	`payload[remaining]` has no closed-form length either, and it is
	perfectly resolvable: the rest of the frame. Gating the decline on
	`_has_length` declined it, and treating `remaining` as a driver to look
	up declined it again -- tcp, icmp, mqtt, ipv6ext, message and edges,
	caught by diffing the corpus's generated C rather than by any test.
	This is that diff, kept.
	"""
	source   = Source("<remaining>", "target buffer;\nendian big;\n\n"
	                  "struct frame {\n\tu8 kind;\n"
	                  "\tu8 payload[remaining];\n}\n")
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	assert "payload_len" in generate_c(schema, resolved, "u").header


def test_the_exemptions_are_still_divergences() -> None:
	"""An exemption for something no longer split is a note claiming a
	difference that is not there. Invariant 11, one level up."""
	stale: list[str] = []

	for path in SCHEMAS:
		texts, paths = emitted(path)
		sets = {backend: refused(text, paths, backend)
		        for backend, text in texts.items()}
		for (backend, member), why in EXEMPT.items():
			if member in set().union(*sets.values()):
				refusing = {b for b, held in sets.items() if member in held}
				if refusing == set(sets) or not refusing:
					stale.append(f"{backend}/{member}: {why}")

	assert not stale, (
		f"exempted but no longer a divergence: {sorted(set(stale))}"
	)


def test_no_backend_declines_a_member_in_silence() -> None:
	"""A member that simply vanishes is the shape a reader cannot ask about.

	Python and Rust ended `_arm_member` in a bare `return []`, so an arm
	whose type has no computable extent -- `packet.body.publish` and four
	more -- appeared in their output as neither an accessor nor a note,
	while C and C++ both wrote one. `project.md` names that as the worst
	case: "not an accessor, and not the note saying why".

	Checked directly rather than through the comparison above, because those
	five members are `EXEMPT` there and an exemption skips the member
	entirely -- so the comparison can no longer see whether they are
	mentioned at all.
	"""
	texts, paths = emitted(ROOT / "example/mqtt/mqtt.situ")

	for member in ("packet.body.publish", "packet.body.subscribe"):
		assert member in paths, member
		for backend, text in texts.items():
			flat = re.sub(r"\s*\n\s*[/*#]*\s*", " ", text)
			assert member in flat, (
				f"{backend} mentions `{member}` nowhere: not an accessor, and "
				f"not the note saying why")


def test_a_phrase_does_not_reach_a_path_in_another_note() -> None:
	"""The property that closed both blind spots, with the pair that shows it.

	A refusal phrase and a member path in SEPARATE notes must not combine --
	that combination is what let a `required` note swallow a tag refusal all
	four backends wrote. The same two lines in ONE note must still be found,
	because a detector that found nothing would pass the first half of this
	for the wrong reason.
	"""
	paths = {"m.one", "m.two"}

	# Deliberately NOT the `required` note, though that is the pair the
	# blind spot was measured on: `required` is skipped by the exclusion
	# below whatever the grouping does, so a fixture using it passes this
	# with the grouping sabotaged -- a control that fails through something
	# other than the check it is for. `has no extent` is a phrase with no
	# exclusion in front of it.
	apart = ("/* m.two : u8  at AbsoluteStatic(0x00) */\n"
	         "static inline uint8_t situ_m_two_get(situ_view_t v) { return 0; }\n"
	         "/* One `piece` has no extent this backend can compute. */\n")
	assert refused(apart, paths, "c") == set(), (
		"a phrase in one note reached a path in another")

	together = ("/* No accessor for `m.two`: it starts after `one`, whose\n"
	            " * length this cannot compute. */\n")
	assert refused(together, paths, "c") == {"m.two"}, (
		"a phrase and a path in one note were not matched")


def test_a_c_preprocessor_line_is_not_a_comment() -> None:
	"""`#` opens a comment in Python and a directive in C.

	Conflating them cost a false finding while this was written: `#define
	SITU_PIECES_TWO_COUNT 2u` read as a comment, joined a field header to
	the note below it, and reported `pieces.two` as refused by C alone --
	one split across the whole corpus, and the instrument's.
	"""
	text = ("/* m.one : piece  at AbsoluteStatic(0x00) */\n"
	        "#define SITU_M_ONE_COUNT 2u\n"
	        "/* Element `index`, walked: these have no single size. */\n")

	assert refused(text, {"m.one"}, "c") == set(), (
		"a #define joined two notes in C")

	# And the other half of the pair, built for Python rather than the same
	# bytes read twice: the first version of this asserted that the C text
	# above WOULD join under Python's opener, and it does not -- `/* */` is
	# not a Python comment either, so the `#define` stands alone and nothing
	# joins. The assertion passed for a reason that had nothing to do with
	# what it claimed.
	same = ("# m.one : piece  at AbsoluteStatic(0x00)\n"
	        "# Element `index`, walked: these have no single size.\n")
	assert refused(same, {"m.one"}, "python") == {"m.one"}, (
		"adjacent `#` lines are one note in Python")


def test_the_comparison_sees_refusals_at_all() -> None:
	"""The floor that stops this file passing over an empty list.

	Every set was empty for the members that diverged, so the comparison
	compared nothing and the assertion held -- a gate over an empty list
	reports success exactly as loudly as a real pass. This counts what the
	scoring actually finds across the corpus, so a phrase falling out of
	`REFUSALS`, or an emitter dropping its note, shows up here rather than as
	a quieter pass.
	"""
	seen = examined = 0
	for path in SCHEMAS:
		texts, paths = emitted(path)
		examined += len(paths)
		seen     += sum(len(refused(text, paths, backend))
		                for backend, text in texts.items())

	# The floor is on what the comparison *examines*, not on what it finds,
	# and the difference is the whole point.
	#
	# It used to be "at least ten refusals", and all ten were the mqtt and
	# netlink arms whose type has no computable extent. 26.209 gave those an
	# offset accessor in the three backends that had none, which is the right
	# answer and left the scoring finding *nothing* -- so the floor that was
	# guarding against a vacuous gate would itself have failed for the best
	# possible reason, and raising or lowering it would have been noise
	# either way.
	#
	# 1572 member paths is what four backends are compared over, measured
	# 2026-10-08 across 45 schemas. That number cannot fall without a schema
	# leaving the corpus or `emitted` breaking, and it is what stops this
	# file passing because it read nothing.
	#
	# RE-PINNED, because the claim in the sentence above is tighter than the
	# floor was enforcing. It read 1100 against 1101 when written -- a
	# schema leaving would have fired it -- and the corpus grew to 45 while
	# the floor stayed, so by 26.588 there were 472 paths of slack and eight
	# schemas could have left without this noticing. A floor decays by
	# exactly as much as the corpus grows, and the sentence stating the
	# invariant is what makes the decay a defect rather than a margin.
	assert examined >= 1560, (
		f"the comparison examines {examined} member paths across the corpus, "
		f"down from 1572; a schema has left SCHEMAS or `emitted` is failing")

	# And the count it attributes, which was ZERO for two separate reasons
	# and is 11 now.
	#
	# 26.190 read the zero as the scoring's limit: what the backends
	# refused, they refused in words it could not attribute. 26.574 closed
	# that -- two blind spots, both from scoring a character window over
	# the whole flattened output instead of one note at a time -- and the
	# number did not move, because the second reason was simpler: no schema
	# here had a member any backend declined. 26.575 supplied one.
	#
	# `sealed_self_sized` is it: 9 refusals the four agree on, and 2 that
	# are the exempted divergence. A floor rather than an equality, because
	# a backend gaining an accessor should not fail this -- but a fall to
	# zero means the attribution has broken again, which is the thing that
	# hid for as long as it did.
	assert seen >= 11, (
		f"the scoring attributes {seen} refusals, down from 11. Either a "
		f"backend has stopped writing its note, a phrase has fallen out of "
		f"REFUSALS, or `notes` has stopped grouping -- and a zero here is "
		f"the vacuous state 26.574 closed, not a clean tree.")


def test_every_backend_checks_a_bcd_field_nibble_by_nibble() -> None:
	"""A BCD field can hold a bit pattern that is not a number, and the getter
	cannot report it -- decoding returns a number either way. Parsing is where
	it has to be caught, and for a long time exactly one of the four caught it.

	Measured on `07 E1 09 1C`, 2017-09-28 written in binary rather than BCD --
	which is a defect openmlx4 shipped and a real ConnectX-3 corrected them
	about, `0x12` reading as 18 in binary and 12 in BCD. C refused it; C++,
	Python and Rust accepted it. `situc verify` runs the Python description,
	so it reported "2 vectors conform" over a vector written to prove that
	defect could not return.

	The runtime half was done four times -- `situ_bcd_valid`, `bcd_valid` in
	Python and in Rust all existed -- and the emitter half once. Python's
	generated module even imported `bcd_valid` and never called it.

	Asserted across the four rather than in each backend's own suite, because
	that is the shape of the fault: C's `test_a_bcd_field_is_validated_nibble
	_by_nibble` has passed throughout, and a per-backend test only catches
	this in a backend somebody remembered to write one for.
	"""
	source   = Source("unit.situ", "target buffer;\nendian big;\n"
	                  "struct s { bcd4 year; bcd2 month; }\n")
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	built = {
		"c":      generate_c(schema, resolved, "unit").source,
		"cpp":    generate_cpp(schema, resolved, "unit").header,
		"python": generate_py(schema, resolved, "unit").module,
		"rust":   generate_rs(schema, resolved, "unit").module,
	}
	# The paren matters, and the first draft of this test did without it and
	# was vacuous for the backend it was written for. Python's generated
	# module imports `bcd_valid` on a line that names it and does not call
	# it -- which was the whole defect -- so `"bcd_valid" in text` was
	# satisfied by the import while nothing checked a nibble. A test whose
	# passing condition is met by the bug it hunts.
	silent = [name for name, text in built.items()
	          if "bcd_valid(" not in text]
	assert not silent, f"backends not checking BCD nibbles: {silent}"


def test_no_backend_compares_a_bcd_bound_against_the_packed_nibbles() -> None:
	"""`[max = 12]` on a `bcd2 month` is a bound on the month, not on the byte.

	Rust read every non-text member through its raw load, so December -- `0x12`,
	which that backend's own getter reads as 12 -- was refused by that
	backend's own validator. Measured against C over `01 09 10 12 13 99`: the
	two agreed on four and disagreed on `0x10` and `0x12`, both valid months
	Rust alone refused.

	The identical fault in the other conversion was found and fixed earlier --
	`[min = 70701]` on cpio's magic compared `0x303730373031` against 70701 and
	refused GNU cpio's own header -- and was not carried across to BCD. The
	comment recording it sits four lines above the `else` that had the bug.

	Pinned as the decode reaching the comparison, since what makes this
	backend-specific is which expression `_attr_checks` is handed.
	"""
	source   = Source("unit.situ", "target buffer;\nendian big;\n"
	                  "struct s { bcd2 month [max = 12]; }\n")
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	module = generate_rs(schema, resolved, "unit").module
	bound  = [line for line in module.splitlines() if "> 12" in line]
	assert bound, module
	for line in bound:
		assert "bcd_decode" in line, line

#: What each backend's `validate` writes when the view is shorter than the
#: struct it claims to be. Four spellings of one refusal, kept here rather
#: than in four codegen files so that a backend dropping it is one failure
#: rather than a silent divergence.
#: The validate body in each backend, so the floor is asserted where it has
#: to be rather than anywhere in the file.
BODY = {
	"c":      r"situ_err_t situ_\w+_check\(situ_view_t view, uint32_t \*which\)"
	          r"\n\{(.*?)\n\}",
	# C++ follows C: where a struct has a member to name, the checks live in
	# `check` and `validate` is a one-line wrapper over it. Both spellings
	# are matched, and the wrapper is excluded by a lookahead -- counted, it
	# is a body with no floor and would report every such struct as
	# unguarded.
	"cpp":    r"err (?:check\(std::uint32_t \*which_\)|validate\(\))"
	          r" const noexcept\n\t\{(?!\n\t\treturn check\(nullptr\);)"
	          r"(.*?)\n\t\}",
	# Rust follows C and C++: where a struct has a member to name, the
	# checks live in `check_which` and `validate` is a wrapper over it. The
	# lookahead drops the wrapper, which is a body with no floor.
	# A struct reaching a member placed by `at` has its checks in
	# `check_which_in` or `validate_in`, which take the message, and its
	# `check_which` and `validate` hand them the view's own bytes: two more
	# wrappers, dropped the same way (26.967).
	"rust":   r"pub fn (?:check_which(?:_in\(&self, msg: &\[u8\], "
	          r"which: &mut u32\)|\(&self, which: &mut u32\))"
	          r"|validate(?:_in\(&self, msg: &\[u8\]\)|\(&self\)))"
	          r" -> Result<\(\)> \{"
	          r"(?!\n\t\tlet mut sink|\n\t\tself\.(?:check_which|validate)_in\()"
	          r"(.*?)\n\t\}",
	"python": r"def validate\(self\) -> None:(.*?)(?=\n\t*(?:def |@)|\Z)",
}

#: The floor CHECK, not the error it returns. Matching the error was vacuous
#: for C, whose other refusals return `SITU_ERR_BOUNDS` too: with the guard
#: disabled every schema still passed. The condition is what only this guard
#: writes.
FLOOR = {
	"c":      r"if \(view\.limit < SITU_\w+_SIZE_MIN\) \{",
	"cpp":    r"if \(raw_\.limit < \d+u\) \{",
	"python": r"if self\._len < \d+:",
	"rust":   r"if self\.bytes\.len\(\) < \d+ \{",
}


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_validate_refuses_a_view_below_the_struct(path: Path) -> None:
	"""`validate` is safe on arbitrary bytes, or it is not documented right.

	Every check it runs reaches a member at an offset the layout gives, and a
	view shorter than the struct cannot hold them. Acquisition refuses a
	short frame, so the paths that skip acquisition are the ones that bite: a
	variant arm takes its sub-view at the arm's own computed extent, and a
	five-byte modbus frame produced a view whose `validate` read a `u16` at
	offset 6. libFuzzer found it under ASan in a second (26.322).

	Asserted per backend and over the whole corpus, because the four are
	written separately and this is the kind of guard that gets added to one.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	name     = path.stem

	# C's `check` body is in the SOURCE, not the header -- the header
	# carries only its prototype -- so `emitted()`, which hands back
	# headers, cannot see this one. Ten schemas said so the first time this
	# ran, which is the test finding its own instrument rather than a bug.
	built = generate_c(schema, resolved, name)
	texts = {
		"c":      built.header + built.source,
		"cpp":    generate_cpp(schema, resolved, name).header,
		"python": generate_py(schema, resolved, name).module,
		"rust":   generate_rs(schema, resolved, name).module,
	}

	# A register is a bus transaction rather than bytes off a wire and gets
	# no size constants to compare against; a struct whose minimum is zero
	# has no floor to be below, and `limit < 0u` is a comparison
	# `-Wtype-limits` refuses under `-Werror`. Derived rather than exempted
	# by name, so a schema of only those two kinds skips honestly and one
	# that grows an ordinary struct starts being asserted.
	if not any(struct.layout.size_bytes and struct.layout.register is None
	           for struct in resolved.structs.values()):
		pytest.skip("every struct here is a register or has no floor")

	# Inside the validate bodies, not anywhere in the file. Asserted
	# file-wide first, and the sabotage showed that vacuous: `bounds` and
	# `BoundsError` are what acquisition raises too, so removing the guard
	# from C++ left 27 of 36 schemas still passing and from Python 32.
	expected = sum(1 for struct in resolved.structs.values()
	               if struct.layout.size_bytes
	               and struct.layout.register is None)

	# Counted the other way round, because these patterns do not match every
	# body -- a nested block closing at the same indent ends the match early,
	# and C++ loses two of json's ten that way. What each pattern DOES match
	# is a real validate body, and a body that qualifies and lacks the floor
	# is the finding; the allowance is exactly the structs that legitimately
	# have none.
	allowed = len(resolved.structs) - expected

	for backend, text in texts.items():
		bodies = re.findall(BODY[backend], text, re.S)
		if not bodies:
			continue		# nothing to guard
		missing = sum(1 for body in bodies
		              if not re.search(FLOOR[backend], body))
		assert missing <= allowed, (
			f"{path.name}: {backend} has {missing} validate bodies with no "
			f"floor and only {allowed} struct(s) entitled to none")

@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_c_and_rust_validate_the_same_arms(path: Path) -> None:
	"""A variant's arms are validated by their own type, in every backend.

	Rust nested that inside the branch for "the discriminant needs a check",
	which is a different question with a different answer:
	`classify_check` says NOTHING for `json`'s `value.body`, so Rust
	validated none of its four arms while the other three validated all of
	them. Nothing noticed, because until an arm actually refused the two
	answers were the same (26.322).

	C and Rust are compared because both name an `arm`, so the two counts
	mean the same thing. C++ and Python fold arm and nested validation into
	one spelling and are covered by the differential instead.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	name     = path.stem

	built = generate_c(schema, resolved, name)
	# `(arm` and then `)` or `,`: an arm whose struct takes arguments is
	# validated with them, `_validate(arm, <value>)` (0068).
	# And a level of a cycle is validated without the nesting probe its top
	# already ran -- `_check_below(arm, NULL` and `arm.validate_below()?`
	# (26.1175) -- which validates the arm all the same.
	# Not inside a one-pass check (26.1196), which runs `check_below`'s
	# lines a second time and would count each arm twice.
	checks = re.sub(r"^static \w+ \w+_fast\(.*?^}\n", "", built.source,
	                flags=re.M | re.S)
	in_c  = len(re.findall(r"_validate\(arm[,)]|_check_below\(arm, NULL[,)]",
	                       built.header + checks))
	# Rust's one-pass methods are an `impl` of their own (26.1199).
	module = re.sub(r"^/// One pass over .*?^}\n", "",
	                generate_rs(schema, resolved, name).module,
	                flags=re.M | re.S)
	# An arm placed by `at` is validated in the message it was placed from,
	# `arm.validate_in(msg)?` (26.1254), and C counts it as any other arm.
	in_rs = len(re.findall(r"arm\.validate(?:_below)?(?:_in)?\((?:msg)?\)\?",
	                       module))

	assert in_c == in_rs, (
		f"{path.name}: C validates {in_c} variant arms and Rust {in_rs}; "
		f"the schema means different things in the two languages")

SHORT_ARM = """target buffer;
endian big;

struct s {
	u8  kind;
	variant body switch (kind) {
		case 0:  u8   narrow;
		case 1:  u32  wide;
		default: error;
	}
}
"""

#: The frame CHECK an arm accessor makes, not the error it returns. Matching
#: the error is vacuous in C, whose other refusals return `SITU_ERR_BOUNDS`
#: too: with the guard deleted the assertion still passed.
ARM_BOUND = {
	"c":      "!situ_in_bounds(view, ",
	"cpp":    "!situ_in_bounds(raw_, ",
	"python": "if self._len < ",
	"rust":   "if self.bytes.len() < ",
}


def test_an_arm_accessor_checks_the_frame_in_every_backend() -> None:
	"""The arm question and the frame question are two.

	An arm accessor checked which arm the discriminant selected and then
	read at a fixed offset. A struct's minimum is its SHORTEST arm's, so a
	longer arm sits past what acquisition guarantees -- `s` above is two
	bytes at its smallest and `wide` needs five. C and C++ read past the
	view; Rust panicked and Python raised, which is safe and is still four
	answers to one question (26.325).

	Asserted per backend because the guard was added to four emitters, and
	a guard added to three is a disagreement rather than a fix.
	"""
	source   = Source("short_arm.situ", SHORT_ARM)
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	built = generate_c(schema, resolved, "unit")
	texts = {
		"c":      built.header + built.source,
		"cpp":    generate_cpp(schema, resolved, "unit").header,
		"python": generate_py(schema, resolved, "unit").module,
		"rust":   generate_rs(schema, resolved, "unit").module,
	}

	for backend, text in texts.items():
		at = text.find("wide")
		assert at != -1, f"{backend}: no accessor for the long arm at all"
		window = text[at:at + 700]
		assert ARM_BOUND[backend] in window, (
			f"{backend}: the `wide` arm accessor does not check that the "
			f"frame holds it")


# ---------------------------------------------------------------------------
# One message, one id, in four spellings (0051)
# ---------------------------------------------------------------------------

SAYS = """target buffer;
endian big;
bit_order msb_first;

struct S {
	u8  ver;
	u16 length;
}

when S.ver == 0
	refuse zero_version
	"version 0 was never shipped";

when S.length > 4096
	warn oversized
	"longer than any early reader was written to hold";

when S.ver == 1
	note legacy_framing
	"v1 counts the header in `length`";
"""


def test_the_four_backends_number_a_message_the_same_way() -> None:
	"""The id is the contract, so the four have to agree about which integer
	is which message (0051).

	The risk is real and is the one `traverse.messages` exists to remove:
	`traverse.obligations` carries the same rule for dirty bits, and was
	written because C and Python each numbered them from their own list and
	gave different answers for a struct carrying both a tag and an
	invariant. Four backends deriving the order from four walks would repeat
	that, and nothing else here would notice -- an id is a small integer and
	a wrong one reads exactly like a right one.

	Read off the emitted text rather than from a run, because what is being
	compared is what each backend PUBLISHED as its contract.
	"""
	schema   = parse_text(SAYS)
	resolved = resolve(schema, solve(schema))

	names = ("ZERO_VERSION", "OVERSIZED", "LEGACY_FRAMING")
	spelled = {
		"c":      (generate_c(schema, resolved, "unit").header,
		           "#define SITU_S_{}_MSG {}u"),
		"cpp":    (generate_cpp(schema, resolved, "unit").header,
		           "static constexpr std::uint32_t msg_{} = {}u;"),
		"rust":   (generate_rs(schema, resolved, "unit").module,
		           "pub const MSG_{}: u32 = {};"),
		"python": (generate_py(schema, resolved, "unit").module,
		           "\tMSG_{} = {}"),
	}

	for target, (text, shape) in spelled.items():
		for at, name in enumerate(names):
			spelling = name if target in ("c", "rust", "python") \
			           else name.lower()
			assert shape.format(spelling, at) in text, (
				f"{target} does not number {name} {at}")


# ---------------------------------------------------------------------------
# Which member refused, numbered the same way (26.231's half)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_backends_name_the_same_members_in_the_same_order(
		path: Path) -> None:
	"""The id is the contract, so the two that publish one must agree.

	Not only about the numbering: about the POPULATION. Which members
	`validate` can refuse over is a fact about what each backend emits, not
	about the schema, so there is no schema-level answer to share -- which
	is why the two derive it separately and this compares the results. A
	backend that stopped emitting one member's check would renumber every
	id after it, silently, and an id is a small integer that reads the same
	whatever it means.

	All four are here rather than in four tests of their own: separate
	comparisons are chances for two backends to agree with each other and
	not with the rest.

	It has paid three times. C's pattern missed `return err;`, so a nested
	member had no id; C++ reproduced the same fault with `return e;`; and
	Rust missed `self.flags()?.validate()?;`, where the `?` IS the return
	and there is no `return` to match on. Each was a member `check` could
	refuse over while leaving `*which` at the sentinel its own doc comment
	calls "nothing refused" -- and each was invisible from inside its own
	backend, because what is missing is a constant nobody named.
	"""
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")

	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	assert_the_four_number_alike(schema, resolved, path.stem, path.name)


def assert_the_four_number_alike(schema: ast.Schema, resolved: ResolvedSchema,
		stem: str, label: str) -> None:
	"""The comparison above, over a schema from anywhere.

	Factored out for `test_a_nested_member_is_numbered_by_its_own_type`, which
	needs the same four-way reading of a schema the corpus does not carry --
	and a second copy of these regexes would be a second thing to be wrong.
	The corpus test is the population; that one is a case the population has
	not got.
	"""
	# The struct's own name is stripped by NAMING it rather than by splitting
	# the macro on underscores. Both halves carry them -- `udp_header` has a
	# member `length`, and `SITU_UDP_HEADER_LENGTH_CHECK` splits four ways --
	# so a regex that guesses the boundary reports a disagreement that is its
	# own. It did, on 29 of 41 schemas, before the struct names were read.
	#
	# With the structs a sealed region's interior is declared as (26.1524),
	# which every backend adds: without them C's `SITU_F_BODY_INSIDE_N_CHECK`
	# was filed under `f`, and C++'s under a class of its own.
	schema, resolved = interior.expand(schema, resolved)
	held = sorted((f"SITU_{c_name(name).upper()}_", c_name(name))
	              for name in resolved.structs)
	in_c: dict[str, list[tuple[str, str]]] = {}
	for spelled, at in re.findall(
			r"#define (SITU_\w+_CHECK) (\d+)u",
			generate_c(schema, resolved, stem).header):
		prefix, owner = max(
			((one, name) for one, name in held if spelled.startswith(one)),
			key=lambda pair: len(pair[0]), default=("", ""))
		assert prefix, f"{label}: {spelled} names no struct"
		in_c.setdefault(owner, []).append(
			(spelled[len(prefix):-len("_CHECK")].lower(), at))

	# Bucketed by class, because the two emit their structs in different
	# orders -- png puts `png_signature` first in C and last in C++ -- and a
	# flat comparison reports that as a disagreement about ids. It did, on
	# 14 schemas, which is this test's own instrument being the thing wrong
	# rather than either backend.
	in_cpp: dict[str, list[tuple[str, str]]] = {}
	renamed_back = {class_name(struct): c_name(name)
	                for name, struct in resolved.structs.items()}
	owner = ""
	for line in generate_cpp(schema, resolved, stem).header.splitlines():
		opened = re.match(r"class (\w+)", line)
		if opened:
			owner = opened.group(1)
			continue
		one = re.match(
			r"\tstatic constexpr std::uint32_t check_(\w+) = (\d+)u;", line)
		if one:
			in_cpp.setdefault(owner, []).append((one.group(1), one.group(2)))

	# A class C++ had to rename -- `framed` becomes `framed_` where a member
	# takes the class's own name -- is keyed back under the schema's name,
	# or the two dictionaries disagree about a struct they agree about.
	for name in list(in_cpp):
		schema_name = renamed_back.get(name, name)
		if schema_name != name:
			in_cpp[schema_name] = in_cpp.pop(name)

	# Rust's are associated constants, so they are scoped by the `impl` they
	# sit in rather than by a class body.
	in_rs: dict[str, list[tuple[str, str]]] = {}
	# Rust types are PascalCase, so the impl's name is mapped back through
	# the same function that produced it rather than lower-cased -- which
	# turns `UdpHeader` into `udpheader` and reports a struct both backends
	# agree about as one only Rust has.
	rust_back = {_pascal(name): c_name(name) for name in resolved.structs}
	owner = ""
	for line in generate_rs(schema, resolved, stem).module.splitlines():
		opened = re.match(r"impl<'a> (\w+?)(?:Mut)?<'a> \{", line)
		if opened:
			owner = rust_back.get(opened.group(1), opened.group(1))
			continue
		one = re.match(r"\tpub const CHECK_(\w+): u32 = (\d+);", line)
		if one:
			in_rs.setdefault(owner, []).append(
				(one.group(1).lower(), one.group(2)))

	# Python's are class attributes, so they are scoped by the `class` they
	# sit in, and its name is the schema's already.
	in_py: dict[str, list[tuple[str, str]]] = {}
	owner = ""
	for line in generate_py(schema, resolved, stem).module.splitlines():
		opened = re.match(r"class (\w+)\(View\):", line)
		if opened:
			owner = opened.group(1)
			continue
		one = re.match(r"\tCHECK_(\w+) = (\d+)$", line)
		if one:
			in_py.setdefault(owner, []).append(
				(one.group(1).lower(), one.group(2)))

	# One divergence is held out, and the carve-out names the MECHANISM
	# rather than the symptoms -- a list of symptoms is how a gate acquires
	# an ignore list and stops being one.
	#
	# C groups over every entry it walks and C++ over the struct's own
	# members, so wherever those differ the two number different
	# populations: C names each arm of a variant that can refuse
	# (`body_read_coils`) where C++ names the variant, and C names an
	# `authenticated` region where C++ names what is inside it. Both are
	# defensible and they are different granularities, so agreeing is a
	# decision rather than a fix. 26.383 records it open.
	#
	# Everything else is compared: measured across this repository, 27
	# schemas whole and 174 of 200 structs. The two constructs are named
	# rather than the eight schemas that showed the symptom, because a list
	# of symptoms is how a gate acquires an ignore list and stops being one.
	apart = {c_name(name) for name, struct in resolved.structs.items()
	         if any(entry.placement.kind in ("variant", "authenticated")
	                for entry in struct.entries)}
	for name in apart:
		in_c.pop(name, None)
		in_cpp.pop(name, None)
		in_rs.pop(name, None)
		in_py.pop(name, None)

	assert in_c == in_cpp, f"{label}: c and cpp"
	assert in_c == in_rs, f"{label}: c and rust"
	assert in_c == in_py, f"{label}: c and python"


# -- Python objects reaching shipped source (26.485) ------------------------

#: A Python value is a leak only where the TARGET LANGUAGE has no such word,
#: which is why this is per backend rather than one pattern. Rust discusses
#: `None` legitimately -- "the getter answers `None` for a value section 8.7
#: does not admit" is correct Rust prose -- and Python's output may use all
#: three as keywords. C and C++ have none of them, so a backticked one there
#: is always a Python object that reached the page.
#:
#: Backticked, because that is how a generated comment quotes a spelling.
#: `True`/`False` are capitalised, so they are Python's even in Rust, whose
#: own are lowercase.
#: `None` is matched UNBACKTICKED in C and C++, because a leak need not be
#: quoted: `record.sealed.fragment: None bytes` was the C++ instance and
#: carries no backticks at all. Measured before widening -- zero bare `None`
#: across all 42 schemas in either language -- so it costs no false positive,
#: and a backticked-only pattern would have missed the bug it was written for.
LEAKED = {
	"c":      re.compile(r"\bNone\b|`(True|False|\[\]|\{\}|set\(\))`"),
	"cpp":    re.compile(r"\bNone\b|`(True|False|\[\]|\{\}|set\(\))`"),
	"rust":   re.compile(r"`(True|False|set\(\))`"),
	"python": re.compile(r"(?!)"),	# every such word is Python's own
}

#: Everywhere, in every language: nothing legitimately prints a repr.
REPRS = re.compile(r"<\w+ object at 0x|<class '|dict_keys\(|Ellipsis")


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_no_backend_prints_a_python_object_into_its_output(path: Path) -> None:
	"""A generator formatting an Optional it did not check.

	`/* s.a: sized by `None` ... */` shipped in C++, Rust and Python, from
	`placement.sized_by` -- which holds a path and holds NOTHING for a member
	sized by arithmetic. So did `present when the discriminant selects
	`None``, for every `default:` arm in the corpus: `example/json`,
	`example/sexpr`, `example/netlink` and `test/schema/edges`. And C++
	alone said `record.sealed.fragment: None bytes` on `example/dtls`.

	C was right in all three places, which is what made them findable: same
	schema, same member, `default` in one language and a Python object in
	the others. Four backends describing one layout is this project's whole
	claim, so a value in three of them and not the fourth is a defect
	however harmless the text looks.

	WHAT THIS DOES NOT CATCH, so that nobody quotes it for more: a leaked
	`None` in Rust or Python output, because both use the word themselves
	and no pattern separates their prose from a leak. Both were caught here
	through C++ emitting the same comment, which is the property to rely on
	-- a leak in one backend alone, in a language that spells it legally,
	would pass this.
	"""
	found = [f"{backend} {mode}: {line.strip()}"
	         for mode, texts in _every_mode(path).items()
	         for backend, text in texts.items()
	         for line in text.splitlines()
	         if LEAKED[backend].search(line) or REPRS.search(line)]

	assert not found, (
		f"{path.name}: a Python value reached generated source:\n  "
		+ "\n  ".join(found))


def _every_mode(path: Path) -> dict[str, dict[str, str]]:
	"""Plain AND `--materialize`, because the leak that mattered was there.

	`emitted()` next door builds the plain header, which is the right
	question for "which members does each backend refuse". It is the wrong
	one here: C++'s offset cache is emitted only under `--materialize`, and
	that is where `at += None;` lived -- generated C++ that does not compile,
	`'None' was not declared in this scope`, from `test/schema/padded.situ`.

	A first version of this gate swept only the plain build and passed over
	it. The mode is part of the population, not a flag.
	"""
	schema   = parse(Source(str(path), path.read_text(encoding="utf-8")))
	resolved = resolve(schema, solve(schema))
	name     = path.stem

	return {
		mode: {
			"c":      generate_c(schema, resolved, name,
			                     materialize=held).header,
			"cpp":    generate_cpp(schema, resolved, name,
			                       materialize=held).header,
			"python": generate_py(schema, resolved, name,
			                      materialize=held).module,
			"rust":   generate_rs(schema, resolved, name,
			                      materialize=held).module,
		}
		for mode, held in (("plain", False), ("materialize", True))
	}


#: A nested struct whose member carries a SPAN attribute and a varint bound,
#: with a constrained member after it so a shifted id is visible. No corpus
#: schema has this shape, which is why the four-way comparison above was green
#: while C numbered two checks the other three do not have (26.560).
NESTED = """target buffer;
endian big;

varint_type vlen {
	encoding  = leb128;
	max_bits  = 28;
	max_bytes = 4;
}

struct inner {
	u16   n [max = 500];
	vlen  v [max = 900];
	u8    name[4] [nul_terminated, encoding = utf8];
}

struct outer {
	inner  i;
	u8     kind [max = 3];
}
"""

#: The same shape with the interior in a REGION rather than a nested struct.
#: A region's member is dotted too and has no validator to delegate to, so its
#: own check is the only one there is -- which is why the gate asks whether
#: something else checks the member rather than whether its path has a dot in
#: it. This is the control for that distinction.
#:
#: **`authenticated` rather than `sealed`, and the difference is not
#: cosmetic.** This fixture was `sealed` when it was written for 26.560, and
#: 26.564 established that no reader may validate a `sealed` region's
#: interior at all: its accessors take a gate that `open()` will not hand out
#: until the tag has verified, so `validate` reading those bytes is parsing
#: ciphertext. The test asserted that read as correct for four days. An
#: `authenticated` region is plaintext under a tag, its accessors take a
#: view, and its member's check really is the only coverage there is -- which
#: is what this control needs and what `sealed` only appeared to give it.
REGIONED = """target buffer;
endian big;

codec aead {
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}

impl aead extern "x";

struct withregion {
	u8  kind;
	authenticated body {
		u8  label[4] [nul_terminated, encoding = utf8];
	}
	tag u8[16];
}
"""


def _resolved_text(text: str, name: str):  # type: ignore[no-untyped-def]
	schema = parse(Source(f"{name}.situ", text))
	return schema, resolve(schema, solve(schema))


def test_a_nested_member_is_numbered_by_its_own_type() -> None:
	"""`outer` numbers two checks, not four.

	`raidcfgd` reported the symptom: a nested `[encoding = utf8]` emitted in
	the parent's `check` at `base + 2u` with a length of 0, which cannot fire
	-- the member's length reads a field of the NESTED struct and the parent
	cannot resolve it.

	The fault underneath is bigger than a dead line. *An element's own members
	are checked under the element's struct, not here* is stated by six of the
	eight branches of C's `_member_checks`; the span attributes and a varint's
	value bounds did not have it. So C emitted `SITU_OUTER_I_NAME_CHECK` and
	`SITU_OUTER_I_V_CHECK` beside the delegation that already covers them, and
	`SITU_OUTER_KIND_CHECK` came out **3** where the other three backends and
	the walkers' member indexing all say **1**. 0051 calls the id the
	contract.
	"""
	schema, resolved = _resolved_text(NESTED, "nested")
	assert_the_four_number_alike(schema, resolved, "nested", "nested.situ")


def test_a_region_member_keeps_the_check_nothing_else_makes() -> None:
	"""And the gate is about delegation rather than about a dot.

	An `authenticated` region's member has a dotted path and no nested
	validator, so its own check is the only coverage there is. A gate keyed on
	the dot -- which is what the six branches above use, and what this one
	deliberately does not -- would have deleted it silently.

	Through the four-way comparison as well as by presence, which the `sealed`
	version of this fixture could not do: 26.564 took the interior checks of a
	`sealed` region away from C because reading those bytes is parsing
	unauthenticated ciphertext, and before that C was the only backend
	emitting them. An `authenticated` region is readable, all four check it,
	and the comparison is available.
	"""
	schema, resolved = _resolved_text(REGIONED, "regioned")
	header = generate_c(schema, resolved, "regioned").header
	source = generate_c(schema, resolved, "regioned").source

	# `..._LABEL_CHECK`, not `..._BODY_LABEL_CHECK`: an `authenticated`
	# region is transparent for naming where a `sealed` one is a scope, so
	# the member's identifier does not carry the region. Noted because the
	# two spellings are what makes swapping this fixture more than a word.
	assert "#define SITU_WITHREGION_LABEL_CHECK 0u" in header
	assert "situ_utf8_valid" in source, \
		"the region member's encoding check is the only one it has"
	assert "situ_nul_terminated" in source
	assert_the_four_number_alike(schema, resolved, "regioned",
	                             "regioned.situ")

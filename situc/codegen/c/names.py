"""C identifier construction, and the one hazard it carries.

A schema path is hierarchical and a C identifier is not, so every generated
name is a path flattened with underscores. That flattening is not injective:
`A.b_c` and `A_b.c` reach the same identifier, and so do an enum named `a_b`
and the sealed region `b` of a struct `a`. Left alone, the first sign of it is
the C compiler rejecting generated code, with a diagnostic that names a
function nobody wrote and no source location in the schema at all.

So the flattening is checked here, before anything is emitted. Nothing about
this is specific to how a schema spells its names: the check fires on two
constructs that collide, whatever convention either of them follows.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from dataclasses import dataclass
import functools

from situc.diagnostics import Diagnostic, Label, Severity, SituError, Span
from situc.resolve import ResolvedSchema
import re

from situc.wellformed import CPP_KEYWORDS

#: Words a *bare* generated identifier may not be.
#:
#: The C++ set, which is where the hazard mostly lives, plus the C spellings
#: it does not contain. Taken from `wellformed` rather than restated, because
#: two lists of keywords are one list that has drifted -- and the same set has
#: to decide both what an enum member may be called and how a struct member is
#: spelled, or a schema passes the front end and fails the compiler.
#: Names a header or the compiler itself defines as a macro, which stand for
#: something else wherever they are written: `linux` and `unix` are 1 in the
#: GNU mode gcc and g++ compile in unless told otherwise (26.1962).
MACROS = frozenset({
	"NULL", "EOF", "assert", "errno", "stdin", "stdout", "stderr",
	"linux", "unix", "i386",
})

KEYWORDS = CPP_KEYWORDS | MACROS | frozenset({
	"restrict", "typeof", "_Atomic", "_Bool", "_Generic",
})


#: Every name `runtime/c/situ.h` defines, which a generated one may not be.
#:
#: The paragraph opening this module describes the hazard and the check below
#: covered one population of it: two CONSTRUCTS flattening to one identifier.
#: A construct colliding with the RUNTIME has the same symptom in the same
#: words -- the C compiler rejecting generated code, with a diagnostic that
#: names a function nobody wrote and no source location in the schema at all
#: -- and nothing looked. `struct bounds` generates `situ_bounds_check`, and
#: the runtime has defined `situ_bounds_check(view, off, ext)` all along
#: (26.562).
#:
#: Carried here rather than read from the header at generation time. It
#: installs to `<prefix>/include/situ.h`, which situc would have to guess,
#: and a generator that needs its own runtime on disk to emit code fails
#: wherever the runtime is packaged apart from it.
#: `test_the_runtime_symbols_are_the_runtime_s` reads the header and compares,
#: which is the half a literal needs: a list nobody checks is a list that has
#: drifted.
RUNTIME_SYMBOLS = frozenset({
	# A `when`'s arithmetic past 64 bits (26.1490).
	"situ_int128_add", "situ_int128_and", "situ_int128_cmp", "situ_int128_div",
	"situ_int128_divide", "situ_int128_i64", "situ_int128_low", "situ_int128_mod",
	"situ_int128_mul", "situ_int128_or", "situ_int128_shl", "situ_int128_shr",
	"situ_int128_sub", "situ_int128_t", "situ_int128_u64", "situ_int128_xor",
	# The arena (26.1510).
	"situ_arena_t", "situ_arena_init", "situ_arena_copy", "situ_arena_reset",
	"situ_arena_bytes_t", "situ_arena_take",
	"SITU_ALWAYS_INLINE", "SITU_BYTES_HIGH", "SITU_BYTES_LOW", "SITU_CBOR_FORM", "SITU_COMPACTSIZE_FORM",
	"SITU_DER_FORM", "SITU_H",
	"SITU_HOST_BIG", "SITU_LEAF_MAX", "SITU_LENENC_FORM", "SITU_WEBSOCKET_FORM",
	"SITU_NO_BYTE", "SITU_RUNTIME_ABI", "SITU_STALE",
	"SITU_VERSION_MAJOR", "SITU_VERSION_MINOR",
	"situ_adler32", "situ_advance_u32",
	"situ_align_up_u32", "situ_ascii_ci_eq", "situ_ascii_fold",
	"situ_ascii_valid", "situ_base", "situ_bcd_decode",
	"situ_bcd_encode", "situ_bcd_valid", "situ_bits_get_lsb",
	"situ_bits_get_msb", "situ_bits_get_ne", "situ_bits_set_lsb",
	"situ_bits_set_msb", "situ_bits_set_ne", "situ_bounds_check",
	"situ_bytes_eq", "situ_checksum_internet", "situ_clamp_i64",
	"situ_from_end_u32",
	"situ_delimiter_absent",
	"situ_digits_canonical", "situ_digit_of", "situ_digits_minimal", "situ_digits_spelled",
	"situ_byte_from_top", "situ_parse_bytes", "situ_parse_signed_bytes",
	"situ_bytes_minimal", "situ_signed_bytes_minimal",
	"situ_err_str", "situ_parse_uint_plus", "situ_parse_int_signs",
	"SITU_SPELL_NO_ZERO", "SITU_SPELL_LOWER", "SITU_SPELL_UPPER",
	"SITU_SIGN_PLUS", "SITU_SIGN_NEG_ZERO",
	"situ_cursor_t",
	"situ_err_t", "situ_fletcher16", "situ_fletcher32",
	"situ_f32_from_bits", "situ_f32_to_bits", "situ_f64_from_bits",
	"situ_f64_to_bits",
	"situ_format_int", "situ_format_uint", "situ_get_be8", "situ_get_be16", "situ_get_be32",
	"situ_get_be64", "situ_get_le16", "situ_get_le32", "situ_get_le64",
	"situ_get_ne16", "situ_get_ne32", "situ_get_ne64", "situ_in_bounds",
	"situ_view_padded",
	"situ_swap16", "situ_swap32", "situ_swap64",
	"situ_in_set", "situ_leaf_i64", "situ_leaf_u64", "situ_min_u32",
	"situ_upto_i64", "situ_upto_u64",
	"situ_msg_clear_dirty", "situ_msg_init", "situ_msg_mark_dirty",
	"situ_msg_t", "situ_msg_touch", "situ_msg_transmittable",
	"situ_need_mul_u32", "situ_need_u32", "situ_element_u32", "situ_nonneg_u32", "situ_add_sat_u32",
	"situ_nul_len", "situ_nul_terminated", "situ_pad_to_u32",
	"situ_parse_int", "situ_parse_scaled", "situ_parse_uint",
	"situ_parse_uint_padded",
	"situ_put_be8", "situ_put_be16",
	"situ_put_be32", "situ_put_be64", "situ_put_le16", "situ_put_le32",
	"situ_put_le64", "situ_put_ne16", "situ_put_ne32", "situ_put_ne64",
	"situ_remaining_u32", "situ_saturate_i64", "situ_scan", "situ_scan_any", "situ_scan_any_relaxed", "situ_scan_bytes",
	"situ_scan_relaxed", "situ_sealing_t", "situ_sign_extend", "situ_skip",
	"situ_span_t",
	"situ_element_u64", "situ_lookup_i64", "situ_popcount_i64", "situ_sum_run", "situ_trim_len", "situ_trim_start", "situ_utf16_valid",
	"situ_utf16be_valid", "situ_utf16le_valid", "situ_utf8_valid",
	"situ_varint_be_get", "situ_varint_be_len", "situ_varint_be_put", "situ_varint_get",
	"situ_varint_quic_get", "situ_varint_quic_len", "situ_varint_quic_put",
	"situ_varint_sleb_get", "situ_varint_sleb_len", "situ_varint_sleb_put",
	"situ_ebml_width",
	"situ_varint_ebml_get", "situ_varint_ebml_len", "situ_varint_ebml_put",
	"situ_varint_ebml_id_get", "situ_varint_ebml_id_len",
	"situ_varint_ebml_id_put",
	"situ_varint_utf8_get", "situ_varint_utf8_len", "situ_varint_utf8_put",
	"situ_varint_bijective_get", "situ_varint_bijective_len",
	"situ_varint_bijective_put",
	"situ_varint_lacing_get", "situ_varint_lacing_len",
	"situ_varint_lacing_put",
	"situ_varint_lebprefix_get", "situ_varint_lebprefix_len",
	"situ_varint_lebprefix_put",
	"situ_varint_der_get", "situ_varint_der_len", "situ_varint_der_put",
	"situ_varint_compactsize_get", "situ_varint_compactsize_len",
	"situ_varint_compactsize_put", "situ_varint_lenenc_get",
	"situ_varint_lenenc_len", "situ_varint_lenenc_put",
	"situ_varint_marked_get", "situ_varint_marked_len", "situ_varint_marked_put",
	"situ_varint_prefixed_get", "situ_varint_prefixed_len",
	"situ_varint_prefixed_put", "situ_varint_cbor_get", "situ_varint_cbor_len",
	"situ_varint_cbor_put", "situ_varint_websocket_get",
	"situ_varint_websocket_len", "situ_varint_websocket_put",
	"situ_varint_hpack_get", "situ_varint_hpack_len",
	"situ_varint_hpack_put", "situ_varint_bertag_get", "situ_varint_bertag_len",
	"situ_varint_bertag_put",
	"situ_varint_len", "situ_varint_put", "situ_view_assert",
	"situ_view_at", "situ_view_check", "situ_view_sub", "situ_view_t",
	"situ_zeroize", "situ_zigzag_decode", "situ_zigzag_encode"
})


#: The runtime ABI serial that generated C and C++ require. One source
#: for the number: `runtime/c/situ.h` carries the matching `#define`, and
#: `test_a_generated_header_names_its_runtime.py` fails when the two
#: drift. 26.816 has what a silent mismatch cost.
RUNTIME_ABI = 1

#: What a generated header puts after its runtime include. A mismatch has
#: to name the include path rather than the symbol that happened to
#: change, because the symbol is in the wrong file and a reader goes
#: looking there. The `defined()` arm comes first so that a runtime
#: predating the serial fails on the one arm that can describe it.
RUNTIME_GUARD = (
	"",
	"#if !defined(SITU_RUNTIME_ABI)",
	'#error "the situ.h on the include path predates SITU_RUNTIME_ABI, so'
	" it is older than this generated header. An installed libsitu-dev"
	" shadows a tree's own runtime/c/situ.h whenever it comes first on"
	' the include path."',
	f"#elif SITU_RUNTIME_ABI != {RUNTIME_ABI}",
	'#error "the situ.h on the include path is a different runtime ABI'
	" than this header was generated for. Regenerate against the runtime"
	' you link, or put that runtime first on the include path."',
	"#endif",
)


def defined_symbols(text: str) -> frozenset[str]:
	"""The `situ_`-prefixed names a piece of C DEFINES, not the ones it calls.

	One reader for two jobs, so the two cannot disagree about what counts: the
	check below reads generated text with it, and the drift test reads
	`runtime/c/situ.h`. Two regexes over two files is how a list and the thing
	it mirrors stop matching.

	Anchored at the start of a line, which is what separates a definition from
	a call: generated bodies are indented and every definition this emitter
	writes begins in column zero. Sound for text situ produced; it is not a C
	parser and is not pointed at anything else.
	"""
	return frozenset(
		set(re.findall(
			r"^(?:static\s+inline\s+)?[A-Za-z_][\w \t*]*?\b(situ_\w+)\s*\(",
			text, re.M))
		| set(re.findall(r"^#\s*define\s+(SITU_\w+)", text, re.M))
		| set(re.findall(r"^\s*\}\s*(situ_\w+)\s*;", text, re.M)))


#: `--linked FILE=PREFIX` (fuzznet, inbox 20261121T0400Z): the types another
#: unit emits, by C name, and that unit's prefix; and the prefix of the unit
#: being emitted. Empty outside such a build. Every name the C backend
#: composes for a type is `ident(prefix, type, ...)`, so this is the one
#: place a linked type's functions can be named as the unit that emits them
#: names them -- in some six hundred call sites, none of which change.
LINKED: dict[str, str] = {}
EMITTING: list[str] = []
#: Each linked unit's stem and the header it emits: the stem is what this
#: unit includes, and the header says which of its structs have a
#: `_required` for a builder here to call (`build.frames_itself`).
UNITS: list[tuple[str, str]] = []
#: Every identifier the linked headers define. A linked type's name is taken
#: from its unit only where that unit defines it: a unit emits a struct's
#: `_extent` only where something in it walks one, so an importer that
#: needs one the unit does not offer emits it itself, under its own prefix.
PROVIDED: set[str] = set()


@contextmanager
def linked(own: str, types: dict[str, str],
		units: list[tuple[str, str]]) -> Iterator[None]:
	"""Name each of `types` under its own unit's prefix while the unit
	prefixed `own` is emitted."""
	saved = dict(LINKED), list(EMITTING), list(UNITS), set(PROVIDED)
	LINKED.clear()
	LINKED.update({c_name(name): prefix for name, prefix in types.items()})
	EMITTING[:] = [own]
	UNITS[:] = units
	PROVIDED.clear()
	for _, text in units:
		PROVIDED.update(re.findall(r"\b([A-Za-z_]\w*)\s*\(", text))
		PROVIDED.update(re.findall(r"^#\s*define\s+(\w+)", text, re.M))
		PROVIDED.update(re.findall(r"\b(\w+_t)\b", text))
	try:
		yield
	finally:
		LINKED.clear()
		LINKED.update(saved[0])
		EMITTING[:] = saved[1]
		UNITS[:] = saved[2]
		PROVIDED.clear()
		PROVIDED.update(saved[3])


def is_linked(name: str) -> bool:
	"""Whether type `name` is emitted by a linked unit, not this one."""
	return c_name(name) in LINKED


def ident(*parts: str) -> str:
	"""Join name fragments into a C identifier.

	Every part goes through `c_name` on the way, so a caller cannot hand a
	namespace separator or a dotted path to the emitter and have it reach the
	output verbatim. That has to happen here rather than at the call sites:
	there are dozens of those, and one that forgot would emit a header no
	compiler accepts.

	A linked type (`LINKED`) is named under the prefix of the unit that
	emits it, so this unit calls that unit's functions.
	"""
	names = [c_name(part) for part in parts if part]
	if (LINKED and len(names) > 1 and EMITTING and names[0] == EMITTING[0]
			and names[1] in LINKED):
		theirs = "_".join([LINKED[names[1]], *names[1:]])
		if theirs in PROVIDED or theirs.upper() in PROVIDED \
				or f"{theirs}_t" in PROVIDED:
			return theirs
	return "_".join(names)


def macro(*parts: str) -> str:
	return ident(*parts).upper()


def header_guard(prefix: str, basename: str, *rest: str) -> str:
	"""A header's include guard: the prefix, the schema's stem and what the
	header is -- once. A project whose prefix already ends in the stem
	(`--prefix fzn_session_frame_wire` for `session_frame_wire.situ`) got
	`FZN_SESSION_FRAME_WIRE_SESSION_FRAME_WIRE_REPLAY_H` (fuzznet, inbox
	20261120T1900Z); the stem is said once now. With the default prefix
	nothing changes -- and a prefix EQUAL to the stem keeps both, since
	`situ.situ` under `situ` would otherwise guard as `SITU_H`, the
	runtime's own (the collision check refused ten rows of the
	conditional-argument table when it did)."""
	if prefix.endswith("_" + basename):
		return macro(prefix, *rest)
	return macro(prefix, basename, *rest)


#: What a carried member's arm adds to its path (`versions.HELD`).
_CARRIED = re.compile(r"\.<since:[^>]*>")


@functools.lru_cache(maxsize=1 << 16)
def c_name(path: str) -> str:
	"""A path rendered as a C identifier fragment.

	Namespace separators and nested paths both flatten to underscores, and the
	brackets situ puts around a synthesised name come off: `<reserved0>` is the
	compiler's own label for a field the schema did not name, and it is not an
	identifier anywhere.

	And anything else that is not an identifier character, because one of
	these fragments is not a schema name at all: the include guard is built
	from the *file* name, and `situc build my-schema.situ` emitted `#ifndef
	SITU_MY-SCHEMA_H` -- a subtraction in a directive, which every C compiler
	warns about and none of them means. A schema is free to live in a file
	named the way files are named.
	"""
	# A `[since]` member's arm is the member itself.
	flattened = (_CARRIED.sub("", path)
	                 .replace("::", "_").replace(".", "_")
	                 .replace("[]", "").replace("<", "").replace(">", ""))
	if flattened.isascii() and flattened.isidentifier():
		return flattened
	return "".join(character if character.isalnum() or character == "_" else "_"
	               for character in flattened)


#: Members of `::situ::rt::view` that a *bare* generated name may not be.
#:
#: A generated C++ class derives from that view, so a member named for one of
#: its members HIDES it rather than overloading it -- 26.694's rule, and the
#: third time a schema name has hidden something generated code needs. It is
#: one name today and the set is the point rather than the count: the base
#: declares `base`, `limit`, `raw`, `view` and `raw_`, and only the last
#: collides, because the emitter reads the DATA MEMBER bare in about ninety
#: places (`situ_base(raw_)`, `raw_.limit`) while it reaches the three
#: accessors through a free function or a base-qualified call. Measured, all
#: four constructs each: `raw_` broken, the other four clean (26.700).
#:
#: Suffixed rather than refused, which is this function's own argument and
#: decision 0025's -- the schema keeps its name and the emitter moves.
#: `raw_` becomes `raw__`, and `raw` is deliberately NOT here: suffixing it
#: would land on `raw_` and create the collision this removes.
#:
#: `test_a_field_named_for_the_view_s_surface_compiles` derives the
#: population from `runtime/cpp/situ.hpp` and compiles a schema per name,
#: which is the half a literal needs -- a list nobody checks is a list that
#: has drifted, which is what `RUNTIME_SYMBOLS` above says about itself.
CPP_BASE_MEMBERS = frozenset({"raw_"})


def part_name(name: str) -> str:
	"""A part of a tag as a member of its item: `class`, which is what
	ASN.1 calls the top of one, is `class_` (26.1962). An item holds the
	`view` it was read from too."""
	word = c_name(name)
	return f"{word}_" if word in KEYWORDS or word == "view" else word


def part_argument(name: str) -> str:
	"""The same as an argument of the region's writer, which has others: the
	buffer, its room and the value."""
	word = part_name(name)
	return f"{word}_" if word in (
		"out", "cap", "value", "uint32_t") else word


def bare_name(path: str) -> str:
	"""`c_name`, for a name that is emitted on its own.

	Most generated C identifiers carry the whole path in front of them, so a
	member called `int` reaches `situ_keywords_int_get` and nothing is wrong
	with it. Two places emit the name by itself and are not so lucky: the
	owned struct's field, which is `uint32_t int;` and not C, and every C++
	accessor, which is `std::uint32_t int() const` and not C++.

	One trailing underscore, which is what `class_name` already does to a
	class a member has named, what the Lua dissector already does to a field
	named `function`, and what PEP 8 recommends by name. Rust needs none of
	it: `r#type` is what raw identifiers are for.

	Mangling rather than refusing, and that is decision 0025's argument
	rather than a new one -- the schema keeps its name and the emitter moves.
	It matters more here than it did for `base` and `bytes`: `type` and
	`class` are what specifications actually call their fields, DNS having
	both, so a rule against them would be situ refusing to describe formats
	for a reason that has nothing to do with their bytes.

	The hazard the underscore introduces -- a schema holding both `int` and
	`int_` -- needs nothing new. Both flatten to one stem, and decision
	0013's gate has refused two constructs that reach one C identifier since
	the day it was written.
	"""
	name = c_name(path)
	if name in KEYWORDS or name in CPP_BASE_MEMBERS:
		return f"{name}_"
	from situc.codegen import mangle
	return f"{name}_" if mangle.mangled(name, "cpp") else name


def keyword_safe(path: str) -> str:
	"""`bare_name` without the C++ and Rust collision set (`mangle`).

	C's owned struct spells its fields with this: C never meets the
	collision `mangle` answers, and its fields keep the schema's names."""
	name = c_name(path)
	return (f"{name}_" if name in KEYWORDS or name in CPP_BASE_MEMBERS
	        else name)


@dataclass(frozen=True)
class Entity:
	"""One schema construct and the identifier stem it generates.

	The stem, not the full name: a field yields `_get`, `_set`, `_ptr` and more
	from one stem, so two constructs sharing a stem collide in every accessor
	derived from it. Checking stems needs no list of the suffixes in use, which
	is what keeps this from going stale when a phase adds another one.
	"""

	stem: str
	described: str
	span: Span


def entities(resolved: ResolvedSchema, prefix: str,
		declarations: list[tuple[str, str, Span]]) -> list[Entity]:
	"""Every construct that contributes a name, with where it was declared.

	Type declarations arrive from the schema rather than from the resolved
	layout, because a layout carries no span of its own that a diagnostic could
	point at.
	"""
	from situc.versions import HELD

	found = [Entity(ident(prefix, c_name(name)), f"{kind} `{name}`", span)
	         for kind, name, span in declarations]

	for name, struct in resolved.structs.items():
		for entry in struct.entries:
			placement = entry.placement
			# An element entry describes every element of an array at once and
			# generates nothing of its own, and a reserved region is validated
			# rather than exposed.
			if placement.kind in ("element", "reserved"):
				continue
			# Its arm is the member, under the member's name (26.1792).
			if placement.path.rpartition(".")[2].startswith(HELD):
				continue

			local = placement.path[len(name) + 1 :]
			found.append(Entity(
				ident(prefix, c_name(name), c_name(local)),
				f"`{placement.path}`",
				placement.span))

	return found


def check_collisions(resolved: ResolvedSchema, prefix: str,
		declarations: list[tuple[str, str, Span]],
		deferred: "list[tuple[Entity, Entity]] | None" = None
		) -> list[Diagnostic]:
	"""Refuse a schema whose names cannot be told apart in C.

	Raises on a genuine collision, because the alternative is generated code
	that does not compile. Returns warnings for names that survive as functions
	but meet in the macro namespace, which is uppercased: those are legal, and
	they are worth saying out loud rather than enforcing, since which
	convention a schema uses is the author's business (section 25).
	"""
	found    = entities(resolved, prefix, declarations)
	warnings = []

	by_stem: dict[str, Entity] = {}
	for entity in found:
		previous = by_stem.get(entity.stem)
		if previous is not None:
			# An ENUM and a member path sharing a stem derive different names
			# from it -- `_t`, `_is_known` and the arms' macros against `_get`,
			# `_set` and the member's own -- so the stem alone does not say
			# they collide. `fzn_message_call.outcome` of an enum
			# `fzn_message_call_outcome` is idiomatic and compiles; refused on
			# the stem, four fuzznet contracts could not be built (26.1093).
			# The caller asks the emitted header instead, where it can.
			kinds = {previous.described.startswith("enum "),
			         entity.described.startswith("enum ")}
			if deferred is not None and kinds == {True, False}:
				deferred.append((previous, entity))
				continue
			raise _collision(previous, entity)
		by_stem[entity.stem] = entity

	folded: dict[str, Entity] = {}
	for entity in found:
		previous = folded.get(entity.stem.upper())
		if previous is not None:
			warnings.append(_macro_collision(previous, entity))
		folded[entity.stem.upper()] = entity

	return warnings


def _collision(first: Entity, second: Entity) -> SituError:
	return SituError(Diagnostic(
		severity = Severity.ERROR,
		message  = f"{second.described} and {first.described} generate the same "
		           "C identifier",
		primary  = Label(second.span, f"generates `{second.stem}`"),
		labels   = [Label(first.span, "and so does this")],
		notes    = [
			f"a path flattens to underscores, so both reach `{second.stem}` and "
			"every accessor built from it",
			"rename either one, or put them in separate namespaces",
		],
	))


def check_runtime_collisions(emitted: str, found: list[Entity]) -> None:
	"""Refuse a generated name the C runtime already defines.

	Reads the EMITTED TEXT rather than predicting the names, and that is not
	belt-and-braces: a generated name is not always `ident()`'s result.
	`_extent_from` and `_span_from` are built by appending to one, so a check
	at `ident()` cannot see them, while reading what was produced cannot miss
	a name however it was assembled.

	**The stem check above cannot answer this, and a prefix rule was measured
	and refused.** Stems are what that check compares, deliberately keeping no
	list of suffixes so it survives a phase adding one -- and `situ_bounds`
	collides with nothing while `situ_bounds_check` collides with the runtime.
	Widening it to "a stem that prefixes a runtime symbol" would have caught
	both real cases and refused seven working schemas with them: `msg`,
	`bits`, `digits`, `leaf`, `ascii`, `utf8` and `bcd` all sit under a
	runtime prefix and all seven generate code that compiles.

	Run against the whole corpus before it was added -- 5035 distinct
	generated symbols, no collision -- so this refuses nothing anybody has
	written.
	"""
	clashing = sorted(defined_symbols(emitted) & RUNTIME_SYMBOLS)
	if not clashing:
		return

	# The longest stem that prefixes the name, which is the construct that
	# produced it: `situ_bounds_check` comes from the struct whose stem is
	# `situ_bounds`, not from some shorter one that happens to match.
	by_length = sorted(found, key=lambda one: len(one.stem), reverse=True)
	symbol    = clashing[0]
	owner     = next((one for one in by_length
	                  if symbol.startswith(one.stem + "_")), None)

	raise SituError(Diagnostic(
		severity = Severity.ERROR,
		message  = f"{owner.described if owner else 'this schema'} generates "
		           f"`{symbol}`, which the C runtime defines",
		primary  = (Label(owner.span, f"generates `{symbol}`") if owner
		            else Label(found[0].span, f"generates `{symbol}`")),
		notes    = [
			f"`{symbol}` is a function of `situ.h`, which every generated "
			"header includes, so the two definitions meet in one translation "
			"unit",
			"rename the construct, or generate under a different `--prefix`",
		],
	))


def _macro_collision(first: Entity, second: Entity) -> Diagnostic:
	return Diagnostic(
		severity = Severity.WARNING,
		message  = f"{second.described} and {first.described} differ only in case",
		primary  = Label(second.span, f"generates `{second.stem}`"),
		labels   = [Label(first.span, f"against `{first.stem}`")],
		notes    = [
			"their accessors are distinct, but macro names are uppercased, so "
			f"any macro derived from either reaches `{second.stem.upper()}`",
			"a size constant, an array count or a tag dirty bit would collide; "
			"the accessors would not",
		],
	)


#: A name the header DEFINES: a macro, a typedef, a function -- a prototype,
#: whose signature ends in `;`, defines nothing and is skipped, since a cycle's
#: forward declarations repeat a name legitimately.
_MACRO    = re.compile(r"^#define\s+(\w+)")
_TYPEDEF  = re.compile(r"^(?:}\s*|typedef\s[^;{]*?\b)(\w+);")
#: An enum's constant, `\tSITU_S_M_CHECK = 0,` -- upper case, which no
#: assignment in a function body is, so a body's `at = ...` is not one.
_CONSTANT = re.compile(r"^\s+([A-Z][A-Z0-9_]*)\s*=\s*[^=]")
_FUNCTION = re.compile(
	r"^(?:static\s+inline\s+)?(?:const\s+)?[A-Za-z_]\w*(?:\s+\**|\s*\*+\s*)(\w+)\(")


def _definitions(header: str) -> list[str]:
	lines = header.splitlines()
	names: list[str] = []
	for at, line in enumerate(lines):
		for pattern in (_MACRO, _TYPEDEF, _CONSTANT):
			held = pattern.match(line)
			if held:
				names.append(held.group(1))
				break
		else:
			held = _FUNCTION.match(line)
			if held is None:
				continue
			# Where the signature ends says which it is.
			ending = next((one.rstrip() for one in lines[at:at + 12]
			               if one.rstrip().endswith((")", ");", "{"))), "")
			if not ending.endswith(";"):
				names.append(held.group(1))
	return names


def check_deferred_collisions(header: str,
		deferred: "list[tuple[Entity, Entity]]") -> None:
	"""Refuse an enum and a member path whose names DO meet (26.1093):
	some identifier under their shared stem is defined twice in the header.
	Read off the emitted text, as `check_runtime_collisions` reads it, so
	no list of suffixes has to be kept in step with the emitter."""
	if not deferred:
		return
	seen: dict[str, int] = {}
	for name in _definitions(header):
		seen[name] = seen.get(name, 0) + 1
	twice = {name for name, count in seen.items() if count > 1}
	for first, second in deferred:
		stem = first.stem
		if any(name == stem or name.startswith(stem + "_")
		       or name.upper().startswith(stem.upper() + "_")
		       for name in twice):
			raise _collision(first, second)


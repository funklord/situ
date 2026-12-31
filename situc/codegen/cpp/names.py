"""Which C++ classes cannot be called what the schema calls them.

Decision 0013 is about two schema constructs meeting in one C identifier. This
is the hazard C++ adds on top of it, and it is a different one: a class's own
name is declared inside the class, so no member may take it. `struct framed`
gets a framing method called `framed()` and is not C++. Neither is

    struct option { u8 option; u8 length; }

which is a class `option` with an accessor `option()` -- a shape a real
protocol produces without trying. C flattens the whole path into
`situ_option_option` and never meets the rule; `impl option { fn option }` and
`class option: def option` are both fine. This is the one place where a schema
three backends accept is rejected by the fourth's *compiler*, and
`test/schema/edges.situ` carried one for weeks in the file whose whole
purpose is awkward shapes (26.31).

Refusing such a schema was the other option and it is the worse one: it makes
`framed`, `validate`, `extent` and `at` reserved words in one backend and
outlaws the struct above for a reason that has nothing to do with its bytes.
So the *class* moves instead, and the schema's name becomes an alias for it:
every accessor keeps its name, every other class goes on naming this one the
way the schema does, and the rename is visible only in a debugger.

Which classes move is decided from the schema, not by reading the emitted text
back -- section 25 is explicit that a pass reads the AST and never its own
output. That costs completeness, so the rule over-approximates on purpose: a
class whose name is a member's under any affix this file lists is renamed,
whether or not the emitter happens to generate that particular accessor for
that particular member. A false positive costs one alias nobody reads. A false
negative costs a header that does not compile, which is what this file exists
to prevent, and `test_the_affixes_match_the_emitter` holds the lists to the
emitter so a phase that adds an accessor shape cannot leave them behind.
"""

from __future__ import annotations

from situc import ast
from situc.codegen.c.names import KEYWORDS, MACROS, bare_name, c_name
from situc.diagnostics import Diagnostic, Label, Severity, SituError, Span
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import local_name, once

#: What no type can be called: a keyword, a macro, and the two namespaces the
#: generated code writes its own types with, `std::uint32_t` and `rt::err`.
UNWRITABLE = KEYWORDS | {"std", "rt"}

#: Members every generated class has, whatever the schema says. A struct named
#: for one of these collides with it even if the struct has no members at all,
#: which is why they are listed rather than derived from anything.
STRUCTURAL = frozenset({
	# Ordinary views: the factory, the size constant it uses, the framing
	# question, the streaming form of it, the constraint check, and the extent
	# a container asks an element for.
	"at", "size_bytes", "size_min", "framed", "required", "validate",
	"extent", "dirty_mask",
	# `check` is `validate` naming the member that refused, and `no_check`
	# the id it reports when none did (0051, 26.231's half).
	"check", "no_check",
	# The one-pass check a class whose reads chain keeps beside them, and
	# the rest of it (26.1846).
	"check_fast", "check_fast_rest",
	# Registers (section 15): the word type, the two bus transactions, the
	# address and width constants, and the pointer behind them.
	"word", "read", "write", "address", "width", "block_",
})

#: What the emitter puts in front of a member's name.
PREFIXES = frozenset({
	"check", "clear", "dirty", "recompute", "set", "trigger", "with",
	# `join_chunks_takes`, an element's half of a `join` (26.1508).
	"join",
	# `update_x`: assign a register field and leave the rest (26.1271).
	"update",
	# `seen_N`: `_whole`'s count of a tag `known` admits once (26.740). A
	# local followed by a tag NUMBER, not a member name, so it cannot
	# collide -- listed because the affix check reads every interpolation,
	# as `holed` is below.
	"seen",
})

#: What it puts after one. Some of these are halves of others -- `span` and
#: `span_from` both appear -- because the check below matches a whole affix
#: rather than a prefix of one.
SUFFIXES = frozenset({
	"view",
	# A timed member's unit and epoch, as constants beside it (26.1165).
	"unit_num", "unit_den", "epoch",
	# `bits` is the codec entry point over a span that is not whole bytes,
	# and `covered_bits` the accessor that names such a span -- USB's
	# eleven-bit token (26.373, 26.374).
	"at", "big", "bits", "count", "covered", "covered_bits", "decode",
	"decode_spans", "decoded_max",
	# What decoding a region whose size the message states must give
	# (26.1498).
	"decoded_len",
	# A `join`'s copy and its element's half, `chunks_join` and
	# `join_chunks_takes` (26.1508).
	"join", "takes",
	"digits", "encode_spans", "eq",
	# `extent_from` joins `span_from` and `terminated_from`: the same "measure
	# at an offset the caller already has" shape, which is what keeps an offset
	# chain linear instead of 2^k (26.555).
	"extent", "extent_from", "extent_from_at", "finalize", "find", "first",
	# `marked`: a cursor walk's copy of a function that keeps the offsets it
	# passes, so a chain of them stays linear (26.909).
	"marked",
	# `fits` is the verdict a run's span cannot carry: whether every element
	# the count declares is inside the frame. A span is summed into the
	# enclosing extent, so a value meaning "does not fit" wraps when added
	# (26.676).
	"fits", "from", "gate",
	# `range`: where a sealed region's ciphertext lies, which its unseal
	# asks before the gate exists (26.1194).
	"range",
	# `word`: a byte-run discriminant folded first byte most significant
	# (26.1468); `copy`: a followed name copied out whole (26.1482).
	"word", "copy",
	"host", "index",
	"indexed", "is_dirty", "is_little", "is_stale", "item", "len", "little",
	"next", "of_host", "offset",
	# `parsed`: the local a text number ARM's check parses its span into
	# (26.850). A LOCAL rather than an accessor, as `seen` above is -- but
	# listed for the same reason that one is, the check reading every
	# interpolation; and a member called `code_parsed` beside `code` would
	# be shadowed by it, which is 26.806's defect in a new place.
	"parsed", "power",
	# `located`: the local a check reads a member placed by `at` into, from
	# the message (26.967). A local as `parsed` is, listed for its reason.
	"located",
	"raw_len", "read", "self_span", "span",
	# A TLV region's item writer, and `write_` the start of one named for
	# a `known` item, `fields_write_username` (26.1255); `put_` that of one
	# written from its value (26.1959).
	"write", "write_", "put_",
	# Whether the bytes at an offset are the tag that ends a region
	# (26.1261).
	"end_len",
	"span_from", "spans", "t", "tally",
	# A run of varints reaches as far as its elements' own lengths sum to,
	# and `required` needs the MINIMUM of that -- one byte per element not
	# yet there -- because the span itself shrinks on a truncated element
	# and a framing function may never read a shrinking quantity (26.683).
	"span_min",
	"terminated", "terminated_from", "valid", "value",
	# Whether a run ended by its own rule -- the terminator where an element
	# would start, or an element its condition refuses -- rather than at the
	# frame (26.926, 26.927). A member named `x_ended` beside a run `x`
	# would collide with it.
	"ended",
	# A `tlv` region's verdict: whether its items fill it exactly, which
	# `check` asks and the count cannot say (26.737). A member named
	# x_whole beside a region named x would collide with it.
	# `x_whole_within`: the same, told how many messages it is inside of.
	"whole", "whole_within",
	# The exported value domain (26.125): a member named x makes x_value_min
	# and x_value_max class constants, so a schema field of either name would
	# collide with them the same way x_len collides with a getter.
	"value_min", "value_max",
	# A checksum naming the codec that computes it makes x_compute and
	# x_check (0053), so a schema field of either name would collide with
	# them the same way.
	"compute", "check",
	# A scaled text number's value is two numbers, so a member named x makes
	# x_significand and x_exponent beside the fallible x (0056). A schema
	# field of either name would collide the same way x_len does.
	"significand", "exponent",
	# And the codec's own hole-taking entry point, which a checksum with
	# `[self_as]` calls (0053). It is a free function rather than a member,
	# so it cannot collide with a field -- but the affix check reads every
	# generated name and this is one.
	"holed",
	# A recursive type's walk carries a depth (0054), so the run's span gains
	# `_at` and `_from_at` forms beside the plain ones. A schema field named
	# `x_span_at` would collide with them exactly as `x_len` collides with a
	# getter, which is what this set exists to say.
	"span_at", "span_from_at",
	# `skip` gives a member a lead, and the lead is three questions: how
	# many bytes of it stand at a point, where it begins, and how far the
	# member reaches from there. A schema field named `x_stride` would
	# collide with them exactly as `x_len` collides with a getter.
	"lead", "start", "stride", "stride_from",
	# The extent's own depth-carrying form, for the same reason. It is not a
	# member's affix -- `extent_at` is the struct's -- but this check reads
	# every generated name.
	"extent_at",
	# `until "," | "]" | "}"`: how long the alternative that matched is. Only
	# a member with several delimiters has one, and a schema field called
	# `x_took_from` would collide with it exactly as `x_len` collides with a
	# getter.
	"took_from",
	# `[trim]` reads the schema's `whitespace` set, and the set is emitted
	# beside the member as a table rather than passed as a literal at each
	# call. A schema field named `x_trim_set` would collide with it exactly
	# as `x_len` collides with a getter.
	"trim_set",
	# `[secret]` gets an eraser (26.314), so a schema field named
	# `x_zeroize` would collide with it the same way.
	"zeroize",
})


def member_names(struct: ResolvedStruct) -> set[str]:
	"""Every name a member of this class could reach.

	Every entry rather than only the struct's own: a variant's arms and a
	sealed region's interior generate accessors on the parent, and their local
	names carry a dot, which `c_name` flattens the way the emitter does.
	"""
	found: set[str] = set()

	for entry in struct.entries:
		name = bare_name(local_name(struct, entry.placement))
		if not name:
			continue
		found.add(name)
		found.update(f"{prefix}_{name}" for prefix in PREFIXES)
		found.update(f"{name}_{suffix}" for suffix in SUFFIXES)
		# A `known` tag is a method too: the Android emulator's
		# `snapshot_service.proto` holds a message with a field of its own name (26.1954).
		grammar = entry.placement.tlv_grammar
		if grammar is not None:
			found.update(bare_name(known.name) for known in grammar.known)

	return found | STRUCTURAL


@once
def class_name(struct: ResolvedStruct) -> str:
	"""What to call the class. The schema's name, unless something has it.

	A member's name is one way to collide and a keyword is the other, and the
	second was missed for as long as this file existed: `bare_name` has
	mangled a *member* called `class` or `operator` since decision 0025, and
	the class itself went out verbatim -- so `struct class` emitted
	`class class : public ::situ::rt::view` and g++ reported six errors naming
	neither the schema nor situc.

	The same answer as the member case, for the same reason this file gives at
	the top: the class moves and the schema keeps its name. Refusing would
	make `class` and `operator` reserved words in one backend, and DNS has
	fields called both.

	The `_` may be a member's as well: the field `int` of a struct `int` is
	the method `int_`, as is a second field called that. The class is
	`int_class` there, and `int_` an alias of it (26.1962).
	"""
	name  = c_name(struct.name)
	taken = member_names(struct) | UNWRITABLE
	if name not in taken:
		return name
	moved = next((one for one in (f"{name}_", f"{name}_class")
	              if one not in taken), None)
	return moved or f"{name}_class_"


def type_word(name: str) -> str:
	"""How C++ writes the name of a type the schema declares.

	The alias `renamed` leaves covers a class a member moved, so the
	schema's own word reaches it. Nothing covers a keyword: the class or the
	enum itself is `case_`, and so is every mention of it (26.1846)."""
	word = c_name(name)
	return f"{word}_" if word in UNWRITABLE else word


def enumerator(name: str) -> str:
	"""How C++ writes a member of an enum. A keyword is refused before this
	(26.1846), and a macro is moved: gzip's `unix` would not compile in the
	mode g++ is in by itself (26.1962)."""
	word = c_name(name)
	return f"{word}_" if word in MACROS else word


def renamed(struct: ResolvedStruct) -> bool:
	return class_name(struct) != c_name(struct.name)


def check_collisions(schema: ast.Schema, resolved: ResolvedSchema) -> None:
	"""Refuse a schema where the renamed class lands on a declared type.

	The suffix is one underscore, which is free in every case but one: a schema
	holding both `framed` and `framed_` would have the alias for the first and
	the class for the second reach the same name. Two names one character apart
	is a coincidence rather than a construct, so this says so and stops instead
	of inventing a second escape nobody could predict.
	"""
	declared: dict[str, tuple[str, str, Span]] = {
		**{c_name(decl.name): ("struct", decl.name, decl.span)
		   for decl in schema.structs()},
		**{c_name(decl.name): ("enum", decl.name, decl.span)
		   for decl in schema.enums()},
	}

	for name, struct in resolved.structs.items():
		if not renamed(struct):
			continue
		called = class_name(struct)
		if called not in declared and type_word(name) != c_name(name):
			called = type_word(name)
		held = declared.get(called)
		if held is None:
			continue

		kind, taken, span = held
		source = declared.get(c_name(name))
		raise SituError(Diagnostic(
			severity = Severity.ERROR,
			message  = f"struct `{name}` needs another name for its C++ class, "
			           f"and `{called}` is taken",
			primary  = Label(source[2] if source else span,
			                 f"a member of this generates `{c_name(name)}`, so "
			                 f"the class cannot be called that"),
			labels   = [Label(span, f"{kind} `{taken}` is already "
			                        f"`{called}`")],
			notes    = [
				"C++ declares a class's own name inside the class, so no member "
				"may take it; the class is renamed and the schema's name becomes "
				"an alias for it",
				"rename either construct, or put them in separate namespaces",
			],
		))

"""Whole-schema well-formedness checks.

These are the checks that need more than one declaration in view, so they run
after parsing rather than inside it. Everything here is decidable from names
and structure alone -- nothing evaluates an expression or computes a layout,
which is what keeps it in phase 1.

Situ has no field numbers: position carries identity and names are the identity
(project.md section 4). That makes duplicate names a correctness problem rather
than a style one, which is why they are errors here.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import fields as dataclass_fields, is_dataclass
from typing import NoReturn

import difflib
import functools
import re

from situc.tally import TERM as TALLY
from situc import ast, element as elements
from situc.diagnostics import Diagnostic, Label, Severity, SituError, Span, error
from situc.guesses import ATTRIBUTES, type_note
from situc.expr import (Env, Interval, build_env, comparison_order, evaluate,
                        let_field_intervals, let_interval, path_text,
                        signed_operation)
from situc.invariant import BUILTINS, paths_in
from situc.traverse import ARGUMENT_PREFIX, beside_a_total
from situc.unparse import expr_to_source
from situc.types import (MAX_WIDTH, NUMERIC_BOUNDS, TEXT_ENCODINGS, ScalarKind,
                         is_scalar_name, literal_bytes, lookup)

Structs = dict[str, ast.StructDecl]

# Members that hold other members, and whether their interior shares the
# enclosing struct's namespace. A `positional` block and an `authenticated` one
# are transparent: they assert something about members that still belong to the
# struct. A region introduced by a codec is not, because its interior is the
# transform's output rather than the struct's bytes.
TRANSPARENT_BLOCKS = (ast.PositionalBlock, ast.Authenticated)
OPAQUE_BLOCKS      = (ast.Coded, ast.Sealed, ast.Indexed)


def nested(member: ast.Member) -> tuple[ast.Member, ...]:
	"""The members a member contains, whatever kind of container it is.

	One place knows this, so adding a container means changing one function
	rather than every recursion in this file.
	"""
	if isinstance(member, TRANSPARENT_BLOCKS + OPAQUE_BLOCKS):
		return member.members
	if isinstance(member, ast.Variant):
		return tuple(member.members_of())
	return ()


def check(schema: ast.Schema) -> None:
	"""Run every whole-schema check, raising on the first failure."""
	check_unique_declarations(schema)
	check_const_names_do_not_shadow_attributes(schema)
	check_a_lone_value_name_is_declared(schema)
	check_unique_enum_members(schema)
	check_enum_members_are_spellable(schema)
	check_unique_member_names(schema)
	check_unique_attributes(schema)
	check_attribute_names(schema)
	check_types_resolve(schema)
	check_token_sets(schema)
	check_variant_exhaustiveness(schema)
	check_variant_sizes(schema)
	check_codec_bindings(schema)
	check_tag_coverage(schema)
	check_replays(schema)
	check_reassemblies(schema)
	check_tag_prefixes(schema)
	check_coded_coverage(schema)
	check_authenticated_regions_hold_something(schema)
	check_attribute_places(schema)
	check_struct_attribute_places(schema)
	check_attribute_values(schema)
	check_times(schema)
	check_spellings(schema)
	check_byte_run_equality(schema)
	check_byte_enums(schema)
	check_located_names(schema)
	check_peeked_members(schema)
	check_parameters(schema)
	check_sums(schema)
	check_when_calls(schema)
	check_quantifiers(schema)
	check_matches_calls(schema)
	check_member_arguments(schema)
	check_parameter_nesting(schema)
	check_holds(schema)
	check_no_argument_is_read_inside(schema)
	check_chars(schema)
	check_matches(schema)
	check_follows(schema)
	check_joins(schema)
	check_varint_arms(schema)
	check_checksum_codecs(schema)
	check_region_arguments(schema)
	check_encoding_element_width(schema)
	check_nonce_references(schema)
	check_codec_sizes(schema)
	check_registers(schema)
	check_encoding_place(schema)
	check_whitespace_place(schema)
	check_imported_directives(schema)
	check_skips(schema)
	check_text_numbers(schema)
	check_encoding_from(schema)
	check_endian_from(schema)
	check_no_recursive_types(schema)
	check_depth_bounds(schema)
	check_lets(schema)
	check_no_float_in_a_layout(schema)
	check_no_bound_of_a_later_version(schema)
	check_delimiters(schema)
	check_tlv_grammar(schema)
	check_known_names(schema)
	check_sequences(schema)
	check_index_bases(schema)
	check_repeats(schema)
	check_versions(schema)
	check_invariants(schema)
	check_when_fourccs(schema)
	check_whens(schema)
	check_when_sums(schema)
	check_when_runs(schema)
	check_relations(schema)
	check_registries(schema)
	check_variants_take_a_value(schema)


def check_variants_take_a_value(schema: ast.Schema) -> None:
	"""A variant whose every arm is `error` leaves no message valid. Asked
	last, since a clause misplaced on one says more."""
	for struct in schema.structs():
		for variant in _variants(struct.members):
			if variant.arms and all(arm.is_error for arm in variant.arms):
				raise error(
					f"variant `{variant.name}` takes no value",
					variant.span,
					label = "every arm is `error`",
					notes = ["no message could be valid; give at least one "
					         "value an arm, `case 0: reserved u8 [0];` where "
					         "it has no bytes"],
				)


def check_encoding_place(schema: ast.Schema) -> None:
	"""`encoding` is a claim about the file, so it comes before the file.

	A character literal is resolved where it is written, against the
	encodings declared SO FAR -- which is the only way to resolve it at all
	without a second pass, and is exactly right as long as "so far" and "the
	file's" are the same thing. A directive below a struct breaks that: the
	literals above it would mean one thing and the ones below another, from
	a line that reads like a statement about the whole file.

	Refused rather than scoped. A per-struct encoding is a reasonable
	language and is not this one; making the directive quietly mean
	"from here on" would be that language arriving without anybody choosing
	it.
	"""
	_check_directive_place(
		schema, ast.EncodingDirective, "encoding",
		["a character literal is resolved where it is written, so a "
		 "directive here would give the literals above it a different "
		 "meaning from the ones below",
		 "move it up with `target` and `endian`, which are the file's in "
		 "the same way"])


def check_whitespace_place(schema: ast.Schema) -> None:
	"""`whitespace` is a claim about the file, so it comes before the file.

	`check_encoding_place`'s reason, and the same mechanism underneath it: a
	bare `skip` is resolved against what the directive has said SO FAR, so a
	directive below a struct would give the members above it one set and the
	ones below another, from a line that reads like a statement about the
	whole file.
	"""
	_check_directive_place(
		schema, ast.WhitespaceDirective, "whitespace",
		["a bare `skip` is resolved where it is written, so a directive "
		 "here would give the members above it a different set from the "
		 "ones below",
		 "move it up with `target` and `encoding`, which are the file's in "
		 "the same way"])


def _check_directive_place(schema: ast.Schema, kind: type[ast.Decl],
		word: str, notes: list[str]) -> None:
	"""A file-level directive comes before that file's own structs.

	PER FILE, which `import` is what makes necessary. Imported declarations
	are spliced in AHEAD of the importing file's own, so a schema that both
	imports a file carrying one of these directives and declares its own met
	a struct before its own directive -- and was refused, by a diagnostic
	pointing at line 4 of a file whose line 4 is at the top.

	It is not a special case for imports. The rule was always about one
	file: a directive is resolved where it is written and governs the
	literals written after it IN THAT FILE, so what a struct from somewhere
	else sits before decides nothing. Comparing declarations from two files
	was the bug, and the source path is what tells them apart.

	Found while adding `whitespace`, which would have doubled it. It reached
	`encoding` first and is fixed for both.
	"""
	declared: set[str] = set()

	for decl in schema.decls:
		where = decl.span.source.path
		if isinstance(decl, kind):
			if where in declared:
				raise error(
					f"`{word}` comes before the structs it describes",
					decl.span,
					label = "declared after a struct",
					notes = notes,
				)
			continue
		if isinstance(decl, (ast.StructDecl, ast.EnumDecl)):
			declared.add(where)


def check_imported_directives(schema: ast.Schema) -> None:
	"""`target` and `strictness` are the compilation's, so an import may not
	disagree about them.

	The other file-level directives are per file and need no rule here:
	`endian` and `bit_order` scope a struct positionally within its own
	source, and `encoding` and `whitespace` are resolved as the parser reads
	each file. `target` and `strictness` are not like that -- there is one
	artifact with one target, and a schema is strict or lenient as a whole
	-- so an imported file stating one is stating something about a
	compilation it is not the subject of.

	Refused rather than resolved, which is 17.0's rule and not a preference:
	the alternatives are to let the import win, which is what used to happen
	and discarded `target file` written on the importer's own first line, or
	to let the importer win, which silently drops a claim the imported file
	made. Neither is visible in the output. Agreement is not refused, so the
	usual case -- everything saying `target buffer` -- passes.
	"""
	root_target = next((decl for decl in schema.decls
	                    if isinstance(decl, ast.TargetDirective)
	                    and decl.span.source.path == schema.root), None)
	root_strict = next((decl for decl in schema.decls
	                    if isinstance(decl, ast.StrictnessDirective)
	                    and decl.span.source.path == schema.root), None)

	kind   = root_target.kind if root_target else ast.TargetKind.BUFFER
	append = root_target.append if root_target else False
	strict = (root_strict.strictness if root_strict
	          else ast.Strictness.STRICT)

	for decl in schema.decls:
		if decl.span.source.path == schema.root:
			continue

		if isinstance(decl, ast.TargetDirective) \
				and (decl.kind, decl.append) != (kind, append):
			_disagreeing_import(
				decl, "target",
				f"{decl.kind.value}{' append' if decl.append else ''}",
				f"{kind.value}{' append' if append else ''}",
				root_target, schema)

		if isinstance(decl, ast.StrictnessDirective) \
				and decl.strictness is not strict:
			_disagreeing_import(decl, "strictness", decl.strictness.value,
			                    strict.value, root_strict, schema)


def _disagreeing_import(decl: ast.Decl, word: str, theirs: str, ours: str,
		root: ast.Decl | None, schema: ast.Schema) -> None:
	"""The refusal, pointing at both files.

	Both, because neither line is wrong on its own and a diagnostic naming
	one of them reads as though it were.
	"""
	stated = (f"`{schema.root}` says `{word} {ours}`" if root is not None
	          else f"`{schema.root}` says nothing, so `{word}` is `{ours}`")

	raise SituError(Diagnostic(
		severity = Severity.ERROR,
		message  = f"an imported file disagrees about `{word}`",
		primary  = Label(decl.span, f"this file says `{word} {theirs}`"),
		labels   = ([Label(root.span, f"and this one says `{word} {ours}`")]
		            if root is not None else []),
		notes    = [f"{stated}, and there is one compilation with one {word}",
		            f"`{word}` is a statement about what is being built "
		            "rather than about one struct, so an imported file "
		            "stating a different one is describing something else",
		            "make them agree, or drop the directive from the "
		            "imported file"],
	))


def check_text_numbers(schema: ast.Schema) -> None:
	"""What a `decimal` or `hex` member's type may be, in both its forms.

	This lived in the DELIMITER check, so it saw `decimal u32 n until ":"`
	and never `decimal u32 n[8]` -- and the fixed-width form is half the
	construct. `decimal i32 n[6]` compiled, and the generated reader parsed
	it as a magnitude against an unsigned range, so a field the schema
	declared signed could not hold a negative number and said so nowhere.
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if not isinstance(member, ast.Field):
				continue
			if getattr(member, "radix", None) is None:
				continue
			_check_one_text_number(member)


def _check_sized_number(member: ast.Field) -> None:
	"""What `number u32 n[size]` may be (26.1983)."""
	from situc.parser import evaluate_literal
	scalar = member.type_ref.scalar
	assert member.array is not None and member.array.size is not None
	if scalar is None or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
		raise error(
			f"`{member.name}` is a number of bytes, so its type must be an "
			"integer", member.type_ref.span,
			label = f"`{member.type_ref.name}` is not one",
			notes = ["the type says which values it may hold"])
	width = evaluate_literal(member.array.size)
	if width is not None:
		raise error(
			f"`{member.name}` is always {width} bytes", member.array.size.span,
			label = "a constant",
			notes = [f"`{'i' if scalar.signed else 'u'}{8 * width} "
			         f"{member.name};` is that number" if 1 <= width <= 8 else
			         "an integer of a fixed width is a type, up to `u64`",
			         "`number` is for a width the message says"])
	for attr in member.attrs:
		if attr.name in (*SPELLING_ATTRS, "padded", "trim",
		                 "case_insensitive", "encoding"):
			raise error(
				f"`[{attr.name}]` rules on digits, and `{member.name}` has "
				"none", attr.span, label = "here",
				notes = ["`[minimal]` refuses a byte the value does not "
				         "need"])


def _check_one_text_number(member: ast.Field) -> None:
	scalar = member.type_ref.scalar
	fixed  = member.array is not None and member.array.size is not None

	if member.radix == ast.BYTES:
		_check_sized_number(member)
		return

	if scalar is None or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
		raise error(
			f"`{member.name}` is a text number, so its type must be an "
			"integer",
			member.type_ref.span,
			label = f"`{member.type_ref.name}` is not one",
			notes = ["the type gives the range of values the digits may "
			         "spell, and situ reads digits as an integer",
			         # This used to end "which is a grammar rather than a
			         # number: frame it as a byte run and let the reader
			         # parse it". 0056 disagrees with the grammar half and
			         # builds the construct; what remains true is that the
			         # value is not a float, which is what the type here
			         # would be asking for.
			         f"a point and an exponent are `scaled "
			         f"{member.name}`, whose type names the SIGNIFICAND's "
			         "domain and whose value is an exact decimal rather "
			         "than a float (0056)"],
		)

	if member.scaled and any(attr.name == "minimal" for attr in member.attrs):
		raise error(
			f"`{member.name}` is scaled, and `[minimal]` is refused on one",
			next(attr.span for attr in member.attrs
			     if attr.name == "minimal"),
			label = "not read on a scaled number",
			notes = ["on an integer it forbids a leading zero, and the "
			         "check that does it would refuse `0.5` -- so it is "
			         "refused rather than run for the wrong construct",
			         "`10` and `1e1` are two spellings of one value that no "
			         "local rule separates, so the narrowing is not "
			         "canonicality (0056)",
			         # It said "is open" and it is settled. 0063 consulted
			         # the one published answer the one asking format has:
			         # RFC 8785 canonicalises through an IEEE-754 double,
			         # which this construct deliberately lacks, and requires
			         # a JSON string above 2^53 -- 99 per cent of an `i64`
			         # significand's range has no canonical JSON number form
			         # at all, so `Canonical` here would be a claim that is
			         # wrong for most of what the member can read.
			         "and there is no spelling to demand: the only published "
			         "canonicalisation for a decimal goes through a float "
			         "this construct does not have (0063)"],
		)

	padded  = next((attr for attr in member.attrs if attr.name == "padded"),
	               None)
	minimal = any(attr.name == "minimal" for attr in member.attrs)
	if padded is not None and minimal:
		raise error(
			f"`{member.name}` is both `[padded]` and `[minimal]`",
			padded.span,
			label = "pick one",
			notes = ["`[minimal]` says a value has one spelling, and "
			         "`[padded]` gives it several: `644` followed by a NUL, "
			         "a space or any mix of the two (26.948)"],
		)

	if member.scaled and fixed:
		assert member.array is not None, "`fixed` says there is one"
		# ...and that it has a size: `fixed` is what says the width is a
		# literal rather than an expression or a remainder, so this cannot
		# be None here and mypy has no way to know it from `fixed` alone.
		assert member.array.size is not None, "`fixed` says it has a width"
		raise error(
			f"`{member.name}` is a scaled text number with a fixed width",
			member.type_ref.span,
			label = "this many bytes whatever the number",
			notes = ["the width says how many characters there are and not "
			         "where the point goes, so `1.50` and `0.15` fit one "
			         "field and spell different values",
			         "a format whose point is always in the same place is a "
			         "plain integer with a scale the reader applies: "
			         # `.span.text()` and not the node: an f-string over an
			         # AST node gives its REPR, and a `Span` carries its
			         # `Source`, which carries the whole file -- so this
			         # note printed the entire schema back at the author,
			         # inside a sentence suggesting a spelling. Measured on
			         # `case 1: scaled i64 code[5];`. The span is also the
			         # better answer where the size is an expression:
			         # `[n + 1]` reads back as written.
			         f"`decimal {member.type_ref.name} {member.name}"
			         f"[{member.array.size.span.text()}]` reads the digits,"
			         " and the schema says in a comment where the point is",
			         f'`scaled {member.type_ref.name} {member.name} '
			         'until "D"` is framed by its delimiter, where the '
			         "spelling IS the number"],
		)

	if scalar.kind is ScalarKind.SINT and fixed:
		raise error(
			f"`{member.name}` is a signed text number with a fixed width",
			member.type_ref.span,
			label = "signed, and this many bytes whatever the value",
			notes = ["a sign costs a byte, so the two cannot both hold: with "
			         "the sign always written, `+5` and `5` are two spellings "
			         "of one value, and with it written only for negatives "
			         "the field is not a fixed width",
			         "situ refuses rather than choosing, because either "
			         "choice is a canonicality the schema did not state "
			         "(8.6.2)",
			         f"`decimal {member.type_ref.name} {member.name} "
			         'until "D"` is signed and framed by its delimiter, where '
			         "the width IS the number"],
		)


def check_skips(schema: ast.Schema) -> None:
	"""What a lead may not be combined with.

	Each refusal is a member that would have two answers to one question.
	The lead is unbounded and it is at the member's START, and those are the
	two facts every one of these turns on.
	"""
	structs = {struct.name for struct in schema.structs()}

	for struct in schema.structs():
		for member, in_arm in _members_and_whether_in_an_arm(struct.members):
			if not isinstance(member, ast.Field) or member.skip is None:
				continue
			if in_arm:
				raise error(
					f"`{member.name}` is inside a variant arm and skips",
					member.skip.span,
					label = "a lead inside an arm",
					notes = ["an arm's members are placed by a family of "
					         "their own, and a lead is part of the offset "
					         "chain each backend builds for a struct's own "
					         "members",
					         "put the members in a struct and the struct in "
					         "the arm, which every backend does reach"],
				)
			_check_one_skip(member, structs)


def _members_and_whether_in_an_arm(
		members: tuple[ast.Member, ...],
		in_arm: bool = False) -> list[tuple[ast.Member, bool]]:
	"""Every member, paired with whether a variant arm holds it.

	`_walk_members` flattens and forgets, and for this question the answer
	IS the nesting: a member declared inside `case 1:` is reached by the
	arm family rather than by the struct's own offset chain, which is where
	a lead lives.
	"""
	found: list[tuple[ast.Member, bool]] = []
	for member in members:
		found.append((member, in_arm))
		found.extend(_members_and_whether_in_an_arm(
			nested(member), in_arm or isinstance(member, ast.Variant)))
	return found


def _check_one_skip(member: ast.Field, structs: set[str]) -> None:
	name = member.name
	where = member.skip.span if member.skip is not None else member.span

	if member.located is not None:
		raise error(
			f"`{name}` is placed by a field and also skips",
			where,
			label = "a lead on a located member",
			notes = ["`at expr` says where the member sits, measured from "
			         "the start of the message, so there is nothing before "
			         "it for a lead to follow",
			         "drop the `skip`, or drop the `at`"],
		)

	if member.repeat is not None:
		raise error(
			f"`{name}` is a run, and a lead on a run is ambiguous",
			where,
			label = "a lead on a `while` run",
			notes = ["it would read as either one lead before the run or one "
			         "before every element, and those are different formats",
			         "put the `skip` on the element's first member, which "
			         "says the second unambiguously"],
		)

	if member.array is not None and member.array.size is not None:
		raise error(
			f"`{name}` is an array, and a lead on an array is ambiguous",
			where,
			label = "a lead on a counted run",
			notes = ["it would read as either one lead before the array or "
			         "one before every element, and those are different "
			         "formats",
			         "give the element a struct of its own and put the "
			         "`skip` on its first member"],
		)

	if member.until is not None and member.array is not None \
			and member.array.size is None \
			and member.type_ref.name in structs:
		raise error(
			f"`{name}` is a run of records, and a lead on a run is ambiguous",
			where,
			label = "a lead on a record run",
			notes = ["a run of records checks its terminator where an "
			         "element would start, so a lead would have to be part "
			         "of that test rather than of the run",
			         "put the `skip` on the record's first member"],
		)

	if member.until is not None and member.until.cap is not None:
		raise error(
			f"`{name}` has a cap and a lead, and the cap does not bound it",
			where,
			label = "a lead under a capped scan",
			notes = ["`max N` bounds the whole member, delimiter included "
			         "(8.6.1), and situ has no bound for a lead -- so "
			         "accepting both would make the cap a claim it does not "
			         "keep",
			         "drop the cap, or drop the `skip` and let the member "
			         "before it end where the whitespace does"],
		)


#: Attributes that only mean anything on a delimited member.
DELIMITER_ATTRS = ("quoted", "escape")


def check_delimiters(schema: ast.Schema) -> None:
	"""`until` says where a member stops, so nothing else may also say it.

	Every refusal here is a member that would have two answers to one question,
	or an attribute with nothing to attach to. Both are ambiguity, which
	section 17.0 makes an error rather than a preference.
	"""
	tokens = {decl.name for decl in schema.token_sets()}
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if isinstance(member, (ast.Field, ast.Reserved)):
				_check_one_delimiter(member, tokens)
			else:
				_check_region_delimiter(member)


def _check_region_delimiter(member: ast.Member) -> None:
	"""A `coded` or `sealed` region states one delimiter or none.

	This refusal lived in `_check_one_delimiter`, keyed on
	`getattr(member, "codec", None) is not None` -- and that function is
	handed an `ast.Field | ast.Reserved`, neither of which has a codec. **So
	the branch written for a coded region could not fire**, and the message
	it carries names the construct it never saw.

	`until` is carried by `Coded`, `Field`, `Reserved` and `Sealed`, and the
	walk enumerated two of the four. `Sealed` gained its `until` in 26.535,
	which widened the gap without anybody looking at the check (26.548).

	The note is the reason it matters: the delimiter frames what the codec is
	given, so which alternative ended the region decides how many bytes are
	decoded. Two alternatives are two extents for one region.
	"""
	until = getattr(member, "until", None)
	if until is None or len(until.delimiters) <= 1:
		return
	if getattr(member, "codec", None) is None:
		return

	name = getattr(member, "name", None) or "the region"
	raise error(
		f"`{name}` is a coded region with several delimiters",
		until.span,
		label = "more than one alternative",
		notes = ["the delimiter frames what the codec is given, so which "
		         "alternative ended the region decides how many bytes are "
		         "decoded",
		         "state one delimiter for a coded region"],
	)


def _check_one_delimiter(member: ast.Field | ast.Reserved,
                         tokens: set[str]) -> None:
	name = getattr(member, "name", "a reserved member")

	if member.until is not None and len(member.until.delimiters) > 1:
		# A RUN OF RECORDS checks its terminators only where an element would
		# start (8.6.3), so "any of these" means any of these at an element
		# boundary: a Matroska Cluster of unknown size ends before whichever
		# of the Segment's own IDs comes next. Refused until 26.930 as a
		# different walk from a byte run's, which it is, and now built.
		# The member's ATTRIBUTES, not `until.is_relaxed`: the escaping forms
		# are written `[quoted = ...]` beside the member and `layout` reads
		# them from there, so the AST node's own fields are never set and a
		# check on them could not fire. Found by writing the test first.
		#
		# A BYTE RUN with several delimiters and an escaping form is built
		# since 26.955 -- a CSV field ends at a comma or the line's end and
		# may be quoted -- by a scan that carries the quote's state past
		# every alternative, in the three runtimes and both walkers, and the
		# dissector's scan always took both. A run of RECORDS is still
		# refused: it checks its terminators between elements, where no
		# quote's state is kept.
		record_run = getattr(getattr(member, "type_ref", None),
		                     "scalar", None) is None \
			and getattr(getattr(member, "type_ref", None), "name", None) \
			not in tokens
		if record_run \
				and any(attr.name in DELIMITER_ATTRS for attr in member.attrs):
			raise error(
				f"`{name}` is a run of records with several delimiters and "
				"an escaping form",
				member.until.span,
				label = "more than one alternative",
				notes = ["a run of records checks its terminators where an "
				         "element would start, and keeps no quote's state "
				         "between them",
				         "state one delimiter, or drop the escaping form"],
			)

	if member.until is None:
		for attr in member.attrs:
			if attr.name in DELIMITER_ATTRS:
				raise error(
					f"`{attr.name}` needs a delimiter to make inert",
					attr.span,
					label = "no `until` on this member",
					notes = [f"`{attr.name}` says how a delimiter may appear "
					         "inside the content, and this member has no "
					         "delimiter",
					         'add `until "D"`, or drop the attribute'],
				)
		return

	if member.array is not None and member.array.size is not None:
		raise error(
			f"`{name}` says twice where it stops",
			member.until.span,
			label = "a delimiter here",
			notes = ["the array already gives a length, and a member that ran "
			         "to whichever came first would be two formats depending on "
			         "the data",
			         "keep the length for a fixed-extent field, or the "
			         "delimiter for a framed one"],
		)

	# A text number is a single value *and* delimited: the delimiter says
	# where the digits stop, which is the one thing that can, since a number
	# written as digits is as wide as the number (section 8.6.2). A
	# fixed-width one declares an array size instead and has no `until` to
	# reach this check.
	# A token set is the third delimited single value, and the reason is
	# 0055's: it has no width of its own, so the delimiter is the only thing
	# that can say where it ends. An enum is the opposite case -- its backing
	# type fixes the width -- which is why `format magic;` takes no delimiter
	# and `verb keyword until " "` requires one.
	if (member.array is None and getattr(member, "radix", None) is None
	                        and member.type_ref.name not in tokens):
		raise error(
			f"`{name}` is a single value, so a delimiter has nothing to bound",
			member.until.span,
			label = "not an array",
			notes = ["a delimiter says how far a run of elements goes",
			         f"`{member.type_ref.name} {name}[] until ...` frames a "
			         "run of them",
			         f"`decimal {member.type_ref.name} {name} until ...` reads "
			         "the run as a number written in digits"],
		)

	if any(attr.name == "nul_terminated" for attr in member.attrs):
		raise error(
			f"`{name}` is both delimited and nul-terminated",
			member.until.span,
			label = "a delimiter here",
			notes = ["`nul_terminated` reads the declared size as a capacity "
			         "and the content to the first zero; `until` has no "
			         "declared size to be the capacity of",
			         'a nul-framed member is `until "\\0"`'],
		)


# ---------------------------------------------------------------------------
# The item grammar of a `tlv` region (section 9.5)
# ---------------------------------------------------------------------------


def check_tlv_grammar(schema: ast.Schema) -> None:
	"""A tlv region's grammar has to be one a walk can follow.

	Every refusal here is a region whose own description does not let an item
	be found: a dispatch selecting on a part that was never decoded, a named
	tag whose wire type the dispatch rejects, a value declared to carry its own
	extent by a type that does not.

	None of this was checked while the three arguments carrying the grammar
	were held as source text. A `switch (wire)` naming no part of the tag
	parsed, compiled, and described nothing.
	"""
	varints = {decl.name for decl in schema.varints()}
	shared  = {decl.name for decl in schema.varints() if decl.shared_bits}
	numbers = frozenset(enum.name for enum in schema.enums()
	                    if enum.width is None
	                    and enum.backing.scalar is not None)

	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if isinstance(member, ast.Tlv):
				_check_one_tlv(member, varints, numbers)
				_check_no_shared_number(member, shared)
				_check_end_tag(member)
				_check_tag_extend(member)
		_check_nothing_after_a_region(struct)


def _reads_remaining(expr: object) -> bool:
	if isinstance(expr, ast.Remaining):
		return True
	if isinstance(expr, ast.NameRef):
		return expr.name == "remaining"
	if isinstance(expr, ast.Binary):
		return _reads_remaining(expr.left) or _reads_remaining(expr.right)
	if isinstance(expr, ast.Unary):
		return _reads_remaining(expr.operand)
	if isinstance(expr, ast.Call):
		return any(_reads_remaining(arg) for arg in expr.args)
	return False


def check_variant_sizes(schema: ast.Schema) -> None:
	"""A variant's stated size does not read `remaining`: every generator
	fell over on the name, `situc build` dying in all four for ICMPv6's
	`variant body[remaining]` (26.1578). Nor does it need to: an arm whose
	last member is a `[remaining]` run reads to the frame's end already."""
	for struct in schema.structs():
		for member in _in_order(struct.members):
			if isinstance(member, ast.Variant) and member.size is not None \
					and _reads_remaining(member.size):
				raise error(
					f"`{member.name}` states its size with `remaining`",
					member.span,
					label = "a variant's size is a field's, not the frame's",
					notes = ["an arm whose last member is `[remaining]` "
					         "reads to the end of the frame already: leave "
					         "the size out",
					         "a size is what bounds an arm by a length the "
					         "message states, MQTT's remaining length "
					         "(26.1040)"])


def _in_order(members: tuple[ast.Member, ...]) -> list[ast.Member]:
	"""The struct's members in byte order: nested blocks opened, a
	variant's arms not -- an arm is one of several things at one place."""
	found: list[ast.Member] = []
	for member in members:
		found.append(member)
		if not isinstance(member, ast.Variant):
			found.extend(_in_order(nested(member)))
	return found


def _check_nothing_after_a_region(struct: ast.StructDecl) -> None:
	"""A `tlv` region reaches the end of its frame, so nothing follows it.

	Its items are whatever the message holds and nothing states how many,
	so every backend's offset chain counted it as no bytes at all: a
	`payload` after `opts` was placed one byte in, on top of the items,
	and accepted (found 2026-12-05 measuring CoAP's payload marker). A
	region that is the struct's last member, or the whole of an arm a
	sized variant bounds, is the shape every reader measures.
	"""
	members = _in_order(struct.members)
	for index, member in enumerate(members):
		if not isinstance(member, ast.Tlv) or member.end_tag() is not None:
			continue
		after = next((one for one in members[index + 1:]
		              if not getattr(one, "parameter", False)), None)
		if after is None:
			continue
		raise error(
			f"`{getattr(after, 'name', 'a member')}` follows the `tlv` region "
			f"`{member.name}`, which reaches the end of the frame",
			after.span,
			label = "has no offset a reader can compute",
			notes = ["nothing states how many items the region holds, so "
			         "nothing says where it ends",
			         "make the region the struct's last member, or say which "
			         "tag ends it with `end = <tag>` (26.1261)"],
		)


def _check_tag_extend(region: ast.Tlv) -> None:
	"""Each extension extends a decoded part, once, from a whole-byte
	unsigned scalar (26.1262)."""
	parts = {part.name for part in region.tag_decode}
	seen: set[str] = set()
	for extension in region.tag_extend:
		if extension.part not in parts:
			raise error(
				f"`tag_extend` names `{extension.part}`, which the tag does "
				"not decode to",
				extension.span,
				label = "not a part of `tag_decode`")
		if extension.part in seen:
			raise error(f"`{extension.part}` is extended twice",
			            extension.span, label = "a second extension")
		seen.add(extension.part)
		for case in extension.cases:
			scalar = lookup(case.type_name)
			if scalar is None or scalar.bits % 8 \
					or scalar.kind is not ScalarKind.UINT:
				raise error(
					f"`{case.type_name}` is not an unsigned whole-byte integer",
					case.span,
					label = "what the extension reads after the tag",
					notes = ["the part's value is this number plus the bias"])


def _check_end_tag(region: ast.Tlv) -> None:
	"""`end` is one tag value, and one the tag can hold."""
	value = region.argument("end")
	if value is None:
		return
	if not isinstance(value, ast.IntLiteral):
		raise error(
			"`end` is a tag value, written as a number",
			value.span if hasattr(value, "span") else region.span,
			label = "not a number",
			notes = ["the raw tag that ends the region where an item would "
			         "start: CoAP's payload marker is `end = 0xFF`"],
		)
	tag_type = region.argument("tag_type")
	scalar = lookup(tag_type.name) if isinstance(tag_type, ast.NameRef) \
		else None
	if scalar is not None and value.value >= 1 << scalar.bits:
		raise error(
			f"`end = {value.text}` does not fit the {scalar.bits}-bit tag",
			value.span,
			label = "no tag reads as this",
		)


def _check_no_shared_number(region: ast.Tlv, shared: set[str]) -> None:
	"""A tag or a length has no bit fields stated above it (26.922).

	Its top bits would be read as nothing and written as nothing, so a CBOR
	head here reads every major type as one tag.
	"""
	named = [region.argument("tag_type"), region.argument("length_type")]
	found = {one.name for one in named if isinstance(one, ast.NameRef)}
	if region.value_size is not None:
		found |= {case.rule.length_type for case in region.value_size.cases
		          if isinstance(case.rule, ast.PrefixedValue)}
	for name in sorted(found & shared):
		raise error(
			f"`{name}` shares its first byte, and a tlv states no field above it",
			region.span,
			label = "use a struct, whose bit fields can say those bits",
		)


def _check_one_tlv(region: ast.Tlv, varints: set[str],
		numbers: frozenset[str]) -> None:
	_check_tag_type(region, varints)
	_check_tag_decode(region)
	_check_identity(region)
	_check_tag_running(region)
	_check_value_size(region, varints)
	_check_known_tags(region, numbers)


def _check_tag_type(region: ast.Tlv, varints: set[str]) -> None:
	"""The tag is read as a declared varint or as a scalar, and as nothing
	else.

	Unchecked until 26.664, and the fallback was silent: every backend asks
	the schema for a varint declaration of this name and, finding none,
	reads the tag as a 64-bit leb128. So `tag_type = u8` -- the spelling
	9.5's simple form has shown since the scaffolding commit -- read a tag
	byte at or above 0x80 as the first byte of a multi-byte varint and
	consumed the one after it, and `tag_type = nonesuch` did the same thing
	while naming nothing at all.
	"""
	tag_type = region.argument("tag_type")
	if tag_type is None:
		return		# the simple form may key on the raw bytes

	name = tag_type.name if isinstance(tag_type, ast.NameRef) else None
	if name is None:
		raise error(
			"`tag_type` names the type a tag is read as",
			tag_type.span,
			label = "expected a type name here",
			notes = ["a declared `varint_type`, or a scalar such as `u8`"],
		)

	if name in varints or is_scalar_name(name):
		return

	near  = difflib.get_close_matches(name, sorted(varints), n = 1)
	notes = [f"did you mean `{near[0]}`?"] if near else []
	raise error(
		f"`{name}` is not a type a tag can be read as",
		tag_type.span,
		label = "neither a declared varint type nor a scalar",
		notes = notes + [
			f"declared varint types: {', '.join(sorted(varints))}"
			if varints else "this schema declares no `varint_type`",
			"a scalar tag is read as that scalar -- `u8` is one byte -- and"
			" a varint tag by its own encoding",
		],
	)


def _check_identity(region: ast.Tlv) -> None:
	"""Which decoded part a `known` key matches has to be decidable.

	Inferred where only one part could be meant and declared where more than
	one could. The wrong choice here is undetectable at runtime -- an accessor
	matching a wire type where a field number was meant finds an item, just not
	that one -- which is what invariant 9 refuses to take a silent default on.
	See doc/decision/0023-tlv-tag-identity.md.
	"""
	names   = [part.name for part in region.tag_decode]
	running = [part.name for part in region.tag_running]

	if region.identity is not None:
		if region.part(region.identity) is None \
				and region.running(region.identity) is None:
			raise error(
				f"`tag_identity` names `{region.identity}`, which the tag does"
				f" not decode",
				region.span,
				label = f"no `{region.identity}` part here",
				notes = [f"`tag_decode` produces {', '.join(f'`{n}`' for n in names)}"
				         if names else
				         "this region declares no `tag_decode` at all, so a"
				         " `known` key matches the raw tag"]
				        + ([f"`tag_running` carries "
				            f"{', '.join(f'`{n}`' for n in running)}, which an"
				            f" identity may also name"] if running else []),
			)
		return

	# A region that carries a running value and does not say which thing
	# names an item is refused rather than inferred, even with one part: the
	# delta and the number are both single names and keying on the wrong one
	# finds an item that is not the one asked for.
	if region.tag_running and region.known:
		listed = ", ".join(f"`{name}`" for name in names + running)
		raise error(
			f"`{region.name}` does not say which value names an item",
			region.span,
			label = "a running value, and a `known` map",
			notes = [f"the names available are {listed}",
			         "add `tag_identity = <name>` to say which one a `known`"
			         " key matches",
			         "a delta and the number it accumulates into are both"
			         " single values, and keying on the delta finds an item"
			         " whose number is something else"],
		)

	if len(names) > 1 and region.known:
		listed = ", ".join(f"`{name}`" for name in names)
		raise error(
			f"`{region.name}` does not say which part of the tag names an item",
			region.span,
			label = f"{len(names)} parts, and a `known` map",
			notes = [f"`tag_decode` produces {listed}",
			         "add `tag_identity = <part>` to say which one a `known`"
			         " key matches",
			         "guessing would be undetectable: an accessor matching the"
			         " wrong part still finds an item"],
		)


#: What an item has beside the parts of its tag, in every language, and what
#: an expression calls the raw tag and the value before.
ITEM_SURFACE = frozenset({
	"at", "next", "tag", "value_at", "value_len", "previous",
})


def _check_tag_decode(region: ast.Tlv) -> None:
	"""Each part is named once and reads the raw tag and nothing else."""
	for one in (*region.tag_decode, *region.tag_running):
		if one.name in ITEM_SURFACE:
			raise error(
				f"tag part `{one.name}` is a name every item has",
				one.span,
				label = "rename this part",
				notes = ["an item holds its tag's parts beside "
				         + ", ".join(f"`{name}`" for name in
				                     sorted(ITEM_SURFACE - {"previous"}))
				         + ", and an expression calls the value before"
				         " `previous`"],
			)
	seen: dict[str, ast.TagPart] = {}
	for part in region.tag_decode:
		if part.name in seen:
			raise _redeclaration("tag part", part.name, seen[part.name], part,
			                     ["a tag decodes each part once: two"
			                      " definitions give the dispatch two"
			                      " selectors of the same name"])
		seen[part.name] = part

		for name in paths_in(part.value):
			if name == "tag":
				continue
			raise error(
				f"`{name}` is not in scope in a tag decode",
				part.value.span,
				label = f"`{name}` is not the raw tag",
				notes = ["a `tag_decode` part is an expression over `tag`,"
				         " the raw tag just read",
				         "nothing else has been read yet: the parts are what"
				         " decide where the value ends"],
			)


def _check_tag_running(region: ast.Tlv) -> None:
	"""A carried value reads its own `previous` and the tag's parts.

	`previous` is this definition's own value for the item before, and zero
	before the first -- scoped to the definition it appears in, so two
	accumulators cannot mean each other's and nothing has to be said about
	the order they are evaluated in.

	Not `tag`: the parts are what the decode is for, and a second place to
	take the tag apart is a second description of one thing. Not another
	accumulator, for the ordering question that would open. Nothing read
	later either, which is the rule `tag_decode` is already held to -- an
	item's own value has not been reached when its number is computed.
	"""
	parts = [part.name for part in region.tag_decode]
	seen: dict[str, ast.TagPart] = {}

	for carried in region.tag_running:
		if carried.name in seen:
			raise _redeclaration("running value", carried.name,
			                     seen[carried.name], carried,
			                     ["a value is carried once: two definitions"
			                      " give one name two meanings"])
		seen[carried.name] = carried

		if region.part(carried.name) is not None:
			raise error(
				f"`{carried.name}` is both a decoded part and a carried"
				f" value",
				carried.span,
				label = "one name, two values",
				notes = ["a part is computed from this item's tag and a"
				         " carried value from every item before it, so a"
				         " reader of the name could mean either"],
			)

		for name in paths_in(carried.value):
			if name == "previous" or name in parts:
				continue
			listed = ", ".join(f"`{one}`" for one in parts)
			raise error(
				f"`{name}` is not in scope in a running value",
				carried.value.span,
				label = f"`{name}` is neither `previous` nor a decoded part",
				notes = [
					"`previous` is this value for the item before, and zero"
					" before the first",
					f"`tag_decode` produces {listed}" if parts else
					"this region declares no `tag_decode`, so only"
					" `previous` is in scope",
					"a running value is accumulated as the region is"
					" walked, so nothing an item has not reached can be in"
					" it",
				],
			)


def _check_value_size(region: ast.Tlv, varints: set[str]) -> None:
	"""The dispatch selects on a decoded part, and each arm sizes a value."""
	sizes = region.value_size
	if sizes is None:
		return

	if region.part(sizes.selector) is None:
		known = ", ".join(f"`{part.name}`" for part in region.tag_decode)
		raise error(
			f"`{sizes.selector}` is not a part of the decoded tag",
			sizes.span,
			label = f"no `{sizes.selector}` here",
			notes = ([f"`tag_decode` produces {known}"] if known else
			         ["this region declares no `tag_decode`, so the dispatch"
			          " has nothing to select on"]),
		)

	seen: dict[int, ast.ValueCase] = {}
	default: ast.ValueCase | None = None
	for case in sizes.cases:
		if case.label is None:
			if default is not None:
				raise error(
					"a `value_size` dispatch has at most one `default`",
					case.span, label="a second `default` here")
			default = case
			continue
		if case.label in seen:
			raise error(
				f"wire type {case.label} is dispatched twice",
				case.span,
				label = "already sized above",
				notes = ["two arms for one wire type give the walk two answers"
				         " for where the value ends"],
			)
		seen[case.label] = case


	for case in sizes.cases:
		if isinstance(case.rule, ast.ComputedValue):
			known = ", ".join(f"`{part.name}`" for part in region.tag_decode)
			for name in paths_in(case.rule.expr):
				if region.part(name) is not None:
					continue
				if region.running(name) is not None:
					# A carried value grows with the region, so its bound is
					# the item count rather than the tag's width -- and an
					# extent computed from it would have no bound the solver
					# could carry. The identity is where it belongs.
					raise error(
						f"`{name}` is a carried value and cannot size a"
						f" value",
						case.rule.span,
						label = "a running value here",
						notes = [
							"a value size is an expression over the tag's"
							" own parts, which are bounded by the tag's"
							" width",
							"a carried value accumulates over the whole"
							" region, so nothing bounds it but the item"
							" count",
							"`tag_identity` is what a carried value is for",
						],
					)
				raise error(
					f"`{name}` is not in scope in a value size",
					case.rule.span,
					label = f"`{name}` is not a part of the decoded tag",
					notes = [
						f"`tag_decode` produces {known}" if known else
						"this region declares no `tag_decode`, so there is"
						" no part to size a value from",
						"the parts are what decide where the value ends, so"
						" a size names them and nothing read later",
						# The four other forms, because a bare name is also
						# what a misspelled keyword looks like: `self_delim`
						# reaches here and the reader wants the list rather
						# than a sentence about tag parts.
						"one of: an expression over the tag's own parts,"
						" a byte count, `self_delimiting`,"
						" `prefixed(<length type>)`, or `error`",
					],
				)

		if isinstance(case.rule, ast.PrefixedValue) \
				and case.rule.length_type not in varints \
				and not is_scalar_name(case.rule.length_type):
			raise error(
				f"unknown length type `{case.rule.length_type}`",
				case.rule.span,
				label = "not a declared varint type or a scalar type",
				notes = ["`prefixed(T)` reads a length in `T` and then that"
				         " many bytes"],
			)


#: What Rust and Python put on every view whatever its members are called, or
#: inherit there. `test_a_known_name_is_refused_once.py` harvests the generated
#: code for names this and the affix tables leave out.
VIEW_SURFACE = frozenset({
	"SIZE_BYTES", "SIZE_MIN", "as_bytes", "as_ref", "at", "bytes",
	"check_which", "check_which_within", "new", "required", "validate",
	"validate_within",
})


def check_sequences(schema: ast.Schema) -> None:
	"""A `sequence` names registers and their fields, and each step has
	the shape its access needs (26.1265); a sequence it names exists and
	does not name itself back (26.1272)."""
	registers = {struct.name: struct for struct in schema.structs()
	             if struct.register is not None}
	declared  = {sequence.name: sequence for sequence in schema.sequences()}
	for sequence in schema.sequences():
		if not sequence.steps:
			raise error(f"sequence `{sequence.name}` has no step",
			            sequence.span, label = "an empty sequence")
		for use in ast.sequence_uses(sequence.steps):
			if use.name not in declared:
				raise error(
					f"`{use.name}` is not a sequence", use.span,
					label = "a step is an access, `any`, `repeat`, "
					        "`either`, or a sequence's name")
		_refuse_a_cycle(sequence, declared)
		for item in _any_items(sequence.steps):
			for step in item.steps:
				if step.action not in ("read", "write"):
					raise error(
						f"`{step.action}` inside `any`", step.span,
						label = "`any` holds single reads and writes",
						notes = ["each is taken at most once, in any order; "
						         "a lock or a poll is a run of accesses"])
		for use in ast.sequence_uses(sequence.steps):
			for condition in use.conditions:
				target = registers.get(condition.register)
				if target is None:
					raise error(
						f"`{condition.register}` is not a register",
						condition.span,
						label = "a condition at a use is on a register's "
						        "accesses inside it")
				names = {member.name for member in target.members
				         if isinstance(member, ast.Field)}
				for held_value in condition.fields:
					if held_value.name not in names:
						raise error(
							f"`{condition.register}` has no field "
							f"`{held_value.name}`", condition.span,
							label = "not a field of this register")
		for step in ast.sequence_steps(sequence.steps):
			held = registers.get(step.register)
			if held is None:
				raise error(
					f"`{step.register}` is not a register", step.span,
					label = "a sequence accesses registers",
					notes = ["a `sequence` orders accesses to the `register`s "
					         "of a `target mmio` schema"])
			fields = {member.name: member for member in held.members
			          if isinstance(member, ast.Field)}
			for held_value in step.fields:
				if held_value.name not in fields:
					raise error(
						f"`{step.register}` has no field `{held_value.name}`",
						step.span, label = "not a field of this register")
				_check_step_field(step, fields[held_value.name], held_value)
			_check_step_access(step, list(fields.values()))
			if step.action == "poll" and (not step.fields
			                              or step.bound is None):
				raise error(
					"a `poll` names the fields it waits for and how many "
					"reads it allows", step.span,
					label = "`poll REG [field = value] max N`",
					notes = ["an unbounded poll is the hang this declares "
					         "against"])
			if step.action == "lock" and step.bound is None:
				raise error(
					"a `lock` says how many reads it waits", step.span,
					label = "`lock REG max N`",
					notes = ["a semaphore its holder never releases is the "
					         "same hang as an unbounded poll (26.1298)"])
			if step.bound is not None and step.bound < 1:
				raise error("a bound is one read or more", step.span,
				            label = "`max` below one")
			if step.action in ("lock", "unlock") and (step.fields
			                                          or step.where is not None):
				raise error(
					f"`{step.action}` takes no field values", step.span,
					label = "`lock` reads until 0, `unlock` writes 0")
			if step.bound is not None and step.action not in ("poll",
			                                                   "lock"):
				raise error(
					f"`{step.action}` is one access and takes no bound",
					step.span, label = "`max` is for `poll` and `lock`")


def _any_items(items: "tuple[ast.SequenceItem, ...]") -> list[ast.SequenceAny]:
	found: list[ast.SequenceAny] = []
	for item in items:
		if isinstance(item, ast.SequenceAny):
			found.append(item)
		elif isinstance(item, ast.SequenceRepeat):
			found.extend(_any_items(item.items))
		elif isinstance(item, ast.SequenceEither):
			for branch in item.branches:
				found.extend(_any_items(branch))
	return found


def _refuse_a_cycle(start: ast.Sequence,
		declared: dict[str, ast.Sequence]) -> None:
	"""A sequence that names itself, directly or through others, would be
	an infinite expansion: say which use closes the loop."""
	stack: list[tuple[ast.SequenceUse, tuple[str, ...]]] = [
		(use, (start.name,)) for use in ast.sequence_uses(start.steps)]
	while stack:
		use, path = stack.pop()
		if use.name == start.name:
			raise error(
				f"sequence `{start.name}` names itself", use.span,
				label = " -> ".join((*path, use.name)),
				notes = ["`repeat` is how a sequence says it goes again"])
		held = declared.get(use.name)
		if held is None or use.name in path:
			continue
		stack.extend((inner, (*path, use.name))
		             for inner in ast.sequence_uses(held.steps))


def _field_mode(member: ast.Field) -> ast.AccessMode:
	return next((ACCESS_MODES[attr.name] for attr in member.attrs
	             if attr.name in ACCESS_MODES), ast.AccessMode.RW)


def _check_step_field(step: ast.SequenceStep, member: ast.Field,
		held: ast.FieldValue) -> None:
	"""A step's `[field = value]` is one the hardware can do: a value the
	field -- or the slice of it named, 26.1273 -- can hold, written to a
	field a write reaches, waited for or read in a field a read returns.
	Each of the others is a step no trace can take."""
	mode   = _field_mode(member)
	scalar = member.type_ref.scalar
	value  = held.value
	if held.bind is not None:
		# A bound value is whatever the access carries, so only the slice
		# and the access's reach are this check's business (26.1314).
		value = 0
	if scalar is not None and held.bits is not None \
			and all(isinstance(one, int) for one in held.bits):
		high, low = (int(one) for one in held.bits)
		if not scalar.bits > high >= low >= 0:
			raise error(
				f"`{member.name}` is {scalar.bits} bit(s), bits {scalar.bits - 1}"
				f" to 0: no slice [{high}:{low}]", step.span,
				label = "a slice is [high] or [high:low], high first")
		if not 0 <= value < (1 << (high - low + 1)):
			raise error(
				f"`{member.name}[{high}:{low}]` is {high - low + 1} bit(s) and "
				f"cannot hold {value}", step.span,
				label = "a value the slice cannot hold")
	elif scalar is not None and not 0 <= value < (1 << scalar.bits):
		raise error(
			f"`{member.name}` is {scalar.bits} bit(s) and cannot hold {value}",
			step.span, label = "a value the field cannot hold")
	if step.action == "write" and not mode.writable:
		raise error(
			f"`{step.register}.{member.name}` is `{mode.value}`: a write "
			"does not reach it", step.span,
			label = "a step no trace can take")
	if step.action in ("poll", "read") and not mode.readable:
		raise error(
			f"`{step.register}.{member.name}` is `{mode.value}`: a read "
			"does not return it", step.span,
			label = "a poll that can never end")


def _sets_on_read(member: ast.Field) -> bool:
	"""`[rs]`, or `[rw, on_read = set]`: a read that takes a semaphore."""
	if _field_mode(member) is ast.AccessMode.RS:
		return True
	clause = _side_effect_attr(member, "on_read")
	return (clause is not None and isinstance(clause.value, ast.NameRef)
	        and clause.value.name == "set")


def _check_step_access(step: ast.SequenceStep,
		fields: list[ast.Field]) -> None:
	"""The register offers the access the step makes."""
	reads  = step.action in ("lock", "read", "poll")
	offers = any(_field_mode(member).readable if reads
	             else _field_mode(member).writable for member in fields)
	if not offers:
		raise error(
			f"`{step.register}` has no field a "
			f"{'read' if reads else 'write'} reaches", step.span,
			label = f"`{step.action}` {'reads' if reads else 'writes'} it")
	if step.action == "lock" and not any(_sets_on_read(member)
	                                     for member in fields):
		raise error(
			f"`{step.register}` is not a semaphore", step.span,
			label = "`lock` reads until 0",
			notes = ["a read takes the lock only where it sets the field: "
			         "`[rw, on_read = set]` (26.1258); on a plain register "
			         "reading 0 takes nothing"])


def check_known_names(schema: ast.Schema) -> None:
	"""A `known` name is a method beside everything else the view holds.

	Rust and Python give each one an accessor on the struct's view; C and C++
	give none. So a name equal to a member's, or to something generated for
	one, was four answers to one schema: C and C++ accepted it, Rust did not
	compile, and Python refused it, raised the assertion kept for its own
	defects, or quietly replaced `View.bytes`. Refused here, as 26.706 refused
	`arg_n`, so they agree and the answer arrives at the schema line (26.911).
	"""
	for struct in schema.structs():
		members = _walk_members(struct.members)
		seen: dict[str, ast.KnownTag] = {}
		for region in members:
			if not isinstance(region, ast.Tlv):
				continue
			for tag in region.known:
				if tag.name in seen:
					raise _redeclaration(
						"known tag", tag.name, seen[tag.name], tag,
						["two `tlv` regions of one struct share its view, so"
						 " their `known` names share one namespace (26.911)"])
				seen[tag.name] = tag
				_refuse_a_taken_known_name(tag, members)


def _spelled_on_the_view(members: list[ast.Member]) -> list[str]:
	"""Each member as its accessors spell it: an arm is `<variant>_<arm>`."""
	spelled: list[str] = []
	for member in members:
		spelled += [name for name in [getattr(member, "name", None)] if name]
		if isinstance(member, ast.Variant):
			spelled += [f"{member.name}_{arm_name}" for arm in nested(member)
			            if (arm_name := getattr(arm, "name", None))]
	return spelled


def _refuse_a_taken_known_name(tag: ast.KnownTag,
	members: list[ast.Member]) -> None:
	"""Refuse `tag` if its accessor would land on a name already generated."""
	# Here rather than at the top: `situc.codegen.cpp` imports the parser.
	from situc.codegen.cpp.names import PREFIXES, SUFFIXES

	named = [known.name for member in members if isinstance(member, ast.Tlv)
	         for known in member.known]
	taken = None
	if tag.name in VIEW_SURFACE:
		taken = "a name every view holds"
	for name in _spelled_on_the_view(members):
		if tag.name == name:
			taken = f"the member `{name}`"
		elif any(tag.name == f"{name}_{one}" for one in SUFFIXES) \
				or any(tag.name == f"{one}_{name}" for one in PREFIXES):
			taken = f"a name generated for `{name}`"
		elif any(tag.name == f"{name}_{one}_{known}" for known in named
		         for one in ("write", "value", "next", "put")):
			# A region's writer for a `known` item is the region's name,
			# `_write_`, and the item's (26.1255), and the read of its value
			# `_value_` or `_next_` (26.1954), and the writing of it `_put_`
			# (26.1959): one known name reaching
			# another's is a second definition of it.
			taken = f"a name generated for `{name}`"
	if taken is None:
		return
	raise error(
		f"known tag `{tag.name}` is {taken}",
		tag.span,
		"rename this `known` entry",
		["Rust and Python make each `known` name a method on the view, beside"
		 " everything else generated for the struct (26.911)",
		 "the name is the schema's own: the wire carries the tag, so renaming"
		 " it changes no message"])


def _check_known_tags(region: ast.Tlv, numbers: frozenset[str]) -> None:
	"""Each tag is named once, and the dispatch can size what it names.
	`numbers` are the enums whose backing is a scalar."""
	sizes = region.value_size
	by_tag: dict[int, ast.KnownTag] = {}
	by_name: dict[str, ast.KnownTag] = {}

	for tag in region.known:
		if tag.form is not None and (
				tag.type_name is None
				or tag.type_name not in numbers and lookup(tag.type_name) is None):
			raise error(
				"`form` is for a scalar `type`", tag.span, label = "here",
				notes = ["a struct `type` is a run of whole structs already; a "
				         "scalar's or an enum's is read two ways, which `form` "
				         "chooses between (26.1167)"])
		if tag.tag in by_tag:
			raise _redeclaration("tag", str(tag.tag), by_tag[tag.tag], tag,
			                     ["a tag names one item; which of the two an"
			                      " accessor would read is not decidable"])
		by_tag[tag.tag] = tag

		if tag.name in by_name:
			raise _redeclaration("known tag", tag.name, by_name[tag.name], tag,
			                     ["the name is what the generated accessor is"
			                      " called, and two cannot share one"])
		by_name[tag.name] = tag

		if sizes is None or tag.wire is None:
			continue

		rule = region.rule_for(tag.wire)
		if rule is None or isinstance(rule, ast.RejectValue):
			accepted = ", ".join(str(label) for label in sorted(region.wire_types))
			raise error(
				f"`{tag.name}` declares a wire type the dispatch rejects",
				tag.span,
				label = f"wire type {tag.wire} has no size",
				notes = [f"`value_size` sizes wire types {accepted}" if accepted
				         else "`value_size` sizes no wire type at all",
				         "an item with this tag could be named and never read"],
			)


def check_index_bases(schema: ast.Schema) -> None:
	"""`base` on an `indexed` region names something the parser can reach.

	The region is the default and needs no check: it is where the table
	already is. `message` is a fixed point. A member has to exist and to be
	declared before the region, for the same reason a size expression may only
	name an earlier field -- the base has to be readable at the moment the
	table is walked (decision 0024).
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if isinstance(member, ast.Indexed) \
					and member.base is ast.IndexBase.MEMBER:
				_check_one_index_base(struct, member)


def _check_one_index_base(struct: ast.StructDecl, region: ast.Indexed) -> None:
	named   = region.base_member or ""
	earlier = [str(getattr(held, "name", ""))
	           for held in _before(struct.members, region)
	           if getattr(held, "name", None)]

	if named in earlier:
		return

	later = any(getattr(held, "name", None) == named
	            for held in _flatten(struct.members))
	if later:
		raise error(
			f"`base` names `{named}`, which is declared after this region",
			region.span,
			label = f"`{named}` comes later",
			notes = ["the base has to be readable at the moment the table is"
			         " walked, which is the rule a size expression follows too",
			         f"move `{named}` before the region, or measure from"
			         " `region` or `message`"],
		)

	options = ", ".join(f"`{held}`" for held in earlier)
	raise error(
		f"`base` names `{named}`, which is not a member of `{struct.name}`",
		region.span,
		label = f"no `{named}` here",
		notes = ([f"declared before this region: {options}"] if options else
		         ["nothing is declared before this region"]) +
		        ["`region` measures from the table itself and `message` from"
		         " the start of the message"],
	)


def check_repeats(schema: ast.Schema) -> None:
	"""`while (cond)` runs a predicate over the element just read.

	The predicate reads that element's own fields and nothing else. Not the
	enclosing struct's: its later members are placed *after* this run, so
	asking about one would be circular, and its earlier members are a
	temptation worth refusing -- a condition mixing both scopes reads as
	though it were evaluated once, and it is evaluated per element.
	"""
	structs = {decl.name: decl for decl in schema.structs()}
	enums = {decl.name: decl for decl in schema.enums()}

	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if not isinstance(member, (ast.Field, ast.Reserved)):
				continue
			_check_tally(struct, member, structs, enums)
			repeat = getattr(member, "repeat", None)
			if repeat is None:
				continue
			_check_one_repeat(struct, member, repeat, structs, enums)


def _check_tally(struct: ast.StructDecl, member: ast.Field | ast.Reserved,
		structs: Structs, enums: Mapping[str, ast.EnumDecl]) -> None:
	"""`until sum(E) == N` adds what each element holds: `E` reads one, as a
	`while` does, and the run is a member of the struct itself (26.1979)."""
	size = member.array.size if member.array is not None else None
	held = getattr(member, "tally", None)
	if held is None:
		for call in _calls_in(size) if size is not None else ():
			if call.name.startswith(TALLY):
				raise error(f"unknown function `{call.name}`", call.span,
				            label = "not a builtin",
				            notes = ["`until sum(E) == N` ends a run where its "
				                     "elements add up to a number"])
		return
	assert isinstance(member, ast.Field) and isinstance(size, ast.Call)
	if structs.get(member.type_ref.name) is None:
		raise error(
			f"`{member.name}` repeats `{member.type_ref.name}`, which is not a "
			"struct",
			held.span,
			label = "a sum of its elements' fields",
			notes = ["the sum reads a field of each element, so the element "
			         "has to have fields: `struct packet { u8 n; }`"])
	if not any(member is one for one in struct.members):
		raise error(
			f"`{member.name}` ends at a sum inside a region or an arm",
			held.span,
			label = "not a member of the struct itself",
			notes = ["a struct holding the run alone says it: `struct packets "
			         "{ parameter u32 total; packet all[] until sum(n) == "
			         "total; }`"])
	if member.repeat is not None or member.until is not None \
			or any(attr.name == "size" for attr in member.attrs) \
			or member.skip is not None or member.radix is not None:
		raise error(
			f"`{member.name}` says twice where its run ends"
			if member.skip is None else
			f"`{member.name}` ends at a sum, and also skips",
			held.span,
			label = "a sum, and something else",
			notes = ["a run that ends at a sum ends there alone"])
	calls = _calls_in(held.each)
	if calls:
		raise error(
			f"`sum` adds a call of `{calls[0].name}`", calls[0].span,
			label = "not a field, a number or arithmetic over them",
			notes = ["each element is measured and added in one walk: state "
			         "the call's value in a field, or as arithmetic"])
	for expr, what in ((held.each, "an element adds"),
	                   (size.args[0], "a sum ends at")):
		if _reads_remaining(expr):
			raise error(
				f"`remaining` is not a number {what}", expr.span,
				label = "what is left of the frame",
				notes = ["a run that takes the rest of the frame is "
				         f"`{member.name}[remaining]`"])
	_check_one_repeat(struct, member, ast.While(held.span, held.each),
	                  structs, enums)


def _strings_in(expr: ast.Expr) -> list[ast.StringLiteral]:
	"""Every string literal in an expression, for refusing them by name."""
	if isinstance(expr, ast.StringLiteral):
		return [expr]
	if isinstance(expr, ast.Binary):
		return _strings_in(expr.left) + _strings_in(expr.right)
	if isinstance(expr, ast.Unary):
		return _strings_in(expr.operand)
	if isinstance(expr, ast.Call):
		return [one for arg in expr.args for one in _strings_in(arg)]
	return []


def _labels_compared(expr: ast.Expr, element: ast.StructDecl,
		structs: Structs, enums: Mapping[str, ast.EnumDecl]) -> set[str]:
	"""The paths of a run condition that are a field of a byte enum and a
	label of it, one compared with the other: what a rule may ask of bytes
	(26.1471), and a condition too (26.1970)."""
	if isinstance(expr, ast.Unary):
		return _labels_compared(expr.operand, element, structs, enums)
	if isinstance(expr, ast.Call):
		return {path for arg in expr.args
		        for path in _labels_compared(arg, element, structs, enums)}
	if not isinstance(expr, ast.Binary):
		return set()
	if expr.op in ("==", "!="):
		for one, other in ((expr.left, expr.right), (expr.right, expr.left)):
			label, field = paths_in(one), paths_in(other)
			if not isinstance(one, ast.Access) or len(label) != 1 \
					or not isinstance(other, (ast.NameRef, ast.Access)) \
					or len(field) != 1:
				continue
			enum = enums.get(label[0].rpartition(".")[0])
			*steps, last = field[0].split(".")
			holder: ast.StructDecl | None = element
			for step in steps:
				holder = _nested_struct(holder, step, structs) \
					if holder is not None else None
			found = _find_member(holder, last) if holder is not None else None
			if enum is not None and enum.width is not None \
					and enum.width <= 8 and isinstance(found, ast.Field) \
					and found.until is None \
					and found.type_ref.name == enum.name:
				return {label[0], field[0]}
	return _labels_compared(expr.left, element, structs, enums) \
		| _labels_compared(expr.right, element, structs, enums)


def _check_one_repeat(struct: ast.StructDecl, member: ast.Field | ast.Reserved,
		repeat: ast.While, structs: Structs,
		enums: Mapping[str, ast.EnumDecl]) -> None:
	"""`enums` for the labels a condition may name, and the byte enums an arm
	and a rule read as one number (26.1468), as a condition does (26.1970)."""
	name = getattr(member, "name", "a reserved member")

	if member.array is None:
		raise error(
			f"`{name}` is a single value, so there is no run to end",
			repeat.span,
			label = "`while` here",
			notes = ["a condition says how far a run of elements goes",
			         f"`T {name}[] while (...)` frames a run of them"],
		)

	if member.until is not None:
		raise error(
			f"`{name}` says twice where its run ends",
			repeat.span,
			label = "a condition and a delimiter",
			notes = ["`until` ends a run at a terminator standing where an "
			         "element would start; `while` ends it after an element "
			         "that fails a test",
			         "a run that stopped at whichever came first would be two "
			         "formats depending on the data"],
		)

	element = structs.get(member.type_ref.name)
	if element is None:
		raise error(
			f"`{name}` repeats `{member.type_ref.name}`, which is not a struct",
			repeat.span,
			label = "`while` here",
			notes = ["the condition reads a field of the element, so the "
			         "element has to have fields"],
		)

	# The condition compares *values*, and both gaps this closes were the
	# same acceptance from two sides. A string literal in the predicate
	# passed the front end and the C backend emitted a comparison against
	# the literal's address, calling a getter no delimited member has --
	# generated code that does not compile, found by writing an argv schema
	# whose run ends at `--` (26.124). And a reference to a delimited run
	# passed `_find_member`, though a byte run has no value to compare: that
	# is 26.113's rule, met in the condition language.
	for literal in _strings_in(repeat.predicate):
		raise error(
			"a run condition compares values, and a string is not one",
			literal.span,
			label = "no value to compare",
			notes = ["a delimited member is bytes, not a value: comparing it "
			         "to text is a job for the generated `_eq` helper, in "
			         "code that walks the run (project.md 26.124)",
			         "a condition may compare the element's integer fields "
			         "against numbers"],
		)

	compared = _labels_compared(repeat.predicate, element, structs, enums)
	for path in paths_in(repeat.predicate):
		# Before the check below, which reads only the last component: a
		# qualified path whose tail happens to be a field of the element
		# passed here and then reached a backend that cannot rewrite it,
		# raising `UnknownName` as a traceback -- the very complaint that
		# brought `remaining` here (26.253), still available under any
		# other spelling. So a path is followed, through structs the
		# element holds and through nothing else (26.1397).
		*steps, field = path.split(".")
		holder = element
		# `kind kind;`, a field named as its enum, holds no struct (26.2072).
		if len(steps) == 1 and steps[0] in enums \
				and _nested_struct(element, steps[0], structs) is None:
			if any(one.name == field for one in enums[steps[0]].members):
				if enums[steps[0]].width is None or path in compared:
					continue	# a label, which is its number (26.1970)
				raise error(
					f"`{path}` is bytes, which a run condition compares "
					"with a field of their enum alone",
					repeat.span,
					label = "no number to compare",
					notes = [f"`field == {path}`, or `!=`, where `field` is "
					         f"a `{steps[0]}` of at most eight bytes "
					         "(26.1970)"],
				)
			raise error(
				f"enum `{steps[0]}` has no member `{field}`", repeat.span,
				label = "unknown enum member",
				notes = ["members: " + ", ".join(
					one.name for one in enums[steps[0]].members)],
			)
		for step in steps:
			inside = _nested_struct(holder, step, structs)
			if inside is not None:
				holder = inside
				continue
			raise error(
				f"`{path}` is a qualified name, and a run condition names "
				f"the element's own fields",
				repeat.span,
				label = "not a field of the element",
				notes = [
					f"the condition is evaluated against one `"
					f"{member.type_ref.name}`, so its fields are named "
					f"without a qualifier: `{path.rpartition('.')[2]}`",
					f"`{holder.name}` holds no one struct named `{step}` to "
					"read it from",
				],
			)
		found = _find_member(holder, field)
		# Digits are one number, whatever ends them: HTTP's chunks stop at
		# the one whose size line says `0` (26.1401). A scaled one is a pair.
		number = getattr(found, "radix", None) is not None \
			and not getattr(found, "scaled", False)
		if found is not None and not number and path not in compared and (
				getattr(found, "until", None) is not None
				or getattr(found, "array", None) is not None):
			raise error(
				f"`{field}` is a run of bytes, which has no value a "
				"condition can compare",
				repeat.span,
				label = "not a single value",
				notes = ["the condition is evaluated over the element's "
				         "*values* -- its integer fields -- and a byte run "
				         "is not one (project.md 26.113)",
				         "end the run on a field that carries a value, or "
				         "with `until` and a terminator element",
				         "bytes that are one of a few spellings are such a "
				         "field once an enum names them, `enum tag_kind : "
				         'u8[4] { end = "IEND", default = pass }`, compared '
				         "as `tag_kind.end` (26.1970)"],
			)
		# A value the element names, which its getter holds to its width
		# before the condition reads it (26.2027).
		if found is None and holder is element \
				and field in {let.name for let in element.lets}:
			continue
		if found is None:
			raise error(
				f"`{holder.name}` has no field `{field}`",
				repeat.span,
				label = "not a field of the element",
				notes = _value_note(holder, field) or [
					f"the condition is evaluated against one `"
					f"{member.type_ref.name}`, not against `{struct.name}`",
					"a member of the enclosing struct is either placed after "
					"this run, which would be circular, or before it and "
					"unchanging, which reads as though the condition were "
					"evaluated once rather than per element",
				],
			)


def check_versions(schema: ast.Schema) -> None:
	"""`[since = N]` says a member arrived in version N (section 19.4).

	One rule carries the whole construct: **the versions across a struct's
	members must never decrease.** That is append-only, said structurally.

	Situ has no field numbers -- position carries identity (section 4) -- so a
	member inserted before an existing one moves every byte after it, and
	every deployed peer misreads the message. Elsewhere that is caught by
	`situc wire` after the fact; here it is refused, because a schema that
	says "this arrived in v2" is making a compatibility claim and the claim
	has to be true.
	"""
	from situc.versions import since_of

	for struct in schema.structs():
		version = _version_field(struct)
		members = [member for member in _walk_members(struct.members)
		           if isinstance(member, (ast.Field, ast.Reserved))]
		tagged  = [(member, _since_of(member)) for member in members]

		if not any(since is not None for _, since in tagged):
			# A struct that names a version field and has no `[since]` member
			# yet is the ordinary first revision of an extensible format --
			# the state every versioned schema is in before its first
			# extension. Refusing it would force the attribute to be added in
			# the same commit as the first new member, which is the commit
			# where its absence matters least and its presence is noisiest.
			if version is not None:
				_check_version_field(struct, version)
			continue

		if version is None:
			member = next(m for m, since in tagged if since is not None)
			raise error(
				f"`struct {struct.name}` has a versioned member and no version "
				f"field",
				member.span,
				label = "`[since]` here",
				notes = ["a reader has to know which version a message is "
				         "before it knows whether these bytes are present",
				         f"add `[version = f]` to `struct {struct.name}`, "
				         "naming the member that carries it"],
			)

		_check_version_field(struct, version)
		# EVERY member that occupies bytes, not only the fields: a tag, a
		# pad, a variant or an opaque region after a versioned member is
		# inserted before it as surely as a field is. Only fields were
		# ordered, so `sealed body { u8 a; u16 b [since = 2]; } tag u8
		# mac[4] covers(body);` was accepted with its minimum taken at
		# `b` -- two bytes -- while `mac` sat at a constant 4..8: Rust
		# panicked and C read past the view on a whole version-1 message
		# (26.772). A transparent block and an arm own no bytes.
		_check_append_only(struct, [
			(member, since_of(member))
			for member in _walk_members(struct.members)
			if not isinstance(member, (*TRANSPARENT_BLOCKS, ast.VariantArm))])
		_check_oldest(struct, version)
		_check_carried(schema, struct)


def _check_oldest(struct: ast.StructDecl, version: str) -> None:
	"""A record handed its version has something in every version (26.1793).

	With nothing of it in the first, an older message holds a record of no
	bytes, and a run of those has no second element to walk to: every reader
	takes a length of zero for the end. One that carries its own version
	always has that."""
	from situc.versions import since_of

	held = _find_member(struct, version)
	if not (isinstance(held, ast.Field) and held.parameter) or any(
			since_of(member) is None
			and not isinstance(member, (*TRANSPARENT_BLOCKS, ast.VariantArm))
			and not (isinstance(member, ast.Field) and member.parameter)
			for member in _walk_members(struct.members)):
		return
	raise error(
		f"`{struct.name}` has no member that every version has",
		struct.span,
		label = "of no bytes in version 1",
		notes = [f"`{version}` is an argument and no byte of it, so an older "
		         "message would hold a record of nothing, and a run of them "
		         "could not be walked",
		         "put the `[since]` on the member that holds the record"],
	)


def _check_carried(schema: ast.Schema, struct: ast.StructDecl) -> None:
	"""What a `[since]` member that is not one scalar cannot be yet.

	It is read as the arm of a variant over the version (`situc.versions`,
	26.1792), and these are what no backend keeps for such an arm. Refused
	with the reason rather than accepted and dropped, which is invariant 5.
	"""
	from situc.versions import one_scalar

	stated = {decl.name for decl in schema.decls
	          if isinstance(decl, ast.ConstDecl)}
	for member in _walk_members(struct.members):
		# No field, so nothing carries it: every reader stepped over as many
		# bytes as an older message's `n` says (26.1792).
		if isinstance(member, ast.Reserved) and _since_of(member) is not None \
				and (member.until is not None or member.array is not None
				     and (member.array.size is None
				          or set(paths_in(member.array.size)) - stated)):
			raise error(
				"a reserved run the message measures is not kept `[since]` for",
				member.span,
				label = f"`since = {_since_of(member)}` here",
				notes = ["it has no name for a reader to ask the version by: "
				         "declare a field, `u8 pad[n] [since = 2]`"],
			)

	enums   = {decl.name for decl in schema.enums()}
	carried = [member for member in _walk_members(struct.members)
	           if isinstance(member, ast.Field)
	           and _since_of(member) is not None
	           # One scalar placed elsewhere too: the least size of the struct
	           # had its width taken off, which nothing had put on (26.1847).
	           and (member.located is not None
	                or not one_scalar(member, enums))]
	if not carried:
		return

	apart = {id(member) for block in _walk_members(struct.members)
	         if isinstance(block, OPAQUE_BLOCKS)
	         for member in _walk_members(nested(block))}
	arms  = {id(held) for variant in _walk_members(struct.members)
	         if isinstance(variant, ast.Variant) and not variant.carried
	         for held in nested(variant)}
	for member in carried:
		because = _uncarried(member, schema, id(member) in apart,
		                     id(member) in arms)
		if because is None:
			continue
		what, notes = because
		raise error(
			f"`{member.name}` is {what}, which `[since]` is not kept for yet",
			member.span,
			label = f"`since = {_since_of(member)}` here",
			notes = notes,
		)

	names = {member.name: member for member in carried}
	for member in _walk_members(struct.members):
		if not isinstance(member, ast.Field):
			continue
		measured = _read_by(member)
		for path in [*measured, *_bounded_by(member)]:
			held = names.get(path.split(".")[0])
			if held is None or held is member:
				continue
			raise error(
				f"`{member.name}` is "
				f"{'measured' if path in measured else 'bounded'} by "
				f"`{path}`, of a member that is not in every version",
				member.span,
				label = f"reads `{path}`",
				notes = [f"`{held.name}` is `[since = {_since_of(held)}]` and "
				         "not one scalar: in an older message there is nothing "
				         "to read it from (26.1792)",
				         "measure it by a scalar, which may carry the same "
				         "`[since]`"],
			)


def _bounded_by(member: ast.Field) -> list[str]:
	"""The paths `[min]`, `[max]` and `[must_eq]` read."""
	return [path for attr in member.attrs
	        if attr.name in ("must_eq", "max", "min")
	        and attr.value is not None for path in paths_in(attr.value)]


def _read_by(member: ast.Field) -> list[str]:
	"""The paths a member's extent, place or arguments are computed from."""
	found: list[str] = []
	for held in (member.located,
	             member.array.size if member.array is not None else None,
	             member.until.cap if member.until is not None else None,
	             *(one.value for one in member.arguments)):
		if held is not None:
			found += paths_in(held)
	return found


def _uncarried(member: ast.Field, schema: ast.Schema, apart: bool,
		arm: bool) -> tuple[str, list[str]] | None:
	"""What the member is and why no reader keeps its version, or None."""
	if apart:
		return ("in a region of its own", [
			"what a codec writes or a seal opens is not the frame the version "
			"is in, so nothing in there can ask it",
			"put the region behind the version, or a scalar inside it"])
	if member.located is not None:
		return ("placed by `at`", [
			"it takes no bytes where it is declared, so an older message "
			"lacks the reference and not the member: give the field that "
			"places it the `[since]`"])
	if member.skip is not None:
		return ("read past what it skips", [
			"what precedes it is scanned for before the version is asked"])
	if member.until is not None and len(member.until.delimiters) > 1 \
			and member.radix is None:
		return ("ended by either of several delimiters", [
			"an arm's scan is for one"])
	if member.until is not None and (member.until.is_relaxed or any(
			attr.name in DELIMITER_ATTRS for attr in member.attrs)):
		return ("ended by a delimiter that may stand in it", [
			"the scan of an arm ends at the first delimiter, quoted or not"])
	for attr in member.attrs:
		if attr.name in ("trim", "case_insensitive") and member.radix is None:
			return (f"`[{attr.name}]`", [
				"an arm hands its bytes out as they stand, and nothing asks "
				"it for the value without the spelling"])
	bits = _element_bits(schema, member)
	if bits % 8 and member.array is not None and member.radix is None:
		return (f"a run of {bits}-bit elements", [
			"such a run ends between two bytes, and what a version brings is "
			"whole ones"])
	if arm and (member.repeat is not None or _held_struct(schema, member)
			and member.array is not None
			or member.type_ref.name in {one.name for one in schema.varints()}):
		return ("an arm of a variant of your own", [
			"the discriminant would have to be asked with the version, and "
			"this arm's elements are walked by neither",
			"put the variant in a struct of its own, `[since]` on that"])
	return None


def _held_struct(schema: ast.Schema, member: ast.Field) -> bool:
	return any(one.name == member.type_ref.name for one in schema.structs())


def _element_bits(schema: ast.Schema, member: ast.Field) -> int:
	"""How wide a scalar's or an enum's element is; 8 of anything else."""
	ref = member.type_ref
	for one in schema.enums():
		if one.name == ref.name:
			ref = one.backing
	return ref.scalar.bits if ref.scalar is not None else 8


def _check_version_field(struct: ast.StructDecl, version: str) -> None:
	held = _find_member(struct, version)
	if held is None:
		raise error(
			f"`{struct.name}` has no member `{version}`",
			struct.span,
			label = "no such version field",
			notes = ["`[version = f]` names a member of this struct"],
		)

	# `_find_member` walks every kind of member, and a version has to be one
	# that holds a number: a `variant` or a region has no value to read.
	if not isinstance(held, ast.Field) or held.array is not None \
			or not held.type_ref.is_scalar:
		raise error(
			f"`{version}` is not a single scalar, so it cannot say which "
			f"version this is",
			held.span,
			label = "the version field",
			notes = ["a version is one number, read before anything that "
			         "depends on it"],
		)

	# -1 was older than every version to Rust and Python and newer than all
	# of them to C and C++, which compare it unsigned (26.1841).
	scalar = held.type_ref.scalar
	why = None if scalar is None else \
		"is signed" if scalar.signed \
		or scalar.kind in (ScalarKind.SINT, ScalarKind.SFIXED) else \
		"has a fraction" if scalar.kind in (
			ScalarKind.FLOAT, ScalarKind.UFIXED) else None
	if why is not None:
		raise error(
			f"`{version}` {why}, so it cannot say which version this is",
			held.span,
			label = "the version field",
			notes = ["a version counts from 1, in whole numbers",
			         "an unsigned type of the same width reads the same "
			         "bytes, and every version there is"],
		)

	if _since_of(held) is not None:
		raise error(
			f"`{version}` decides which members are present, so it cannot be "
			f"one of them",
			held.span,
			label = "`[since]` on the version field",
			notes = ["a reader would have to know the version to find the "
			         "version"],
		)


def _check_append_only(struct: ast.StructDecl,
		tagged: Sequence[tuple[ast.Member, int | None]]) -> None:
	"""Versions never decrease, so nothing is ever inserted before anything.

	One with no version is in all of them, and the first may be 0, as OpenType
	counts: taken for version 1's it stood behind a `[since = 1]` member, where
	a message of version 0 had to reach it and was refused (26.2103)."""
	highest = 0
	for member, since in tagged:
		version = since or 0

		if version < highest:
			name = getattr(member, "name", "a reserved member")
			raise error(
				(f"`{name}` arrives in version {version}" if since else
				 f"`{name}` is in every version") +
				f", after a member that arrives in {highest}",
				member.span,
				label = f"`since = {version}` here" if since
					else "no `since` here",
				notes = [
					"situ has no field numbers: position carries identity "
					"(section 4), so a member added before an existing one "
					"moves every byte after it",
					"every version a member is added in must be at least the "
					"one before it -- which is append-only, and is the whole "
					"of what makes `[since]` a compatibility claim",
				],
			)
		highest = version


def _version_field(struct: ast.StructDecl) -> str | None:
	for attr in struct.attrs:
		if attr.name == "version" and isinstance(attr.value, ast.NameRef):
			return attr.value.name
	return None


def _since_of(member: ast.Member) -> int | None:
	for attr in getattr(member, "attrs", ()):
		if attr.name != "since":
			continue
		if not isinstance(attr.value, ast.IntLiteral) or attr.value.value < 1:
			raise error(
				"`since` takes a version number, counting from 1",
				attr.span,
				label = (f"version {attr.value.value} is before the first"
				         if isinstance(attr.value, ast.IntLiteral)
				         else "not a literal version number"),
				notes = ["`[since = 2]`: the version this member arrived in"],
			)
		return attr.value.value
	return None


def check_whens(schema: ast.Schema) -> None:
	"""A `when` is a predicate over ONE message, named once (0051).

	Three things have to hold, and each is a different kind of mistake. Every
	path has to name a struct and a member that exist, or the predicate
	cannot be evaluated at all. Every path has to name the SAME struct: a
	predicate over two messages is a relation and 0030 owns it, so reaching
	across here would be a second spelling of a construct that exists. And
	the names have to be distinct, because the name is what a consumer keys
	on -- two `when`s sharing one is two meanings behind one identity, which
	is exactly what the record's "identity is the contract" rules out.
	"""
	varints = {decl.name for decl in schema.varints()}
	structs = {decl.name: decl for decl in schema.structs()}
	# AN ENUM CONSTANT IS NOT A PATH, and it is spelled like one:
	# `kind.bye` parses as `Access(NameRef('kind'), 'bye')`, exactly as
	# `m.k` does, so every check below read it as a second message. A
	# `when` comparing a member against a named constant -- which is what
	# an enum is for -- was refused as "two messages, not one", and the
	# only spelling left was the bare number. Reported by bbq-predictor.
	enums = {decl.name: {member.name for member in decl.members}
	         for decl in schema.enums()}
	# A named constant is a number too, `s.len > max_len`, and was the second
	# message of every `when` that read one (26.1571).
	consts = {decl.name for decl in schema.decls
	          if isinstance(decl, ast.ConstDecl)} - set(structs)
	seen: dict[str, ast.When] = {}

	for held in schema.whens():
		if held.name in seen:
			raise error(
				f"`{held.name}` names two messages",
				held.span,
				label = "this name is already taken",
				notes = ["the name is what a consumer keys on, so two "
				         "messages behind one identity cannot be told apart "
				         "(0051)",
				         "the text may say anything; the name may not be "
				         "said twice"],
			)
		seen[held.name] = held

		owner: str | None = None
		# `size(s)` is the struct's own extent (26.981), so its argument is
		# a path with no member that is nonetheless a read of the message.
		# Counted rather than collected: `paths_in` folds a call's argument
		# into the list, and only that many bare names are measures.
		measures = sum(1 for call in _calls_in(held.expr)
		               if call.name in ("size", "offset")
		               and len(call.args) == 1
		               and isinstance(call.args[0], ast.NameRef)
		               and call.args[0].name in structs)
		for path in paths_in(held.expr):
			struct_name, _, field = path.partition(".")
			if path in consts:
				continue

			# The constant, handled before anything treats it as a view:
			# it names no member, so it is neither this `when`'s owner nor
			# a second one, and the struct checks below have nothing to
			# look up. `validate` reads it as the number it is.
			if struct_name in enums and struct_name not in structs:
				# The member still has to exist, and refusing it HERE is
				# the point: skipping the check outright let
				# `kind.farewell` reach the code generator, which raised
				# `UnknownName` as a traceback. That is the same failure
				# the `_conditional_holder` note below records being
				# refused for -- "all four backends raised `UnknownName`
				# out of the code generator instead" -- met again one
				# construct over, and section 17.0 is why it cannot stand:
				# a crash is not a diagnostic.
				if field and field not in enums[struct_name]:
					known = ", ".join(sorted(enums[struct_name])) or "none"
					raise error(
						f"`{struct_name}` has no member `{field}`",
						held.span,
						label = "no such enum member",
						notes = [f"`{struct_name}` is an enum, and its "
						         f"members are: {known}",
						         "an enum constant in a `when` is read as "
						         "the number it stands for, so a name that "
						         "is not one cannot be read at all"],
					)
				# A byte enum's member is a spelling, with no number for an
				# expression to read: it was a traceback here (26.917).
				# `check_when_fourccs` has refused every use but a
				# comparison with a field of the enum (26.1471).
				continue

			if owner is None:
				owner = struct_name
			elif struct_name != owner:
				raise error(
					f"`{held.name}` names members of `{owner}` and "
					f"`{struct_name}`",
					held.span,
					label = "two messages, not one",
					notes = ["a `when` is evaluated against one view, in "
					         "`validate`, so every path it reads has to be "
					         "in that view (0051)",
					         "a predicate over two messages is a `relation`, "
					         "which takes them as parameters in temporal "
					         "order (0030)"],
				)

			struct = structs.get(struct_name)
			if struct is None:
				raise error(
					f"unknown struct `{struct_name}`",
					held.span,
					label = "no such struct",
					notes = ["a `when` is evaluated against a view of one "
					         "struct, so the members it reads have to be in "
					         "one"],
				)
			# A struct's bare name is no value: it passed, having no field
			# to step to, and all four backends raised `UnknownName` out of
			# the code generator for it -- the crash this function's enum
			# note records, by a third route (26.979). `size(s)` measures
			# the struct, and `resolve` asks whether it can be measured.
			if not field and measures:
				# Every renderer strips `s.` before reading a path, so a
				# member named `s` and the struct would be one name there.
				if _find_member(struct, struct_name) is not None:
					raise error(
						f"`size({struct_name})` or `offset({struct_name})` "
						f"could be the struct or its member `{struct_name}`",
						held.span,
						label = "two things of one name",
						notes = ["rename the member to measure the struct"],
					)
				measures -= 1
				continue
			if not field:
				raise error(
					f"`{struct_name}` is a struct, and a `when` reads its "
					"members",
					held.span,
					label = "not a member of the message",
					notes = ["name a member, `s.m`, measure one, `size(s.m)`, "
					         "or measure the struct, `size(s)` (0051)"],
				)
			# A `let` of the struct, which is a value of the view as a field
			# is: the README says one is usable by any expression after it,
			# and a `when` refused it as a field that does not exist (26.1102).
			if field in {let.name for let in struct.lets}:
				continue
			# An element's member, `rules[].right`, which a rule over a
			# run's elements reads (rules over lists, 2026-11-24): the run
			# a member of this struct, of structs, and the rest a member of
			# the element as any path is of its struct.
			if "[]" in field:
				run_name, _, rest = field.partition("[]")
				run = _find_member(struct, run_name)
				element = structs.get(run.type_ref.name) \
					if isinstance(run, ast.Field) else None
				if run is None or element is None \
						or not isinstance(run, ast.Field) \
						or (run.array is None and run.until is None
						    and run.repeat is None):
					raise error(
						f"`{held.name}` reads `{path}`, and `{run_name}` "
						"is not a run of structs",
						held.span, label = "nothing to take elements of",
						notes = ["a rule over a run's elements reads each "
						         "element's own members: `any(r in s.rules: "
						         "r.kind == 3)`"])
				rest = rest.lstrip(".")
				if not rest or "[" in rest:
					raise error(
						f"`{held.name}` reads `{path}`, which is not a "
						f"member of `{element.name}`",
						held.span, label = "name a member of the element")
				# A value the element names, as of the struct's own above
				# (26.2027).
				if rest in {let.name for let in element.lets}:
					continue
				_no_float(*_step_through(structs, element, rest, held,
				                         path), held, path)
				continue
			reached = _step_through(structs, struct, field, held, path)
			_no_float(*reached, held, path)
			holder = _conditional_holder(*reached)
			if holder is not None:
				raise error(
					f"`{held.name}` reads `{path}`, which is inside "
					f"{holder}",
					held.span,
					label = f"`{field}` is not readable from a view of "
					        f"`{struct_name}`",
					notes = [
						"a `when` is evaluated in `validate`, against the "
						"whole view, so every path it reads has to be "
						"readable there without asking anything first "
						"(0051)",
						"until this was refused, all four backends raised "
						"`UnknownName` out of the code generator instead: "
						"the map printed the path and nothing could emit "
						"the check (26.439)",
						"move the predicate to a member the view can read, "
						"or constrain the field where it is declared with "
						"`[min]`, `[max]` or `[must_eq]`",
					],
				)

		if owner is None:
			raise error(
				f"`{held.name}` reads no member of any message",
				held.span,
				label = "a predicate over nothing",
				notes = ["a `when` says something about a message, so it has "
				         "to read one: `when p.mode == 3 note ...` (0051)",
				         "a statement that does not depend on the bytes is "
				         "either always true or always false, and either way "
				         "it is not about this message"],
			)


def check_invariants(schema: ast.Schema) -> None:
	"""An invariant names one field to maintain and what it derives from.

	Both halves have to be real and both have to be in the same struct: an
	invariant is a statement about one frame's bytes, and one that reached
	across structs would have no view to evaluate itself against.
	"""
	structs = {decl.name: decl for decl in schema.structs()}

	named   = {*structs, *(decl.name for decl in schema.enums())}

	for invariant in schema.invariants():
		struct_name, _, field = invariant.derived.partition(".")

		if not field:
			raise error(
				f"`{invariant.derived}` is not a field path",
				invariant.span,
				label = "expected `struct.field`",
				notes = ["an invariant maintains one field of one struct, so it "
				         "names both: `invariant s.total == size(s.body);`"],
			)

		struct = structs.get(struct_name)
		if struct is None:
			raise error(
				f"unknown struct `{struct_name}`",
				invariant.span,
				label = "no such struct",
				notes = ["an invariant is evaluated against a view of one "
				         "struct, so the field it maintains has to be in one"],
			)

		if _find_member(struct, field) is None:
			raise error(
				f"`{struct_name}` has no field `{field}`",
				invariant.span,
				label = "no such field",
				notes = [f"the invariant would maintain a field that does not "
				         f"exist, so nothing would keep it true"],
			)

		# One number: a recompute wrote the first byte of a run, and said the
		# message may be sent (26.2126).
		maintained = _find_member(struct, field)
		if isinstance(maintained, ast.Field) and maintained.radix is None \
				and (maintained.array is not None
				     or maintained.until is not None
				     or maintained.repeat is not None):
			raise error(
				f"`{invariant.derived}` is a run, and an invariant maintains "
				"one number",
				invariant.span,
				label = "maintains a run",
				notes = ["what the message works out, a size, an offset or a "
				         "count, is one number, and a field holds it"],
			)
		if isinstance(maintained, ast.Field) \
				and maintained.type_ref.name in ("f16", "f32", "f64"):
			raise error(
				f"`{invariant.derived}` is a floating-point number, and an "
				"invariant maintains a whole one",
				invariant.span,
				label = "maintains a whole number",
				notes = ["a size, an offset and a count are whole, and one "
				         "past what the field tells apart would be another: "
				         "`u32` holds them"],
			)

		if isinstance(maintained, ast.Field) and maintained.located is not None:
			raise error(
				f"`{invariant.derived}` is placed by `at`, and an invariant "
				"maintains a field of its own struct's bytes",
				invariant.span,
				label = "no setter reaches it, and no recompute would",
				notes = ["put the field in a struct and place that, "
				         "`held x at offset;`, with the invariant on the "
				         "field there (26.2134)"],
			)
		if isinstance(maintained, ast.Field) \
				and maintained.type_ref.name in named:
			raise error(
				f"`{invariant.derived}` is a `{maintained.type_ref.name}`, and "
				"an invariant maintains a number",
				invariant.span,
				label = "maintains what has names or members of its own",
				notes = ["a size, an offset or a count is a number whatever "
				         "it is, and a plain `u8` or `u32` holds it"],
			)

		for path in paths_in(invariant.expr):
			other, _, name = path.partition(".")
			if other != struct_name:
				raise error(
					f"`{path}` is not a field of `{struct_name}`",
					invariant.span,
					label = "outside the struct this invariant maintains",
					notes = [
						"an invariant is evaluated against one view, and a "
						"field of another struct is not reachable from it",
						f"every path in the expression must start `{struct_name}.`",
					],
				)
			# The struct's own name has no value: `s.len == s` was taken
			# and maintained nothing, and `size(s)` crashed four backends.
			if not name:
				if _names_itself_only_to_measure(invariant.expr, struct_name):
					continue
				raise error(
					f"`{struct_name}` is a struct, and an invariant derives "
					"from its fields",
					invariant.span,
					label = "not a field of the struct",
					notes = ["name a field, `s.m`, measure one, "
					         "`size(s.m)`, or measure the struct, "
					         f"`size({struct_name})`"],
				)
			if _find_member(struct, name) is None:
				raise error(
					f"`{struct_name}` has no field `{name}`",
					invariant.span,
					label = "no such field",
					notes = ["the invariant would depend on a field that does "
					         "not exist"],
				)

		if invariant.derived in paths_in(invariant.expr):
			raise error(
				f"`{invariant.derived}` derives from itself",
				invariant.span,
				label = "circular",
				notes = ["recomputing it would read the value it is about to "
				         "write, so it would hold whatever it already held"],
			)

		_check_invariant_calls(invariant)
		for call in _calls_in(invariant.expr):
			for path in paths_in(call) if call.name == "count" else ():
				counted = _find_member(struct, path.partition(".")[2])
				if isinstance(counted, ast.Field) and counted.array is None \
						and counted.until is None and counted.repeat is None \
						or isinstance(counted, ast.Variant):
					raise error(
						f"`{path}` is not a run, and `count` says how many "
						"elements a run has",
						call.span,
						label = "one member, not a run",
						notes = [f"`size({path})` is how many bytes it has"],
					)
		_check_invariant_reads(invariant, invariant.expr)


def _names_itself_only_to_measure(expr: ast.Expr, name: str) -> bool:
	"""Whether `s` stands in the expression only as `size(s)` (26.2124)."""
	if isinstance(expr, ast.Call):
		return expr.name == "size" and len(expr.args) == 1 \
			and isinstance(expr.args[0], (ast.NameRef, ast.Access)) \
			or name not in [path for arg in expr.args
			                for path in paths_in(arg)]
	if isinstance(expr, ast.Binary):
		return _names_itself_only_to_measure(expr.left, name) \
			and _names_itself_only_to_measure(expr.right, name)
	if isinstance(expr, ast.Unary):
		return _names_itself_only_to_measure(expr.operand, name)
	return not (isinstance(expr, ast.NameRef) and expr.name == name)


def _check_invariant_reads(invariant: ast.Invariant, expr: ast.Expr) -> None:
	"""An invariant asks where members are and how large, not what they hold.

	`s.total == s.a + s.b` was taken: no language could recompute it, so a
	message written through `a` was stale for good, and `validate` did not
	ask it, so a `total` that disagreed was read as sound (26.1759).
	"""
	from situc.unparse import expr_to_source

	if isinstance(expr, ast.Binary):
		_check_invariant_reads(invariant, expr.left)
		_check_invariant_reads(invariant, expr.right)
	elif isinstance(expr, ast.Unary):
		_check_invariant_reads(invariant, expr.operand)
	elif isinstance(expr, (ast.NameRef, ast.Access)):
		held = expr_to_source(expr)
		raise error(
			f"an invariant cannot read what `{held}` holds",
			invariant.span,
			label = "a value, not a layout question",
			notes = [f"`size({held})`, `count({held})` and `offset({held})` "
			         "are what an invariant asks",
			         "a relation between values is a rule, asked of every "
			         f"message read: `when {invariant.derived} != "
			         f"{expr_to_source(invariant.expr)} refuse NAME \"...\";`"])


#: What each form of a replay window states (26.1120), and the rest each
#: may also say.
REPLAY_COUNTER = {"counter", "window"}
REPLAY_NONCE   = {"nonce", "expires", "ahead", "unit"}
REPLAY_UNITS   = {"ns", "us", "ms", "s"}


def _expiry_time(schema: ast.Schema, decl: ast.Replay | ast.Reassemble,
                 said: dict[str, ast.Attr]) -> object:
	"""The time a kernel's `expires` field states, held to the kernel
	(26.1165 step 3): an expiry is an instant, and a kernel's own `unit`
	is the field's or refused, never converted behind the reader's back.
	None where the field states no time, and the kernel's `unit` is then
	the only word on the clock."""
	from situc.relation import paths_in
	from situc.timespec import (constant_env, field_time, stated_unit)
	held = said.get("expires")
	if held is None or held.value is None:
		return None
	paths = paths_in(held.value)
	if len(paths) != 1:
		return None
	spec = field_time(schema, decl.param.type_name, paths[0],
	                  constant_env(schema))
	if spec is None:
		return None
	if spec.kind != "time":
		raise error(f"`{paths[0]}` is a duration, and an expiry is an "
		            "instant", held.span, label="here",
		            notes=["the field says `[time = UNIT, epoch = EPOCH]` "
		                   "for a deadline"])
	if spec.calendar or spec.scale:
		raise error(f"`{paths[0]}` counts {spec.unit()}s, and a clock "
		            "counts a fixed unit", held.span, label="here",
		            notes=["a month is no fixed number of seconds, so no "
		                   "deadline is a whole number of them from now"])
	own = stated_unit(decl)
	if own is not None and (own.numerator, own.denominator) \
			!= (spec.numerator, spec.denominator):
		raise error(f"`unit = {own.unit()}` is not the unit `{paths[0]}` "
		            f"counts in, {spec.unit()}", said["unit"].span,
		            label="here",
		            notes=["the field says what both peers read; leave "
		                   "`unit` out and the clock is the field's"])
	return spec


def check_replays(schema: ast.Schema) -> None:
	"""A replay window states one form whole, and nothing that cannot hold.

	Each refusal is a rule fuzznet's review of the design asked for: the
	counter form keyed by nothing but the state the caller hands over, a
	window of 1 to 64 counters (one word of bitmap), a nonce form whose
	horizon is stated -- `ahead = 0` would make forgetting the field the
	unbounded case -- and a clock unit both peers can read off the schema.
	"""
	structs = {decl.name for decl in schema.structs()}
	for replay in schema.replays():
		said  = {attr.name: attr for attr in replay.attrs}
		where = replay.span
		if replay.param.type_name not in structs:
			raise error(f"`{replay.name}` reads a `{replay.param.type_name}`, "
			            "which is not a struct of this schema", where,
			            label="here")
		counter = REPLAY_COUNTER & set(said)
		# `capacity` is the nonce form's, and optional: the table is the
		# consumer's, sized by its own admitted rate (fuzznet, inbox
		# 20261120T1900Z); stated, it is the smallest table allowed. Like
		# `expiry` it does not decide the form, and is refused below on a
		# counter window with a reason of its own.
		nonce   = REPLAY_NONCE & set(said)
		if counter and nonce or not counter and not nonce:
			raise error(
				f"`{replay.name}` must be one form of replay window",
				where, label="here",
				notes=["a counter window: `[counter = m.seq, window = 64]`",
				       "a nonce set: `[nonce = m.nonce, expires = m.exp, "
				       "ahead = 30000, unit = ms]`"])
		needed = REPLAY_COUNTER if counter else REPLAY_NONCE
		if not counter and _expiry_time(schema, replay, said) is not None:
			needed = needed - {"unit"}
		missing = sorted(needed - set(said))
		if missing:
			raise error(f"`{replay.name}` does not state "
			            f"{', '.join(f'`{one}`' for one in missing)}",
			            where, label="here")
		if "capacity" in said and counter:
			raise error(f"`{replay.name}` is a counter window, whose state "
			            "is one word and has no capacity", said["capacity"].span,
			            label="here")
		if "expiry" in said and counter:
			raise error(f"`{replay.name}` is a counter window and has no "
			            "expiry to rule on", said["expiry"].span,
			            label="here")
		for key in ("counter", "nonce", "expires"):
			if key not in said:
				continue
			from situc.relation import paths_in
			held = said[key].value
			paths = paths_in(held) if held is not None else []
			if len(paths) != 1 or paths[0].split(".")[0] != replay.param.name \
					or "." not in paths[0]:
				raise error(f"`{key}` names a field of `{replay.param.name}`, "
				            f"as `{replay.param.name}.field`",
				            said[key].span, label="here")
		numbers = {"window": (1, 64), "capacity": (1, 1 << 20),
		           "ahead": (1, (1 << 63) - 1)}
		for key, (low, high) in numbers.items():
			if key not in said:
				continue
			value = getattr(said[key].value, "value", None)
			if not isinstance(value, int) or not low <= value <= high:
				raise error(f"`{key}` is a number from {low} to {high}",
				            said[key].span, label="here",
				            notes=["`ahead = 0` is refused: the horizon is "
				                   "what keeps a frame from pinning a slot "
				                   "for a century, and leaving it out must "
				                   "not be the unbounded case"]
				            # Only for the value it explains: a horizon
				            # past the range is refused for its size,
				            # and fuzznet read this note under 2^64-1 as
				            # a wrap to zero (inbox 20261124T0403Z).
				            if key == "ahead" and isinstance(value, int)
				            and value < low else [])
		for key, allowed in (("unit", REPLAY_UNITS),
		                     ("expiry", {"required", "optional", "caller"})):
			if key not in said:
				continue
			value = getattr(said[key].value, "name", None)
			if value not in allowed:
				raise error(f"`{key}` is one of "
				            f"{', '.join(sorted(allowed))}",
				            said[key].span, label="here")


def check_reassemblies(schema: ast.Schema) -> None:
	"""A reassembly states where a piece sits and every bound, and keys a
	message by a relation over two of the datagram it reads (26.1123).

	Every bound is required rather than defaulted: what is held in flight
	is exactly what an attacker opening messages and never finishing them
	gets to spend, so situ supplies no number for it."""
	structs   = {decl.name for decl in schema.structs()}
	relations = {decl.name: decl for decl in schema.relations()}
	from situc.relation import paths_in
	for held in schema.reassemblies():
		said  = {attr.name: attr for attr in held.attrs}
		where = held.span
		if held.param.type_name not in structs:
			raise error(f"`{held.name}` reads a `{held.param.type_name}`, "
			            "which is not a struct of this schema", where,
			            label="here")
		relation = relations.get(held.relation)
		if relation is None:
			raise error(f"`{held.name}` is keyed `by {held.relation}`, which is "
			            "not a relation of this schema", where, label="here")
		if any(param.type_name != held.param.type_name
		       for param in relation.params):
			raise error(
				f"`{held.relation}` is not a relation between two "
				f"`{held.param.type_name}`", where, label="here",
				notes=["a reassembly holds each later piece to the first with "
				       "the relation's own `must`s, so both of its messages "
				       "are the datagram the pieces arrive in"])
		clock   = _expiry_time(schema, held, said)
		missing = [key for key in ("index", "count", "piece", "messages",
		                           "bytes", "timeout", "unit")
		           if key not in said
		           and not (key == "unit" and clock is not None)]
		if missing:
			raise error(
				f"`{held.name}` states no `{missing[0]}`", where,
				label=f"`{missing[0]}` is missing",
				notes=["situ supplies no number for what is held in flight: "
				       "it is what a sender who never finishes a message gets "
				       "to spend"] if missing[0] in ("messages", "bytes",
				                                     "timeout")
				else ["`timeout` and any `expires` field count in the "
				      "clock's unit, so it is stated where both peers read "
				      "it, as a replay window's is: `unit = ms`"]
				if missing[0] == "unit" else [])
		for key in ("index", "count", "piece"):
			value = said[key].value
			paths = paths_in(value) if value is not None else []
			if len(paths) != 1 or "." not in paths[0] \
					or paths[0].split(".")[0] != held.param.name:
				raise error(f"`{key}` names a field of `{held.param.name}`, "
				            f"as `{held.param.name}.field`", said[key].span,
				            label="here")
		for key, (low, high) in {"messages": (1, 1 << 16),
		                         "bytes": (1, 1 << 31),
		                         "timeout": (1, (1 << 63) - 1)}.items():
			value = getattr(said[key].value, "value", None)
			if not isinstance(value, int) or not low <= value <= high:
				raise error(f"`{key}` is a number from {low} to {high}",
				            said[key].span, label="here")
		if "unit" in said and getattr(said["unit"].value, "name", None) \
				not in REPLAY_UNITS:
			raise error(f"`unit` is one of {', '.join(sorted(REPLAY_UNITS))}",
			            said["unit"].span, label="here")
		# `per` and `per_max` (fuzznet, inbox 20261122T1804Z): how many
		# messages one value of a key field may hold at once -- one sender
		# opening messages it never finishes cannot take every slot.
		if ("per" in said) != ("per_max" in said):
			there = said.get("per") or said["per_max"]
			raise error("`per` and `per_max` are stated together", there.span,
			            label="here",
			            notes=["`per` names the key field a cap is counted by,"
			                   " and `per_max` how many messages one value of"
			                   " it may hold at once"])
		if "per" in said:
			value = said["per"].value
			paths = paths_in(value) if value is not None else []
			if len(paths) != 1 or "." not in paths[0] \
					or paths[0].split(".")[0] != held.param.name:
				raise error(f"`per` names a field of `{held.param.name}`, as "
				            f"`{held.param.name}.field`", said["per"].span,
				            label="here")
			most = getattr(said["per_max"].value, "value", None)
			limit = getattr(said["messages"].value, "value", 0)
			if not isinstance(most, int) or not 1 <= most <= limit:
				raise error(f"`per_max` is a number from 1 to `messages`, "
				            f"{limit}", said["per_max"].span, label="here")
		# `count_max` (fuzznet, 2026-11-23): the most pieces one message
		# has. Without it a piece may be a byte, so a slot keeps a mark a
		# byte of capacity; with it, a mark a piece.
		if "count_max" in said:
			most = getattr(said["count_max"].value, "value", None)
			room = (getattr(said["bytes"].value, "value", 0)
			        // getattr(said["messages"].value, "value", 1))
			if not isinstance(most, int) or not 1 <= most <= room:
				raise error(f"`count_max` is a number from 1 to a slot's "
				            f"bytes, {room}", said["count_max"].span,
				            label="here",
				            notes=["a piece holds a byte at least, so a slot "
				                   "never holds more pieces than bytes"])
		if "expires" in said:
			value = said["expires"].value
			paths = paths_in(value) if value is not None else []
			if len(paths) != 1 or "." not in paths[0] \
					or paths[0].split(".")[0] != held.param.name:
				raise error(f"`expires` names a field of `{held.param.name}`, "
				            f"as `{held.param.name}.field`",
				            said["expires"].span, label="here")
		unknown = sorted(set(said) - {"index", "count", "piece", "messages",
		                              "bytes", "timeout", "unit", "per",
		                              "per_max", "expires", "count_max"})
		if unknown:
			raise error(f"unknown attribute `{unknown[0]}` on a reassembly",
			            said[unknown[0]].span, label="here")


def check_relations(schema: ast.Schema) -> None:
	"""A relation is two named views and what must hold between them (26.95).

	Everything asked here is decidable from names and structure, which is what
	keeps it in phase 1: both parameters name real structs, every path is
	rooted at one of them, and every component of a path names a member the
	struct at that point actually has. Whether the two sides of a comparison
	are *comparable* is a resolved-layout question and is asked later.
	"""
	structs  = {decl.name: decl for decl in schema.structs()}
	imported = any(isinstance(decl, ast.ImportDirective) for decl in schema.decls)

	for relation in schema.relations():
		params: dict[str, ast.RelationParam] = {}
		for param in relation.params:
			if param.name in params:
				raise error(
					f"`{param.name}` is already a parameter of this relation",
					param.span,
					label = "duplicate parameter name",
					notes = ["the body tells the two messages apart by name, so "
					         "they need different ones -- `request` and "
					         "`response` rather than two of either"],
				)
			params[param.name] = param

			if not imported and param.type_name not in structs:
				raise error(
					f"unknown struct `{param.type_name}`",
					param.span,
					label = "no such struct",
					notes = ["a relation parameter is a view of a struct "
					         "declared in this schema"],
				)

		if not relation.body:
			raise error(
				f"`{relation.name}` states nothing about its two messages",
				relation.span,
				label = "empty relation body",
				notes = ["a relation with no `must` generates a predicate that "
				         "is true of every pair, which is the same as not "
				         "having written it"],
			)

		for must in relation.body:
			_check_must(relation, must, params, structs, imported)

		_check_exchange_policy(relation)
		_check_after(relation, structs, imported)


def _check_after(relation: ast.Relation, structs: dict[str, ast.StructDecl],
		imported: bool) -> None:
	"""`[after = REGION]` names a `sealed` region of the reply's struct.

	The table's match then takes that region's gate, which only a verified
	open hands out, so a reply nobody verified cannot end an exchange
	(26.1122). Any other region has no gate to take, and a name that is not
	the reply's would gate nothing.
	"""
	held = next((attr for attr in relation.attrs if attr.name == "after"),
	            None)
	if held is None:
		return
	region = getattr(held.value, "name", None)
	if not isinstance(region, str) or len(relation.params) != 2:
		raise error(
			"`after` needs the name of a sealed region",
			held.span,
			label = "expected a region's name",
			notes = ["`[after = sealed]` matches a reply only through the "
			         "gate its tag's verification hands out (26.1122)"],
		)
	reply = relation.params[1]
	struct = structs.get(reply.type_name)
	if struct is None:
		if imported:
			return
		raise error(f"unknown struct `{reply.type_name}`", reply.span,
		            label = "no such struct")
	if not any(isinstance(member, ast.Sealed) and member.name == region
	           for member in struct.members):
		raise error(
			f"`{reply.type_name}` has no sealed region `{region}`",
			held.span,
			label = f"`after` names a region of `{reply.name}`",
			notes = ["only a `sealed` region has a gate: its open is what "
			         "says the tag verified, and the match takes that gate "
			         "(26.1122)",
			         "the region is a member of the reply's own struct, "
			         "where its open is generated"],
		)


#: What an exchange may state about its own timing (26.98). Shape in the
#: schema and the value overridable at invocation, per decision 0032: both
#: endpoints must agree on the shape, and only the number is a deployment's.
POLICY_ATTRS = {"timeout_ms", "retries"}


def _check_exchange_policy(relation: ast.Relation) -> None:
	"""A retransmission policy is stated whole or not at all.

	Half of one is the dangerous shape. `retries = 3` with no timeout says
	retransmit three times and never says when, so a generator would have to
	invent an interval -- and a timeout situ chose rather than the protocol
	is exactly the "no behaviour the schema did not state" non-goal.
	"""
	stated = {attr.name: attr for attr in relation.attrs
	          if attr.name in POLICY_ATTRS}
	if not stated:
		named = next((attr.name for attr in relation.attrs
		              if attr.name in ("resend_ms", *PART_ATTRS)), None)
		if named is not None:
			raise error(
				f"`{named}` with no retransmission policy",
				relation.span,
				label = "`timeout_ms` and `retries` are missing",
				notes = ["a resend interval divides a policy's total wait, "
				         "so it needs the policy it divides"],
			)
		return

	missing = POLICY_ATTRS - set(stated)
	if missing:
		name = next(iter(missing))
		raise error(
			f"`{relation.name}` states half a retransmission policy",
			relation.span,
			label = f"`{name}` is missing",
			notes = [
				"an exchange that retries without saying when, or waits "
				"without saying how often, leaves the other half for the "
				"generator to invent",
				"situ supplies no default here: a timeout it chose rather "
				"than the protocol is behaviour the schema did not state",
			],
		)

	for name, attr in stated.items():
		value = getattr(attr.value, "value", None)
		if not isinstance(value, int):
			raise error(
				f"`{name}` needs a number",
				attr.span,
				label = "expected an integer",
				notes = ["a deployment may override the value at `situc` "
				         "invocation; the schema states the default"],
			)
		if value <= 0:
			raise error(
				f"`{name}` is {value}",
				attr.span,
				label = "expected a positive number",
				notes = ["a zero timeout retransmits without waiting and a "
				         "zero retry count is an exchange with no policy, "
				         "which is what stating none already says"],
			)

	# A resend interval beside the policy (26.1039): `timeout_ms` is then the
	# whole exchange's wait, and fuzznet's is "every 600 ms, at most 3
	# times, and give up at 3 s whatever happened". It needs the policy it
	# divides, and an interval no shorter than the total resends nothing.
	resend = next((attr for attr in relation.attrs
	               if attr.name == "resend_ms"), None)
	if resend is None:
		_check_part_schedule(relation, None, 0)
		return
	interval = getattr(resend.value, "value", None)
	total    = getattr(stated["timeout_ms"].value, "value", 0)
	if not isinstance(interval, int) or interval <= 0:
		raise error(
			"`resend_ms` needs a positive number",
			resend.span,
			label = "expected a positive integer",
			notes = ["it is how long to wait before each retransmission"],
		)
	if interval >= total:
		raise error(
			f"`resend_ms` is {interval} and the whole exchange waits "
			f"{total}",
			resend.span,
			label = "no shorter than `timeout_ms`",
			notes = ["with `resend_ms`, `timeout_ms` is the total wait, so "
			         "an interval at least that long never resends",
			         "without it, `timeout_ms` is each attempt's wait"],
		)
	_check_part_schedule(relation, resend, total)


#: A second schedule, for once part of the reply is held (fuzznet's sec
#: 1168): stated together, and only beside `resend_ms`, whose total wait
#: still ends the exchange.
PART_ATTRS = ("resend_part_ms", "retries_part")


def _check_part_schedule(relation: ast.Relation, resend: ast.Attr | None,
		total: int) -> None:
	"""`resend_part_ms` and `retries_part`, whole and beside `resend_ms`."""
	stated = {attr.name: attr for attr in relation.attrs
	          if attr.name in PART_ATTRS}
	if not stated:
		return
	if resend is None:
		raise error(
			"a part schedule with no `resend_ms`",
			next(iter(stated.values())).span,
			label = "`resend_ms` is missing",
			notes = ["the part schedule replaces `resend_ms` once part of the "
			         "reply is held, so it needs the one it replaces -- and "
			         "the total wait `resend_ms` makes of `timeout_ms`"],
		)
	missing = [name for name in PART_ATTRS if name not in stated]
	if missing:
		raise error(
			f"`{relation.name}` states half a part schedule",
			relation.span,
			label = f"`{missing[0]}` is missing",
			notes = ["how soon and how often are one schedule: either alone "
			         "leaves the other for the generator to invent"],
		)
	for name, attr in stated.items():
		value = getattr(attr.value, "value", None)
		if not isinstance(value, int) or value <= 0:
			raise error(
				f"`{name}` needs a positive number",
				attr.span,
				label = "expected a positive integer",
				notes = ["`retries_part` bounds every resend once part is "
				         "held, the ones already sent included"],
			)
	interval = stated["resend_part_ms"].value.value  # type: ignore[union-attr]
	if interval >= total:
		raise error(
			f"`resend_part_ms` is {interval} and the whole exchange waits "
			f"{total}",
			stated["resend_part_ms"].span,
			label = "no shorter than `timeout_ms`",
			notes = ["an interval at least the total wait never resends"],
		)


def _check_must(relation: ast.Relation, must: ast.Must,
		params: dict[str, ast.RelationParam], structs: Structs,
		imported: bool) -> None:
	"""One constraint: rooted at the parameters, and naming members they have."""
	offered = ", ".join(f"`{name}`" for name in params)
	named: set[str] = set()

	for path in paths_in(must.expr):
		root, _, rest = path.partition(".")
		param = params.get(root)

		if param is None:
			raise error(
				f"`{root}` is not a message this relation was given",
				must.span,
				label = "unknown parameter",
				notes = [
					f"the parameters are {offered}",
					"a relation reads only the two views it is handed: it holds "
					"no state and cannot reach a message it was not passed",
				],
			)

		named.add(root)

		if not rest:
			raise error(
				f"`{root}` is a whole message, not a value",
				must.span,
				label = "expected a field of it",
				notes = [f"name a member: `{root}.some_field`"],
			)

		if not imported:
			_check_path_members(root, rest, param, must, structs)

	if len(named) < 2:
		raise error(
			"this `must` reads one message, so it is not a relation",
			must.span,
			label = "names only one of the two",
			notes = [
				"a constraint within a single message belongs on the member as "
				"`[must_eq]`, or beside the schema as a `require`",
				"put there it is checked whenever that message is validated; "
				"put here it is checked only when somebody happens to evaluate "
				"a pair, which is strictly less often",
			],
		)


def _check_path_members(root: str, rest: str, param: ast.RelationParam,
		must: ast.Must, structs: Structs) -> None:
	"""Walk `head.msg` through the struct types, refusing the first name absent.

	Resolution stops without complaint wherever the table runs out -- a scalar,
	or a type this file does not declare -- because a name that cannot be
	looked up is not a name that has been shown wrong.
	"""
	struct: ast.StructDecl | None = structs.get(param.type_name)
	walked = root

	for step in rest.split("."):
		if struct is None:
			return

		# `groups[]` is a rule's element of the run `groups` (26.1511):
		# the walk goes on in the element's struct.
		component = step.removesuffix("[]")
		member = _find_member(struct, component)
		if member is None:
			raise error(
				f"`{struct.name}` has no member `{component}`",
				must.span,
				label = f"in `{walked}.{component}`",
				notes = _value_note(struct, component)
				or [f"`{param.name}` is a view of `{param.type_name}`"],
			)

		walked = f"{walked}.{component}"
		# Placed by `at`: the relation reads its parameter's frame, and a
		# located member is not in it. `must b.id == a.v` with `v` located
		# built a `_converse.h` calling a `_v_get` nobody emits.
		if getattr(member, "located", None) is not None:
			raise error(
				f"`{walked}` is placed by `at`",
				must.span,
				label = f"`{component}` is not in the frame `{param.name}` views",
				notes = ["a relation reads each message's frame, and a "
				         "located member is wherever the message puts it "
				         "(9.8)"],
			)
		type_ref = getattr(member, "type_ref", None)
		struct = (None if type_ref is None or type_ref.is_scalar
		          else structs.get(type_ref.name))


def _check_invariant_calls(invariant: ast.Invariant) -> None:
	"""Every call on the right side names something an invariant may ask.

	Refused here rather than left to the backends. A backend that meets a call
	it does not know emits no recompute and says the *build* cannot evaluate
	it, which is the right thing to say about a dynamic offset this target
	cannot resolve and the wrong thing to say about `checksum(s.a)` -- there
	is no such question to answer, in this build or any other, and a reader
	told otherwise goes looking for a better compiler.
	"""
	offered = ", ".join(f"`{name}`" for name in sorted(BUILTINS))

	for call in _calls_in(invariant.expr):
		if call.name in BUILTINS:
			continue
		raise error(
			f"`{call.name}` is not something an invariant can ask",
			call.span,
			label = "not a layout question",
			notes = [
				f"an invariant derives a field from what the layout solver "
				f"already knows: {offered}, and arithmetic over them",
				"a value that has to be computed from the bytes is a codec or "
				"a tag, not an invariant -- those have their own machinery and "
				"their own dirty bits (section 14.2)",
			],
		)


def quantifiers_in(expr: ast.Expr) -> list[ast.Quantified]:
	"""Every rule over a run's elements in `expr`, outermost first."""
	if isinstance(expr, ast.Quantified):
		return [expr]
	if isinstance(expr, ast.Call):
		return [held for arg in expr.args for held in quantifiers_in(arg)]
	if isinstance(expr, ast.Binary):
		return quantifiers_in(expr.left) + quantifiers_in(expr.right)
	if isinstance(expr, ast.Unary):
		return quantifiers_in(expr.operand)
	return []


def _outer_scalar(owner: ast.StructDecl, name: str,
		structs: dict[str, ast.StructDecl],
		varints: "set[str] | frozenset[str]" = frozenset()) -> bool:
	"""Whether `name` is a plain scalar member of `owner` a rule's body may
	read from outside its element (26.1487): one value, not a run, a struct
	or an arm's. A varint is one, and so is what a `let` names (26.2027)."""
	member = next((one for one in owner.members
	               if isinstance(one, ast.Field) and one.name == name), None)
	return member is not None and member.array is None \
		and member.repeat is None and member.until is None \
		and member.type_ref.name not in structs


def _outer_nested(owner: ast.StructDecl, rest: str,
		structs: dict[str, ast.StructDecl],
		varints: "set[str] | frozenset[str]" = frozenset()) -> bool:
	"""Whether `rest` is `h.member`, or deeper, of `owner`: a scalar inside
	nested structs, each whole and in the frame, that a rule's body reads
	once before the walk as it reads one of `owner` (26.1577). GIF's
	screen width is in its logical screen descriptor."""
	*through, last = rest.split(".")
	if not through:
		return False
	here = owner
	for step in through:
		member = next((one for one in here.members
		               if isinstance(one, ast.Field) and one.name == step), None)
		child = structs.get(member.type_ref.name) if member is not None \
			else None
		if child is None or member is None or member.array is not None \
				or member.repeat is not None or member.until is not None \
				or member.arguments or member.located is not None:
			return False
		here = child
	return _outer_scalar(here, last, structs, varints)


def _outer_positional(owner: ast.StructDecl, rest: str,
		structs: dict[str, ast.StructDecl],
		varints: "set[str] | frozenset[str]" = frozenset()) -> bool:
	"""Whether `rest` is `run[N].member` of `owner` a rule's body may read
	(26.1488): a run of structs, a literal position, and a scalar of the
	element or of a struct arm one variant of the element selects -- an
	enum's member read as its number, as a `when` compares one."""
	spelled = re.fullmatch(r"(\w+)\[(\d+)\]\.([\w.]+)", rest)
	if spelled is None:
		return False
	run = next((one for one in owner.members if isinstance(one, ast.Field)
	            and one.name == spelled.group(1)), None)
	element = structs.get(run.type_ref.name) if run is not None \
		and (run.array is not None or run.repeat is not None) else None
	if element is None:
		return False
	steps = spelled.group(3).split(".")
	def number(holder: ast.StructDecl, name: str) -> bool:
		return _outer_scalar(holder, name, structs, varints)

	if len(steps) == 1:
		return number(element, steps[0])
	if len(steps) != 3:
		return False
	# Through a region too: PNG's variant is inside its `authenticated`.
	variant = _find_member(element, steps[0])
	if not isinstance(variant, ast.Variant):
		return False
	arm = next((case.member for case in variant.arms
	            if isinstance(case.member, ast.Field)
	            and case.member.name == steps[1]), None)
	held = structs.get(arm.type_ref.name) \
		if isinstance(arm, ast.Field) and arm.array is None else None
	return held is not None and number(held, steps[2])


def _check_prior(rule: ast.Quantified, owner: ast.StructDecl | None,
		runs: list[str], structs: dict[str, ast.StructDecl],
		varints: set[str]) -> None:
	"""What a rule reads of the element before the one in hand (26.1571): a
	number of its own, which each reader keeps from one element to the
	next."""
	run = next((one for one in owner.members if isinstance(one, ast.Field)
	            and one.name == runs[0].partition(".")[2]), None) \
		if owner is not None else None
	element = structs.get(run.type_ref.name) if run is not None else None
	read = [path for path in paths_in(rule.body)
	        if path.partition(".")[0] == rule.prior]
	if not read:
		raise error(f"`{rule.kind}` names `{rule.prior}` and asks nothing of it",
		            rule.span, label = "here",
		            notes = [f"a rule of one element at a time is "
		                     f"`{rule.kind}({rule.var} in ...)`"])
	for path in read:
		if element is not None and not _outer_scalar(
				element, path.partition(".")[2], structs, varints):
			raise error(
				f"`{path}` is not a number of the element before",
				rule.span, label = "here",
				notes = ["a rule keeps numbers from one element to the next, "
				         "its own members' and not an arm's or a run's "
				         "(26.1571)"])


def check_quantifiers(schema: ast.Schema) -> None:
	"""A rule over a run's elements reads the element and nothing else.

	Each reader walks the run once and asks the body of each element, over
	that element's view; a body reading the enclosing struct as well would
	need two views in one comparison, which no reader is built for yet.
	"""
	# An enum's or a token set's member, `rights_word.rw`, is a value.
	named = {decl.name for decl in schema.enums()} \
		| {decl.name for decl in schema.token_sets()}
	structs = {decl.name: decl for decl in schema.structs()}
	varints = {decl.name for decl in schema.varints()}
	for when in schema.whens():
		for rule in quantifiers_in(when.expr):
			runs = paths_in(rule.run)
			owner = structs.get(runs[0].partition(".")[0]) if runs else None
			if rule.prior:
				_check_prior(rule, owner, runs, structs, varints)
			for path in paths_in(rule.body):
				# A bare name is a constant, an enum's or a token set's
				# member; a struct's member is always `s.m` in a `when`.
				head, dot, rest = path.partition(".")
				# A scalar of the struct the run is in, `s.limit`: read
				# once, before the walk, over the enclosing view (26.1487).
				if dot and owner is not None and head == owner.name \
						and (rest in {let.name for let in owner.lets}
						     or _outer_scalar(owner, rest, structs, varints)
						     or _outer_nested(owner, rest, structs, varints)
						     or _outer_positional(owner, rest, structs,
						                          varints)):
					continue
				if dot and head not in (rule.var, rule.prior) \
						and head not in named:
					raise error(
						f"`{rule.kind}` reads `{path}`, which is not a "
						f"member of `{rule.var}`",
						rule.span, label = "here",
						notes = ["the rule is asked of each element over its "
						         "own view: name its members, "
						         f"`{rule.var}.field`, and constants",
						         "or a scalar of the struct the run is in, "
						         "`s.field`, which is read once before the "
						         "walk (26.1487)"])
			if not isinstance(rule.run, (ast.NameRef, ast.Access)) \
					or len(paths_in(rule.run)) != 1:
				raise error(f"`{rule.kind}` takes one run, `s.member`",
				            rule.run.span, label = "here")


def _calls_in(expr: ast.Expr) -> list[ast.Call]:
	if isinstance(expr, ast.Quantified):
		return _calls_in(expr.run) + _calls_in(expr.body)
	if isinstance(expr, ast.Call):
		return [expr, *[held for arg in expr.args for held in _calls_in(arg)]]
	if isinstance(expr, ast.Binary):
		return _calls_in(expr.left) + _calls_in(expr.right)
	if isinstance(expr, ast.Unary):
		return _calls_in(expr.operand)
	if isinstance(expr, ast.Access):
		return _calls_in(expr.base)
	return []


def check_no_float_in_a_layout(schema: ast.Schema) -> None:
	"""A size, an offset or a discriminant reads whole numbers (section 10):
	`u8 d[x]` over an `f32 x` was one thing in C and another in the other
	five readers (26.1553)."""
	for struct in schema.structs():
		floats = {member.name for member in _walk_members(struct.members)
		          if isinstance(member, ast.Field)
		          and member.type_ref.scalar is not None
		          and member.type_ref.scalar.kind.name == "FLOAT"}
		if not floats:
			continue
		for member in _walk_members(struct.members):
			_no_float_bound(member, floats)
			array = getattr(member, "array", None)
			for expr in (getattr(array, "size", None),
			             getattr(member, "located", None),
			             getattr(member, "discriminant", None),
			             getattr(member, "size", None)):
				if not isinstance(expr, ast.Expr):
					continue
				read = next((path for path in paths_in(expr)
				             if path.split(".")[0] in floats), None)
				if read is not None:
					raise error(
						f"`{getattr(member, 'name', '')}` is placed by `{read}`, a "
						"floating-point number", expr.span,
						label = "a layout computes in whole numbers",
						notes = ["section 10 has no floating point"])


def _no_float_bound(member: ast.Member, floats: set[str]) -> None:
	"""A float is held to a bound and is no bound itself: `u8 n [max = a]`
	over an `f32 a` was its value cut to an integer in three languages and
	its bits in both walkers. Nor has an `f16` a value to hold to one, its
	accessor answering the bits (26.1843)."""
	if not isinstance(member, ast.Field):
		return
	scalar = member.type_ref.scalar
	for attr in member.attrs:
		if attr.name not in ("must_eq", "max", "min") or attr.value is None:
			continue
		if scalar is not None and scalar.kind.name == "FLOAT" \
				and scalar.bits == 16:
			raise error(f"`{member.name}` is an `f16`, which has no "
			            f"`[{attr.name}]`", attr.span,
			            label = "its accessor answers the sixteen bits",
			            notes = ["C has no type for one, so nothing here "
			                     "reads its value: an `f32` can be bounded"])
		read = next((path for path in paths_in(attr.value)
		             if path.split(".")[0] in floats), None)
		if read is not None:
			raise error(f"`{member.name}` is bounded by `{read}`, a "
			            "floating-point number", attr.span,
			            label = "a bound computes in whole numbers",
			            notes = ["section 10 has no floating point"])


def check_no_bound_of_a_later_version(schema: ast.Schema) -> None:
	"""A member is bounded by one that is there whenever it is itself: over
	`u8 a [max = n]; u8 n [since = 2]` a first version has no `n` to ask
	(26.1860)."""
	for struct in schema.structs():
		held  = [member for member in _walk_members(struct.members)
		         if isinstance(member, ast.Field)]
		since = {member.name: _since_of(member) or 1 for member in held}
		if set(since.values()) <= {1}:
			continue
		for member in held:
			late = next((path for path in _bounded_by(member)
			             if since.get(path.split(".")[0], 1)
			             > since[member.name]), None)
			if late is not None:
				raise error(
					f"`{member.name}` is bounded by `{late}`, which a "
					"later version brings", member.span,
					label = "an older message has no such member",
					notes = ["give the bound to a member of the same "
					         "version or a later one"])


def _no_float(holder: ast.StructDecl, name: str, held: ast.When,
		path: str) -> None:
	"""A rule computes in whole numbers, as section 10 says: a float there
	was read four ways -- C, C++ and Rust truncated it to an integer, Python
	divided it as a float and both walkers compared its bits (26.1553)."""
	member = _find_member(holder, name) if name else None
	scalar = member.type_ref.scalar if isinstance(member, ast.Field) else None
	if scalar is not None and scalar.kind.name == "FLOAT":
		raise error(f"`{held.name}` reads `{path}`, a floating-point number",
		            held.span, label = "a rule computes in whole numbers",
		            notes = ["section 10 has no floating point, so no reader "
		                     "had one meaning for it: a bound, `[min]` or "
		                     "`[max]`, is where a float's range goes"])


def _fixed_ahead(struct: ast.StructDecl, name: str) -> bool:
	"""Whether `name` stands behind nothing but single numbers, so that where
	it is asks no argument the struct takes (26.1575): DHCP's option length,
	in a struct handed the option's code."""
	for member in struct.members:
		if not isinstance(member, ast.Field):
			return False
		if member.name == name:
			return True
		if not member.parameter and (
				member.array is not None or member.until is not None
				or member.repeat is not None
				or member.type_ref.scalar is None):
			return False
	return False


def _step_through(structs: dict[str, ast.StructDecl], struct: ast.StructDecl,
	field: str, held: ast.When, path: str) -> tuple[ast.StructDecl, str]:
	"""`_stepped`, whose last step is in the frame too: C called a getter no
	located member has, also through an arm or an element (26.1814)."""
	here, last = _stepped(structs, struct, field, held, path)
	member = _find_member(here, last)
	if isinstance(member, ast.Field) and member.located_handed is not None:
		raise error(f"`{last}` is no name a rule can read", held.span,
			label = f"where a `{member.located_handed}` starts, handed down for"
			        " an `at`",
			notes = ["a rule reads what the message has (26.2011)"])
	if isinstance(member, ast.Field) and member.parameter \
			and ("[" in path or "." in field):
		through = re.sub(r"\[\d*\]", "", path).split(".")[-2]
		raise error(
			f"`{path}` reads `{here.name}.{last}`, which is handed to it",
			held.span, label = "a `parameter`, and no number the message holds",
			notes = [f"a rule reads what the message has: say what `{through}`"
			         f" is handed for `{last}` (26.2011)"])
	if member is not None:
		_refuse_located_read(held, path, here, last, member)
	return here, last


def _stepped(structs: dict[str, ast.StructDecl], struct: ast.StructDecl,
	field: str, held: ast.When, path: str) -> tuple[ast.StructDecl, str]:
	"""The struct holding the last step of `field`, and that step (26.915).

	`h.len` reads as it does in a size. Each step before the last has to be
	one nested struct, always there: a `when` reads the whole view, so a run
	has no one element to name and an arm may not exist. The last step is
	left to `_conditional_holder`, as any field is.
	"""
	def member_of(struct: ast.StructDecl, step: str) -> ast.Member:
		member = _find_member(struct, step)
		if member is None:
			raise error(
				f"`{struct.name}` has no field `{step}`",
				held.span,
				label = "no such field",
				notes = _value_note(struct, step)
				or ["the predicate would read a field that does not "
				    "exist, so nothing could evaluate it"],
			)
		return member

	# One element of a run of structs by its position, `run[N].member`
	# (26.1484): the member of that element, which the readers ask as a
	# rule of kind `at` over the run.
	# Or a member of a struct arm one of its variants selects, where a rule
	# body reads it (26.1488): `run[N].variant.arm.member`.
	positioned = re.fullmatch(r"(\w+)\[(\d+)\]\.([\w.]+)", field)
	if positioned is not None:
		if beside_a_total(held.expr):
			raise error(
				f"`{struct.name}.{field}` is compared with a total over a run",
				held.span, label = "two walks in one comparison",
				notes = ["one element is asked in a walk of its own, which "
				         "holds no other walk's answer (26.1587)",
				         "say it inside the rule, whose body may read "
				         "`s.run[N].member`, or in two comparisons"])
		run = _find_member(struct, positioned.group(1))
		element = structs.get(run.type_ref.name) \
			if isinstance(run, ast.Field) \
			and (run.array is not None or run.repeat is not None) else None
		if element is None:
			raise error(
				f"`{struct.name}.{positioned.group(1)}` is no run of structs",
				held.span, label = "nothing to take an element of",
				notes = ["`s.run[N].member` reads element N of a run of "
				         "structs (26.1484)"])
		steps = positioned.group(3).split(".")
		if len(steps) == 1:
			return element, steps[0]
		# Through an arm only inside a rule over a run, where it is read
		# through the arm's own checks before the walk (26.1488); at the
		# top of a `when` the element's member is read as one of its own,
		# which an arm is not.
		in_rule = any(path in paths_in(rule.body)
		              for rule in quantifiers_in(held.expr))
		if not in_rule:
			raise error(
				f"`{struct.name}.{field}` reads into an arm of one element",
				held.span, label = "outside a rule over a run",
				notes = ["one element's member through an arm is read inside "
				         "`any`, `all` or `count` over a run, where an arm "
				         "that is not there makes the body false (26.1488)",
				         "at the top of a `when`, name the element's own "
				         "member, `s.run[N].member`"])
		variant = _find_member(element, steps[0])
		arm = next((case.member for case in variant.arms
		            if isinstance(case.member, ast.Field)
		            and case.member.name == steps[1]), None) \
			if isinstance(variant, ast.Variant) and len(steps) == 3 else None
		inner = structs.get(arm.type_ref.name) \
			if isinstance(arm, ast.Field) else None
		if inner is None:
			raise error(
				f"`{struct.name}` has no field `{field}`", held.span,
				label = "no such field",
				notes = ["one element's member is `s.run[N].member`, or "
				         "`s.run[N].variant.arm.member` through a struct arm "
				         "(26.1488)"])
		return inner, steps[2]

	# A subscript names an element, and the whole path is what was written.
	if "[" in field:
		raise error(
			f"`{struct.name}` has no field `{field}`",
			held.span,
			label = "no such field",
			notes = ["the predicate would read a field that does not "
			         "exist, so nothing could evaluate it"],
		)

	here = struct
	*through, last = field.split(".")
	# A member of an arm of the element a rule asks (26.1548): the rule's
	# body alone, where an arm that is not there makes its comparison false.
	# Or of one the struct itself holds, read the same way (26.1551).
	if len(through) == 2 and ("[]" in path or "[" not in path
	                          and _conditional_holder(struct, through[0])
	                          is None):
		arms = _find_member(struct, through[0])
		arm = next((case.member for case in arms.arms
		            if isinstance(case.member, ast.Field)
		            and case.member.name == through[1]), None) \
			if isinstance(arms, ast.Variant) else None
		inner = structs.get(arm.type_ref.name) if arm is not None \
			and arm.array is None and arm.until is None \
			and arm.repeat is None and arm.located is None \
			and (not arm.arguments
			     or _fixed_ahead(structs[arm.type_ref.name], last)) \
			else None
		if inner is not None and _outer_scalar(inner, last, structs):
			return inner, last
	# Or of the struct a run of bytes holds (26.2009), which is there where the
	# bytes are enough for one: a record framed by its own length.
	if len(through) == 1 and ("[]" in path or "[" not in path):
		framed = next((one for one in _own_members(struct.members)
		               if getattr(one, "name", None) == through[0]), None)
		attr = _holds_name(framed) if framed is not None else None
		inner = structs.get(attr.value.name) if attr is not None \
			and isinstance(attr.value, ast.NameRef) else None
		if inner is not None and _outer_scalar(inner, last, structs):
			return inner, last
	for step in through:
		member = member_of(here, step)
		child = structs.get(member.type_ref.name) \
			if isinstance(member, ast.Field) else None
		whole = isinstance(member, ast.Field) and member.array is None \
			and member.until is None and member.repeat is None
		if child is None or not whole:
			ahead, _, field = path.rpartition(f".{step}.")
			listed = f"{ahead}.{step}"
			raise error(
				f"`{held.name}` reads `{path}`, and `{step}` is not one "
				"nested struct",
				held.span,
				label = "nothing to read a field of",
				notes = [*([f"one of them is `{listed}[0]`, and a rule of each "
				            f"`all(e in {listed}: e.{field} == 3)`, or "
				            "`any(...)`"]
				           if child is not None and field else []),
				         "a path steps through nested structs, as `h.len` "
				         "does in a size (26.915)",
				         "a run has no one element to name, and a scalar "
				         "has no fields"],
			)
		# A STRUCT PLACED BY `at` is not in this struct's frame, and every
		# backend's `when` reads the frame: `following.head.next` crashed
		# `situc build` with an unknown name in all four rather than being
		# refused (found asking FS2's "each `next` increases" of a chain).
		_refuse_located_read(held, path, here, step, member)
		holder = _conditional_holder(here, step)
		if holder is not None:
			raise error(
				f"`{held.name}` reads `{path}`, which is inside {holder}",
				held.span,
				label = f"`{step}` is not readable from a view of "
				        f"`{here.name}`",
				notes = ["a `when` is evaluated against the whole view, so "
				         "every step of a path has to be there (26.439)"],
			)
		here = child
	if last:
		member_of(here, last)
	return here, last


def _refuse_located_read(held: ast.When, path: str, here: ast.StructDecl,
		step: str, member: ast.Member) -> None:
	"""A `when` reads one struct's frame, which holds no located member."""
	if getattr(member, "located", None) is None:
		return
	raise error(
		f"`{held.name}` reads `{path}`, and `{step}` is placed by `at`",
		held.span,
		label = f"`{step}` is not in the frame `{here.name}` is",
		notes = ["a `when` is evaluated over one struct's frame, and "
		         "a located member is wherever the message puts it (9.8)"],
	)


def _conditional_holder(struct: ast.StructDecl, name: str) -> str | None:
	"""What makes `name` unreadable from a view of `struct`, or None.

	`_find_member` answers whether a member EXISTS. Three places it can
	exist and still not be readable unconditionally from the enclosing
	view, which is what a `when` needs (26.439):

	  * a variant ARM -- whether it is there at all is the discriminant's
	    answer, not the schema's;
	  * a SEALED region -- its interior is reached through the gate, and
	    every accessor on it takes that gate;
	  * a CODED region -- its bytes are the transform's output, so reading
	    a member means decoding first.

	An `authenticated` region, a `positional` block and an `indexed` block
	are NOT in this list, measured rather than assumed: a `when` over a
	member in any of those builds in all four backends today.
	"""
	def walk(members: tuple[ast.Member, ...], holder: str | None
			) -> str | None:
		for member in members:
			if getattr(member, "name", None) == name and holder:
				return holder
			if isinstance(member, ast.Variant):
				for arm in member.arms:
					if arm.member is None:
						continue
					found = walk((arm.member,), holder or "a variant arm")
					if found:
						return found
				continue
			inner = nested(member)
			if not inner:
				continue
			deeper = holder
			if isinstance(member, ast.Sealed):
				deeper = holder or "a `sealed` region"
			elif isinstance(member, ast.Coded):
				deeper = holder or "a `coded` region"
			found = walk(inner, deeper)
			if found:
				return found
		return None

	return walk(struct.members, None)


def _nested_struct(struct: ast.StructDecl, name: str,
		structs: Mapping[str, ast.StructDecl]) -> ast.StructDecl | None:
	"""The struct a member is one whole of, there in every message."""
	for member in struct.members:
		if not isinstance(member, ast.Field) or member.name != name:
			continue
		if member.array is not None or member.repeat is not None \
				or member.until is not None \
				or member.located is not None or _since_of(member) is not None:
			return None
		return structs.get(member.type_ref.name)
	return None


def _find_member(struct: ast.StructDecl, name: str) -> ast.Member | None:
	for member in _walk_members(struct.members):
		if getattr(member, "name", None) == name:
			return member
	return None


def _value_note(struct: ast.StructDecl, name: str) -> list[str]:
	"""What to say of `name` where it is a value of `struct` rather than a
	field, at a place that reads fields only (26.1880)."""
	if name not in {let.name for let in struct.lets}:
		return []
	return [f"`{name}` is a value `{struct.name}` names with `let`, wrapped at "
	        "64 bits where a comparison is not: write its arithmetic over the "
	        "fields here (26.1880)"]


def _walk_members(members: tuple[ast.Member, ...]) -> list[ast.Member]:
	found: list[ast.Member] = []
	for member in members:
		found.append(member)
		found.extend(_walk_members(nested(member)))
	return found


Notes = list[str] | None


def _redeclaration(kind: str, name: str, first: ast.Node, second: ast.Node,
	notes: Notes = None) -> SituError:
	"""Point at both the duplicate and the original."""
	return SituError(Diagnostic(
		severity = Severity.ERROR,
		message  = f"{kind} `{name}` is declared more than once",
		primary  = Label(second.span, "redeclared here"),
		labels   = [Label(first.span, "first declared here")],
		notes    = notes or [],
	))


# ---------------------------------------------------------------------------
# Declaration names
# ---------------------------------------------------------------------------


def _named_declarations(schema: ast.Schema) -> list[tuple[str, str, ast.Decl]]:
	named: list[tuple[str, str, ast.Decl]] = []
	for decl in schema.decls:
		if isinstance(decl, ast.StructDecl):
			named.append(("struct", decl.name, decl))
		elif isinstance(decl, ast.EnumDecl):
			named.append(("enum", decl.name, decl))
		elif isinstance(decl, ast.ConstDecl):
			named.append(("const", decl.name, decl))
		elif isinstance(decl, ast.VarintDecl):
			named.append(("varint type", decl.name, decl))
		elif isinstance(decl, ast.EndianMarkerDecl):
			named.append(("endian marker", decl.name, decl))
		elif isinstance(decl, ast.CodecDecl):
			named.append(("codec", decl.name, decl))
		elif isinstance(decl, ast.RegistryDecl):
			named.append(("registry", decl.name, decl))
		elif isinstance(decl, ast.PolicyDecl):
			named.append(("policy", decl.name, decl))
		elif isinstance(decl, ast.Relation):
			# Not because an expression could confuse the two -- a relation
			# name is never referenced from one -- but because it becomes
			# `situ_rel_<name>` in four languages, and because one word
			# meaning two things in a schema is what the naming rule is for.
			named.append(("relation", decl.name, decl))
	return named


def check_unique_declarations(schema: ast.Schema) -> None:
	"""Structs, enums and constants share one namespace.

	They have to: a field's type is an identifier and an array size is an
	identifier, so a struct and a const with the same name would make
	`Foo x[Foo];` unreadable.
	"""
	seen: dict[str, tuple[str, ast.Decl]] = {}

	for kind, name, decl in _named_declarations(schema):
		previous = seen.get(name)
		if previous is not None:
			first_kind, first_decl = previous
			note = [] if first_kind == kind else [
				f"the earlier declaration is a {first_kind}; types and constants "
				"share one namespace",
			]
			raise _redeclaration(kind, name, first_decl, decl, note)
		seen[name] = (kind, decl)


def check_const_names_do_not_shadow_attributes(schema: ast.Schema) -> None:
	"""A constant may not be named after an attribute.

	This closes the hole left open by doc/decision/0006-bracket-disambiguation.md.
	`[` introduces either an array size or an attribute list, and a lone
	identifier is read as an attribute when it means something bare. So `const
	secret = 4;` would make `u8 buf[secret];` parse as a scalar carrying the
	flag `secret` rather than an array of four bytes -- silently, and with no
	way for the author to spell what they meant. A name that always takes a
	value is a size (26.886), so a constant may have it.

	Rejecting the constant kills the ambiguity at its source rather than at
	every use, which is what section 17.0 asks for.
	"""
	# Imported here rather than at module scope: the parser calls into this
	# module, so a top-level import would close the cycle.
	from situc.parser import BARE_ATTRIBUTE_NAMES

	for decl in schema.consts():
		if decl.name in BARE_ATTRIBUTE_NAMES:
			raise error(
				f"constant `{decl.name}` collides with an attribute name",
				decl.span,
				label = "cannot be used as a constant name",
				notes = [
					f"`[{decl.name}]` after a field would read as an attribute, "
					"not as an array size",
					"rename the constant (doc/decision/0006-bracket-disambiguation.md)",
				],
			)


def check_a_lone_value_name_is_declared(schema: ast.Schema) -> None:
	"""`u8 x [max];` with no `max` beside it is the attribute with no value.

	A lone value attribute reads as a size (26.886), so `u32 size; u8
	data[size];` is what it looks like. The parse cannot see the other
	mistake, a bound left without its number, and "no such name" would send
	that author looking for a member they never meant. So the name is asked
	for here, before the name check, and the attribute's refusal stands.
	"""
	from situc.parser import VALUE_ATTRIBUTES

	constants = {decl.name for decl in schema.consts()}
	for struct in schema.structs():
		members = list(_walk_members(struct.members))
		named   = constants | {getattr(member, "name", None) for member in members}
		for member in members:
			array = getattr(member, "array", None)
			size  = getattr(array, "size", None)
			if (not isinstance(size, ast.NameRef) or size.name in named
					or size.name not in VALUE_ATTRIBUTES):
				continue
			raise error(
				f"`[{size.name}]` needs a value",
				size.span,
				label = f"nothing here is called `{size.name}`",
				notes = [
					f"as an attribute it is written `[{size.name} = ...]`",
					"as a size it names a member or a constant, and this "
					"struct has neither of that name",
				],
			)


# ---------------------------------------------------------------------------
# Member names
# ---------------------------------------------------------------------------


def check_unique_enum_members(schema: ast.Schema) -> None:
	for decl in schema.enums():
		seen: dict[str, ast.EnumMember] = {}
		for member in decl.members:
			previous = seen.get(member.name)
			if previous is not None:
				raise _redeclaration("enum member", member.name, previous, member)
			seen[member.name] = member


#: Words a generated C++ enumerator may not be. Rust escapes a keyword with
#: `r#` and decision 0025 renames a *class* and aliases the schema's name back,
#: but an enumerator has neither escape nor alias: `enum class k { public = 0 }`
#: does not compile, and renaming it silently would mean a C++ caller writing a
#: name the schema does not contain.
#:
#: All of them, those no protocol reaches for included: the same set says how
#: a struct and its members are spelled (26.1846).
CPP_KEYWORDS = frozenset({
	"alignas", "alignof", "and", "asm", "auto", "bitand", "bitor", "bool",
	"break", "case", "catch", "char", "char16_t", "char32_t", "char8_t",
	"class", "co_await", "co_return", "co_yield", "compl", "concept", "const",
	"const_cast", "consteval", "constexpr", "constinit", "continue",
	"decltype", "default", "delete",
	"do", "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false",
	"and_eq", "float", "for", "friend", "goto", "if", "inline", "int", "long",
	"mutable", "namespace", "new", "noexcept", "not", "not_eq", "nullptr",
	"operator", "or", "or_eq", "private", "protected", "public", "register",
	"reinterpret_cast", "requires", "return", "short", "signed", "sizeof",
	"static", "static_assert", "static_cast", "struct", "switch", "template",
	"this", "thread_local", "throw", "true", "try", "typedef", "typeid", "typename", "union",
	"unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while",
	"xor", "xor_eq",
})


def check_enum_members_are_spellable(schema: ast.Schema) -> None:
	"""An enum member's name has to be an identifier in every backend.

	Found by writing `example/ble`, whose address types are `public` and
	`random` in the kernel's own constants: C++ emitted
	`enum class address_kind { public = 0, ... }` and the header did not
	compile, with nothing said at generation time (26.36). Section 17.0's rule
	is that a construct situ cannot represent is an error rather than a
	surprise later, and a name one backend cannot spell is exactly that.

	Refused rather than renamed, because renaming is the worse answer here:
	decision 0025 could alias a class back to the schema's name and an
	enumerator has no such alias, so the rename would reach a caller. The
	schema is where the choice belongs, and every such name has an ordinary
	alternative -- the kernel itself writes `ADDR_LE_DEV_PUBLIC`.
	"""
	for decl in schema.enums():
		for member in decl.members:
			if member.name not in CPP_KEYWORDS:
				continue
			raise error(
				f"`{member.name}` is a C++ keyword and cannot name an enum "
				"member",
				member.span,
				label = "not spellable in one of the backends",
				notes = [
					"Rust escapes a keyword with `r#` and a class can be "
					"renamed and aliased back (decision 0025); an enumerator "
					"has neither, so the generated C++ would not compile",
					f"give it a name that is not a keyword -- "
					f"`{member.name}_device`, `{member.name}_mode`, or "
					"whatever the format's own documentation calls it",
				],
			)


def check_unique_member_names(schema: ast.Schema) -> None:
	"""Names are unique within a struct, whatever kind of member has one.

	A variant, a region, a tag, a `tlv` or an offset table is reached by its
	name as a field is. Two tags left unnamed are both `tag`: C refused them,
	Python's build stopped on an assertion, and C++ and Rust wrote each
	accessor twice (26.1861).

	A `positional` block does not open a scope: it is a staticness assertion
	over members that still belong to the enclosing struct (section 9.2), so
	its members share the struct's namespace. `authenticated` is transparent for
	the same reason -- it asserts coverage over members that stay where they
	were, which is why 5.3 addresses `Packet.hdr.seq` rather than naming the
	block.
	"""
	for decl in schema.structs():
		seen: dict[str, ast.Member] = {}
		_collect_member_names(decl.members, seen)


def _collect_member_names(members: tuple[ast.Member, ...],
		seen: dict[str, ast.Member]) -> None:
	for member in members:
		# Only the transparent blocks are walked: a coded or sealed region's
		# interior is its own namespace, so a name may repeat across the seam.
		if isinstance(member, TRANSPARENT_BLOCKS + (ast.Variant,)):
			_collect_member_names(nested(member), seen)
		name = getattr(member, "name", None)
		if not isinstance(name, str) or not name:
			continue
		previous = seen.get(name)
		if previous is not None:
			unnamed = isinstance(member, ast.TagField) and name == "tag"
			raise _redeclaration(
				"field" if isinstance(member, ast.Field) else "member",
				name, previous, member, [
					"situ has no field numbers: the name is the identity "
					"(project.md section 4)",
					*(["a tag takes a name of its own: `tag u8 mac[16] "
					   "covers(...)`"] if unnamed else []),
				])
		seen[name] = member


def check_unique_attributes(schema: ast.Schema) -> None:
	"""One attribute may not appear twice in the same list.

	`[must_eq = 1, must_eq = 2]` has no defensible reading, and picking either
	silently is the kind of guess section 17.0 forbids.
	"""
	for decl in schema.decls:
		if isinstance(decl, ast.StructDecl):
			_check_attr_list(decl.attrs)
			_check_member_attrs(decl.members)


def _check_member_attrs(members: tuple[ast.Member, ...]) -> None:
	"""26.544's walk had a twin and only one of them was fixed.

	`_check_member_attr_names` carried the same hand-written
	`isinstance(member, (ast.Field, ast.Reserved, ast.TagField))`, and
	deriving it there left this one enumerated -- so a DUPLICATE attribute
	and an UNIMPLEMENTED one went unchecked on the same nine member kinds.
	Measured: `u8 a [trusted]` is refused as not implemented and
	`authenticated r [trusted] { ... }` was accepted (26.546).
	"""
	for member in members:
		_check_attr_list(_attrs_of(member))
		_check_member_attrs(nested(member))


def check_attribute_names(schema: ast.Schema) -> None:
	"""An attribute situ has never heard of is refused, not dropped.

	The placement table (26.60) settles where a *known* attribute may sit, and
	says nothing about one that does not exist: `_attribute_place` returns
	`None` for a name it has no row for, which is the same answer it gives for
	a name that is correctly placed. So `[wibble = 16]` compiled, and the
	emitted C was byte-identical to the schema with it deleted -- measured on
	three invented attributes at once, not inferred.

	That is the failure 14.5 and 17.0 refuse everywhere else, and the other
	half of the language already refuses it: `require utterly_made_up(s)` is
	rejected as "not a builtin" with the six builtins listed. An attribute is
	the same kind of claim and gets the same treatment.

	The vocabulary is `ATTRIBUTE_NAMES`, which the parser already keeps -- for
	bracket disambiguation rather than for validation, which is exactly why
	nothing was checking spelling against it.
	"""
	from situc.parser import ATTRIBUTE_NAMES

	for decl in schema.decls:
		_check_attr_names(_attrs_of(decl), ATTRIBUTE_NAMES)
		_check_member_attr_names(getattr(decl, "members", ()), ATTRIBUTE_NAMES)


def _attrs_of(node: object) -> tuple[ast.Attr, ...]:
	"""Whatever attributes a node carries, asked rather than enumerated.

	This replaced a hand-written `isinstance(member, (ast.Field,
	ast.Reserved, ast.TagField))`, and THIRTEEN `ast` nodes carry an `attrs`
	field. So the check covered three member kinds and nine escaped it:
	measured, `pad_to(4) [wibble];`, `variant v switch (k) [wibble]`,
	`opaque o[4] [wibble];`, `endian_marker em [wibble];` and
	`coded c(x) [wibble]` were all accepted by the whole front end, which is
	the one thing this check exists to refuse.

	`evidence.md` calls that a name claiming exhaustiveness over a
	hand-maintained enumeration, and the fix is the one it names: derive the
	population. A node that grows an `attrs` field is covered the day it
	grows one, rather than when somebody remembers this list.
	"""
	attrs = getattr(node, "attrs", ())
	assert isinstance(attrs, tuple)
	return attrs


def _check_member_attr_names(members: tuple[ast.Member, ...],
		known: frozenset[str]) -> None:
	for member in members:
		_check_attr_names(_attrs_of(member), known)
		_check_member_attr_names(nested(member), known)


def _check_attr_names(attrs: tuple[ast.Attr, ...],
		known: frozenset[str]) -> None:
	for attr in attrs:
		if attr.name in known:
			continue

		notes = ["nothing reads it, so the generated code is byte-identical "
		         "to the schema without it",
		         "a schema that states what the generated code does not "
		         "enforce is worse than one stating nothing (project.md "
		         "section 17.0)"]
		meant = ATTRIBUTES.get(attr.name.lower())
		if meant is not None:
			notes.insert(0, meant)
		near  = _nearest(attr.name, set(known))
		if near is not None:
			notes.insert(0, f"`[{near}]` exists; did you mean that?")

		raise error(
			f"unknown attribute `{attr.name}`",
			attr.span,
			label = "not an attribute situ knows",
			notes = notes,
		)


#: Attribute names the parser accepts -- they are listed in ATTRIBUTE_NAMES so
#: that bracket disambiguation does not change meaning as phases land -- but
#: which nothing downstream reads yet. Accepting one silently is worse than
#: refusing it: the schema makes a claim and the generated code neither checks
#: nor records it.
#:
#: This mechanism existed for `encoding` and `nul_terminated`, emptied when
#: both were implemented, and was deleted -- leaving its own comment stranded
#: above `TEXT_ENCODINGS`, which is how the next two were found. They are
#: worse than the originals, because `[size = N]` is not merely unread: the
#: advisor used to *recommend* it, so a reader who took the advice got a
#: schema that compiled, changed nothing, and produced the same suggestion on
#: the next run.
UNIMPLEMENTED_ATTRS: dict[str, str] = {
	# Found by sweeping the placement table's remaining names (26.60): both
	# are in the parser's vocabulary and read by nothing at all.
	#
	# The only nonce anything consults is a sealed region's `nonce = ref`
	# argument, which names the field and does the work. `[nonce]` beside it
	# said the same thing to nobody -- `example/packet` and
	# `example/keystore` both carried one, and removing it changed not a
	# byte of any backend's output nor a line of the capability map.
	"nonce":   "a nonce is named by `sealed(codec, nonce = field)`, and this "
	           "attribute is read by nothing",
	# And the only `trusted` in the compiler is a status string `capmap`
	# prints for a tier-1 codec, derived from whether the codec has a
	# binding. No schema ever set it, which is why it cost nothing to find.
	"trusted": "a codec's trust is derived from its `impl`, and this "
	           "attribute is read by nothing",
	# The third of the same kind, and found the same way. `covers(a, b)` is a
	# *clause* on a `coded` region (14.1a), parsed by `parse_covers` and read
	# off the region node; the attribute spelling is in `ATTRIBUTE_NAMES` only
	# so that bracket disambiguation stays stable, and nothing reads it. It
	# was inert in all five positions measured -- generated C and capability
	# map both.
	"covers":  "coverage is named by `coded(...) covers(...)`, and this "
	           "attribute is read by nothing",
}

#: What `[encoding = ...]` may say, which is `types.TEXT_ENCODINGS` -- the
#: same list the `encoding` directive and a character literal read, because
#: three places answering "which encodings exist" separately is three places
#: to disagree. An unknown one is refused rather than ignored: a schema
#: declaring an encoding and getting no check would be worse off than one
#: declaring nothing, which is also why bare `utf16` is not in it -- it does
#: not say the order.


#: Attributes whose *place* has been established, by reading what reads them.
#:
#: An attribute was checked for spelling and never for place, so `[equalize]`
#: on a plain field or `[rw]` outside a register was accepted, dropped, and
#: produced output byte-identical to the schema without it. That is the shape
#: 14.5 refuses everywhere else -- a construct whose meaning is silently
#: nothing -- and 17.0's principle applied to attributes: a schema that states
#: what the generated code does not enforce is worse than one stating nothing.
#:
#: Each entry below was settled by finding the code that consumes the
#: attribute and reading its guard, not by inference from the name. The
#: families still unchecked are named in `UNPLACED_ATTRS`, so the remaining
#: hole is a list rather than a comment.

#: SystemRDL access modes (15.2). `layout._access_mode` returns `None` unless
#: the struct is a register *and* the member is a field, so every one of these
#: is inert anywhere else.
ACCESS_MODE_ATTRS = frozenset({
	"rw", "ro", "wo", "w1c", "w0c", "w1s", "w0s", "rc", "rs", "wo_once",
	"rsvd",
})

#: Read from a `relation`'s attrs and never from a member's. `POLICY_ATTRS`
#: is the same pair named where the exchange check reads it; this table is
#: what makes writing one somewhere else a refusal rather than a no-op.
#:
#: It matters more than an ordinary misplacement because of what the
#: exchange check does: a relation stating `retries` without `timeout_ms`
#: is refused for stating half a policy. On a member neither half means
#: anything, so an author gets no policy and no complaint.
RELATION_ONLY_ATTRS = {
	"timeout_ms": "a `relation`, which is where an exchange states its timing",
	"retries":    "a `relation`, which is where an exchange states its timing",
	"resend_ms":  "a `relation`, which is where an exchange states its timing",
	"resend_part_ms": "a `relation`, which is where an exchange states its"
	                  " timing",
	"retries_part": "a `relation`, which is where an exchange states its"
	                " timing",
	"after":      "a `relation`, naming the sealed region its reply is "
	              "matched behind (26.1122)",
}

#: Read from a `replay`, a `reassemble` or an `identify` declaration and
#: never from a member, which is where each says it belongs.
DECLARATION_ONLY_ATTRS = {
	**{name: "a `replay` window, whose form it states (26.1120)"
	   for name in ("counter", "window", "expires", "capacity", "ahead",
	                "expiry")},
	"unit": "a `replay` window or a `reassemble`, whose clock it names",
	**{name: "a `reassemble`, which places a piece and bounds what it holds "
	         "(26.1123)"
	   for name in ("index", "count", "piece", "messages", "bytes",
	                "timeout")},
	"media": "an `identify`, which answers with it (26.1124)",
}

#: Attributes whose own check runs only on the member kind that READS them,
#: so a member of any other kind escapes every one of them. Each value is the
#: kinds that can reach the reader, and the sentence naming where it belongs.
#:
#: These were the last five cells of the placement matrix (26.547), all on an
#: `authenticated` region and all the same shape: `Scope.narrow` is called for
#: a struct declaration and for a field or a reserved run, `_narrow_bcd` needs
#: a `type_ref`, `check_delimiters` wants a delimiter, and
#: `_check_transform_tag_order` walks `coded` regions. A region has none of
#: those, so it collected the attribute and nothing looked.
#:
#: The finer rules stay where they are and give the better message on the
#: right kind: `[bits]` on a `u8` says it is for a packed-decimal field, and
#: `[quoted]` on a plain field says it needs a delimiter to make inert.
READ_ONLY_ON = {
	"bit_order": (("Field", "Reserved"),
	              "a bit-packed field, or the struct whose scope it narrows"),
	"bits":      (("Field",), "a packed-decimal field"),
	"quoted":    (("Field",), "a delimited run, whose delimiter it makes inert"),
	"escape":    (("Field",), "a delimited run, whose delimiter it makes inert"),
	"tag_order": (("Coded",), "a `coded` region that a tag covers"),
	"ascending": (("Field",), "a run, whose keys it holds to ascend"),
}


#: Read from `decl.attrs` and never from a member's.
STRUCT_ONLY_ATTRS = {
	"allow_straddle":       "a struct, where a bit field may cross a byte",
	"allow_host_dependent": "a struct, whose layout the host decides",
	"version":              "a struct, naming the field its `[since]` members "
	                        "are counted against",
	"depth":                "a struct that names itself, stating how deep the "
	                        "format allows the nesting to go (0054)",
	"limit":                "a struct that names itself, stating how deep this "
	                        "build will follow it (0054)",
	"fills_frame":          "a struct its frame holds exactly, with nothing "
	                        "after it (26.981)",
}


#: A text number's spelling rules (26.1166), each one rule.
SPELLING_ATTRS = ("leading_zeros", "hex_case", "plus_sign", "negative_zero")


def check_spellings(schema: ast.Schema) -> None:
	"""Each spelling rule states a value that holds, on a number it can
	rule on, and none contradicts `[minimal]` (26.1166). Where it may sit
	is `check_attribute_places`'s question, asked before this."""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			said = {attr.name: attr for attr in getattr(member, "attrs", ())}
			if not set(said) & set(SPELLING_ATTRS):
				continue
			for key, allowed in (("leading_zeros", ("refused", "allowed")),
			                     ("hex_case", ("lower", "upper"))):
				if key in said and getattr(said[key].value, "name",
				                           None) not in allowed:
					raise error(f"`{key}` is "
					            f"{' or '.join(f'`{one}`' for one in allowed)}",
					            said[key].span, label = "here")
			for key in ("plus_sign", "negative_zero"):
				if key in said and said[key].value is not None:
					raise error(f"`[{key}]` takes no value", said[key].span,
					            label = "here")
			radix  = getattr(member, "radix", None) or 10
			scalar = getattr(getattr(member, "type_ref", None), "scalar", None)
			signed = scalar is not None and scalar.signed
			if "hex_case" in said and radix <= 10:
				raise error(f"`{getattr(member, 'name', '')}` is written in "
				            f"radix {radix}, whose digits have no case",
				            said["hex_case"].span, label = "here")
			if "negative_zero" in said and not signed:
				raise error(f"`{getattr(member, 'name', '')}` is unsigned, "
				            "so it has no `-0` to admit",
				            said["negative_zero"].span, label = "here")
			if "plus_sign" in said and getattr(member, "until", None) is None \
					and not _runs_to_the_end(member):
				raise error("`[plus_sign]` is for a delimited number, or one "
				            "run to the frame's end", said["plus_sign"].span,
				            label = "here",
				            notes = ["a width counts the sign's byte whether "
				                     "or not it is written, so `+7` and `07` "
				                     "would both fill two bytes -- situ "
				                     "refuses rather than choosing (8.6.2)"])
			minimal = said.get("minimal")
			if minimal is None:
				continue
			loose = [key for key in ("plus_sign", "negative_zero")
			         if key in said]
			zeros = said.get("leading_zeros")
			if zeros is not None \
					and getattr(zeros.value, "name", None) == "allowed":
				loose.insert(0, "leading_zeros = allowed")
			if loose:
				raise error(f"`[minimal]` and `[{loose[0]}]` contradict each "
				            "other", minimal.span, label = "pick one",
				            notes = ["`[minimal]` says a value has one "
				                     "spelling, and the other admits a second "
				                     "(26.1166)"])


def _runs_to_the_end(member: ast.Member) -> bool:
	"""`decimal u64 v[remaining]`: digits the frame's end stops."""
	size = getattr(getattr(member, "array", None), "size", None)
	return isinstance(size, ast.Remaining)


def _counts(member: ast.Member) -> bool:
	"""Whether a member is read as one number (26.1165): a scalar that is
	not a lone bit, and an array only where its elements are the digits of
	a text number."""
	scalar = getattr(getattr(member, "type_ref", None), "scalar", None)
	return (isinstance(member, ast.Field) and scalar is not None
	        and scalar.kind is not ScalarKind.BIT
	        and (member.array is None or member.radix is not None))


def check_times(schema: ast.Schema) -> None:
	"""A member's `time` or `duration` states a unit that holds, and an
	instant its epoch (26.1165). Where it may sit is
	`check_attribute_places`'s question, asked before this."""
	from situc.timespec import constant_env, spec_of

	env = constant_env(schema)
	for struct in schema.structs():
		members = _walk_members(struct.members)
		names   = frozenset({name for member in members
		                     if isinstance(name := getattr(member, "name",
		                                                    None), str)}
		                    | {let.name for let in struct.lets})
		for member in members:
			spec_of(getattr(member, "attrs", ()), env, names)
		for let in struct.lets:
			spec_of(let.attrs, env, names)


def _attribute_place(struct: ast.StructDecl, member: ast.Member,
		attr: ast.Attr, structs: frozenset[str] = frozenset(),
		tokens: frozenset[str] = frozenset(),
		compressing: frozenset[str] = frozenset()) -> str | None:
	"""Where `attr` would have meant something, if not here.

	`None` when the placement is fine or is not one this table has settled.

	`structs` names the schema's struct types, which is the one question the
	member alone cannot answer: a type name that is not a width could be an
	enum, a varint or a struct, and only the last of those has no value.
	"""
	if attr.name in ACCESS_MODE_ATTRS:
		if struct.register is not None and isinstance(member, ast.Field):
			return None
		return ("a field of a `register` struct -- outside one there is no bus "
		        "to have an access mode on")

	if attr.name in STRUCT_ONLY_ATTRS:
		return STRUCT_ONLY_ATTRS[attr.name]

	if attr.name in RELATION_ONLY_ATTRS:
		return RELATION_ONLY_ATTRS[attr.name]

	# A replay window's, a reassembly's and an identification's own words,
	# read off that declaration and nowhere else: on a member nothing read
	# them, so `[window = 3]` and `[count = 2]` were accepted and ignored.
	# `nonce` is a sealed region's too, and stays theirs.
	if attr.name in DECLARATION_ONLY_ATTRS:
		return DECLARATION_ONLY_ATTRS[attr.name]

	# `[on_read = clear]` and `[on_write = trigger]` are SystemRDL side
	# effects: `_read_effect` and `_side_effect` read them, and a bus is what
	# makes a read or a write an event at all. Outside a register there is
	# nothing to trigger.
	if attr.name in ("on_read", "on_write"):
		if struct.register is not None and isinstance(member, ast.Field):
			return None
		return ("a field of a `register` struct -- outside one a read is not "
		        "an event that can have an effect")

	# The kind first, for the five whose own checks cannot see a region.
	reads = READ_ONLY_ON.get(attr.name)
	if reads is not None and type(member).__name__ not in reads[0]:
		return reads[1]

	# Bit order decides how a *packed* field's bits sit in its byte. A
	# whole-byte scalar has `endian` for the question it does have, and
	# nothing reads this on one.
	if attr.name == "bit_order":
		width = _declared_bits(member)
		if width is None or width % 8:
			return None
		return ("a bit-packed field -- a whole-byte scalar's ordering is "
		        "`endian`, not `bit_order`")

	if attr.name == "equalize":
		return None if isinstance(member, ast.Variant) else (
			"a `variant`, whose arms it pads to the largest")

	if attr.name == "allow_unverified_read":
		return None if isinstance(member, ast.Sealed) else (
			"a `sealed` region, whose stage gate it waives")

	if attr.name == "minimal":
		return None if getattr(member, "radix", None) is not None else (
			"a radix-encoded number, whose leading zeros it forbids")

	# 26.1166: a text number's spelling, one rule at a time.
	# A scaled number takes `[leading_zeros]` alone (26.1205): JSON's
	# integer part, `0` or digits opening with another, is the rule on its
	# first digits. `hex_case` has no hex to rule on, and a `+` or a `-0`
	# in a scaled number are 0056's to settle, not a spelling bit's.
	if attr.name == "leading_zeros" and getattr(member, "scaled", False):
		return None
	if attr.name in SPELLING_ATTRS:
		return None if getattr(member, "radix", None) is not None \
			and not getattr(member, "scaled", False) else (
			"an integer text number, whose spelling it rules on")

	# 26.1165: a time is a count, so it sits on a member read as a number.
	if attr.name in ("time", "duration", "epoch"):
		return None if _counts(member) else (
			"a member read as one number -- an integer, a fixed-point or "
			"floating value, or a text number -- whose count it gives a unit")

	# 26.948: where a fixed width's digits may stop. A delimited number's
	# digits already stop at its delimiter, a width the message states is
	# not a field's padding, and a scaled or signed number has a grammar
	# the padding would have to be threaded through -- none of which
	# ustar, the format it exists for, has.
	if attr.name == "padded":
		from situc.parser import evaluate_literal
		array = getattr(member, "array", None)
		scalar = getattr(getattr(member, "type_ref", None), "scalar", None)
		if (getattr(member, "radix", None) is not None
				and not getattr(member, "scaled", False)
				and getattr(member, "until", None) is None
				and array is not None and array.size is not None
				and evaluate_literal(array.size) is not None
				and scalar is not None and scalar.kind is ScalarKind.UINT):
			return None
		return ("an unsigned integer text number of a written width, "
		        "whose digits it lets stop at a NUL or a space")

	# `_reserved_policy` reads these three, and reads them from a `reserved`
	# member. `must_be_zero` is deliberately absent: it is that function's
	# default, so writing it on a reserved member changes no byte and is still
	# not meaningless -- it says out loud what the silence already meant.
	if attr.name in ("preserve", "unknown", "must_be_one"):
		# A pad is reserved bytes too: 0043 has `pad_to(n) [preserve]` for a
		# format whose padding is the sender's, and this refused it (26.889).
		if isinstance(member, ast.Pad) and attr.name != "must_be_one":
			return None
		return None if isinstance(member, ast.Reserved) else (
			"a `reserved` member, whose policy it sets")

	# A token set's member has no brackets and is still a delimited run of
	# bytes: its type carries the run-ness that `u8 x[] until " "` writes in
	# the brackets (0055). Without this, converting a member to a token set
	# meant dropping the `[encoding]` it already carried -- which is a real
	# claim about the bytes, and smtp's verb makes it.
	if attr.name == "encoding":
		if getattr(member, "array", None) is not None:
			return None
		named = getattr(member, "type_ref", None)
		if named is not None and named.name in tokens:
			return None
		return ("a byte array or a delimited run -- a single scalar has no "
		        "text to have an encoding")

	# `[size = N]` pins a member's footprint while its extent expression keeps
	# saying how much of it is meaningful (0039). Everything it is refused on
	# is a member that already has an answer to "how many bytes is this":
	# a scalar's is its type's, a literal array's is written in the brackets,
	# `[remaining]` runs to the end of the frame, and `until` and `while` put
	# the answer after the brackets rather than inside them. Two things saying
	# one thing is the ambiguity 17.0 refuses, not a redundancy to tolerate.
	if attr.name == "size":
		# On a region a codec decodes, the bytes it occupies on the wire,
		# which a compressing codec cannot say and the message does
		# (26.1498): ZIP's compressed size, a chunk's length.
		if isinstance(member, ast.Coded):
			return None
		array = getattr(member, "array", None)
		if array is None:
			return ("an array member -- a scalar's footprint is its type's, "
			        "and there is nothing for a pin to disagree with")
		if getattr(member, "until", None) is not None \
				or getattr(member, "repeat", None) is not None:
			return ("an array sized by an expression -- `until` and `while` "
			        "already say where the member stops")
		if array.size is None or isinstance(array.size, ast.Remaining):
			return ("an array sized by an expression -- `[remaining]` runs to "
			        "the end of the frame and says so")
		from situc.parser import evaluate_literal
		if evaluate_literal(array.size) is not None:
			return ("an array sized by an expression -- a literal length is "
			        "already a fixed footprint, so a pin either repeats it or "
			        "contradicts it")

	# A tag narrower than its codec produces, said out loud (0038). Only a
	# tag field has a width a codec has an opinion about, and
	# `check_codec_sizes` reads it from nowhere else -- so anywhere else it
	# would be the silent nothing 14.5 refuses.
	#
	# A `checksum` is a tag field and is refused anyway, because the two
	# halves of the family verify differently: a codec compares the tag it
	# is given and applies its own truncation, while a checksum's
	# comparison is generated here. Granting the attribute without the
	# convention is what left all four backends comparing a whole value
	# against a narrow one (26.674).
	if attr.name == "truncated":
		if not isinstance(member, ast.TagField):
			return ("a `tag`, saying its width is deliberately less than "
			        "the one its codec produces")
		if member.kind is ast.TagKind.CHECKSUM:
			return ("a `tag`, whose codec compares what it is handed and "
			        "knows its own truncation; a `checksum` is compared by "
			        "generated code, which would have to guess which end "
			        "of the value a format keeps -- section 17.0 refuses "
			        "to guess where the wrong choice is undetectable at "
			        "runtime (26.674)")
		return None

	if attr.name == "self_as":
		return None if isinstance(member, ast.TagField) else (
			"a `tag` or `checksum`, saying what its own bytes read as while "
			"it is computed")

	# Register *settings*, parsed by `parse_register_setting` from the
	# register body. Both are in the attribute vocabulary so that bracket
	# disambiguation does not change meaning, which is not the same as a
	# member ever carrying one.
	#
	# `no_rmw` was in `UNIMPLEMENTED_ATTRS` saying "read-modify-write
	# suppression is not honoured by this build", and that was measurably
	# false: with `no_rmw;` in the body `ctrl_reg.enable` is
	# `mutate=RewriteRequired` and no single-bit setter is emitted, and
	# without it neither holds -- `access_width` alone does not do it. So the
	# feature is 15.3 working, and the message sent an author away from a
	# safety property whose whole purpose is turning an unsafe
	# read-modify-write into a compile error. Misplaced is not unimplemented.
	if attr.name in ("volatile", "no_rmw"):
		return ("a `register` body, beside `width` -- it is a setting rather "
		        "than a member attribute")

	# The four 26.60 held out of the table, placed by 0041. Each was "read
	# into the map" somewhere and inert in the generated code elsewhere --
	# and the wire signature carried the fact wherever the attribute stood,
	# so a `[trim]` on a plain `u8` promised a peer bytes nothing trims.
	# Every signature line is enforced or absent; these rules are what make
	# the unplaced-but-recorded state unreachable.
	if attr.name in ("trim", "case_insensitive"):
		if getattr(member, "until", None) is not None:
			return None
		return ("a delimited member -- trimming and case folding happen "
		        "where text is scanned and compared, and nothing else "
		        "reads either")

	if attr.name == "nul_terminated":
		array = getattr(member, "array", None)
		if array is None or getattr(member, "until", None) is not None:
			return ("a counted byte array -- the terminator sits inside a "
			        "field whose extent something else already decides "
			        "(8.6)")
		# And the count has to be one the SCHEMA states. 973 reads the
		# declared size as a CAPACITY, with the content running to the
		# first zero -- which needs the two to be different numbers.
		# `name[16]` has a capacity; `name[n]` has only the length the
		# message declares, and that length already IS the content, so
		# there is nothing for a terminator to be inside of.
		#
		# It was accepted and inert: C skipped it on this path by
		# design, C++ emitted a check with a length of zero that refused
		# every message until 26.447, and the other two emitted nothing.
		# Four backends, no enforcement, and a schema saying otherwise --
		# which is the state the notes on this refusal call worse than
		# saying nothing. Settled by the copyright holder 2026-09-21
		# after 26.447 recorded the three available answers; this is the
		# one none of the three documents named.
		if not isinstance(array.size, ast.IntLiteral):
			return ("a byte array whose COUNT THE SCHEMA STATES -- "
			        "`name[16]` declares a capacity for the terminator to "
			        "sit inside, and `name[n]` declares only the length "
			        "the message gives, which the content already is (8.6)")
		return None

	if attr.name == "holds":
		if isinstance(member, ast.Field) and member.type_ref.name == "u8" \
				and (member.array is not None or member.until is not None):
			# The view is made in this struct's frame, which a placed run is
			# not in: three languages did not compile (26.1849).
			if member.located is not None:
				return (f"a run in the struct's own frame, and `{member.name}` "
				        "is placed by `at` -- place the struct itself, "
				        f"`T {member.name} at o`, where its own fields say how "
				        "long it is")
			return None
		return ("a run of `u8` -- the bytes the frame gives the struct "
		        "(26.898)")

	# 26.1099: a class is checked byte by byte, so it means something only
	# where each byte is one -- a run of `u8`, counted, sized, delimited or
	# to the end. A text number's digits are already a class, its radix's.
	if attr.name == "chars":
		if isinstance(member, ast.Field) and member.type_ref.name == "u8" \
				and (member.array is not None or member.until is not None) \
				and member.radix is None:
			from situc import chars
			if not isinstance(attr.value, ast.StringLiteral):
				raise error("`[chars]` takes a string, the bytes it admits",
				            attr.span, label = 'such as "a-z0-9-"')
			chars.parse(attr.value.value, attr.span)
			return None
		return ("a run of `u8` -- a class is checked one byte at a time, and "
		        "a text number's digits are already its radix's class "
		        "(26.1099)")

	# 26.1473: a grammar is read a byte at a time as a class is, so it
	# goes where `[chars]` goes; `check_matches` finds the grammar.
	if attr.name == "matches":
		if isinstance(member, ast.Field) and member.type_ref.name == "u8" \
				and (member.array is not None or member.until is not None) \
				and member.radix is None:
			if not isinstance(attr.value, ast.NameRef):
				raise error("`[matches]` names a grammar", attr.span,
				            label = "such as `hostname`",
				            notes = ['declare it at the top level: `grammar '
				                     'hostname = "...";` (26.1473)'])
			return None
		return ("a run of `u8` -- a grammar is a language of bytes, and a "
		        "text number's digits are already its radix's (26.1473)")

	if attr.name == "must_be_zero":
		if isinstance(member, ast.Reserved):
			return None
		return ("a `reserved` member, whose policy it states out loud -- on "
		        "an ordinary field the enforced spelling is `[must_eq = 0]`")

	# `Scope.narrow` applies `[endian]` to a member's own scalar, and 8.3
	# scopes it "per struct, and per field" -- a struct *directive* is
	# `decl.attrs` and never reaches here. So the only member that has a byte
	# order to override is one whose scalar has more than one byte: measured
	# inert on `u8`, on a delimited `u8[]`, on a `reserved u8` and on a
	# struct-typed member, and read on `u16` and on `u16[4]`.
	#
	# A struct-typed member is the one worth naming: `[endian = little]` on it
	# looks like it should reach the members inside and does not, because the
	# inner struct's scope was narrowed from its own declaration. Silently
	# accepting that is how a schema ends up believing it swapped an interior
	# it did not.
	if attr.name == "endian":
		if isinstance(member, ast.TagField) and member.codec is not None:
			# What the codec computes is a number, and has an order.
			if isinstance(attr.value, ast.Call):
				return ("a scalar of more than one byte: what a `checksum` "
				        "computes is stored in an order the schema names, "
				        "`[endian = little]`")
			return None
		width = _declared_bits(member)
		if width is not None and width > 8:
			return None
		return ("a scalar of more than one byte -- a single byte has no byte "
		        "order, and a struct-typed member does not pass one inward")

	# `[since = N]` is read by `check_versions` and by the emitters' skip,
	# both of which walk a field or a reserved run. On every other member it
	# was accepted and changed nothing: measured per kind with a `[version]`
	# field present, so the machinery could engage, and the generated code of
	# all four backends, the capability map, the wire signature and the
	# documentation are byte-identical with and without it on a pad, a
	# variant, an `opaque`, an `endian_marker`, a `coded` region, an
	# `authenticated` one, a `sealed` one and a tag (26.546).
	#
	# A versioned REGION is a reasonable thing to want and is not what this
	# is: the schema said so and every reader ignored it, which 17.0 calls
	# worse than saying nothing.
	if attr.name == "since":
		if isinstance(member, (ast.Field, ast.Reserved)):
			return None
		return ("a field or a `reserved` run -- the version machinery reads "
		        "it on those and on nothing else, so here it would state a "
		        "version nothing checks")

	# A bound or an equality is a claim about *a value*, and the generated
	# `validate` compares one. An array has no single value to compare and a
	# delimited run's size cap is `until ... max N`, which is syntax rather
	# than this attribute -- both measured inert.
	if attr.name in ("min", "max", "must_eq"):
		# `[max]` on a region a compressing codec decodes: the most bytes
		# decoding may give, where no field states how many it must -- a
		# PNG zTXt's text, an iCCP profile -- and the decode enforces it
		# (26.1503). On any other region the rule below stands: a bound
		# nothing reads. `layout` holds it to a constant.
		if attr.name == "max" and isinstance(member, ast.Coded) \
				and member.codec in compressing:
			return None
		# A `reserved` member states its content as a *policy*, and the
		# emitters read only that: `_reserved_policy` looks for
		# `must_be_zero`, `must_be_one`, `preserve` or `unknown` and defaults
		# to the first. So `reserved u16 [must_eq = 0x4D42]` was accepted and
		# compiled to `!= 0` -- not the constraint ignored but its opposite
		# enforced, under a comment reading `[must_be_zero]`. The rule this
		# file exists for, failing in the worst direction (26.233).
		#
		# `must_be_zero`'s own message says which way the two spellings go:
		# a policy on a reserved, `[must_eq]` on an ordinary field.
		if isinstance(member, ast.Reserved):
			return ("an ordinary field -- a `reserved` member states its "
			        "content as a policy, one of `[must_be_zero]`, "
			        "`[must_be_one]`, `[preserve]` or `[unknown]`")

		# And every member that is not a field at all. The tests below are
		# all about a FIELD's shape -- its radix, its brackets, its `until`,
		# its type -- so a member with none of those passes every one of them
		# and falls out of this function as "fine". Measured: a `pad_to`, a
		# `variant`, an `opaque` region, an `endian_marker` and a `coded`
		# region each accepted `[max = 3]`, and so did a sub-byte `checksum`,
		# which is the sharp case -- a `tag u8 t[16]` was refused only
		# incidentally, by the array branch below, and `checksum u5 crc` has
		# no array to be refused by.
		#
		# It is not inert, which is why this is a refusal rather than a
		# tidying. The bound reaches `WIRE_ATTRS`, so it is published into
		# the committed wire signature -- a peer diffing that file reads a
		# bound on a pad that nothing enforces, which is 17.0's failure in
		# the artifact that exists to be the contract (26.545).
		if not isinstance(member, ast.Field):
			return ("an ordinary field -- a bound compares a value and this "
			        "member has none, so `validate` has nothing to check and "
			        "the wire signature would publish a bound nobody enforces")

		# A *text number* is the exception, and it is the whole reason this
		# rule cannot key on the brackets alone: `decimal u32 magic[6]` is a
		# six-character number with one value, not six numbers, so the
		# brackets are a width and the bound is read. cpio constrains its
		# magic exactly that way (26.113) and was refused by the first
		# version of this rule.
		if getattr(member, "radix", None) is not None:
			return None
		# A byte run compared against a byte run is the one array case that
		# means something, and it is 0052's first construct: `u8 sig[4]
		# [must_eq = "WOZ2"]` is one span comparison, not four. `min` and
		# `max` stay refused here -- an ordering on a span is not a thing
		# this language defines -- so the exception is `must_eq` with a
		# literal, and everything else in the branch is unchanged.
		if getattr(member, "array", None) is not None:
			if _is_byte_run_equality(member, attr):
				return None
			# Which spelling to point at depends on which run this is, and
			# naming only one sends the other's author away. `[remaining]
			# max N` was added by 26.539; this message went on naming
			# `until` alone, so `fuzznet` -- whose record bodies are
			# `content[remaining]` with a cap that lives in the enclosing
			# record -- read it as "no cap is sayable here" and recorded
			# the gap. That is 26.137's rule again: a refusal that does not
			# say what WOULD have worked is read as "nothing works"
			# (26.669).
			size = getattr(member.array, "size", None)
			if isinstance(size, ast.Remaining):
				return ("a scalar field -- an array has no single value to "
				        "bound, and a run that reaches the end of the frame "
				        "caps itself with `max N` after `[remaining]`")
			if size is not None:
				# A counted array is bounded through its COUNT, and the
				# message used to send this author to `until` as well --
				# a third spelling that is not theirs either. `u8 n
				# [max = 4]` gives `body` `Bounded(0, 4)`, measured.
				named = paths_in(size)
				where = f"`{named[0]}`" if named else "the count"
				return ("a scalar field -- an array has no single value to "
				        f"bound, and a counted run is bounded through its "
				        f"count: put `[max = N]` on {where}")
			return ("a scalar field -- an array has no single value to "
			        "bound, and a size cap is spelled `max N` after `until`")
		if getattr(member, "until", None) is not None:
			return ("a scalar field -- a delimited run's cap is spelled "
			        "`max N` after `until`, which is syntax rather than this")

		# A struct-typed member has no value either, and this is the case
		# that was costing something rather than merely being untidy. The
		# advisor tells an author to bound an unbounded member; `[max = N]`
		# on one whose type is a struct parsed, resolved, changed no axis,
		# and drew the same suggestion again on the next run -- which is the
		# `[size = N]` defect this same rule already refuses, arriving by a
		# different name. What bounds such a member is a bound on the region
		# inside its type.
		if getattr(getattr(member, "type_ref", None), "name", None) in structs:
			return ("a scalar field -- a struct-typed member has no single "
			        "value to bound, and what bounds its extent is a bound "
			        "inside the struct it names")

	return None


#: Every attribute `_attribute_place` has a rule for. One source of truth, so
#: that moving a name out of `UNPLACED_ATTRS` and forgetting to add it here is
#: the exhaustiveness test failing rather than a silent gap.
PLACED_ATTRS = (ACCESS_MODE_ATTRS | frozenset(STRUCT_ONLY_ATTRS) | frozenset({
	"equalize", "allow_unverified_read", "minimal", "padded",
	"preserve", "unknown", "must_be_one", "encoding", "self_as", "volatile",
	"on_read", "on_write", "bit_order", "endian", "min", "max", "must_eq",
	"no_rmw", "truncated", "size", "trim", "case_insensitive",
	"nul_terminated", "must_be_zero", "holds", "ascending", "chars",
	"matches", "time", "duration", "epoch", *SPELLING_ATTRS,
}))

#: Attributes whose place is not yet settled, so that the hole is a list here
#: rather than a paragraph somewhere else. Adding one is a row in
#: `_attribute_place` plus a refusing test and an accepting control -- the
#: control being the half that matters, since a table that refuses a valid
#: schema is worse than the silence it replaces.
#:
#: `quoted`, `escape`, `timeout_ms`, `retries`, `resend_ms`, `resend_part_ms`
#: and `retries_part` are absent because `check_delimiters` and
#: `_check_exchange_policy` already place them.
#: Read in any position, so there is no wrong place to refuse: `secret`
#: suppresses accessors and zeroizes wherever it stands, and `non_canonical`
#: sets the canonical axis on anything. The table closed at these two (0041).
UNPLACED_ATTRS = frozenset({
	"non_canonical", "secret",
})


def _declared_bits(member: ast.Member) -> int | None:
	"""How many bits a member's declared type occupies, if it says.

	Read from the spelling rather than from a placement, because this check
	runs on the AST: `bit` is one, `u12` is twelve, and a name that is not a
	width at all answers None. That is enough to tell a packed field from a
	whole-byte one, which is all `bit_order` needs.
	"""
	ref = getattr(member, "type_ref", None)
	name = getattr(ref, "name", None)
	if name == "bit":
		return 1
	# `f` too: a float is a scalar of its width, and `[endian]` on one was
	# refused as if it had no byte order -- Kaitai's `f8be` in a
	# little-endian file, shapefile's bounding box (26.1351).
	if isinstance(name, str) and len(name) > 1 and name[0] in "uif" \
			and name[1:].isdigit():
		return int(name[1:])
	return None


#: The element width each encoding is checked over, in bits. utf16's code
#: unit is two bytes, so `[encoding = utf16le]` on a `u8` run would validate
#: something other than what the schema means -- and a check that fires over
#: the wrong element is worse than none (0044). ascii and utf8 read one byte
#: at a time and keep the 8-bit element they always had.
ENCODING_ELEMENT_BITS: dict[str, int] = {
	"ascii": 8, "utf8": 8, "utf16le": 16, "utf16be": 16,
}


def _encoding_source(attr: ast.Attr) -> str | None:
	"""The field `[encoding = from(f)]` names, or None for a plain one.

	`_endian_attr` in the layout is the same shape and the precedent: a
	property the DATA names rather than the schema. The two differ in what
	it costs, which is 0058's subject -- a byte order never changes extent
	and an encoding can.
	"""
	value = attr.value
	if (isinstance(value, ast.Call) and value.name == "from"
			and len(value.args) == 1
			and isinstance(value.args[0], ast.NameRef)):
		return value.args[0].name
	return None


def check_encoding_element_width(schema: ast.Schema) -> None:
	"""`[encoding]` has to name the width its element actually is.

	The encoding is a claim checked over the run's bytes, and utf16 reads two
	at a time. A `u8` run declared `utf16le` reads one byte per code unit and
	validates nothing the schema means; refusing it is the 17.0 rule -- a
	claim the generated code cannot test is worse than no claim.
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			encoding = next((attr for attr in getattr(member, "attrs", ())
			                 if attr.name == "encoding"), None)
			if encoding is None:
				continue
			named = getattr(encoding.value, "name", None)
			want = ENCODING_ELEMENT_BITS.get(named) if named else None
			if want is None:
				continue		# an unknown name is caught by the name check
			have = _declared_bits(member)
			if have is None or have == want:
				continue
			raise error(
				f"`{named}` is a {want}-bit encoding on a {have}-bit element",
				encoding.span,
				label = f"expected a u{want} run",
				notes = [
					f"`{named}` reads {want // 8}-byte code units, so it "
					f"validates a `u{want}` run and not a `u{have}` one",
					"the encoding is a claim checked over the bytes, not a "
					"shorthand that changes them: declare the element the "
					"width the encoding reads",
				],
			)


#: What each region-shaped construct reads from its argument list.
#:
#: Taken from the readers rather than from the grammar, and from *all* the
#: readers: `.argument("x")` calls, the parser's structural dispatch, and the
#: predicate forms -- `any(arg.name == "ordering")` in `parse_tlv`, and
#: `_region_argument` in `layout`, which `coded` shares with `sealed` and
#: which is why `coded` takes a nonce at all. A vocabulary built by grepping
#: for one of those forms misses the others; that mistake was made once
#: already, on a table kernel's `symbol` (26.159), and is the reason this
#: comment lists where each name came from.
#:
#: `ordering` and `length_type` are read and no committed schema writes
#: either, which is the same shape `symbol` was in. They stay because the
#: code reads them: a vocabulary narrower than the readers refuses valid
#: input, which is the failure this table exists to avoid rather than cause.
#: Each entry is the names, and a sentence saying what shape they take --
#: because a list of bare names is a worse message than the one this
#: generalised. `sealed` said "`nonce = field` and `key = field`", which tells
#: a reader the argument names a field rather than carrying a value, and
#: replacing that with "reads `nonce`, `key`" would have been a generalisation
#: that lost something. Its own test caught the loss.
REGION_ARGUMENTS: dict[type, tuple[tuple[str, ...], str]] = {
	ast.Sealed:  (("nonce", "key"),
	              "a sealed region takes `nonce = field` and `key = field` "
	              "(0040)"),
	ast.Coded:   (("nonce", "key"),
	              "a coded region takes `nonce = field` and `key = field`, "
	              "which the layout reads through the same helper `sealed` "
	              "uses"),
	ast.Indexed: (("base", "offset_type", "count"),
	              "an indexed region takes `base = region | message | member` "
	              "(0024), `offset_type = <scalar>` and `count = <expr>`"),
	ast.Tlv:     (("tag_type", "tag_decode", "tag_running", "tag_identity",
	               "tag_extend", "value_size", "known", "unknown",
	               "duplicate_tags", "ordering", "length_type", "end"),
	              "a tlv region takes `tag_type`, `tag_decode`, "
	              "`tag_running`, `tag_identity`, `tag_extend`, `value_size`, "
	              "`known`, `unknown`, `duplicate_tags`, `ordering`, "
	              "`length_type` and `end` (9.5)"),
}


def check_authenticated_regions_hold_something(schema: ast.Schema) -> None:
	"""An `authenticated` region with nothing in it covers nothing.

	The block transforms no bytes -- its members lie exactly where they
	would without it -- so an EMPTY one names a range of zero length, and
	a tag over zero bytes authenticates nothing. There is no message it
	could distinguish from any other.

	Refused rather than placed, settled by the copyright holder
	2026-09-21 after 26.448 found the empty case computed wrongly in all
	four backends: C handed the tag the WHOLE FRAME including its own
	bytes, and the other three an empty range parked at the frame's end.
	Those were fixed, and the fix has no schema that can reach it now --
	which is the right order, because a construct nobody can write is not
	one whose arithmetic should be silently wrong.

	NOT extended to `sealed` or `coded`, and the difference is real
	rather than an omission: their interior is the codec's OUTPUT, so an
	empty one can still occupy bytes where the codec expands. An empty
	`authenticated` region is zero bytes by construction.
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if not isinstance(member, ast.Authenticated):
				continue
			if member.members:
				continue

			raise error(
				f"`{member.name}` authenticates nothing",
				member.span,
				label = "an empty region",
				notes = ["`authenticated` names bytes for a tag to cover "
				         "and transforms none of them, so a region with no "
				         "members is a range of zero length",
				         "a tag over zero bytes cannot tell one message "
				         "from another, which is the whole of what a tag "
				         "is for (section 14.1)",
				         "put the members it should cover inside it, or "
				         "remove the region and the tag that covers it"],
			)


def check_region_arguments(schema: ast.Schema) -> None:
	"""An argument a region does not read is refused, for every region kind.

	`sealed` refused one and its three neighbours did not, in this file, for
	the same stated reason: "anything else would state what the generated
	code does not do". What that cost is sharpest on `indexed`, where
	`_index_base` scans the list for `base` and falls back to
	`IndexBase.REGION` when it does not find one -- so `basse = page_type`
	measured every offset in the table from the region rather than from the
	named member, and three separate readers each stepped past it. The
	attribute checker could not see it either: it walks `member.attrs`, and
	a region keeps its arguments in `.args`.

	`_index_base`'s own docstring records that this argument has already been
	ignored once -- "section 9.3 has written `base = table_start` since before
	there was a parser for it, and nothing read the argument at all". The fix
	then taught it to read `base` and left every other name unread.
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			entry = REGION_ARGUMENTS.get(type(member))
			if entry is None:
				continue
			known, shape = entry

			for arg in getattr(member, "args", ()):
				if arg.name in known:
					continue

				near  = difflib.get_close_matches(arg.name, known, n = 1)
				notes = [f"did you mean `{near[0]}`?"] if near else []
				notes.append(shape)
				notes.append("anything else would state what the generated "
				             "code does not do")
				raise error(
					f"`{arg.name}` is not an argument "
					f"{_region_word(member)} region takes",
					arg.span,
					label = "read by nothing",
					notes = notes,
				)


def _is_byte_run_equality(member: ast.Member, attr: ast.Attr) -> bool:
	"""`u8 sig[4] [must_eq = "WOZ2"]` -- a byte run pinned to a byte run.

	Narrow on purpose. The element has to be `u8`, because a span of wider
	scalars has an endianness and the literal does not, which is the
	confusion 0024 is about; and the value has to be a literal, because the
	comparison is against bytes rather than against a number a caller could
	have computed.
	"""
	if attr.name != "must_eq" or not isinstance(attr.value, ast.StringLiteral):
		return False
	if getattr(member, "until", None) is not None:
		return False
	type_ref = getattr(member, "type_ref", None)
	return getattr(type_ref, "name", None) == "u8"


#: Names a token set's own generated members occupy, so an arm may not.
#: Compared case-insensitively because the backends do not agree on case:
#: C writes `SITU_VERB_UNKNOWN`, Rust `UNKNOWN`, Python `UNKNOWN`, C++
#: `unknown`, so an arm named `Unknown` collides in three of the four.
TOKEN_RESERVED = frozenset({"unknown", "arms", "which"})


def check_token_sets(schema: ast.Schema) -> None:
	"""A token set's arms are literals, distinct, and reachable (0055).

	Reachable is the half an enum does not need. An enum arm is compared
	against a span the enum itself sized, so it always fits; a token set arm
	is compared against a span the member's delimiter sized, and the member
	can be framed so that the arm could never appear in it. Both ways of
	arranging that are refused here, because each produces an arm that is in
	the schema and cannot match -- which reads to a caller exactly like a
	protocol that never sends it.
	"""
	sets = {decl.name: decl for decl in schema.token_sets()}

	for decl in sets.values():
		seen: dict[bytes, str] = {}
		for member in decl.members:
			if member.name.lower() in TOKEN_RESERVED:
				raise error(
					f"`{member.name}` is a name the token set itself uses",
					member.span,
					label = "reserved here",
					notes = ["every backend emits `unknown`, `arms` and "
					         "`which` beside the arms, so an arm spelled "
					         "like one declares the same thing twice",
					         "in Python it does not even fail: the arm "
					         "shadows the sentinel and every unknown "
					         "spelling then reads as that arm",
					         "rename the arm"])
			held = _token_bytes(decl, member)

			key = held.lower() if decl.case_insensitive else held
			first = seen.get(key)
			if first is not None:
				how = " ignoring case" if decl.case_insensitive else ""
				raise error(
					f"`{member.name}` and `{first}` are the same token{how}",
					member.value.span,
					label = "already spelled above",
					notes = [f"two arms of `{decl.name}` matching the same "
					         "bytes means the second can never be reported",
					         "give the set one arm per spelling"])
			seen[key] = member.name

	for struct in schema.structs():
		direct = {id(one) for one in struct.members}
		for field in _walk_members(struct.members):
			if not isinstance(field, ast.Field):
				continue
			used = sets.get(field.type_ref.name)
			if used is not None:
				_check_token_member(used, field,
				                    nested = id(field) not in direct)


def _token_bytes(decl: ast.TokensDecl, member: ast.EnumMember) -> bytes:
	if not isinstance(member.value, ast.StringLiteral):
		raise error(
			f"`{member.name}` is not a token",
			member.value.span,
			label = "expected a literal here",
			notes = ["a token set names spellings, so every arm is written "
			         "out as one",
			         "a set of numbers is an `enum` over a scalar"])

	held = literal_bytes(member.value.value)
	if held is None:
		raise error(
			f"`{member.name}` is not writable as bytes",
			member.value.span,
			label = "not representable",
			notes = ["a token is compared against bytes on the wire, so it "
			         "is written with `\\xNN` escapes where it is not "
			         "printable"])

	if not held:
		raise error(
			f"`{member.name}` is empty",
			member.value.span,
			label = "no bytes here",
			notes = [f"an empty token matches wherever `{decl.name}` is "
			         "read, so it would answer for every message",
			         "a member that may be absent is a variant arm, not an "
			         "empty token"])
	return held


def _check_token_member(decl: ast.TokensDecl, member: ast.Field,
		nested: bool = False) -> None:
	"""Where the extent comes from, and whether the arms can reach it."""
	# A SIZED token member (0070): its extent comes from the message -- a
	# length field, or `remaining` where the value is the whole of a cell or
	# a datagram -- and the span is compared against the arms as a
	# delimited one is. A token set still decides no width of its own; the
	# size says where the member ends, as the delimiter does. Only a
	# constant no arm is as long as is refused, since nothing could match.
	# A width AND a delimiter is two ends for one member.
	if member.array is not None and member.array.size is not None \
			and member.until is not None:
		raise error(
			f"`{member.name}` gives a width to a token set",
			member.span,
			label = "a width here, and a delimiter after it",
			notes = [f"`{decl.name}` ends where one of the two says, not "
			         "both: a length the message gives, or the delimiter",
			         "a set of fixed-width spellings is `enum "
			         f"{decl.name} : u8[k]`, which sizes the member itself "
			         "(0052)"])
	if member.array is not None and member.array.size is not None:
		size = member.array.size
		if isinstance(size, ast.IntLiteral) and not any(
				len(_token_bytes(decl, arm)) == size.value
				for arm in decl.members):
			raise error(
				f"`{member.name}` is {size.value} byte(s), and no spelling "
				f"of `{decl.name}` is",
				member.span,
				label = "a fixed width here",
				notes = ["the span is compared whole, so a width no arm has "
				         "can never match",
				         "a set of fixed-width spellings is `enum "
				         f"{decl.name} : u8[k]`, which sizes the member "
				         "itself (0052)"])
		# A variant arm's member is checked through a different path in
		# every reader, and none of them asks a sized token there yet: refused
		# rather than read unchecked.
		if nested:
			raise error(
				f"`{member.name}` is a sized `{decl.name}` inside a variant arm",
				member.span,
				label = "not checked here yet",
				notes = ["a sized token set is read as a struct's own member "
				         "(0070); inside an arm no reader compares it yet",
				         'frame it with `until "D"`, or make it a member of '
				         "the arm's own struct"])
		return

	if member.until is None:
		raise error(
			f"`{member.name}` has no end",
			member.span,
			label = "no delimiter on this member",
			notes = [f"`{decl.name}` says which spellings are legal, not how "
			         "far the member runs",
			         'add `until "D"` to frame it',
			         "a token set that had to find its own end would be a "
			         "grammar rather than a value, which is what an enum's "
			         "equal-width rule refuses (0052)"])

	longest = max(len(_token_bytes(decl, arm)) for arm in decl.members) \
		if decl.members else 0

	cap = member.until.cap
	if isinstance(cap, ast.IntLiteral) and cap.value < longest:
		widest = max(decl.members,
		             key = lambda arm: len(_token_bytes(decl, arm)))
		raise error(
			f"`{member.name}` stops before `{widest.name}` could be read",
			cap.span,
			label = f"at most {cap.value} byte(s)",
			notes = [f"`{widest.name}` is {longest} bytes, so the scan gives "
			         "up before the token is complete",
			         f"raise the cap to at least {longest}"])

	for ends in member.until.delimiters:
		if not ends:
			continue
		for arm in decl.members:
			held = _token_bytes(decl, arm)
			if ends in held:
				raise error(
					f"`{arm.name}` contains the delimiter that ends "
					f"`{member.name}`",
					arm.value.span,
					label = f"holds {ends!r}",
					notes = [f"the member stops at {ends!r}, so the span "
					         f"compared against `{decl.name}` can never hold "
					         f"`{arm.name}` whole",
					         "a token containing the delimiter needs a "
					         "different frame, or quoting"])


def check_located_names(schema: ast.Schema) -> None:
	"""Every name in an `at` expression has to resolve to something.

	Nothing checked this. The expression is carried to the backends as
	SOURCE TEXT -- `layout._located_source` renders it and no solver
	evaluates it -- so the first thing that looked at the names was a
	backend rewriting them, and a name it did not know raised `UnknownName`
	as a traceback. `struct s { u8 a; u8 b[4] at nope; }` crashed the
	compiler; so did `at offset(a)`, since a layout builtin is not a value
	here either.

	26.253 records the same complaint under a different spelling and
	`check_run_conditions` guards its half. This is the other one: a size
	expression is resolved by the solver and refused with "`x` is not in
	scope here", and `at` never reached it.
	"""
	consts = {decl.name for decl in schema.consts()}
	enums  = {member.name for decl in schema.enums()
	          for member in decl.members}
	enums |= {decl.name for decl in schema.enums()}

	structs = {decl.name for decl in schema.structs()}
	decls   = {decl.name: decl for decl in schema.structs()}
	varints = {decl.name for decl in schema.decls
	           if isinstance(decl, ast.VarintDecl)}

	for struct in schema.structs():
		seen: set[str] = set()
		for member in _walk_members(struct.members):
			_check_reads_no_located(member, struct, decls)
			_check_reads_a_number(member, struct, decls)
			located = getattr(member, "located", None)
			if located is not None:
				_check_located(member, located, seen | consts | enums)
				_check_located_steps(member, located, struct, decls)
				_check_located_run(member, structs, varints, {
					decl.name for decl in schema.enums()})
				_check_located_unsealed(member, located, struct, decls)
			named = getattr(member, "name", None)
			if named is not None:
				seen.add(named)


def _check_reads_no_located(member: ast.Member, struct: ast.StructDecl,
		decls: Mapping[str, ast.StructDecl]) -> None:
	"""A length, a rule, an offset or an argument may not read a member
	placed by `at`.

	Each is read over this struct's frame, and a located member is wherever
	the message puts it (9.8). Nothing refused it, and the backends read it
	as though it were in the frame: `u8 d[h.n]` with `h` located read frame
	byte 2, inside `d` itself, in C, and `u8 d[v]` with `v` located called a
	`_v_offset` that a located member never gets -- `situc build` succeeding
	over a header that did not compile. Found with `when` (26.1041's lens),
	which crashed outright; no schema in the tree reads one.
	"""
	exprs: list[ast.Expr] = []
	array = getattr(member, "array", None)
	if array is not None and array.size is not None:
		exprs.append(array.size)
	exprs.extend(attr.value for attr in getattr(member, "attrs", ())
	             if isinstance(attr.value, ast.Expr)
	             and not isinstance(attr.value, ast.IntLiteral))
	located = getattr(member, "located", None)
	if located is not None:
		exprs.append(located)
	# An argument too: C read the member's value and Python handed on its
	# bytes, `offset = offset` with `offset` placed by `at` (26.1603).
	exprs.extend(attr.value for attr in getattr(member, "arguments", ())
	             if isinstance(attr.value, ast.Expr)
	             and not isinstance(attr.value, ast.IntLiteral))
	# And which arm is there: the members after the variant are placed by it,
	# and no language compiled it (26.1800).
	if isinstance(member, ast.Variant):
		exprs.append(member.discriminant)
		if member.size is not None:
			exprs.append(member.size)
	def elsewhere(here: ast.StructDecl | None, path: str) -> str | None:
		"""The step of `path` that is placed by `at`, however deep: `x.o` of
		a nested `x` holding a located `o` built in C alone or not at all."""
		for step in path.split("."):
			read = _find_member(here, step.split("[")[0]) \
				if here is not None else None
			if getattr(read, "located", None) is not None:
				return step.split("[")[0]
			here = (decls.get(read.type_ref.name)
			        if isinstance(read, ast.Field) else None)
		return None

	asked = [(struct, expr) for expr in exprs]
	# What ends a run is read of the element first.
	repeat = getattr(member, "repeat", None)
	if repeat is not None and isinstance(member, ast.Field) \
			and member.type_ref.name in decls:
		asked.append((decls[member.type_ref.name], repeat.predicate))
	for owner, expr in asked:
		for path in paths_in(expr):
			head = elsewhere(owner, path)
			if head is not None:
				raise error(
					f"`{path}` is read here, and `{head}` is placed by `at`",
					expr.span,
					label = f"`{head}` is not in the frame this is read over",
					notes = ["a length, a rule, an offset, an argument and "
					         "a variant's choice are read over the "
					         "struct's frame, and a located member is "
					         "wherever the message puts it (9.8)",
					         "read the field the offset is computed from, or "
					         "a member of the frame"],
				)


def _check_reads_a_number(member: ast.Member, struct: ast.StructDecl,
		decls: Mapping[str, ast.StructDecl]) -> None:
	"""What `at`, `[min]`, `[max]` and `[must_eq]` read is one number.

	A size is asked this by the solver. These are carried as text, so `at o`
	of a run `o` called a getter no language has, and of a struct stopped
	`situc` (26.1815).
	"""
	exprs: list[tuple[str, ast.Expr]] = []
	located = getattr(member, "located", None)
	if located is not None:
		exprs.append(("`at`", located))
	exprs.extend((f"`[{attr.name}]`", attr.value)
	             for attr in getattr(member, "attrs", ())
	             if attr.name in ("min", "max", "must_eq")
	             and isinstance(attr.value, ast.Expr))
	for place, expr in exprs:
		if _calls_in(expr):
			continue		# `sum(o)` is a number, and is asked elsewhere
		for path in paths_in(expr):
			here: ast.StructDecl | None = struct
			read: ast.Member | None = None
			for step in path.split("."):
				read = _find_member(here, step) if here is not None else None
				here = (decls.get(read.type_ref.name)
				        if isinstance(read, ast.Field) else None)
				# `f.a` of a run `f` has an `a` to each element (26.1827).
				if isinstance(read, ast.Field) and (
						read.array is not None or read.repeat is not None
						or read.until is not None):
					break
			if not isinstance(read, ast.Field) or read.radix is not None \
					or read.parameter:
				continue	# digits are a number; an argument has its own answer
			run = (read.array is not None or read.repeat is not None
			       or read.until is not None)
			if not run and here is None:
				continue
			raise error(
				f"{place} reads `{path}`, which is not one number",
				expr.span,
				label = "a run" if run else f"a `{read.type_ref.name}`",
				notes = [f"`{read.name}` is declared as "
				         + ("more than one value" if run
				            else "a struct; name a field of it")],
			)


def _check_located_steps(member: ast.Member, located: ast.Expr,
		struct: ast.StructDecl, decls: Mapping[str, ast.StructDecl]) -> None:
	"""Each step of a dotted name in an `at` is there, and ends in a field.

	The first step alone was looked up (26.2058): `at header.offset`, where
	`header` is a variant whose arms have an `offset` each, or `at r.nope`,
	crashed every backend, and `at k.nope` of a number `k` read `k`."""
	for path in paths_in(located):
		here  = struct
		steps = path.split(".")
		wrong: tuple[str, str] | None = None
		for at, step in enumerate(steps):
			read = _find_member(here, step)
			then = steps[at + 1] if at + 1 < len(steps) else None
			if read is None:
				if at:
					wrong = (f"`{here.name}` has no `{step}`", "no such member")
				break			# a constant, or an enum's
			if isinstance(read, ast.Variant):
				arms = [str(name) for held in nested(read)
				        if (name := getattr(held, "name", None)) is not None]
				if then in arms:
					continue
				if then is None and _calls_in(located):
					break		# `h.d.off`, which the solver has looked up
				wrong = (f"`{step}` is a variant"
				         + (f", and has no arm `{then}`" if then else ""),
				         "read through an arm: " + ", ".join(
					         f"`{step}.{name}`" for name in arms[:4]))
				break
			if isinstance(read, (ast.Authenticated, ast.Sealed, ast.Coded,
			                     ast.Indexed)):
				# A region is no struct: what it holds is the struct's own,
				# and every backend looks for it there (26.2069).
				held  = {getattr(one, "name", None) for one in nested(read)}
				wrong = (f"`{step}` is a region of `{here.name}`"
				         + (", and what it holds is named without it"
				            if then in held else ""),
				         "write `" + ".".join(steps[:at] + steps[at + 1:])
				         + "`" if then in held else "not a number")
				break
			if then is None or not isinstance(read, ast.Field) \
					or any(attr.name == "holds" for attr in read.attrs):
				break
			inner = decls.get(read.type_ref.name)
			if inner is None:
				wrong = (f"`{step}` is one value and has no `{then}`",
				         "not a struct")
				break
			here = inner
		if wrong is not None:
			raise error(
				f"`{path}` names nothing: {wrong[0]}", located.span,
				label = wrong[1],
				notes = ["`at` places a member where a field says, and each "
				         "step of its name is a struct's member, or an arm of "
				         "a variant and then a member of that"])


def _opaque_region_holding(decl: ast.StructDecl, name: str) -> ast.Member | None:
	"""The `sealed` or `coded` region of `decl` whose interior holds `name`."""
	for member in _walk_members(decl.members):
		if isinstance(member, (ast.Sealed, ast.Coded)):
			if any(getattr(inner, "name", None) == name
			       for inner in _walk_members(member.members)):
				return member
	return None


def _check_located_unsealed(member: ast.Member, located: ast.Expr,
		struct: ast.StructDecl, decls: dict[str, ast.StructDecl]) -> None:
	"""An `at` may not read inside a `sealed` or `coded` region, of a nested
	struct (26.1046) or of its own (26.2069).

	Those bytes are the codec's output, not the message's: what the
	message holds there is ciphertext or a transform of it, and a
	discriminant may not read it either -- it is out of scope. An `at`
	reaching one crashed `situc build` with `UnknownName`.

	An `authenticated` region is plaintext and is not refused: a
	discriminant or a length one level down reads it today, and a format
	has to read such bytes to find its tag at all. openmlx4's FS2 places
	each section by `section.hdr.next`, inside `authenticated body`, as
	fs2.c does; verifying the CRC is the caller's `crc_check`, as for every
	checksum, since `validate` computes none (0051).
	"""
	for path in paths_in(located):
		steps = path.split(".")
		inner: ast.StructDecl | None = struct
		for step in steps:
			if inner is None:
				break
			region = _opaque_region_holding(inner, step)
			if region is not None and member not in _walk_members(
					nested(region)):
				kind = "sealed" if isinstance(region, ast.Sealed) else "coded"
				# An unnamed region is called by its kind, so naming it
				# would say "sealed region `sealed`".
				named = getattr(region, "name", kind)
				shown = "" if named == kind else f" `{named}`"
				raise error(
					f"`{path}` reads into `{inner.name}`'s {kind} region"
					f"{shown}",
					located.span,
					label = "these bytes are the codec's output",
					notes = ["what the message holds there is the transform "
					         "of these fields, not the fields, so `at` would "
					         f"place `{getattr(member, 'name', '?')}` by bytes "
					         "nobody wrote as an offset (26.1046)",
					         "a variant may not switch on such a field either"],
				)
			held  = _find_member(inner, step)
			inner = decls.get(getattr(getattr(held, "type_ref", None),
			                          "name", None) or "")


def _check_located(member: ast.Member, located: ast.Expr,
		known: set[str]) -> None:
	# A call first, because `paths_in` folds a call's ARGUMENTS into its
	# result and drops the callee's name -- so `at offset(a)` looked like
	# `at a`, passed the scope check below, and crashed the backend anyway.
	#
	# `_calls_in` is the one the invariant check already uses. Writing a
	# second one shadowed it, and three of its tests went red saying a
	# `str` has no `.name` -- which is what a module-level helper with a
	# good name invites and the type checker did not see, both returning
	# a list.
	for call in _calls_in(located):
		if call.name in (ast.ELEMENT, ast.LOOKUP):
			continue		# what the solver answers for (26.1895)
		raise error(
			f"`{call.name}` is not something an `at` may call",
			call.span,
			label = "not a value here",
			notes = ["`at` places a member where a FIELD says, so its "
			         "expression is arithmetic over fields and constants",
			         "a layout builtin -- `size`, `offset`, `count` -- "
			         "answers about the layout the solver is computing, and "
			         "this is an input to it"],
		)

	for path in paths_in(located):
		# The head, because a dotted path names a field of a nested struct
		# declared earlier and the backends rewrite it whole.
		head = path.split(".")[0]
		if head in known:
			continue
		listed = ", ".join(sorted(known)[:6]) or "nothing"
		raise error(
			f"`{path}` is not in scope here",
			located.span,
			label = "cannot be resolved",
			notes = ["`at` places a member where a FIELD says, so its "
			         "expression names a field declared earlier in this "
			         "struct, a `const`, or an enum member",
			         f"in scope here: {listed}",
			         "a layout builtin -- `size`, `offset`, `count` -- is "
			         "not a value an `at` may use: it answers about the "
			         "layout the solver is computing, and this is an input "
			         "to it"],
		)


def _check_located_run(member: ast.Member, structs: set[str],
		varints: set[str], enums: set[str]) -> None:
	"""A run of structs placed by `at` is refused, because it was built wrong.

	`situc build` accepted `t items[k] at off;` and the output compiled in
	no backend but Python: C called a `_fits` and an `_offset` it never
	emitted, C++ and Rust likewise, and every located accessor sized the
	member as ONE element whatever the count said. Found while looking for
	a way to end openmlx4's FS2 chain (26.1041), where
	`chain following[head.next != K] at head.next` looked like a spelling
	for "zero or one more".

	A located run of scalars is built and bounded by its count in all four,
	so only a run of structs is refused. Refused rather than implemented:
	the refusal turns output that does not compile into a diagnostic, and
	implementing it later is additive.
	"""
	if not isinstance(member, ast.Field):
		return
	if member.type_ref.name not in structs:
		run  = member.array is not None or member.repeat is not None
		what = None
		# Its accessors asked a `_span` and a `_terminated` that a member
		# behind this struct's cursor gets and a located one does not: no
		# language compiled it (26.1800). Nor a varint, or a run of an
		# enum whose values are held to it; and digits were never read, nor
		# held to be digits (26.1815).
		if member.until is not None:
			what, spelled = "ends at a delimiter", "[] until ..."
		elif member.radix is not None:
			what, spelled = ("is a number the message sizes"
			                 if member.radix == ast.BYTES else
			                 "is a number in digits"), "[...]"
		elif member.type_ref.name in varints:
			what, spelled = "is a varint", "[...]" if run else ""
		elif run and member.type_ref.name in enums:
			what, spelled = "is a run of an enum", "[...]"
		elif member.array is not None and member.array.cap is not None:
			# No check knows how far the message goes from here (26.1829).
			what, spelled = "has a `max`", "[remaining] max ..."
		if what is None:
			return
		raise error(
			f"`{member.name}` is placed by `at` and {what}, "
			"which is not implemented",
			member.span,
			label = "read over the frame, and it is not in it",
			notes = ["put it in a struct of its own and place that: `struct "
			         f"held {{ {member.type_ref.name} {member.name}{spelled}"
			         f"; }}`, then `held {member.name} at ...;`"],
		)
	if member.array is None and member.until is None and member.repeat is None:
		return
	raise error(
		f"a run of `{member.type_ref.name}` placed by `at` is not implemented",
		member.span,
		label = "every backend reads one element here, whatever the count",
		notes = ["a located run of scalars is supported; one of structs is "
		         "not, and the output would not compile (26.1041)",
		         "place the run in the frame, or locate a struct that holds "
		         "it"],
	)


def check_parameters(schema: ast.Schema) -> None:
	"""What a `parameter` may be, and what it may decide (0050).

	Two refusals, and the second is the record's whole decision. A
	parameter may decide MEANING freely -- which constraint applies, how an
	enum reads -- and may decide POSITION only where `[stream]` says it is
	fixed for a stream. Without that it is a per-message fact, and a
	per-message fact that moves a member leaves the Lua dissector unable to
	place anything after it: nothing in a capture carries the argument and
	no preference varies packet to packet.

	Refused rather than admitted with the dissector declining, because the
	loss would be silent at schema-writing time -- an author adds one
	parameter to a size expression and a description they never run stops
	describing the rest of the struct. 14.5's rule pointed the other way.
	"""
	for struct in schema.structs():
		# A `parameter` DECLARED INSIDE AN ARM is refused before anything
		# else (26.432). An argument is a per-message fact the caller
		# supplies, and the caller supplies it before the discriminant has
		# been read -- so "this message takes an argument when `pick` is 1"
		# is not something anybody can honour.
		#
		# Refused rather than ignored, because ignoring it diverged: C
		# emitted nothing at all for such a field, while C++, Rust and
		# Python emitted an ordinary arm accessor and so silently reread
		# the declaration as a plain member. Four backends, three answers,
		# and a schema saying something none of them implemented.
		for member in struct.members:
			if not isinstance(member, ast.Variant):
				continue
			for arm in member.arms:
				held = arm.member
				if not isinstance(held, ast.Field) or not held.parameter:
					continue
				raise error(
					f"`parameter {held.name}` cannot be declared in a "
					"variant arm",
					held.span,
					f"`{member.name}` selects this arm at run time",
					[
						"an argument is a per-message fact the caller "
						"supplies, and it is supplied before the "
						"discriminant is read -- so an argument only some "
						"messages take is one no caller can provide "
						"(decision 0050)",
						f"declare `parameter {held.type_ref.name} "
						f"{held.name};` among the struct's own members, "
						"where it applies to every message",
					])

		_check_material(schema, struct)

		named = {member.name: member for member in struct.members
		         if isinstance(member, ast.Field) and member.argument}
		if not named:
			_refuse_stray_stream(struct)
			continue

		enums = {decl.name for decl in schema.enums()
		         if decl.backing.scalar is not None and decl.width is None}
		for held in named.values():
			# An enum's is its number, with its names to switch on (26.1547).
			if held.type_ref.scalar is None \
					and (held.type_ref.name not in enums
					     or held.array is not None):
				raise error(
					f"`parameter {held.name}` must be a scalar",
					held.span,
					f"`{held.type_ref.name}` is not a scalar type",
					["an argument is one value the caller supplies; a "
					 "struct-typed one would be a second message, which is "
					 "what a `relation` is for (decision 0030)"])

		# A MEMBER NAMED FOR AN ARGUMENT'S OWN SPELLING (26.706). Every
		# backend spells a parameter's argument `arg_<name>` now, so
		# `u8 arg_n;` beside `parameter u8 n;` is two members under one
		# generated name. The four answers were measured and there are
		# three of them: C++ refuses to compile -- *`arg_n` conflicts with
		# a previous declaration* -- Python's emitted module is refused by
		# 0062's own parse of it, C is unaffected because its accessors are
		# prefixed free functions in a namespace of their own, and RUST
		# COMPILES, a field and a method of one name being legal there.
		#
		# Refused here so the four agree and so the answer arrives at the
		# schema line rather than out of a C++ compiler. It is also a
		# hazard the prefix CREATED: before 26.706 the argument was spelled
		# `n` on the view in three backends, and this schema compiled.
		for member in _members_and_arms(struct):
			if not isinstance(member, ast.Field) or member.parameter:
				continue
			taken = next((held for held in named.values()
			              if member.name == ARGUMENT_PREFIX + held.name), None)
			if taken is None:
				continue
			raise error(
				f"`{member.name}` is the generated name of "
				f"`parameter {taken.name}`",
				member.span,
				"rename this member",
				[
					f"every backend spells an argument "
					f"`{ARGUMENT_PREFIX}<name>`, so this member and "
					f"`{taken.name}`'s argument are one name in the generated "
					"code (26.706)",
					"C++ will not compile it, Python's module is refused by "
					"its own duplicate-name check, and Rust compiles it as a "
					"field and a method of one name -- three answers to one "
					"schema, which is what this refuses",
				])

		# ...and each variant ARM's member, which is not in `struct.members`
		# (26.432). `case 1: u8 body[n];` moves whatever follows the variant
		# exactly as `u8 body[n];` does, and this loop could not see it: the
		# member form was refused and the arm form accepted, so C emitted
		# `situ_armed_held_body_ptr` naming an undeclared `arg_n`. Third
		# instance of one shape in a day -- see `_members_and_arms`.
		for member in _members_and_arms(struct):
			for moves, what in _moving_expressions(member):
				for path in paths_in(moves):
					first = path.partition(".")[0]
					if first not in named:
						continue
					if _has(named[first].attrs, "stream"):
						continue
					raise error(
						f"`parameter {first}` decides where a member sits, "
						f"so it must be `[stream]`",
						moves.span,
						f"this {what} reads `{first}`",
						[
							f"`{first}` is a per-message argument, and a "
							"per-message argument that moves a member "
							"leaves a dissector unable to place anything "
							"after it -- nothing in a capture carries it",
							f"write `parameter {named[first].type_ref.name} "
							f"{first} [stream];` where the argument is fixed "
							"for a stream, which a dissector can carry as a "
							"preference (decision 0050)",
							"a parameter with no `[stream]` may still decide "
							"meaning: a constraint, an enum's reading, "
							"whether a member is required",
						])


def check_varint_arms(schema: ast.Schema) -> None:
	"""A varint cannot be a variant arm yet (26.433).

	Every backend places whatever follows a variant by asking each arm how
	long it is, and for a varint arm that is a `_len` accessor decided by
	the bytes themselves. **No backend emits one.** All four emit the CALL
	-- it is in the extent arithmetic, the offset terms and the bounds
	check -- so all four produce a description naming a function none of
	them defines:

	    s.h:103: implicit declaration of `situ_one_held_x_len`
	    plain.hpp: 14 errors

	Refused rather than left, because `situc build` reported success for
	every one of them. 26.410 recorded a varint arm as merely *unchecked*,
	on the reasoning that silence agrees with the backends -- which
	presumed the backends emit working code and write no constraints. They
	do not emit working code at all, and there is nothing to check in a
	description that cannot be built.

	The bounds make it worse rather than better: C writes `[min]` and
	`[max]` for such an arm and the other three write neither, so the four
	disagree about the schema's meaning as well as failing to build.
	"""
	varints = {decl.name for decl in schema.varints()}
	if not varints:
		return

	for struct in schema.structs():
		for member in struct.members:
			# A `[since]` varint is in a variant of the compiler's own, whose
			# arm keeps its member's accessors, `_len` with them (26.1792).
			if not isinstance(member, ast.Variant) or member.carried:
				continue
			for arm in member.arms:
				held = arm.member
				if held is None:
					continue		# `default: error;` names no member
				named = getattr(getattr(held, "type_ref", None), "name", None)
				if named not in varints:
					continue
				raise error(
					f"`{named}` is a varint, so it cannot be a variant arm "
					"yet",
					held.span,
					f"`{struct.name}.{getattr(held, 'name', '?')}` is a "
					f"`{named}`",
					[
						"placing what follows the variant means asking each "
						"arm its length, and a varint's length is decided "
						"by its own bytes -- no backend emits that accessor "
						"for an arm, though all four call it",
						"a varint as an ordinary member is fully supported; "
						"move it out of the variant, or give the arm a "
						"struct that holds it",
					])


def _members_and_arms(struct: ast.StructDecl) -> list[ast.Member]:
	"""A struct's members, and the member each variant arm holds.

	An ARM is not in `struct.members`, so a loop over that alone is a loop
	with a hole in it -- the shape 26.423 found in four backends' check
	emitters on the same day this was written. Here it meant the nesting
	refusal below covered `kid inner;` and not `case 1: kid inner;`, so a
	schema situc had decided it could not compile was accepted, and C
	emitted a header naming an undeclared `arg_n`.

	**And a block is the same hole one level out** (26.796). This walked
	`struct.members` and each arm and stopped there, so `positional { e
	inner; }` reached C as a call to `situ_e_validate` with no argument,
	and `authenticated { u8 body[n]; }` let a parameter without `[stream]`
	move a member. `_walk_members` descends every container through
	`nested`, which is the one place that knows what a container is.
	"""
	return _walk_members(struct.members)


def check_member_arguments(schema: ast.Schema) -> None:
	"""What a parent may hand a child, and how (0068).

	The rules that need no layout: the type takes these parameters, each is
	named exactly once, every one is given, an argument is arithmetic over
	names in the parent's scope, and a child parameter that moves bytes is
	fed only from what every reader can know. Whether a value FITS the
	parameter's type is the layout's, which holds the intervals.
	"""
	takes: dict[str, dict[str, ast.Field]] = {}
	for struct in schema.structs():
		held = {member.name: member for member in struct.members
		        if isinstance(member, ast.Field) and member.argument}
		if held:
			takes[struct.name] = held

	consts = {decl.name for decl in schema.consts()}
	enums  = {member.name for decl in schema.enums()
	          for member in decl.members}
	enums |= {decl.name for decl in schema.enums()}

	for struct in schema.structs():
		own  = takes.get(struct.name, {})
		seen: set[str] = set()
		for member in _walk_members(struct.members):
			given = getattr(member, "arguments", ())
			if isinstance(member, ast.Field) and given:
				_check_arguments(schema, struct, member, takes, own,
				                 seen | consts | enums)
			named = getattr(member, "name", None)
			if named is not None:
				seen.add(named)


def _check_arguments(schema: ast.Schema, struct: ast.StructDecl,
		member: ast.Field,
		takes: dict[str, dict[str, ast.Field]], own: dict[str, ast.Field],
		known: set[str]) -> None:
	child  = member.type_ref.name
	wanted = takes.get(child)
	if wanted is None:
		raise error(
			f"`{child}` takes no arguments",
			member.arguments[0].span,
			f"`{struct.name}.{member.name}` hands it one",
			[f"only a struct that declares a `parameter` takes arguments "
			 "(decisions 0050, 0068)"])

	given: dict[str, ast.Attr] = {}
	for arg in member.arguments:
		if arg.name not in wanted:
			raise error(
				f"`{child}` has no parameter `{arg.name}`",
				arg.span,
				"unknown parameter",
				[f"its parameters are "
				 f"{', '.join(f'`{name}`' for name in wanted)}"])
		if arg.name in given:
			raise error(
				f"`{arg.name}` is given twice",
				arg.span,
				"repeated here",
				["each parameter takes exactly one value (decision 0068)"])
		given[arg.name] = arg

	missing = [name for name in wanted if name not in given]
	if missing:
		raise error(
			f"`{child}` needs `{missing[0]}` as well",
			member.span,
			f"`{struct.name}.{member.name}` does not give it",
			["every parameter is given exactly once, and none has a default: "
			 "a default is a value nobody states, which is what a parameter "
			 "exists to prevent (decisions 0050, 0068)"])

	for arg in member.arguments:
		assert arg.value is not None
		for call in _calls_in(arg.value):
			# `max` and `min`, which every reader evaluates in a size, so an
			# argument can say "the parent's length less a field, held at
			# zero" -- HTTP/2's padded HEADERS hands its field block what
			# the pad length leaves (26.1182). The range check below bounds
			# the result as it bounds a size.
			if call.name in ("max", "min", ast.ELEMENT, ast.LOOKUP):
				continue
			# A struct handing down where it begins, to a member counted
			# from it two structs down (26.1601).
			if call.name == "offset" and len(call.args) == 1 \
					and isinstance(call.args[0], ast.NameRef) \
					and call.args[0].name == struct.name:
				continue
			raise error(
				f"`{call.name}` is not something an argument may call",
				call.span,
				"not a value here",
				["an argument is arithmetic over the parent's fields, its "
				 "parameters, a `const` or an enum member, with `max` and "
				 "`min` (decision 0068, 26.1182)"])
	from situc.unparse import expr_to_source

	for arg in elements.arguments_of(schema, struct, member):
		assert arg.value is not None
		for path in paths_in(arg.value):
			head = path.split(".")[0]
			# `offset(s)` of its own struct, allowed above: the struct.
			if head == struct.name:
				continue
			if head == member.name and head not in known \
					and elements.reads_index(
						expr_to_source(arg.value, explicit=True)):
				raise error(
					f"`{member.name}` is handed what an element of itself "
					"says",
					arg.value.span,
					label = f"`{path}` is of the run being handed this",
					notes = ["an element is read once what it is handed is "
					         "known, so a value carried from one element to "
					         "the next is not said here (26.1897)",
					         "a table before the run may say it for each: "
					         "`seg(n = lens[index]) segs[count];`"])
			if head not in known:
				listed = ", ".join(sorted(known)[:6]) or "nothing"
				raise error(
					f"`{path}` is not in scope here",
					arg.value.span,
					"cannot be resolved",
					["an argument names a member declared before this one, "
					 "a `const`, or an enum member -- as a size does, since "
					 "every reader needs the value before it can place the "
					 "child (decision 0068)",
					 *(["`index`, which element this is, is a value in what "
					    "a run hands its elements, `seg(n = lens[index]) "
					    "segs[count];`, and nowhere else (26.1897)"]
					   if path == ast.EACH else []),
					 f"in scope here: {listed}"])
			# Rule 5: a parameter that moves bytes is fed only from what
			# every reader of the stream can know.
			if not _has(wanted[arg.name].attrs, "stream"):
				continue
			source = own.get(head)
			if source is None or _has(source.attrs, "stream"):
				continue
			raise error(
				f"`parameter {head}` is a per-message argument, so it cannot "
				f"feed `{child}.{arg.name}`",
				arg.value.span,
				f"`{child}.{arg.name}` is `[stream]`",
				["a `[stream]` parameter decides where bytes sit, so its "
				 "value must be one a dissector can know: a constant, a "
				 "field of the message, or a `[stream]` parameter "
				 "(decisions 0050, 0068)",
				 f"declare `parameter {source.type_ref.name} {head} "
				 "[stream];` if it is fixed for a stream"])


def counts_a_rule_run(schema: ast.Schema, arg: ast.Expr) -> bool:
	"""Whether `count(arg)` names a run a `when` can count: one a rule
	walks (26.1170), however its structs end (26.1992), or a run of
	bytes, whose count is its bytes with no terminator among them
	(26.1171) -- a member of the struct the path starts at. Anything else
	has no reader counting it, as before."""
	paths = paths_in(arg)
	if len(paths) != 1:
		return False
	owner, _, field = paths[0].partition(".")
	decls = {decl.name: decl for decl in schema.structs()}
	struct = decls.get(owner)
	if struct is None or not field or "." in field:
		return False
	member = _find_member(struct, field)
	if not isinstance(member, ast.Field):
		return False
	scalar = member.type_ref.scalar
	if scalar is not None and scalar.bits == 8 and member.radix is None \
			and member.repeat is None \
			and (member.array is not None or member.until is not None):
		return True
	return member.type_ref.name in decls \
		and (member.array is not None or member.repeat is not None
		     or member.until is not None)


def check_when_calls(schema: ast.Schema) -> None:
	"""A `when` may ask `size`, and nothing else about the layout (26.897).

	`offset` and `count` reached the renderer as names nothing defines, and a
	traceback was what the author got, from `build` and not from `map`.
	"""
	structs = {decl.name for decl in schema.structs()}
	for when in schema.whens():
		roots = {path.partition(".")[0] for path in paths_in(when.expr)}
		for call in _calls_in(when.expr):
			if call.name not in ("offset", "count"):
				continue
			# `count(s.rules)` of a run: how many elements, which a reader
			# counts as it counts `count(r in s.rules: ...)` -- by walking
			# them (rules over lists, 2026-11-24).
			if call.name == "count" and len(call.args) == 1 \
					and counts_a_rule_run(schema, call.args[0]):
				continue
			# `offset(s)` of the struct the `when` is on: where this one
			# sits in the message, which every reader holds (26.1045). A
			# chain's link is refused for pointing at or before itself by
			# it, which is FS2's "the list must go forward".
			if call.name == "offset" and len(call.args) == 1 \
					and isinstance(call.args[0], ast.NameRef) \
					and call.args[0].name in structs \
					and roots == {call.args[0].name}:
				continue
			raise error(
				f"`{call.name}` cannot be read in a `when`",
				call.span,
				label = "no reader evaluates this at run time",
				notes = ["`size(member)` can be, and a field's own value",
				         "and `offset(s)` of the struct the `when` is on, "
				         "which is where that struct sits in the message",
				         "section 16.1 has what `offset` and `count` are for"],
			)


def check_sums(schema: ast.Schema) -> None:
	"""`sum(lens)` names a run of unsigned integers declared earlier (26.896).

	A table of lengths standing apart from what it sizes. Only a size asks
	for one: nothing else in the language reads a run's elements.
	"""
	for struct in schema.structs():
		seen: dict[str, ast.Field] = {}
		for member in _members_and_arms(struct):
			for expr, _ in _moving_expressions(member):
				for call in _calls_in(expr):
					if call.name == "sum":
						_check_sum(call, seen)
			if isinstance(member, ast.Field):
				seen[member.name] = member


def check_when_sums(schema: ast.Schema) -> None:
	"""`sum(x)` in a `when` names something with elements to add (26.949).

	26.896 holds a size's `sum` to a counted run of unsigned integers, and a
	`when` was held to nothing: `sum(a)` over a scalar, a delimited number
	or a nested struct reached all four backends with no count to give, and
	C++ and Rust did not compile what they were handed. So a `when` takes
	the same counted run, a fixed-width text number -- whose elements are
	its characters -- and an enum of bytes, whose elements are its bytes.
	"""
	from situc.parser import evaluate_literal

	structs    = {decl.name: decl for decl in schema.structs()}
	byte_enums = {decl.name for decl in schema.enums()
	              if decl.width is not None}
	for held in schema.whens():
		for call in _calls_in(held.expr):
			if call.name != "sum":
				continue
			paths = paths_in(call.args[0]) if len(call.args) == 1 else []
			member = None
			if len(paths) == 1 and isinstance(call.args[0],
			                                  (ast.NameRef, ast.Access)):
				struct_name, _, field = paths[0].partition(".")
				struct = structs.get(struct_name)
				if struct is not None and field:
					holder, step = _step_through(structs, struct, field,
					                             held, paths[0])
					member = _find_member(holder, step)
			if isinstance(member, ast.Field) \
					and _summable(member, byte_enums, evaluate_literal):
				continue
			raise error(
				"`sum` adds the elements of a run, and this has none to add",
				call.span,
				label = "not a counted run, a fixed-width text number or "
				        "an enum of bytes",
				notes = ["`sum(lens)` over `u16 lens[n]`, `sum(mode)` over "
				         "`octal u32 mode[8]`, which adds its eight "
				         "characters, and `sum(magic)` over an enum of bytes "
				         "(26.896, 26.949)"],
			)


def check_when_fourccs(schema: ast.Schema) -> None:
	"""A byte-run enum's member in a `when` is compared with its field
	(26.1471).

	`c.kind == chunk_type.ihdr` is the case a variant switching on `kind`
	makes (26.1468), and every rule PNG states needs it. So it is read as
	the variant reads it: both sides the run folded first byte most
	significant, equality only. A member anywhere else -- in arithmetic,
	ordered, against a field of another type -- still has no number
	(0052), and is refused here rather than folded.
	"""
	structs = {decl.name: decl for decl in schema.structs()}
	widths  = {decl.name: decl.width for decl in schema.enums()
	           if decl.width is not None}
	if not widths:
		return

	def member(expr: ast.Expr) -> str | None:
		"""The byte-run enum this operand names a member of, or None."""
		if isinstance(expr, ast.Access) and isinstance(expr.base, ast.NameRef) \
				and expr.base.name in widths and expr.base.name not in structs:
			return expr.base.name
		return None

	def typed(expr: ast.Expr, scope: dict[str, ast.StructDecl]) -> str | None:
		"""The type of the field this operand reads, its struct's own, a
		quantifier element's or one element's by position, or of a struct
		one of those holds (26.1970), or None."""
		if not isinstance(expr, ast.Access):
			return None
		holder = _struct_read(expr.base, scope, structs)
		found = _find_member(holder, expr.name) if holder is not None else None
		return found.type_ref.name if isinstance(found, ast.Field) else None

	def walk(expr: ast.Expr, scope: dict[str, ast.StructDecl],
			held: ast.When) -> None:
		if isinstance(expr, ast.Binary) and expr.op in ("==", "!="):
			for one, other in ((expr.left, expr.right),
			                   (expr.right, expr.left)):
				enum = member(one)
				if enum is None:
					continue
				if widths[enum] > 8 or typed(other, scope) != enum:
					break
				return
		enum = member(expr)
		if enum is not None:
			raise error(
				f"`{enum}` is an enum of bytes, and a `when` reads numbers",
				held.span,
				label = "no number to compare",
				notes = ["its members are spellings rather than values "
				         "(0052): one is compared only with a field of "
				         f"`{enum}` itself, `s.kind == {enum}.member`, at "
				         "most eight bytes wide (26.1471)"],
			)
		if isinstance(expr, ast.Quantified):
			inner = _struct_of_a_run(expr.run, structs)
			walk(expr.body, {**scope, expr.var: inner, expr.prior: inner}
			     if inner is not None
			     else scope, held)
			return
		if isinstance(expr, ast.Binary):
			walk(expr.left, scope, held)
			walk(expr.right, scope, held)
		elif isinstance(expr, ast.Unary):
			walk(expr.operand, scope, held)
		elif isinstance(expr, ast.Call):
			for arg in expr.args:
				walk(arg, scope, held)

	for held in schema.whens():
		walk(held.expr, {}, held)


def _struct_read(base: ast.Expr, scope: dict[str, ast.StructDecl],
		structs: dict[str, ast.StructDecl]) -> ast.StructDecl | None:
	"""The struct `base` is in a `when`: one by its name, a quantifier's
	element, one element by its position, or what one of those holds."""
	if isinstance(base, ast.Index):
		return _struct_of_a_run(base.base, structs) \
			if isinstance(base.index, ast.IntLiteral) else None
	if isinstance(base, ast.NameRef):
		return scope.get(base.name) or structs.get(base.name)
	if isinstance(base, ast.Access):
		holder = _struct_read(base.base, scope, structs)
		return _nested_struct(holder, base.name, structs) \
			if holder is not None else None
	return None


def _struct_of_a_run(run: ast.Expr, structs: dict[str, ast.StructDecl]
		) -> ast.StructDecl | None:
	"""What each element of `struct.run` is, where it is a struct."""
	paths = paths_in(run)
	if len(paths) != 1:
		return None
	head, _, rest = paths[0].partition(".")
	holder = structs.get(head)
	found = _find_member(holder, rest) if holder is not None \
		and "." not in rest else None
	return structs.get(found.type_ref.name) \
		if isinstance(found, ast.Field) else None


def check_when_runs(schema: ast.Schema) -> None:
	"""A run in a `when` is compared with a run, or measured (26.1128).

	A `when` reads numbers, and a run is not one: `old == successor` over
	two `u8 [32]` keys reached C as `_old_get(view) == _successor_get(view)`
	-- a getter only a scalar has, so the unit did not compile -- and
	Python as a memoryview against a number, which is never equal and so a
	refusal that never fired. Reported by fuzznet, whose rule is "a key
	succeeded by itself is a cycle of one".

	`==` and `!=` between two byte runs of this struct, of one length the
	schema states, are byte comparisons in every reader. Anything else
	reading a run as a value is refused here: `size(run)` and `sum(run)`
	stay what they were, as they measure rather than read.
	"""
	structs = {decl.name: decl for decl in schema.structs()}
	consts  = {decl.name: decl.value for decl in schema.consts()}
	enums   = {decl.name for decl in schema.enums()}
	# A value of these is a run already, and compares with a name of theirs.
	spelled = {decl.name for decl in schema.enums() if decl.width is not None}

	def struct_named(path: str, member: ast.Field, at: Span) -> NoReturn:
		raise error(
			f"`{path}` is a struct, and a `when` reads numbers",
			at,
			label = f"a `{member.type_ref.name}`",
			notes = ["name a field of it, or measure it with `size`"])

	def run_of(expr: ast.Expr) -> tuple[str, ast.Field] | None:
		"""The run this operand reads, with its path, or None."""
		if not isinstance(expr, (ast.NameRef, ast.Access)):
			return None
		paths = paths_in(expr)
		if len(paths) != 1:
			return None
		struct_name, _, field = paths[0].partition(".")
		struct = structs.get(struct_name)
		if struct is None or not field or "[" in field:
			return None
		holder = struct
		steps  = field.split(".")
		for step in steps[:-1]:
			inner = _find_member(holder, step)
			if not isinstance(inner, ast.Field) \
					or inner.type_ref.name not in structs:
				return None
			holder = structs[inner.type_ref.name]
		member = _find_member(holder, steps[-1])
		if isinstance(member, ast.Field) and member.array is None \
				and member.type_ref.name in structs:
			# Every backend stopped at its name (26.1815).
			struct_named(paths[0], member, expr.span)
		if not isinstance(member, ast.Field) or member.array is None \
				or member.radix is not None:
			return None
		return paths[0], member

	def length(member: ast.Field) -> int | None:
		"""The run's count where the schema states it as a number."""
		size = member.array.size if member.array is not None else None
		if isinstance(size, ast.NameRef) and size.name in consts:
			size = consts[size.name]
		if member.until is not None or member.repeat is not None:
			return None
		return size.value if isinstance(size, ast.IntLiteral) else None

	def comparable(path: str, member: ast.Field) -> bool:
		scalar = member.type_ref.scalar
		return ("." not in path.partition(".")[2]
		        and member.type_ref.name not in enums
		        and scalar is not None and not scalar.signed
		        and scalar.bits == 8 and length(member) is not None)

	def refuse(path: str, at: Span, why: str) -> NoReturn:
		raise error(
			f"`{path}` is a run, and a `when` reads numbers",
			at,
			label = why,
			notes = ["two byte runs of this struct whose lengths the "
			         "schema states as one number compare byte for byte: "
			         "`when s.old == s.successor refuse ...` (26.1128)",
			         "`size(run)` measures one, and `sum(run)` adds a "
			         "counted run's elements"],
		)

	def named(expr: ast.Expr, scope: dict[str, ast.StructDecl],
			held: ast.When) -> None:
		"""A tag of several bytes, or a run an element holds, read here as a
		number, and an element that no number names: C called a getter that
		is not there, and the Python raised or never held (26.2047)."""
		if not isinstance(expr, ast.Access):
			return
		at: ast.Expr = expr
		while isinstance(at, (ast.Access, ast.Index)):
			if isinstance(at, ast.Index) and at.index is None:
				whole = expr_to_source(at.base)
				raise error(
					f"`{expr_to_source(expr)}` names no one element",
					held.span,
					label = "which of them?",
					notes = [f"one by its position, `{whole}[0]`, or a rule "
					         f"over them all, `any(e in {whole}: ...)`"])
			at = at.base
		holder = _struct_read(expr.base, scope, structs)
		member = _find_member(holder, expr.name) if holder is not None else None
		if isinstance(member, ast.TagField) and member.array is not None \
				or isinstance(member, ast.Field) and member.array is not None \
				and member.radix is None and member.type_ref.name not in spelled:
			refuse(expr_to_source(expr), held.span, "read here as a number")
		if isinstance(member, ast.Field) and member.array is None \
				and member.type_ref.name in structs:
			struct_named(expr_to_source(expr), member, held.span)

	def walk(expr: ast.Expr, held: ast.When,
			scope: dict[str, ast.StructDecl]) -> None:
		if isinstance(expr, ast.Call):
			return		# a measure: `size`, `sum`, `offset`, `count`
		if isinstance(expr, ast.Quantified):
			paths = paths_in(expr.run)
			if len(paths) == 1 and paths[0].count(".") > 1:
				# Where the body read nothing of an element, which said so,
				# the backends walked it and the packer stopped (26.2047).
				raise error(
					f"`{paths[0]}` is in a struct that is itself a member",
					expr.span,
					label = f"`{expr.kind}` walks a run of its own struct",
					notes = ["ask it of the struct that holds the run, in a "
					         "`when` of its own"])
			inner = _struct_of_a_run(expr.run, structs)
			if inner is not None and not (
					expr.kind == "unique"
					and isinstance(expr.body, (ast.NameRef, ast.Access))):
				walk(expr.body, held,
				     {**scope, expr.var: inner, expr.prior: inner})
			return
		if isinstance(expr, ast.Binary):
			left, right = run_of(expr.left), run_of(expr.right)
			# A byte-run enum's field against a member of its enum, which
			# `check_when_fourccs` admitted: read as a variant's case is
			# (26.1471).
			for one, other in ((left, expr.right), (right, expr.left)):
				if one is not None and expr.op in ("==", "!=") \
						and isinstance(other, ast.Access) \
						and isinstance(other.base, ast.NameRef) \
						and other.base.name == one[1].type_ref.name:
					return
			if expr.op in ("==", "!=") and (left or right):
				if left is None or right is None:
					one = left or right
					assert one is not None
					refuse(one[0], held.span,
					       "compared with something that is not a run")
				for path, member in (left, right):
					if not comparable(path, member):
						refuse(path, held.span,
						       "not a byte run of this struct with a "
						       "stated length")
				if length(left[1]) != length(right[1]):
					refuse(left[0], held.span,
					       f"{length(left[1])} bytes against "
					       f"{length(right[1])}: never equal")
				return
			walk(expr.left, held, scope)
			walk(expr.right, held, scope)
			return
		if isinstance(expr, ast.Unary):
			walk(expr.operand, held, scope)
			return
		found = run_of(expr)
		if found is not None:
			refuse(found[0], held.span, "read here as a number")
		named(expr, scope, held)

	for held in schema.whens():
		walk(held.expr, held, {})


def _summable(member: ast.Field, byte_enums: set[str],
		literal: Callable[[ast.Expr], int | None]) -> bool:
	"""Whether `sum` has elements to add in this member (26.949)."""
	# Before the array: an enum of bytes carries one, its width, and no
	# scalar for the run's test below to read.
	if member.type_ref.name in byte_enums:
		return True
	if member.array is None:
		return False
	size   = member.array.size
	scalar = member.type_ref.scalar
	if size is None or isinstance(size, ast.Remaining) \
			or member.until is not None or member.repeat is not None:
		return False
	if member.radix is not None:
		return not member.scaled and literal(size) is not None
	return scalar is not None and not scalar.signed and scalar.bits % 8 == 0


def _check_sum(call: ast.Call, seen: dict[str, ast.Field]) -> None:
	target = call.args[0] if len(call.args) == 1 else None
	name   = target.name if isinstance(target, ast.NameRef) else None
	held   = seen.get(name or "")
	scalar = held.type_ref.scalar if held is not None else None
	if (held is None or held.array is None or scalar is None
			or scalar.signed or scalar.bits % 8
			or held.until is not None or held.repeat is not None
			or held.radix is not None
			or isinstance(held.array.size, ast.Remaining)):
		raise error(
			"`sum` takes a counted run of unsigned integers declared earlier",
			call.span,
			label = "not a table of lengths",
			notes = ["`u16 lens[n]; u8 payload[sum(lens)];` is the shape, a "
			         "table of lengths ahead of what they size (26.896)",
			         "each is a whole number of bytes"],
		)


def _check_material(schema: ast.Schema, struct: ast.StructDecl) -> None:
	"""What a byte-run `parameter` may be, and that nothing reads it (26.887).

	`parameter u8 iv[12];` is material a caller holds for a codec: a nonce or
	a key. It is a run of bytes of a size fixed by the schema, since the
	check against `nonce_bytes` is the reason to declare one, and its only
	reader is a region's `nonce =` or `key =`. It has no value, so an
	expression cannot read it, which is what lets it stay off every view.
	"""
	held = {member.name: member for member in struct.members
	        if isinstance(member, ast.Field) and member.material}
	constants = build_env(schema).named_constants if held else {}
	for member in held.values():
		assert member.array is not None
		size = member.array.size
		if (member.type_ref.name != "u8" or member.radix is not None
				or getattr(member, "scaled", False)):
			raise error(
				f"`parameter {member.name}` must be a run of `u8`",
				member.span,
				"this is an array of something else",
				["a parameter with a size is bytes the caller holds for a "
				 "codec, and a codec takes bytes: `parameter u8 "
				 f"{member.name}[12];`",
				 "a value an expression reads is a scalar `parameter` "
				 "(decision 0050)"])
		if (size is None or isinstance(size, ast.Remaining)
				or member.array.cap is not None
				or set(paths_in(size)) - set(constants)):
			raise error(
				f"`parameter {member.name}` needs a size the schema fixes",
				member.span,
				"not a constant",
				["there is no frame to take the rest of and no earlier "
				 "member to count from, and a width only the caller knows "
				 "could not be held against the codec's `nonce_bytes`",
				 "write a number or a `const` (26.887)"])
		for attr in member.attrs:
			if attr.name == "secret":
				continue
			raise error(
				f"`[{attr.name}]` means nothing on `parameter {member.name}`",
				attr.span,
				"this bytes-only parameter is read by no expression",
				["`[stream]` says an argument may move a member and this "
				 "cannot, and a bound narrows a value it does not have",
				 "`[secret]` is the attribute it can carry (26.887)"])

	if not held:
		return
	for reader in _members_and_arms(struct):
		reads = [*_moving_expressions(reader),
		         *((attr.value, f"`[{attr.name}]`")
		           for attr in getattr(reader, "attrs", ())
		           if attr.value is not None)]
		for expr, what in reads:
			for path in paths_in(expr):
				first = path.partition(".")[0]
				if first not in held:
					continue
				raise error(
					f"`{first}` is bytes the caller holds, with no value "
					"to read",
					expr.span,
					f"this {what} reads `{first}`",
					["a byte-run parameter is named by a region's `nonce =` "
					 "or `key =` and read by nothing else (26.887)",
					 "a value an expression reads is a scalar `parameter`"])


def check_parameter_nesting(schema: ast.Schema) -> None:
	"""A struct that takes an argument is a member only where it is handed
	one, and only in the shapes that are built (0050, 0068).

	The argument reaches a view through its own constructor. A nested
	struct's view is constructed by the parent's accessor, so a member that
	names no arguments would be built with whatever a missing argument means,
	which is a wrong number rather than a refusal.
	"""
	takes = {struct.name for struct in schema.structs()
	         if any(isinstance(member, ast.Field) and member.argument
	                for member in struct.members)}
	if not takes:
		return

	cycles = _reaching_structs(schema)
	for struct in schema.structs():
		for member in _members_and_arms(struct):
			named = getattr(getattr(member, "type_ref", None), "name", None)
			# A struct naming ITSELF too: its child is a view the parent's
			# accessor builds like any other, with no argument to pass. It
			# was let through, and `struct node { parameter u8 b; u8 n;
			# node kids[n]; }` generated C declaring `node_required` with
			# the argument and calling it without (26.794). Named with its
			# arguments it is built, a cycle included (26.904).
			if named not in takes:
				continue
			# 0068 steps 2 to 4: a member of the struct itself, of one of
			# its variant's arms, or of a `positional` or `authenticated`
			# block, one or a run of them, named with its arguments. A
			# sealed or coded interior is later. One placed by `at` is
			# built too (26.968): a TIFF's first directory, handed the
			# header's byte order, at `ifd_offset`.
			#
			# AND STEP 5 FOR A SINGLE NESTED MEMBER: an argument that hands
			# on one of the parent's OWN parameters. In C that is the only
			# case where the difference bites -- a parent FIELD is read from
			# the view, so the helpers measuring the child already had it,
			# while a parameter lives in the parent's trailing arguments and
			# has to be threaded into every helper that measures or places
			# the child. For a single nested member that is the
			# `_extent_from`, `_extent` and `_view` trio and their calls,
			# which is built and verified in all four backends (26.812).
			#
			# A RUN of them is not: its `_count`, `_at`, `_span_from` and
			# `_fits` reach the argument through a second set of helpers,
			# and threading those is the rest of this step. The refusal
			# below is what keeps that honest, because an unplumbed path in
			# C is a compile error rather than a wrong byte -- which is
			# exactly what the whole-schema refusal bought and what
			# `_argument_tail`'s note promises to keep.
			if isinstance(member, ast.Field) and member.arguments \
					and (member in struct.members
					     or member in arms_of(struct)
					     or member in _transparent_members(struct)) \
					and not _indexed_hands_on_a_parameter(struct, member):
				unbuilt = _unmeasured_in_a_cycle(struct, member, cycles)
				if unbuilt is None:
					continue
				raise error(
					f"`{named}` is handed arguments through {unbuilt} of its "
					"own cycle, which is not built",
					member.span,
					f"`{struct.name}.{member.name}` can contain "
					f"`{struct.name}`",
					["a single member, an arm, and a counted, `while` or "
					 "delimited run outside an arm are built (26.904)",
					 "this shape cannot be measured with or without an "
					 "argument: a recursive struct has to end where its own "
					 "bytes say"])
			_refuse_an_unhanded_argument(schema, struct, member, named)


def _refuse_an_unhanded_argument(schema: ast.Schema, struct: ast.StructDecl,
		member: ast.Member, named: str) -> None:
	"""A member whose type takes an argument it is not handed, or is handed
	where that is not built. One message said of both that a struct with a
	parameter "cannot be a member yet", long after it could (26.2120)."""
	held  = f"`{struct.name}.{getattr(member, 'name', '?')}`"
	takes = [one.name for decl in schema.structs() if decl.name == named
	         for one in decl.members
	         if isinstance(one, ast.Field) and one.argument]
	wants = ", ".join(f"`{one}`" for one in takes)
	if not getattr(member, "arguments", ()):
		form = ", ".join(f"{one} = ..." for one in takes)
		raise error(
			f"`{named}` takes {wants}, and {held} hands it nothing",
			member.span, f"{held} is a `{named}`",
			[f"write `{named}({form}) {getattr(member, 'name', '?')}`, each "
			 "from a number, a field declared before it or a parameter of "
			 f"`{struct.name}` (decision 0068)"])
	if isinstance(member, ast.Field) \
			and _indexed_hands_on_a_parameter(struct, member):
		raise error(
			f"{held} hands on a parameter of `{struct.name}` through an "
			"`indexed` table, which is not built", member.span,
			f"{held} is a `{named}`",
			["an element of a table takes a field of the message, or a "
			 "number; a run that is no table takes a parameter too"])
	raise error(
		f"{held} is handed {wants} inside a region that is decoded or "
		"decrypted, which is not built", member.span,
		f"{held} is a `{named}`",
		["what the region holds is not in the message, and a view of it has "
		 "no parent to be handed anything by",
		 "keep the region's bytes, `u8 inside[remaining]`, and read them as "
		 f"`{named}` with what it takes"])


def _unmeasured_in_a_cycle(struct: ast.StructDecl, member: ast.Field,
		cycles: dict[str, set[str]]) -> str | None:
	"""What holds this struct's own cycle where nothing can measure it yet.

	None of these has anything to do with the argument, and none is built
	without one (26.904):

	  * `node(b = b) kids[remaining]`: the struct then ends where its frame
	    does, so one has no extent, and C++ names one for the nesting probe.
	  * a run in an arm, `case 1: node(b = b) kids[n];`, whose element's
	    extent `_is_run_element` does not see. C stops on an assertion.
	  * an `indexed` region, where C's `_at` calls an offset it hands no
	    tail, and a struct in a cycle is behind its own arguments.

	A run of a cycle this struct is not part of has an end and is built.
	"""
	if struct.name not in cycles.get(member.type_ref.name, set()):
		return None
	if member.array is not None \
			and isinstance(member.array.size, ast.Remaining):
		return "a `[remaining]` run"
	if member in arms_of(struct) \
			and (member.array is not None or member.repeat is not None):
		return "a run in an arm"
	if any(isinstance(held, ast.Indexed) and member in held.members
	       for held in struct.members):
		return "an `indexed` region"
	return None


def _indexed_hands_on_a_parameter(struct: ast.StructDecl,
		member: ast.Field) -> bool:
	"""An `indexed` element handed the parent's own parameter (26.859).

	A field is read over the view `_at` already holds. A parameter would
	need C's `_at`, `_count` and `_offset` to take the parent's tail, and
	that threading is built for a run (26.815) and not for a table.
	"""
	return any(isinstance(held, ast.Indexed) and member in held.members
	           for held in struct.members) \
		and _reads_a_parameter(struct, member)


def _transparent_members(struct: ast.StructDecl) -> list[ast.Member]:
	"""What a `positional`, `authenticated` or `indexed` block holds (0068).

	The first two hold the struct's own members, placed as though the block
	were not there -- one asserts staticness, the other marks what a tag
	covers -- and an `indexed` region's element is found through a table and
	then measured like any run's (26.859). A sealed or coded region's
	interior is a transform's input and is not among them.
	"""
	found: list[ast.Member] = []
	for member in struct.members:
		if isinstance(member, (ast.PositionalBlock, ast.Authenticated,
		                       ast.Indexed)):
			found.extend(member.members)
	return found


def arms_of(struct: ast.StructDecl) -> list[ast.Member]:
	"""The member each arm of the struct's own variants holds (0068 step 4),
	those in what a tag covers among them (26.2001)."""
	return [arm.member
	        for member in (*struct.members, *_transparent_members(struct))
	        if isinstance(member, ast.Variant)
	        for arm in member.arms if arm.member is not None]


def _holds_name(member: ast.Member) -> ast.Attr | None:
	"""A member's `[holds = T]`, where it has one (26.898)."""
	return next((attr for attr in getattr(member, "attrs", ())
	             if attr.name == "holds"), None)


def _own_members(members: tuple[ast.Member, ...]) -> list[ast.Member]:
	"""What a struct holds itself, through its transparent blocks."""
	found: list[ast.Member] = []
	for member in members:
		found.append(member)
		if isinstance(member, TRANSPARENT_BLOCKS):
			found.extend(_own_members(nested(member)))
	return found


def check_chars(schema: ast.Schema) -> None:
	"""`[chars]` is on a member of the struct itself, or an arm's (26.1099).

	Every reader checks the class through the member's own accessor: a
	member of the struct through its plain one, a transparent block's
	members being the struct's own, and an arm's member through the arm
	accessor every backend answers VERSION from where another arm is
	selected (26.1105). A sealed or coded interior has neither on the
	struct's view, and is refused.
	"""
	for struct in schema.structs():
		own = _own_members(struct.members)
		own = own + [arm.member for variant in own
		             if isinstance(variant, ast.Variant)
		             for arm in variant.arms if arm.member is not None]
		for member in _walk_members(struct.members):
			attr = next((one for one in getattr(member, "attrs", ())
			             if one.name == "chars"), None)
			if attr is None or member in own:
				continue
			raise error(
				"`[chars]` is on a member of the struct itself", attr.span,
				label = "inside a sealed or coded region",
				notes = ["a struct holding the run carries its class to "
				         "wherever the struct is placed; nest one (26.1099)"])


#: The most pointers and bytes a `follow` may state: past these the bound
#: is no bound a reader can afford per name (26.1475).
FOLLOW_HOPS_MOST  = 1024
FOLLOW_TOTAL_MOST = 65535


def check_follows(schema: ast.Schema) -> None:
	"""`follow s.run when (c) at (o) [hops = N, total = M];` (26.1475).

	The run is a run of structs of `s`'s own; the condition and the offset
	read that element's members, an arm's by its path; `hops` and `total`
	are stated, as numbers, and bounded; one `follow` a run.
	"""
	structs = {decl.name: decl for decl in schema.structs()}
	seen: set[str] = set()
	for held in schema.follows():
		paths = paths_in(held.run)
		owner_name, _, run_name = paths[0].partition(".") if len(paths) == 1 \
			else ("", "", "")
		owner = structs.get(owner_name)
		run = _find_member(owner, run_name) if owner is not None \
			and run_name and "." not in run_name else None
		element = structs.get(run.type_ref.name) \
			if isinstance(run, ast.Field) else None
		if element is None or not isinstance(run, ast.Field) \
				or (run.array is None and run.repeat is None):
			raise error("a `follow` names a run of structs, `s.run`",
			            held.run.span, label = "not one",
			            notes = ["the run's last element is the pointer, and "
			                     "the struct holding the run is what it "
			                     "continues (26.1475)"])
		if paths[0] in seen:
			raise error(f"`{paths[0]}` is followed twice", held.span,
			            label = "a second `follow`")
		seen.add(paths[0])
		readable = {member.name for member in _own_members(element.members)
		            if isinstance(member, ast.Field)}
		for variant in _own_members(element.members):
			if isinstance(variant, ast.Variant):
				readable.update(f"{variant.name}.{arm.member.name}"
				                for arm in variant.arms
				                if isinstance(arm.member, ast.Field))
		for part, said in ((held.condition, "condition"),
		                   (held.offset, "offset")):
			for path in paths_in(part):
				if path not in readable:
					raise error(
						f"the {said} reads `{path}`, which is not a member "
						f"of `{element.name}`", part.span, label = "here",
						notes = [f"a `follow`'s {said} is read over the "
						         f"run's element, `{element.name}`: name its "
						         "members, an arm's by its path (26.1475)"])
		bounds = {attr.name: attr for attr in held.attrs}
		for name, most in (("hops", FOLLOW_HOPS_MOST),
		                   ("total", FOLLOW_TOTAL_MOST)):
			attr = bounds.pop(name, None)
			value = getattr(getattr(attr, "value", None), "value", None)
			if attr is None or not isinstance(value, int) \
					or not 1 <= value <= most:
				raise error(f"a `follow` states `[{name} = N]`, 1 to {most}",
				            (attr or held).span, label = "missing or out of range",
				            notes = ["the bound is what makes the chain end "
				                     "within a number the schema states: "
				                     "RFC 1035's names are `hops = 127, total "
				                     "= 255` (26.1475)"])
		for attr in bounds.values():
			raise error(f"`{attr.name}` is not a `follow` attribute",
			            attr.span, label = "not read here",
			            notes = ["a `follow` takes `hops` and `total`"])


def check_joins(schema: ast.Schema) -> None:
	"""`join s.run when (c) take (m) [max = N];` (26.1508): a run of
	structs of `s`'s own; the condition and the taken member read that
	element's members, an arm's by its path; `[max]` the only attribute,
	a number from 1 to 2^32 - 1, which the caller's buffer is sized by."""
	structs = {decl.name: decl for decl in schema.structs()}
	values = {decl.name for decl in schema.decls
	          if isinstance(decl, (ast.EnumDecl, ast.ConstDecl))}
	for held in schema.joins():
		paths = paths_in(held.run)
		owner_name, _, run_name = paths[0].partition(".") if len(paths) == 1 \
			else ("", "", "")
		owner = structs.get(owner_name)
		run = _find_member(owner, run_name) if owner is not None \
			and run_name and "." not in run_name else None
		element = structs.get(run.type_ref.name) \
			if isinstance(run, ast.Field) else None
		if element is None or not isinstance(run, ast.Field) \
				or (run.array is None and run.repeat is None):
			raise error("a `join` names a run of structs, `s.run`",
			            held.run.span, label = "not one")
		readable = {member.name for member in _own_members(element.members)
		            if isinstance(member, ast.Field)}
		for variant in _own_members(element.members):
			if isinstance(variant, ast.Variant):
				readable.update(f"{variant.name}.{arm.member.name}"
				                for arm in variant.arms
				                if isinstance(arm.member, ast.Field))
		for part, said in ((held.condition, "condition"), (held.take, "take")):
			for path in paths_in(part):
				# `chunk_type.idat`, `MAX`: a value, not a member.
				if path.split(".")[0] in values:
					continue
				if path not in readable:
					raise error(
						f"the {said} reads `{path}`, which is not a member "
						f"of `{element.name}`", part.span, label = "here",
						notes = [f"a `join`'s {said} is read over the run's "
						         f"element, `{element.name}`: name its "
						         "members, an arm's by its path (26.1508)"])
		for attr in held.attrs:
			value = getattr(attr.value, "value", None)
			if attr.name != "max":
				raise error(f"`{attr.name}` is not a `join` attribute",
				            attr.span, label = "not read here",
				            notes = ["a `join` takes `max`, the most bytes it "
				                     "may join"])
			if not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
				raise error("a `join` states `[max = N]`, 1 to 2^32 - 1",
				            attr.span, label = "out of range")
		if not any(attr.name == "max" for attr in held.attrs):
			raise error("a `join` states the most bytes it may join",
			            held.span, label = "`[max = N]` missing",
			            notes = ["the caller sizes the buffer by it; a bound "
			                     "the message chose is the attacker's "
			                     "(26.1508)"])


def check_matches(schema: ast.Schema) -> None:
	"""`[matches = g]` names a grammar, on a member every reader reaches
	as it reaches `[chars]`'s: the struct's own, or an arm's (26.1473)."""
	declared = {decl.name for decl in schema.grammars()}
	for struct in schema.structs():
		own = _own_members(struct.members)
		own = own + [arm.member for variant in own
		             if isinstance(variant, ast.Variant)
		             for arm in variant.arms if arm.member is not None]
		for member in _walk_members(struct.members):
			attr = next((one for one in getattr(member, "attrs", ())
			             if one.name == "matches"), None)
			if attr is None:
				continue
			name = getattr(attr.value, "name", "")
			if name not in declared:
				known = ", ".join(sorted(declared)) or "none"
				raise error(f"no grammar `{name}`", attr.span,
				            label = "not declared",
				            notes = [f"the grammars declared: {known}",
				                     'declare one at the top level: `grammar '
				                     f'{name} = "...";` (26.1473)'])
			if member not in own:
				raise error(
					"`[matches]` is on a member of the struct itself",
					attr.span, label = "inside a sealed or coded region",
					notes = ["a struct holding the run carries its grammar "
					         "to wherever the struct is placed; nest one "
					         "(26.1473)"])


def check_matches_calls(schema: ast.Schema) -> None:
	"""`matches(s.f, g)` in a `when` (26.1493): a declared grammar, over a
	run of bytes of the struct the `when` is on -- the struct's own member,
	`u8` with a count, a size or a delimiter, as each reader lifts it."""
	declared = {decl.name for decl in schema.grammars()}
	structs = {decl.name: decl for decl in schema.structs()}

	def calls(expr: ast.Expr) -> list[ast.Call]:
		found: list[ast.Call] = []
		if isinstance(expr, ast.Call):
			if expr.name == "matches":
				found.append(expr)
			for arg in expr.args:
				found.extend(calls(arg))
		elif isinstance(expr, ast.Binary):
			found.extend(calls(expr.left) + calls(expr.right))
		elif isinstance(expr, ast.Unary):
			found.extend(calls(expr.operand))
		elif isinstance(expr, ast.Quantified):
			found.extend(calls(expr.body))
		return found

	for when in schema.whens():
		for call in calls(when.expr):
			named = call.args[1] if len(call.args) == 2 else None
			if not isinstance(named, ast.NameRef):
				raise error("`matches` takes a run and a grammar's name",
				            call.span, label = "here",
				            notes = ["`matches(s.field, grammar)` (26.1493)"])
			if named.name not in declared:
				known = ", ".join(sorted(declared)) or "none"
				raise error(f"no grammar `{named.name}`", named.span,
				            label = "not declared",
				            notes = [f"the grammars declared: {known}"])
			paths = paths_in(call.args[0])
			head, _, rest = paths[0].partition(".") if len(paths) == 1 \
				else ("", "", "")
			owner = structs.get(head)
			member = next((one for one in owner.members
			               if isinstance(one, ast.Field)
			               and one.name == rest), None) \
				if owner is not None else None
			if member is None or member.type_ref.name != "u8" \
					or (member.array is None and member.until is None):
				raise error(
					"`matches` reads a run of bytes of the struct",
					call.args[0].span, label = "not one",
					notes = ["`matches(s.field, grammar)`, where `field` is "
					         "the struct's own `u8` run -- counted, sized or "
					         "delimited -- as `[matches]` holds one (26.1493)"])


def check_holds(schema: ast.Schema) -> None:
	"""`[holds = T]` names a struct the run can frame alone (26.898).

	A member of the struct itself, because a parent reaches it through a view
	accessor and an arm or a coded region has none. A transparent block keeps
	its members the struct's own, so one is allowed there (26.913). A child taking arguments has
	nowhere to be handed them. A child that can reach its own parent is a
	cycle like any other, and `check_no_recursive_types` asks it for `[depth]`.
	"""
	decls = {struct.name: struct for struct in schema.structs()}
	for struct in decls.values():
		for member in _walk_members(struct.members):
			attr = _holds_name(member)
			if attr is None:
				continue
			value = attr.value
			if not isinstance(value, ast.NameRef) or value.name not in decls:
				raise error("`[holds]` names a struct", attr.span,
				            label = "not a struct of this schema")
			if member not in _own_members(struct.members):
				raise error(
					"`[holds]` is built on a member of the struct itself",
					attr.span,
					label = "inside an arm or a region",
					notes = ["nest a struct that carries the run (26.898)"])
			child = decls[value.name]
			if any(isinstance(held, ast.Field) and held.parameter
			       for held in child.members):
				raise error(
					f"`{child.name}` takes arguments, and `[holds]` hands "
					"it none", attr.span,
					label = "held here",
					notes = ["a held struct stands on its bytes alone "
					         "(26.898)"])


def _handed(structs: "dict[str, ast.StructDecl]", struct: ast.StructDecl,
		steps: "list[str]") -> "tuple[ast.Field, str] | None":
	"""The nested member `steps` reads a `parameter` of, with the struct's
	name, or None where they read anything else."""
	here = struct
	held: ast.Field | None = None
	for step in steps:
		member = next((one for one in _own_members(here.members)
		               if getattr(one, "name", None) == step), None)
		if not isinstance(member, ast.Field):
			return None
		if member.parameter:
			return None if held is None else (held, here.name)
		inner = structs.get(member.type_ref.name)
		if inner is None or member.array is not None \
				or member.until is not None or member.repeat is not None:
			return None
		held, here = member, inner
	return None


def _refuse_handed(held: ast.Field, inner: str, path: str,
		span: Span) -> SituError:
	"""What is said of `one.k` where `k` is what `one` is handed."""
	name  = path.rsplit(".", 1)[-1]
	given = next((expr_to_source(one.value) for one in held.arguments
	              if one.name == name and one.value is not None), None)
	return error(
		f"`{path}` reads `{inner}.{name}`, which is handed to it", span,
		label = "a `parameter`, and no number the message holds",
		notes = ["it is no member of what hands it, whose own `"
		         f"{name}` would be read in its place (26.2011)",
		         *([f"`{held.name}` is handed `{given}`: say that"]
		           if given is not None else [])])


def _accesses(node: object) -> "Iterator[ast.Access]":
	"""Every whole path written anywhere in `node`."""
	if isinstance(node, ast.Access):
		base = node.base
		while isinstance(base, ast.Access):
			base = base.base
		if isinstance(base, ast.NameRef):
			yield node
			return
	if isinstance(node, tuple):
		for one in node:
			yield from _accesses(one)
	elif is_dataclass(node) and not isinstance(node, (type, Span)):
		for one in dataclass_fields(node):
			yield from _accesses(getattr(node, one.name))


def _steps(path: ast.Access) -> "list[str]":
	"""`a.b.c` as its three names."""
	steps: list[str] = []
	node: ast.Expr = path
	while isinstance(node, ast.Access):
		steps.insert(0, node.name)
		node = node.base
	return [node.name, *steps] if isinstance(node, ast.NameRef) else steps


def check_no_argument_is_read_inside(schema: ast.Schema) -> None:
	"""`u8 x[one.k]`, where `k` is the parameter `one` is handed (26.2011).

	Each backend spelled it as the argument of the struct that reads it, which
	had none of that name and did not compile -- or had one, and then `x` was
	as long as that said, in four languages alike.
	"""
	structs = {one.name: one for one in schema.structs()}
	for struct in structs.values():
		for member in struct.members:
			for path in _accesses(member):
				steps = _steps(path)
				# A `while` reads the element, and the rest this struct.
				scopes = [struct]
				inner  = structs.get(member.type_ref.name) \
					if isinstance(member, ast.Field) \
					and member.repeat is not None else None
				if inner is not None:
					scopes.append(inner)
				for scope in scopes:
					found = _handed(structs, scope, steps)
					if found is not None:
						raise _refuse_handed(*found, ".".join(steps),
						                     path.span)


def _reads_a_parameter(struct: ast.StructDecl, member: ast.Field) -> bool:
	"""Whether an argument hands on one of the parent's own (0068 step 2).

	Built with a struct naming itself (step 5): the parent's accessor then
	needs its own argument tail wherever the child is measured, which is
	every offset after it.
	"""
	own = {held.name for held in struct.members
	       if isinstance(held, ast.Field) and held.argument}
	return any(path.split(".")[0] in own
	           for arg in member.arguments if arg.value is not None
	           for path in paths_in(arg.value))


def _reaching_structs(schema: ast.Schema) -> dict[str, set[str]]:
	"""Every struct each struct can contain, through any chain of members."""
	edges: dict[str, set[str]] = {}
	for struct in schema.structs():
		edges[struct.name] = {
			member.type_ref.name for member in _walk_members(struct.members)
			if isinstance(member, ast.Field) and member.type_ref.scalar is None}

	found: dict[str, set[str]] = {}
	for start in edges:
		seen: set[str] = set()
		todo = list(edges[start])
		while todo:
			name = todo.pop()
			if name in seen:
				continue
			seen.add(name)
			todo.extend(edges.get(name, ()))
		found[start] = seen
	return found


def _moving_expressions(member: ast.Member) -> list[tuple[ast.Expr, str]]:
	"""Every expression on this member that decides where bytes sit.

	A size, an `at`, and a delimited scan's cap -- which bounds how far the
	member reaches and so where the next one begins. Meaning-only
	expressions are deliberately absent: a `[max]`, a discriminant or a
	`require` reads a value and moves nothing.
	"""
	found: list[tuple[ast.Expr, str]] = []
	array = getattr(member, "array", None)
	if array is not None and array.size is not None:
		found.append((array.size, "array size"))
	located = getattr(member, "located", None)
	if located is not None:
		found.append((located, "`at` offset"))
	# A variant's stated size too (26.1040): `v[sum(k)]` of a scalar was held
	# to nothing, and C++ printed `None` for it (26.1811).
	if isinstance(member, ast.Variant) and member.size is not None:
		found.append((member.size, "variant size"))
	until = getattr(member, "until", None)
	if until is not None and until.cap is not None:
		found.append((until.cap, "scan cap"))
	return found


def _refuse_stray_stream(struct: ast.StructDecl) -> None:
	"""`[stream]` says what an ARGUMENT is, so it means nothing on bytes."""
	for member in struct.members:
		if not _has(getattr(member, "attrs", ()), "stream"):
			continue
		raise error(
			"`[stream]` belongs on a `parameter`", member.span,
			"this is a member of the message, which every reader of the "
			"message already has",
			["`[stream]` says an ARGUMENT is fixed for a stream rather "
			 "than varying per message (decision 0050); a member's bytes "
			 "arrive with the message either way"])


def _has(attrs: tuple[ast.Attr, ...], name: str) -> bool:
	return any(attr.name == name for attr in attrs)


def check_peeked_members(schema: ast.Schema) -> None:
	"""A peeked member is a discriminant, and the variant follows it (0057).

	`peek` empties a member's extent so the arm owns the bytes it read.
	That is a real thing to say about a discriminant and an odd thing to
	say about anything else -- "this member and the next share bytes"
	invites a length prefix that is also payload, which nothing here has
	asked for. Refused rather than admitted quietly, so the general case
	can arrive later by deleting a check rather than by discovering that
	it already half worked.
	"""
	for struct in schema.structs():
		members = list(struct.members)
		for index, member in enumerate(members):
			if not getattr(member, "peek", False):
				continue
			assert isinstance(member, ast.Field)
			_check_one_peek(struct, member, members[index + 1:])


def _check_one_peek(struct: ast.StructDecl, member: ast.Field,
		rest: list[ast.Member]) -> None:
	if member.array is not None:
		raise error(
			f"`{member.name}` is peeked and is a run",
			member.span,
			label = "an array here",
			notes = ["a variant switches on one value, so a peeked member "
			         "is a scalar",
			         "a run whose bytes the next member also owns is not "
			         "this construct (0057)"])

	if member.until is not None or member.repeat is not None:
		raise error(
			f"`{member.name}` is peeked and is framed by the data",
			member.span,
			label = "a delimiter or a run condition here",
			notes = ["a peeked member contributes nothing to the struct's "
			         "extent, so framing it says where something ends that "
			         "takes up no room",
			         "a variant switches on a scalar read at the cursor"])

	if member.located is not None:
		raise error(
			f"`{member.name}` is peeked and is placed by `at`",
			member.span,
			label = "two rules about where this member is",
			notes = ["`peek` reads at the cursor and does not advance it; "
			         "`at` reads where a field says and is measured from "
			         "the message",
			         "a member with both has two answers to one question "
			         "(17.0)"])

	if member.type_ref.scalar is None:
		raise error(
			f"`{member.name}` is peeked and is not a scalar",
			member.type_ref.span,
			label = f"`{member.type_ref.name}` is not one",
			notes = ["a variant switches on a scalar, and a peeked member "
			         "exists to be switched on"])

	# Read from the frame's end, so nothing is at the cursor for an arm to
	# own, and what it is for is the size it states (26.905).
	if member.from_end is not None:
		if member.skip is not None:
			raise error(
				f"`{member.name}` has a lead and is read from the frame's end",
				member.span, label = "a lead belongs to the cursor")
		return

	# The variant has to be NEXT, and it has to be this member's. A peeked
	# member further up the struct would empty its extent for every member
	# after it, which is the general overlap case rather than a dispatch.
	#
	# Three conditions rather than one, because they have three remedies:
	# the first version folded them together and told a schema switching on
	# the wrong field that no variant followed it, which is a diagnostic
	# naming the wrong cause and sends a reader somewhere.
	after = rest[0] if rest else None

	if not isinstance(after, ast.Variant):
		if any(isinstance(held, ast.Variant) for held in rest):
			raise error(
				f"`{member.name}` is peeked and the variant is not next",
				member.span,
				label = f"`{getattr(after, 'name', 'a member')}` is between "
				        f"them",
				notes = ["a peeked member gives its bytes to what comes "
				         "NEXT, so anything between it and the variant "
				         "would own them instead",
				         "move the variant up against it, or drop `peek`"])
		raise error(
			f"`{member.name}` is peeked and no variant follows it",
			member.span,
			label = "nothing here switches on it",
			notes = ["`peek` gives a member's bytes to what comes next, "
			         "which is a thing to say about a discriminant and "
			         "not about a member in general (0057)",
			         "put the `variant` that switches on it immediately "
			         "after it, or drop `peek`"])

	named = getattr(after.discriminant, "name", None)
	if named != member.name:
		raise error(
			f"`{member.name}` is peeked and the variant switches on "
			f"something else",
			member.span,
			label = f"the variant below switches on `{named}`",
			notes = ["a peeked member exists to be the discriminant of the "
			         "variant that follows it",
			         f"switch on `{member.name}`, or drop `peek`"])


def check_checksum_codecs(schema: ast.Schema) -> None:
	"""A checksum may name a codec, and only a `derived` one (0053).

	`derived` is the tier situ already generates from a kernel description,
	so binding one adds no implementation situ did not have -- which is what
	makes this a wiring change rather than a reversal of 14.1. An `extern`
	codec is the caller's function, and a checksum naming one would be
	asking situ to call something it cannot see.
	"""
	kinds = {impl.codec: impl.kind for impl in schema.impls()}
	known = {decl.name for decl in schema.codecs()}

	for struct in schema.structs():
		for member in _walk_members(struct.members):
			if not isinstance(member, ast.TagField) or member.codec is None:
				continue

			if member.codec not in known:
				raise error(
					f"no codec named `{member.codec}`",
					member.span,
					label = "not a codec this schema declares",
					notes = ["a checksum's codec is one the schema declares, "
					         "so that its kernel is visible here"])

			kind = kinds.get(member.codec)
			if kind is None:
				raise error(
					f"`{member.codec}` has no implementation",
					member.span,
					label = "declared, but never implemented",
					notes = [f"add `impl {member.codec} derived;` where its "
					         f"kernel description is enough to generate it"])

			if kind is not ast.ImplKind.DERIVED:
				raise error(
					f"`{member.codec}` is not a derived codec",
					member.span,
					label = "an `extern` implementation is the caller's",
					notes = ["a checksum situ computes has to be one situ "
					         "generates, which is what `derived` means",
					         "leave the codec off and compute it in the "
					         "caller, as every checksum did before 0053"])


def check_byte_enums(schema: ast.Schema) -> None:
	"""A byte-run enum's arms are literals, all of its declared width (0052).

	In the front end rather than where the values are folded, so that the
	author hears it as a schema error like every other vocabulary mistake
	instead of from inside the solver.
	"""
	for decl in schema.enums():
		if decl.width is None:
			continue
		for member in decl.members:
			if not isinstance(member.value, ast.StringLiteral):
				raise error(
					f"`{member.name}` is not a byte string",
					member.value.span,
					label = "expected a literal here",
					notes = ["a byte-run enum names spans of bytes, so every "
					         "arm is written out as one"])

			held = literal_bytes(member.value.value)
			if held is None:
				raise error(
					f"`{member.name}` is not writable as bytes",
					member.value.span,
					label = "not bytes",
					notes = ["a byte-run enum names spans of bytes, so an arm "
					         "is written with `\\xNN` escapes where it is not "
					         "printable"])

			if len(held) != decl.width:
				raise error(
					f"`{member.name}` is {len(held)} byte(s) of a "
					f"{decl.width}-byte enum",
					member.value.span,
					label = f"{len(held)} byte(s) here",
					notes = [f"every arm of `{decl.name}` is {decl.width} "
					         f"bytes, because that is how wide one value of "
					         f"it is",
					         "an enum whose arms differ in length is a "
					         "grammar, not a value"])


def check_byte_run_equality(schema: ast.Schema) -> None:
	"""The literal has to be exactly as long as the run it pins (0052).

	A magic that is the wrong length is the one mistake this construct
	invites, and it is the mistake the per-byte spelling could not make --
	writing four fields, you count them. The refusal names both numbers,
	because "expected 4" without "got 5" sends the author to the wrong end.
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			for attr in getattr(member, "attrs", ()):
				if not _is_byte_run_equality(member, attr):
					continue

				array = getattr(member, "array", None)
				size  = getattr(array, "size", None)
				if not isinstance(size, ast.IntLiteral):
					raise error(
						"`[must_eq]` on a byte run needs a fixed length",
						attr.span,
						label = "the run's length is not a constant",
						notes = ["a literal pins exactly as many bytes as it "
						         "holds, so the run has to be that long at "
						         "compile time"])

				assert isinstance(attr.value, ast.StringLiteral)
				run = literal_bytes(attr.value.value)
				if run is None:
					raise error(
						"`[must_eq]` on a byte run takes bytes",
						attr.value.span,
						label = "not writable as bytes",
						notes = ["a byte run is bytes: write them as `\\xNN` "
						         "escapes rather than as text an encoding "
						         "would have to turn into bytes"])

				held = len(run)
				if held != size.value:
					raise error(
						f"`[must_eq]` pins {held} byte(s) of a "
						f"{size.value}-byte run",
						attr.value.span,
						label = f"{held} byte(s) here",
						notes = [f"`{getattr(member, 'name', '?')}` is "
						         f"declared `[{size.value}]`, so the literal "
						         f"has to be "
						         f"{size.value} bytes long",
						         "widen the run or shorten the literal -- a "
						         "partial match is not what this construct "
						         "means"])


def _region_word(member: ast.Member) -> str:
	"""What a schema calls this region, with its article, for the message."""
	return {ast.Sealed: "a sealed", ast.Coded: "a coded",
	        ast.Indexed: "an indexed", ast.Tlv: "a tlv"}[type(member)]


def _place_consequence(name: str, member: ast.Member) -> str:
	"""What removing a misplaced attribute would do, which is usually nothing.

	`[truncated]` on a `checksum` is the exception and has to be said: the
	width it was excusing is refused either way, so deleting it does not
	give a schema that compiles. Sending a reader to make the edit that
	does not fix it is 26.470's fault in a smaller place.

	Keyed on the member as well as the name, because the same attribute on a
	plain field IS neutral -- keying on the name alone moved the wrong note
	onto that case while fixing this one (26.674).
	"""
	if name == "truncated" and isinstance(member, ast.TagField) \
			and member.kind is ast.TagKind.CHECKSUM:
		return ("nothing reads it in this position, and removing it does "
		        "not make the schema compile on its own -- the width it "
		        "was excusing is checked either way")
	return ("nothing reads it in this position, so the generated code is "
	        "byte-identical to the schema without it")


def check_attribute_places(schema: ast.Schema) -> None:
	"""An attribute has to sit where something reads it (14.5, 17.0)."""
	structs = frozenset(held.name for held in schema.structs())
	tokens  = frozenset(held.name for held in schema.token_sets())
	compressing = frozenset(
		held.name for held in schema.codecs()
		if held.expansion is ast.Expansion.UNBOUNDED)
	# A named number has the order of the number it names (26.2066).
	wide = frozenset(held.name for held in schema.enums()
	                 if held.width is None and re.fullmatch(
		                 r"[ui](9|[1-9]\d+)", held.backing.name or ""))

	for struct in schema.structs():
		for member in _walk_members(struct.members):
			for attr in getattr(member, "attrs", ()):
				if attr.name == "endian" and isinstance(member, ast.Field) \
						and member.type_ref.name in wide:
					continue
				where = _attribute_place(struct, member, attr, structs,
				                         tokens, compressing)
				if where is None:
					continue

				raise error(
					f"`[{attr.name}]` means nothing here",
					attr.span,
					label = f"belongs on {where}",
					notes = [_place_consequence(attr.name, member),
					         "remove it, or move it where it is read: a schema "
					         "that states what the generated code does not "
					         "enforce is worse than one that states nothing "
					         "(project.md section 14.5)"],
				)


#: What a STRUCT declaration's attributes may be, derived from what reads
#: `decl.attrs` rather than from a list anybody maintains:
#:
#:    depth, limit             `traverse.depth_limit`, `wellformed` (0054)
#:    endian, bit_order,
#:    encoding                 `Scope.narrow` -- the three a struct narrows
#:                             for the members inside it
#:    allow_straddle           `layout`, where a bit field may cross a byte
#:    allow_host_dependent     `resolve`, for a host-order field
#:    version                  `_version_field`, which `[since]` counts against
#:    fills_frame              `Schema.whens`, as a refusal (26.981)
#:
#: Everything else was accepted and read by nothing: 45 of the 53 names in
#: `ATTRIBUTE_NAMES`, measured per name against the four backends, the
#: capability map, the wire signature and the documentation (26.546).
STRUCT_ATTRS = frozenset({
	"depth", "limit", "endian", "bit_order", "encoding",
	"allow_straddle", "allow_host_dependent", "version", "fills_frame",
})


def check_struct_attribute_places(schema: ast.Schema) -> None:
	"""A struct declaration carries struct attributes and no others (14.5).

	`struct b [secret] { ... }` parsed, resolved, changed no byte of any
	artifact this compiler emits, and drew no complaint -- and so did 44
	other member attributes, because the spelling check accepts any known
	name and the placement table only ever looked at MEMBERS.

	`[bit_order]` and `[encoding]` are in the allowed set and were nearly not.
	They are read by `Scope.narrow`, conditionally -- only where a bit-packed
	or text member is inside -- so a minimal fixture shows no artifact
	changing and reports them inert. `edges.situ` uses both on a struct,
	which is what caught it. **A measurement that compares artifacts can only
	see an attribute whose effect is unconditional**, which is why this set
	is derived from the readers rather than from that sweep.
	"""
	for decl in schema.structs():
		for attr in decl.attrs:
			if attr.name in STRUCT_ATTRS:
				continue
			raise error(
				f"`[{attr.name}]` means nothing here",
				attr.span,
				label = "belongs on a member, not on the struct",
				notes = ["nothing reads it on a struct declaration, so the "
				         "generated code is byte-identical to the schema "
				         "without it",
				         "a struct carries what it narrows for the members "
				         "inside it -- `[endian]`, `[bit_order]`, "
				         "`[encoding]` -- and what describes the struct "
				         "itself: `[depth]`, `[limit]`, `[version]`, "
				         "`[allow_straddle]`, `[allow_host_dependent]`"],
			)


def check_attribute_values(schema: ast.Schema) -> None:
	"""A bound with no value narrows nothing, so it is refused (14.5).

	`[max]` parses -- the bracket syntax admits a bare name, because that is
	how `[secret]` and `[minimal]` are written -- and `Solver.constrain`
	skips any attribute whose value is `None`. So the field keeps its full
	range and the schema says it does not. The three names are
	`NUMERIC_BOUNDS`, shared with the solver that reads them.
	"""
	for struct in schema.structs():
		for member in _walk_members(struct.members):
			for attr in getattr(member, "attrs", ()):
				if attr.name not in NUMERIC_BOUNDS or attr.value is not None:
					continue

				raise error(
					f"`[{attr.name}]` needs a value",
					attr.span,
					label = "no bound given",
					notes = [f"`[{attr.name}]` narrows the field's range, and "
					         f"without a number there is nothing to narrow it "
					         f"to",
					         "written like this it parses and is then skipped, "
					         "so the generated code is byte-identical to the "
					         "schema without it (project.md section 14.5)"],
				)


def _check_attr_list(attrs: tuple[ast.Attr, ...]) -> None:
	seen: dict[str, ast.Attr] = {}
	for attr in attrs:
		previous = seen.get(attr.name)
		if previous is not None:
			raise _redeclaration("attribute", attr.name, previous, attr)
		seen[attr.name] = attr

		reason = UNIMPLEMENTED_ATTRS.get(attr.name)
		if reason is not None:
			raise error(
				f"`{attr.name}` is not implemented",
				attr.span,
				label = reason,
				notes = [
					"the name is in the parser's vocabulary so that bracket "
					"disambiguation does not change meaning as phases land, "
					"which is not the same as the attribute doing anything",
					"remove it: a schema that states what the generated code "
					"does not enforce is worse than one that states nothing",
				],
			)

		if attr.name == "encoding":
			# `[encoding = from(f)]` names a field rather than an encoding
			# (0058). Its own rules are `check_encoding_from`; here it is
			# only not-a-spelling-mistake.
			if _encoding_source(attr) is not None:
				continue
			named = getattr(attr.value, "name", None)
			if named not in TEXT_ENCODINGS:
				# `utf16` alone names no byte order, and a default would be a
				# guess about somebody's wire format that a byte-swapped
				# string passes silently (0044). The two named forms cost one
				# word and remove the question, so the message points at them
				# rather than merely refusing.
				notes = [
					"section 8.6 names `ascii` and `utf8`; decision 0044 adds "
					"`utf16le` and `utf16be`",
					"an encoding nobody checks is worse than none declared: "
					"the schema would claim something the code never tests",
				]
				if named == "utf16":
					notes.insert(0, "`utf16` does not say the byte order: write "
					              "`utf16le` or `utf16be`, which name it where "
					              "the reader is looking")
				if named is None:
					named = expr_to_source(attr.value).replace(" ", "") \
						if attr.value is not None else "encoding"
				plain = named.lower().replace("-", "").replace("_", "")
				if plain in TEXT_ENCODINGS:
					notes.insert(0, f"it is written `{plain}`")
				raise error(
					f"`{named}` is not an encoding situ validates",
					attr.span,
					label = "unknown encoding",
					notes = notes,
				)


# ---------------------------------------------------------------------------
# Type references
# ---------------------------------------------------------------------------


def check_types_resolve(schema: ast.Schema) -> None:
	"""Every named type resolves to a declaration in this file.

	It used to step aside entirely when a schema imported another file,
	because the missing name might legitimately live there. Imports resolve
	now (17.0a): `imports.expand` splices the named file's declarations in
	before any of these checks run, so by here every name a schema can see is
	present and an unknown one is a typo again.
	"""

	declared  = {decl.name for decl in schema.structs()}
	declared |= {decl.name for decl in schema.enums()}
	declared |= {decl.name for decl in schema.token_sets()}
	declared |= {decl.name for decl in schema.varints()}
	declared |= {decl.name for decl in schema.markers()}

	for decl in schema.structs():
		_check_member_types(decl.members, declared)


def _check_member_types(members: tuple[ast.Member, ...], declared: set[str]) -> None:
	for member in members:
		_check_member_types(nested(member), declared)

		if not isinstance(member, (ast.Field, ast.Reserved, ast.TagField)):
			continue

		type_ref = member.type_ref
		if type_ref.is_scalar or type_ref.name in declared:
			continue

		notes = ["expected a scalar type or a struct or enum declared in this file"]
		near  = _nearest(type_ref.name, declared)
		meant = type_note(type_ref.name)
		if meant is not None:
			notes.insert(0, meant)
		if near is not None:
			notes.insert(0, f"a type named `{near}` is declared; did you mean that?")

		raise error(
			f"unknown type `{type_ref.name}`",
			type_ref.span,
			label = "not declared",
			notes = notes,
		)


def _nearest(name: str, candidates: set[str]) -> str | None:
	"""The closest declared name, when one is close enough to be a typo.

	Case-insensitive equality and one-character edits only: a wider search
	produces confident-sounding wrong suggestions, which are worse than none.
	"""
	lowered = name.lower()
	for candidate in sorted(candidates):
		if candidate.lower() == lowered or _within_one_edit(name, candidate):
			return candidate
	return None


def _within_one_edit(a: str, b: str) -> bool:
	if abs(len(a) - len(b)) > 1:
		return False

	if len(a) == len(b):
		return sum(x != y for x, y in zip(a, b)) == 1

	shorter, longer = (a, b) if len(a) < len(b) else (b, a)
	for index in range(len(longer)):
		if longer[:index] + longer[index + 1 :] == shorter:
			return True
	return False


# ---------------------------------------------------------------------------
# Codecs
# ---------------------------------------------------------------------------


def _check_derived_kernel(decl: ast.CodecDecl, impl: ast.ImplDecl) -> None:
	"""A generated implementation needs what the signature does not.

	`shift_register` derives every property it reports from one word,
	`feedback`, so the derivation never looks at taps, width or seed. The
	emitter reads all three, defaulted two and fell silent on the third: a
	missing `seed` generated 0xFFFF, a missing `width` generated a 16-bit
	register where `taps = 0x1` means NRZI at width 1, and a missing `taps`
	produced no implementation without saying which argument was absent.

	Only for a `derived` binding. Section 13.1 makes a signature with no
	implementation the normal case for a protocol under design, and one of
	those needs none of this -- which is also why the check is here rather
	than in `kernels.derive`, where it would refuse the derivation tests that
	legitimately state nothing but `feedback`.
	"""
	from situc.kernels import KERNEL_REQUIRED_FOR_DERIVED

	if impl.kind is not ast.ImplKind.DERIVED or decl.kernel is None:
		return

	needed = KERNEL_REQUIRED_FOR_DERIVED.get(decl.kernel.family)
	if needed is None:
		return

	missing = [name for name in needed if decl.kernel.argument(name) is None]
	if not missing:
		return

	raise error(
		f"`{decl.name}` is generated and does not say "
		f"{', '.join(f'`{name}`' for name in missing)}",
		decl.kernel.span,
		label = f"a derived `{decl.kernel.family.value}` needs "
		        f"{', '.join(f'`{name}`' for name in needed)}",
		notes = ["the signature does not read these -- `feedback` decides "
		         "every property it reports -- so nothing else can notice "
		         "them missing",
		         "each has a default that generates a different code in "
		         "silence: no `seed` starts the register at all ones, and no "
		         "`width` makes it sixteen bits, where `taps = 0x1` is NRZI "
		         "at width 1",
		         "a signature with no `impl` needs none of this (13.1)"],
	)


def check_codec_bindings(schema: ast.Schema) -> None:
	"""Every `impl` names a declared codec, and no codec is bound twice.

	A signature with *no* binding is legal and analyses cleanly: section 13.1
	makes that the normal case for a protocol under design, and the missing
	implementation is an error at code generation rather than here.
	"""
	codecs = {decl.name: decl for decl in schema.codecs()}
	bound: dict[str, ast.ImplDecl] = {}

	for impl in schema.impls():
		if impl.codec not in codecs:
			raise error(
				f"`impl` names unknown codec `{impl.codec}`",
				impl.span,
				label = "no such codec",
				notes = ["declare the signature first; an implementation binds "
				         "to a contract, not the other way round"],
			)

		previous = bound.get(impl.codec)
		if previous is not None:
			raise _redeclaration("implementation of", impl.codec, previous, impl, [
				"a codec has one implementation; swapping it means replacing the "
				"binding, not adding another",
			])
		bound[impl.codec] = impl
		_check_derived_kernel(codecs[impl.codec], impl)

	for struct in schema.structs():
		for region in _coded_regions(struct.members):
			if region.codec not in codecs:
				raise error(
					f"unknown codec `{region.codec}`",
					region.span,
					label = "not declared",
					notes = ["declare it with `codec " + region.codec
					         + " { ... }`",
					         "a codec's properties are what the lattice reads; "
					         "without them nothing can be said about the "
					         "region"],
				)
			if isinstance(region, ast.Sealed):
				_check_sealing_codec(region, codecs[region.codec],
				                     bound.get(region.codec))


def _check_sealing_codec(region: ast.Sealed, codec: ast.CodecDecl,
		impl: ast.ImplDecl | None) -> None:
	"""What a codec must be before it may seal (open questions 11 and 12).

	Two refusals, and both are about the stage gate meaning what it says.

	Section 14.3's gate exists so that a sealed interior is unreachable before
	its tag verifies. A codec that does not authenticate has no tag to verify,
	so the gate would be ceremony over nothing -- the caller passes `verified`,
	nothing checked anything, and the type system carries a promise the
	cryptography never made.

	And a *derived* implementation may not seal at all. Situ generates
	table-driven code, whose access pattern depends on the data it processes;
	over the plaintext of a sealed region that is a cache-timing channel, and
	section 14.6 forbids exactly that for `[secret]` bytes. Situ cannot promise
	constant time and will not pretend to, so sealing takes a tier-1 extern
	implementation, where the timing properties are the supplier's to state.
	"""
	if not codec.authenticated:
		raise error(
			f"`{codec.name}` does not authenticate, so it cannot seal a region",
			region.span,
			label = "no tag to verify",
			notes = [
				"section 14.3's gate hands out the interior only once a tag has "
				"verified; a codec without one makes that a promise nothing keeps",
				f"declare `authenticated;` in `codec {codec.name}` if it really "
				f"does, or use `coded({codec.name})` for a transform that does not",
			],
		)

	if impl is not None and impl.kind is ast.ImplKind.DERIVED:
		raise error(
			f"`{codec.name}` has a derived implementation, so it cannot seal",
			region.span,
			label = "generated code, over secret bytes",
			notes = [
				"a generated implementation is table driven, and a table indexed "
				"by secret data is a cache-timing channel -- which section 14.6 "
				"forbids for `[secret]` bytes and this would reintroduce",
				"situ cannot promise constant time, so it declines rather than "
				"pretending: bind an extern implementation whose timing is "
				f"stated, with `impl {codec.name} extern \"...\";`",
			],
		)


def _coded_regions(members: tuple[ast.Member, ...]) -> list[ast.Coded | ast.Sealed]:
	"""Every region carrying a codec. `sealed` is one of them (decision 0009)."""
	found: list[ast.Coded | ast.Sealed] = []
	for member in members:
		if isinstance(member, (ast.Coded, ast.Sealed)):
			found.append(member)
		found.extend(_coded_regions(nested(member)))
	return found


# ---------------------------------------------------------------------------
# Tag coverage
# ---------------------------------------------------------------------------


def auth_regions(members: tuple[ast.Member, ...]
		) -> list[ast.Authenticated | ast.Sealed]:
	"""Every authenticated and sealed region, in declaration order.

	Declaration order is load-bearing: it is what an omitted `covers` clause
	means (section 14.1), so it is the order the tag's coverage is built in and
	the order the generated recomputation runs in.
	"""
	found: list[ast.Authenticated | ast.Sealed] = []
	for member in members:
		if isinstance(member, (ast.Authenticated, ast.Sealed)):
			found.append(member)
		found.extend(auth_regions(nested(member)))
	return found


def tag_fields(members: tuple[ast.Member, ...]) -> list[ast.TagField]:
	found: list[ast.TagField] = []
	for member in members:
		if isinstance(member, ast.TagField):
			found.append(member)
		found.extend(tag_fields(nested(member)))
	return found


def coverage_of(tag: ast.TagField, regions: list[ast.Authenticated | ast.Sealed]
		) -> tuple[str, ...]:
	"""Which regions a tag covers, with inference applied (section 14.1).

	None for `covers(before)`, whose bytes are the message's (26.1050), and
	for its twins `after` and `message` (26.1117)."""
	if tag.spans_message:
		return ()
	if tag.covers:
		return tag.covers
	return tuple(region.name for region in regions)


def check_tag_coverage(schema: ast.Schema) -> None:
	"""Every rule of section 14.1 that needs only names and structure.

	Coverage is the thing the whole chapter turns on: which bytes go stale when
	a field is written. Getting it wrong silently would make the dirty bit a
	decoration, so each way of getting it wrong is an error here rather than a
	surprise at run time.
	"""
	for struct in schema.structs():
		regions = auth_regions(struct.members)
		tags    = tag_fields(struct.members)

		_check_region_names(regions)
		_check_regions_are_covered(struct, regions, tags)

		by_name = {region.name: region for region in regions}
		spread: list[tuple[ast.TagField, set[str]]] = []

		for tag in tags:
			covers = coverage_of(tag, regions)
			_check_covers_resolve(tag, covers, by_name)
			_check_tag_is_outside_its_coverage(tag, covers, by_name)
			spread.append((tag, set(covers)))

		_check_coverage_is_disjoint_or_nested(spread)


def _coverable_spans(members: tuple[ast.Member, ...]) -> dict[str, ast.Member]:
	"""Everything in a struct a `coded ... covers(...)` may name.

	Wider than a tag's namespace on purpose. A tag covers *regions* because its
	coverage is an authentication boundary and a region is what draws one; a
	transform's coverage is only a range of bytes, and a plain field names one
	just as well. Header protection is the case that needs it -- QUIC masks the
	first byte, which is a field, not a region anybody would wrap.

	Recurses into `authenticated` because its members flatten into the
	enclosing struct and stay addressable, and stops at `coded` and `sealed`
	because their interiors are transform output: naming one would be asking a
	transform to run over bytes that do not exist until another has (13.3).
	"""
	found: dict[str, ast.Member] = {}
	for member in members:
		name = getattr(member, "name", None)
		if isinstance(member, ast.Authenticated):
			if name is not None:
				found[name] = member
			found.update(_coverable_spans(member.members))
		elif isinstance(member, (ast.Coded, ast.Sealed)):
			if name is not None:
				found[name] = member
		elif name is not None:
			found[name] = member
	return found


def check_coded_coverage(schema: ast.Schema) -> None:
	"""`covers(...)` on a `coded` region names spans that exist (14.1a)."""
	impls = {decl.codec: decl for decl in schema.impls()}
	for struct in schema.structs():
		spans = _coverable_spans(struct.members)

		for region in _coded_regions(struct.members):
			covers = tuple(getattr(region, "covers", ()))

			# A transform that changes length may not reach outside its own
			# region. Everything it covers is already placed at a fixed
			# offset, and a codec that returns more or fewer bytes than it was
			# given would move members the layout has already committed to --
			# so the decoded form would not correspond to the struct at all.
			# Header protection, the case the clause exists for, is a mask and
			# preserves length (14.1a).
			decl = next((one for one in schema.codecs()
			             if one.name == region.codec), None)
			if covers and decl is not None \
					and decl.expansion is not ast.Expansion.PRESERVING:
				raise error(
					f"`{region.name}` covers other spans, but `{region.codec}`"
					f" does not preserve length",
					region.span,
					label = f"its expansion is `{decl.expansion.value}`",
					notes = ["a covered span sits at an offset the layout has "
					         "already fixed, and a transform that returns a "
					         "different number of bytes would move it",
					         "`covers` is for a mask or a scramble -- something "
					         "that rewrites bytes in place (project.md section "
					         "14.1a)"],
				)

			for name in covers:
				if name == region.name:
					raise error(
						f"`{region.name}` covers itself",
						region.span,
						label = "a region already transforms its own bytes",
						notes = ["`covers` names what the transform runs over "
						         "*beyond* this region; listing the region "
						         "itself is either a no-op or a second pass "
						         "over the same bytes, and neither is what the "
						         "clause means (project.md section 14.1a)"],
					)

				if name in spans:
					continue

				known = ", ".join(sorted(spans)) or "nothing in this struct"
				raise error(
					f"`{region.name}` covers unknown span `{name}`",
					region.span,
					label = "no such field or region in this struct",
					notes = [f"nameable here: {known}",
					         "unlike a tag, a coded region may cover a plain "
					         "field: its coverage is a range of bytes rather "
					         "than an authentication boundary",
					         "the interior of another coded or sealed region "
					         "cannot be named -- those bytes are transform "
					         "output and do not exist until it has run"],
				)

			# AFTER the loop above, and after the expansion refusal, both
			# deliberately. Any name still standing here is in `spans`,
			# and `_coverable_spans` records a coded region's own name and
			# never its interior -- so "covers something outside this
			# region" needs no test of its own, it is what surviving to
			# this line means. And the expansion refusal must be reached
			# first: a derived codec that also changes length has two
			# faults, and the one about length is the more useful thing to
			# say.
			#
			# A derived codec cannot take a scattered span list. The ABI
			# that carries one is bound by an `impl ... extern` symbol;
			# situ's own generated codecs take a single pointer and a
			# length, and all four backends silently emit that shape here
			# while `situc wire` publishes the coverage -- a contract
			# claiming bytes the code never transforms (26.475).
			covers = getattr(region, "covers", ())
			held = impls.get(region.codec)
			if covers and held is not None \
					and held.kind is ast.ImplKind.DERIVED:
				raise error(
					f"`{region.name}` covers other spans, and `{region.codec}` "
					f"is derived",
					region.span,
					label = "a derived codec takes one span, not a list",
					notes = ["a scattered span list reaches a codec through "
					         "the ABI an `impl ... extern` symbol is bound "
					         "to; a codec situ generates itself takes one "
					         "pointer and one length",
					         "bind it with `impl ... extern \"name\";` and "
					         "supply the transform, or drop the `covers(...)` "
					         "and let the region cover its own bytes"],
				)


def check_tag_prefixes(schema: ast.Schema) -> None:
	"""`prefix(...)` names a struct this message does not contain (14.2a).

	TCP's and UDP's checksums cover a pseudo-header built from the IP layer's
	addresses, which is why the kernel's `csum_tcpudp_nofold` takes `saddr`
	and `daddr` as arguments rather than reading them out of the datagram.

	Situ describes byte layouts, and a pseudo-header is one. What it cannot do
	is fill one in from this message, so the clause names a declared struct
	and the generated code says how many bytes the caller supplies and in what
	shape. Computing the sum was already the caller's (14.1); this widens
	which bytes are covered and nothing else.
	"""
	structs = {decl.name: decl for decl in schema.structs()}

	for struct in schema.structs():
		for tag in tag_fields(struct.members):
			if tag.prefix is None:
				continue

			if tag.prefix == struct.name:
				raise error(
					f"`{tag.name}` names its own struct as its prefix",
					tag.span,
					label = f"`{struct.name}` is the message this covers",
					notes = ["a prefix is bytes the message does not contain; "
					         "to cover more of this struct, name the regions "
					         "in `covers(...)`"],
				)

			if tag.prefix not in structs:
				known = ", ".join(f"`{name}`" for name in sorted(structs)
				                  if name != struct.name) or "none"
				raise error(
					f"`{tag.name}` has an unknown prefix `{tag.prefix}`",
					tag.span,
					label = "no such struct in this file",
					notes = [f"structs declared here: {known}",
					         "a prefix is a layout the caller builds and hands "
					         "over, so it has to be one this schema describes "
					         "-- situ has no import resolution to find it "
					         "elsewhere (17.0a)"],
				)


def _check_region_names(regions: list[ast.Authenticated | ast.Sealed]) -> None:
	seen: dict[str, ast.Member] = {}
	for region in regions:
		previous = seen.get(region.name)
		if previous is not None:
			raise _redeclaration("region", region.name, previous, region, [
				"a `covers` clause names regions, so two of them cannot share "
				"a name",
				"name them: `sealed inner(codec) { ... }`",
			])
		seen[region.name] = region


def _check_regions_are_covered(struct: ast.StructDecl,
		regions: list[ast.Authenticated | ast.Sealed],
		tags: list[ast.TagField]) -> None:
	"""A region no tag covers is a region that authenticates nothing.

	`authenticated { }` states that these bytes are covered by a tag. With no
	tag in the struct the statement is false, and a construct whose meaning is
	silently nothing is exactly what section 14.5 refuses.
	"""
	if not regions or tags:
		return

	region = regions[0]
	kind   = "sealed" if isinstance(region, ast.Sealed) else "authenticated"

	raise error(
		f"`{kind} {region.name}` is covered by no tag",
		region.span,
		label = f"struct `{struct.name}` declares no `tag` or `checksum`",
		notes = [
			"coverage is what makes the region mean anything: without a tag "
			"there is nothing to go stale and nothing to verify",
			"add `tag u8[16];` to the struct, whose coverage is then inferred "
			"as every authenticated and sealed region in it "
			"(project.md section 14.1)",
		],
	)


def _check_covers_resolve(tag: ast.TagField, covers: tuple[str, ...],
		by_name: dict[str, ast.Authenticated | ast.Sealed]) -> None:
	for name in covers:
		if name in by_name:
			continue

		known = ", ".join(sorted(by_name)) or "none in this struct"
		raise error(
			f"`{tag.name}` covers unknown region `{name}`",
			tag.span,
			label = "no such authenticated or sealed region",
			notes = [f"regions in this struct: {known}",
			         "a `covers` clause names regions, not fields: coverage is "
			         "over a contiguous span of bytes, and a region is what "
			         "gives one a name"],
		)


def _attr(attrs: tuple[ast.Attr, ...], name: str) -> ast.Attr | None:
	return next((attr for attr in attrs if attr.name == name), None)


def _check_tag_is_outside_its_coverage(tag: ast.TagField, covers: tuple[str, ...],
		by_name: dict[str, ast.Authenticated | ast.Sealed]) -> None:
	"""A tag may not sit inside the bytes it authenticates, unless it says
	what its own bytes read as while it is computed.

	Computing it would otherwise need its own value as input, which is not
	recoverable at run time and so is an error here. That is true of a
	cryptographic tag and false of the checksum family: RFC 1071 defines the
	Internet checksum over the header *including* the checksum field, taken as
	zero, and IPv4, ICMP, TCP and UDP all carry one. GPT's header CRC zeroes
	its own field the same way and tar's header sum uses spaces, which is why
	`self_as` carries a value rather than being a flag.
	"""
	inside = next((name for name in covers
	               if (region := by_name.get(name)) is not None
	               and any(held is tag for held in tag_fields(region.members))),
	              None)
	filler = _attr(tag.attrs, "self_as")
	# `covers(message)` is every byte of the message, so the tag is always
	# inside it (26.1117); `before` and `after` never are.
	if tag.message:
		inside = "the message"

	if inside is not None and filler is None:
		raise error(
			f"`{tag.name}` is inside the region it covers",
			tag.span,
			label = f"declared inside `{inside}`",
			notes = ["computing it would take its own bytes as input",
			         f"move it out of `{inside}`, or narrow its `covers` "
			         "clause to regions that do not contain it",
			         "a checksum defined over its own field -- the Internet "
			         "checksum, a GPT header CRC -- declares what those bytes "
			         "read as instead: `[self_as = 0]`"],
		)

	if inside is None and filler is not None:
		raise error(
			f"`{tag.name}` is not inside the region it covers",
			filler.span,
			label = "`self_as` has nothing to stand in for",
			notes = ["it says what the tag's *own* bytes read as while the "
			         "algorithm runs, which is a question only a tag inside "
			         "its own coverage has"],
		)


def _check_coverage_is_disjoint_or_nested(
		spread: list[tuple[ast.TagField, set[str]]]) -> None:
	"""Section 14.1: disjoint or nested coverage only.

	Two tags whose coverage overlaps without one containing the other have no
	defensible recomputation order -- each covers bytes the other has yet to
	write. Nested coverage does have one, and
	doc/decision/0011-nested-tag-coverage.md fixes it as innermost first.
	"""
	for index, (tag, covers) in enumerate(spread):
		for other_tag, other in spread[:index]:
			shared = covers & other
			if not shared or covers <= other or other <= covers:
				continue

			listed = ", ".join(sorted(shared))
			raise SituError(Diagnostic(
				severity = Severity.ERROR,
				message  = f"`{tag.name}` and `{other_tag.name}` overlap without "
				           "nesting",
				primary  = Label(tag.span, f"also covers {listed}"),
				labels   = [Label(other_tag.span, "covered here too")],
				notes    = [
					"each tag covers bytes the other does not, so neither can be "
					"computed first: whichever runs second invalidates the one "
					"before it",
					"make the coverage disjoint, or make one a subset of the "
					"other, which recomputes innermost first "
					"(project.md section 14.1)",
				],
			))


def check_nonce_references(schema: ast.Schema) -> None:
	"""`sealed(codec, nonce = ref)` must name a field the reader has already.

	A nonce read from inside the region it seeds is unusable: the decoder needs
	it before it can decode anything. This is the same rule as the discriminant
	of a variant, for the same reason.

	And one nonce field may not feed two sealed regions. 14.8 has claimed
	that refusal since the survey was written, and it was never implemented
	(26.127): a schema with two regions sealed under one nonce built in every
	backend. Under one key, a repeated nonce is the worst failure an AEAD
	has -- GCM gives up the authentication key, not just the two plaintexts.

	`key = ref` (0040) names the field whose value selects the region's key,
	and gets the nonce's ordering check for the nonce's reason: the key has
	to be picked before anything it decrypts is decoded. It does *not* relax
	the reuse refusal -- two regions naming one selector field see one value
	and so one key, and two different fields can still hold one value, so
	distinctness of key is not a structural fact (0040's context has the
	full argument).

	The argument vocabulary was checked here and only here. `sealed(ae,
	wibble = x)` was accepted with the argument read by nothing -- the same
	silence 26.117 closed for attributes, one construct over -- and the fix
	covered `sealed` while `coded`, `indexed` and `tlv` went on accepting
	anything. `check_region_arguments` holds all four now; this function
	keeps the parts that are about a nonce.
	"""
	for struct in schema.structs():
		fed: dict[str, ast.Member] = {}
		for region in auth_regions(struct.members):
			if not isinstance(region, ast.Sealed):
				continue

			_check_key_selector(struct, region)

			reference = _argument(region.args, "nonce")
			if reference is None:
				continue

			name = _reference_name(reference)
			if name is None:
				raise error(
					"a nonce must name a field",
					reference.span,
					label = "expected a field name",
					notes = ["`nonce = counter` or `nonce = hdr.counter`"],
				)

			available = [field.name for field in _fields(_before(struct.members, region))]
			if name in available:
				earlier = fed.get(name)
				if earlier is not None:
					raise error(
						f"`{name}` seeds two sealed regions",
						region.span,
						label = "sealed with the same nonce",
						notes = [
							"under one key, a repeated nonce is the worst "
							"failure an AEAD has: GCM yields the "
							"authentication key, not just the plaintexts",
							"give each region its own nonce field; a key "
							"per region is not yet expressible "
							"(project.md section 14.8)",
						],
					)
				fed[name] = region
				continue

			raise error(
				f"unknown nonce field `{name}`",
				reference.span,
				label = "not a field declared before this region",
				notes = [
					f"fields available here: {', '.join(available) or 'none'}",
					"the decoder needs the nonce before it can decode, so it has "
					"to be parsed strictly earlier -- a nonce inside the sealed "
					"region cannot be read without the key it helps derive",
				],
			)


def _check_key_selector(struct: ast.StructDecl, region: ast.Member) -> None:
	"""`key = ref` names the field whose value selects the region's key (0040).

	The selector gets the nonce's ordering rule for the nonce's reason -- the
	key is picked before anything it decrypts is decoded -- and must carry a
	*value*: an integer-domain field, so QUIC's key-phase bit passes and a
	delimited byte run does not (26.113's rule, met here as it was in run
	conditions).
	"""
	reference = _argument(getattr(region, "args", ()), "key")
	if reference is None:
		return

	name = _reference_name(reference)
	if name is None:
		raise error(
			"a key selector must name a field",
			reference.span,
			label = "expected a field name",
			notes = ["`key = epoch` or `key = hdr.key_phase`"],
		)

	earlier = _fields(_before(struct.members, region))
	found   = next((field for field in earlier if field.name == name), None)
	if found is None:
		raise error(
			f"unknown key selector field `{name}`",
			reference.span,
			label = "not a field declared before this region",
			notes = [
				f"fields available here: "
				f"{', '.join(f.name for f in earlier) or 'none'}",
				"the key is picked before anything it decrypts is decoded, "
				"so the selector has to be parsed strictly earlier",
			],
		)

	if found.material:
		return	# the key itself rather than a selector (26.887)

	if getattr(found, "until", None) is not None \
			or getattr(found, "array", None) is not None:
		raise error(
			f"`{name}` is a run of bytes, which has no value to select by",
			reference.span,
			label = "not a single value",
			notes = ["a selector is compared and dispatched on, so it has to "
			         "carry a value: an integer field, a bit, an enum",
			         "a byte run has no value (project.md 26.113)"],
		)


def _declared_byte_width(member: ast.Member) -> int | None:
	"""How many bytes a member occupies, where the schema says so literally.

	`None` where it does not: an array sized by an expression, a `[remaining]`
	run, a type whose width is not in its name. A size the compiler cannot see
	is one it cannot check a declared width against, and guessing would be
	worse than the silence 0038 already permits.
	"""
	from situc.parser import evaluate_literal

	bits = _declared_bits(member)
	if bits is None or bits % 8:
		return None

	array = getattr(member, "array", None)
	if array is None:
		return bits // 8

	count = evaluate_literal(array.size) if array.size is not None else None
	if count is None or count < 0:
		return None
	return (bits // 8) * count


def _declared_field_bits(member: ast.Member) -> int | None:
	"""A member's declared width in BITS, counting a literal array.

	`_declared_byte_width` is the byte-valued form and answers `None` for a
	sub-byte field. That is right for a nonce, which is a byte string, and
	wrong for a check field: USB's five-bit CRC and MMC's seven-bit one are
	exact matches for their kernels, so a comparison in bytes cannot express
	them and skips them instead (26.674).
	"""
	from situc.parser import evaluate_literal

	bits = _declared_bits(member)
	if bits is None:
		return None

	array = getattr(member, "array", None)
	if array is None:
		return bits

	count = evaluate_literal(array.size) if array.size is not None else None
	if count is None or count < 0:
		return None
	return bits * count


def _codec_output_bits(codec: ast.CodecDecl) -> int | None:
	"""How wide the value this codec produces is, where the codec says.

	Two sources, and they are not interchangeable. `tag_bytes` is declared,
	and belongs to a codec whose tag is separate from its output: an AEAD is
	length-preserving and says so, which is why `example/packet` declares
	sixteen. `expansion_add` is in bits since 0046 and *is* the width for a
	codec that appends its check -- a five-bit CRC adds five.

	Reading only the first left every CRC unchecked. Not one codec in
	`std/kernels.situ` declares `tag_bytes`, and all thirteen publish a
	width through their kernel (26.674).
	"""
	if codec.tag_bytes is not None:
		return codec.tag_bytes * 8
	if codec.expansion is ast.Expansion.FIXED_ADD and codec.expansion_add:
		return codec.expansion_add
	return None


def _width_phrase(bits: int) -> str:
	"""Bytes where the width is whole bytes, bits where it is not.

	A reader of a 16-byte AEAD tag thinks in bytes and a reader of a
	seven-bit CRC thinks in bits, so the diagnostic follows the field rather
	than picking one unit for both.
	"""
	return f"{bits // 8} bytes" if bits % 8 == 0 else f"{bits} bits"


def check_codec_sizes(schema: ast.Schema) -> None:
	"""A declared tag or nonce is the width its codec says (decision 0038).

	`tag u8[16]` beside `codec aes_gcm_128 { authenticated; ... }` had nothing
	relating the sixteen to the codec, so `tag u8[1]` compiled and a
	deliberate truncation read exactly like a typo. Truncation is real --
	OSCORE uses eight bytes on constrained links -- so it is made sayable with
	`[truncated]` rather than banned.

	Silence on either side checks nothing: an extern codec's implementation is
	somebody else's, and an author who does not know its tag width must still
	be able to declare it.
	"""
	codecs = {decl.name: decl for decl in schema.codecs()}

	for struct in schema.structs():
		regions = auth_regions(struct.members)
		by_name = {region.name: region for region in regions}

		for tag in tag_fields(struct.members):
			bits = _declared_field_bits(tag)
			if bits is None:
				continue

			# The field's own `is <codec>` first, because that is where a
			# `checksum` names its algorithm. Reading only the covered
			# region's checked nothing for any checksum in the corpus:
			# `authenticated` carries no codec at all, so the whole check
			# fired only for a tag over a `sealed` region (26.674).
			named: list[str | None] = [tag.codec] if tag.codec else [
				getattr(by_name.get(name), "codec", None)
				for name in coverage_of(tag, regions)]

			for name in named:
				codec = codecs.get(name or "")
				if codec is None:
					continue
				produced = _codec_output_bits(codec)
				if produced is not None:
					_check_tag_width(tag, bits, codec, produced)

		for region in regions:
			if not isinstance(region, ast.Sealed):
				continue
			codec = codecs.get(region.codec)
			if codec is None:
				continue
			_check_key_width(schema, struct, region, codec)
			if codec.nonce_bytes is None:
				continue

			reference = _argument(region.args, "nonce")
			if reference is None:
				continue
			field = _nonce_field(struct, region, _reference_name(reference))
			if field is None:
				continue

			width = _material_bytes(schema, field) if field.material \
				else _declared_byte_width(field)
			if width is None or width == codec.nonce_bytes:
				continue

			# No exemption either way. A nonce is an *input* rather than a
			# result, so a narrower one is not a truncation of anything -- it
			# is simply a different nonce, and the primitive will read past it
			# or pad it without either side saying so.
			# "Widen the field" means nothing for a scalar `parameter`, which
			# stops at 64 bits. What reaches a wider nonce is the byte run
			# (26.470, 26.887), so that is what it is told.
			remedy = ("widen the field, or correct `nonce_bytes` on the "
			          "codec (project.md section 14.8, decision 0038)")
			if field.argument and codec.nonce_bytes * 8 > MAX_WIDTH:
				remedy = (f"a scalar stops at {MAX_WIDTH} bits, and a nonce the "
				          f"caller holds is bytes: `parameter u8 {field.name}"
				          f"[{codec.nonce_bytes}];` (project.md section 14.8)")

			raise error(
				f"`{field.name}` is {width} bytes and `{codec.name}` takes a "
				f"{codec.nonce_bytes}-byte nonce",
				field.span,
				label = f"expected {codec.nonce_bytes} bytes",
				notes = ["a nonce is an input rather than a result, so a "
				         "different width is a different nonce rather than a "
				         "truncation of one",
				         remedy],
			)


def _material_bytes(schema: ast.Schema, field: ast.Field) -> int:
	"""A byte-run parameter's width, its size being a constant (26.887)."""
	assert field.array is not None and field.array.size is not None
	return evaluate(field.array.size, build_env(schema))


def _check_key_width(schema: ast.Schema, struct: ast.StructDecl,
		region: ast.Sealed, codec: ast.CodecDecl) -> None:
	"""Key material is the width its codec says (26.887).

	Only material: `key = epoch` selects a key and its width is the
	selector's. Silence on the codec's side checks nothing, as 0038 has it.
	"""
	reference = _argument(region.args, "key")
	if reference is None or codec.key_bytes is None:
		return
	field = _nonce_field(struct, region, _reference_name(reference))
	if field is None or not field.material:
		return
	width = _material_bytes(schema, field)
	if width == codec.key_bytes:
		return
	raise error(
		f"`{field.name}` is {width} bytes and `{codec.name}` takes a "
		f"{codec.key_bytes}-byte key",
		field.span,
		label = f"expected {codec.key_bytes} bytes",
		notes = ["correct the parameter's size, or `key_bytes` on the codec "
		         "(26.887)"],
	)


def _nonce_field(struct: ast.StructDecl, region: ast.Member,
		name: str | None) -> ast.Field | None:
	if name is None:
		return None
	for field in _fields(_before(struct.members, region)):
		if field.name == name:
			return field
	return None


def _check_tag_width(tag: ast.TagField, bits: int, codec: ast.CodecDecl,
		produced: int) -> None:
	if bits == produced:
		return

	truncated = any(attr.name == "truncated" for attr in tag.attrs)
	check     = tag.kind is ast.TagKind.CHECKSUM

	# Both sides in bytes where both are whole bytes, so a 16-byte AEAD tag
	# reads the way its author wrote it and a seven-bit CRC reads in bits.
	if bits % 8 == 0 and produced % 8 == 0:
		held, makes = f"{bits // 8} bytes", str(produced // 8)
	else:
		held, makes = f"{bits} bits", str(produced)

	if bits > produced and check:
		# Refused on the MEASUREMENT rather than on tidiness, which is what
		# 0067 first left open and 26.677 settled. The generated check
		# compares the whole field against the narrower value the code
		# produces -- `(uint32_t)situ_base(view)[crc_at] == want` for a
		# crc7 in a `u8` -- so the spare bits decide the verdict and
		# nothing in the schema says what they are. Measured: crc7 of
		# `12 34` is 0x20, the check passes with the eighth bit clear and
		# returns SITU_ERR_CHECKSUM with it set, for the same code over the
		# same bytes.
		#
		# So this is not the padding advisory's territory, where two
		# encodings mean one value. It is `validate` depending on bytes the
		# schema does not describe, which is the thing situ exists not to
		# do.
		raise error(
			f"`{tag.name}` is {held} and `{codec.name}` produces {makes}",
			tag.span,
			label = "wider than the code it holds",
			notes = ["the generated check compares the whole field against "
			         "the narrower value, so the spare bits decide the "
			         "verdict and the schema does not say what they are",
			         "declare them: `test/schema/edges.situ`'s "
			         "`mmc_command` is a `u7` beside a "
			         "`reserved u1 [must_be_zero]`, which is the stop bit "
			         "MMC actually has",
			         "or name the kernel that is this wide (26.677)"],
		)

	if bits > produced:
		# A tag cannot be wider than what computes it: no spelling gets more
		# authentication out of a primitive than it produces.
		raise error(
			f"`{tag.name}` is {held} and `{codec.name}` produces {makes}",
			tag.span,
			label = f"wider than the tag `{codec.name}` produces",
			notes = ["a tag cannot be wider than what computes it: the extra "
			         "bytes would authenticate nothing",
			         "narrow the field, or correct `tag_bytes` on the codec "
			         "(decision 0038)"],
		)

	if check:
		# A narrow check field is a narrow CODE rather than a chopped wide
		# one, which is why `std/kernels.situ` carries thirteen widths and
		# why 0046 made sub-byte ones declarable at their true width.
		#
		# `[truncated]` is not offered here, and that is section 17.0 rather
		# than a new rule: which end of a CRC a truncation keeps is a
		# per-format convention, a wrong choice is undetectable at runtime,
		# and situ does not guess those. Every backend guessed until 26.674
		# -- by comparing the whole computed value against the narrow stored
		# one, a check no message can pass.
		raise error(
			f"`{tag.name}` is {held} and `{codec.name}` produces {makes}",
			tag.span,
			label = "narrower than the check it holds",
			notes = ["a check field has to be wide enough to hold what the "
			         "code produces: `std/kernels.situ` carries crc5_usb, "
			         "crc7_mmc, crc15_can, crc24_ble and crc40_gsm so that a "
			         "narrow check field is a narrow CODE",
			         "name the kernel that is this wide, or widen the field "
			         "to the one this codec produces",
			         "`[truncated]` is a tag's, where the codec compares what "
			         "it is given and knows its own convention; which end of "
			         "a CRC a truncation keeps is undetectable at runtime, so "
			         "section 17.0 refuses to guess it (26.674)"],
		)

	if not truncated:
		raise error(
			f"`{tag.name}` is {held} and `{codec.name}` produces {makes}",
			tag.span,
			label = "narrower than the tag it holds",
			notes = ["a truncated tag is legitimate -- OSCORE uses eight "
			         "bytes on constrained links -- so say so with "
			         "`[truncated]` and this is accepted",
			         "without it a deliberate truncation and a typo are the "
			         "same text (decision 0038)"],
		)


def _argument(args: tuple[ast.Attr, ...], name: str) -> ast.Expr | None:
	for arg in args:
		if arg.name == name:
			return arg.value
	return None


def _reference_name(expr: ast.Expr) -> str | None:
	"""The head of a field reference: `counter` or `hdr.counter`."""
	if isinstance(expr, ast.NameRef):
		return expr.name
	if isinstance(expr, ast.Access):
		return _reference_name(expr.base)
	return None


def _before(members: tuple[ast.Member, ...], target: ast.Member) -> tuple[ast.Member, ...]:
	"""Members declared before `target`, flattening the transparent blocks.

	Flattened first and sliced second, because the target may be nested: a
	sealed region inside an `authenticated` block is still preceded by whatever
	came before that block.
	"""
	flat = _flatten(members)
	for index, member in enumerate(flat):
		if member is target:
			return tuple(flat[:index])
	return tuple(flat)


def _flatten(members: tuple[ast.Member, ...]) -> list[ast.Member]:
	found: list[ast.Member] = []
	for member in members:
		if isinstance(member, TRANSPARENT_BLOCKS):
			found.append(member)
			found.extend(_flatten(nested(member)))
		else:
			found.append(member)
	return found


# ---------------------------------------------------------------------------
# Registers (section 15)
# ---------------------------------------------------------------------------


def check_registers(schema: ast.Schema) -> None:
	"""The rules of 15.1 and 15.2 that need only names and numbers.

	A schema is one target or the other. Section 15.1 says so and means it: the
	surface API looks the same and the codegen is entirely different, so a file
	that mixed them would generate two kinds of accessor with no way for a
	reader to tell which model a given struct follows.
	"""
	target    = _target_of(schema)
	registers = [decl for decl in schema.structs() if decl.register is not None]
	buffers   = [decl for decl in schema.structs() if decl.register is None]

	if registers and target is not ast.TargetKind.MMIO:
		raise error(
			f"`register {registers[0].name}` needs `target mmio`",
			registers[0].span,
			label = "a register is a bus transaction, not bytes in a buffer",
			notes = ["`target mmio` makes `volatile` implicit and `access_width` "
			         "mandatory, and changes what in-place mutation means "
			         "(project.md section 15.1)"],
		)

	if target is ast.TargetKind.MMIO and buffers:
		raise error(
			f"`struct {buffers[0].name}` is a buffer layout under `target mmio`",
			buffers[0].span,
			label = "a schema may not mix the two targets",
			notes = ["the surface API looks the same and the generated code is "
			         "entirely different, so which model applies has to be a "
			         "property of the file (project.md section 15.1)",
			         "put the buffer layouts in their own schema and `import` "
			         "the type definitions"],
		)

	for decl in registers:
		_check_one_register(decl)


def _target_of(schema: ast.Schema) -> ast.TargetKind | None:
	"""The root file's target, for the checks that ask what is being built."""
	for decl in schema.decls:
		if isinstance(decl, ast.TargetDirective) \
				and decl.span.source.path == schema.root:
			return decl.kind
	return None


def _check_one_register(decl: ast.StructDecl) -> None:
	register = decl.register
	assert register is not None

	if register.reset is not None and register.reset >= 1 << register.width:
		raise error(
			f"register `{decl.name}` resets to {register.reset:#x}, wider than "
			f"its {register.width} bits", decl.span,
			label = "a reset value the register cannot hold")

	if register.access_width > register.width:
		raise error(
			f"register `{decl.name}` is narrower than its access width",
			decl.span,
			label = f"width = {register.width}, access_width = "
			        f"{register.access_width}",
			notes = ["the bus cannot reach more of the register than there is"],
		)

	for member in decl.members:
		if isinstance(member, ast.Field):
			_check_register_field(decl, member)
		elif not isinstance(member, ast.Reserved):
			raise error(
				f"a register holds fields, not {type(member).__name__.lower()}",
				member.span,
				label = "not a register field",
				notes = ["a register is a fixed-width word of bit fields "
				         "(project.md section 15.2)"],
			)


def _check_register_field(decl: ast.StructDecl, member: ast.Field) -> None:
	modes = [attr for attr in member.attrs if attr.name in _ACCESS_MODE_NAMES]

	if len(modes) > 1:
		# Two DIFFERENT modes were refused as one declared twice -- `[rs,
		# w0c]` was "access mode `w0c` is declared more than once" -- and
		# the register openmlx4 wrote it for has a meaning: a read that
		# takes a lock, a write that releases it (26.1258). One mode says
		# what the bus allows, and the side effect says what a read does.
		raise error(
			f"`{member.name}` declares two access modes, "
			f"`{modes[0].name}` and `{modes[1].name}`",
			modes[1].span,
			label = "a second access mode",
			notes = ["one mode says which accesses the bus allows; what a "
			         "read or a write does besides is `on_read` or "
			         "`on_write`",
			         "a read that sets the field and a write that releases "
			         "it -- a test-and-set semaphore -- is "
			         "`[rw, on_read = set]`"],
		)

	if member.array is not None:
		raise error(
			f"register field `{member.name}` may not be an array",
			member.span,
			label = "arrays are not addressable over a bus",
			notes = ["a register is one word; declare several registers, or a "
			         "`register_block`, instead"],
		)

	mode = next((ACCESS_MODES[attr.name] for attr in modes), ast.AccessMode.RW)
	on_read = _side_effect_attr(member, "on_read")

	if on_read is not None and not mode.readable:
		raise error(
			f"`{member.name}` is `{mode.value}` but declares `on_read`",
			on_read.span,
			label = "the bus does not let this field be read",
			notes = ["an effect on an access that cannot happen describes "
			         "nothing"],
		)

	on_write = _side_effect_attr(member, "on_write")
	if on_write is not None and getattr(on_write.value, "name", None) == "set":
		raise error(
			f"`{member.name}` declares `on_write = set`",
			on_write.span,
			label = "`set` is what a read does",
			notes = ["a write that sets a field whatever is written is an "
			         "access mode, `w1s` or `w0s`; `on_read = set` is the "
			         "test-and-set read (26.1258)"],
		)
	if on_write is not None and not mode.writable:
		raise error(
			f"`{member.name}` is `{mode.value}` but declares `on_write`",
			on_write.span,
			label = "the bus does not let this field be written",
			notes = ["an effect on an access that cannot happen describes "
			         "nothing"],
		)


ACCESS_MODES = {mode.value: mode for mode in ast.AccessMode}
_ACCESS_MODE_NAMES = frozenset(ACCESS_MODES)


def _side_effect_attr(member: ast.Field, name: str) -> ast.Attr | None:
	for attr in member.attrs:
		if attr.name == name:
			return attr
	return None


# ---------------------------------------------------------------------------
# Variants
# ---------------------------------------------------------------------------


def check_variant_exhaustiveness(schema: ast.Schema) -> None:
	"""A variant over an enum must cover it, or say what to do otherwise.

	Section 9.6: a missing case without a `default` arm is an error. This is the
	same position as section 14.5's on unknown enum values -- an unhandled
	discriminant is a malleability surface, and silently accepting one is what
	situ refuses to do.
	"""
	enums   = {decl.name: decl for decl in schema.enums()}
	structs = {decl.name for decl in schema.structs()}
	# Worked out where a variant asks: this check comes before the ones that
	# say what is wrong with a constant.
	env     = functools.cache(lambda: build_env(schema))

	for struct in schema.structs():
		for variant in _variants(struct.members):
			_check_one_variant(variant, struct, enums, env)
			for arm in variant.arms:
				_check_arm_member_is_not_located(arm, structs)


def _check_arm_member_is_not_located(arm: ast.VariantArm,
		structs: set[str]) -> None:
	"""`at expr` on an arm member is refused, unless the member is a struct.

	**One struct placed by `at` is an arm since 26.1044**, because that is
	how a chain ends on a sentinel -- openmlx4's FS2:
	`case 0xFF000000: nothing none; default: chain following at head.next;`.
	The arm occupies nothing in the frame, so the variant measures it as
	zero, and every reader reaches it from the message as it reaches a
	located member. The overlap the paragraph below defers is no new
	question for such an arm: a located member may already land anywhere,
	the discriminant included.

	What follows is why every other located arm is still refused.

	Every backend's arm path resolves the member's offset by summing what
	precedes it, and none consults `located` -- the C emitter hard-coded the
	offset with the expression nowhere in it, and the other three matched.
	The layout recorded the `at` faithfully, so a schema saying "the
	positional's text starts at 0, dispatch byte included" parsed, did
	nothing, and said nothing about doing nothing (26.124's argv exercise,
	reaching for exactly that).

	Refused rather than implemented, for now: an arm member re-addressed over
	the discriminant is overlap, and overlap is a canonicity question that
	deserves a decision rather than an emitter patch. The refusal converts
	four silent wrongs into one loud one, and implementing later is additive.
	"""
	member = arm.member
	if member is None or getattr(member, "located", None) is None:
		return
	if isinstance(member, ast.Field) and member.type_ref.name in structs \
			and member.array is None and member.until is None \
			and member.repeat is None:
		return
	raise error(
		"`at` on a variant arm member is not implemented",
		member.span,
		label = "the arm's offset ignores it",
		notes = ["every backend places an arm member after the discriminant "
		         "and none consults `at`, so the schema would state what the "
		         "generated code does not do (project.md 26.124)",
		         "one struct placed by `at` is supported as an arm, which is "
		         "how a chain ends on a sentinel (26.1044)",
		         "move the member out of the variant, or leave its offset to "
		         "the arm"],
	)


def _variants(members: tuple[ast.Member, ...]) -> list[ast.Variant]:
	found: list[ast.Variant] = []
	for member in members:
		if isinstance(member, ast.Variant):
			found.append(member)
		found.extend(_variants(nested(member)))
	return found


def _stood_for(variant: ast.Variant,
		env: Callable[[], Env]) -> list[tuple[int, int]]:
	"""The values of the cases, first and last, where one has several."""
	return [(int(evaluate(one.lo, env())),
	         int(evaluate(one.hi or one.lo, env())))
	        for arm in variant.arms for one in arm.stands]


def _takes_every_value(variant: ast.Variant, struct: ast.StructDecl,
		env: Callable[[], Env]) -> bool:
	"""Whether the cases of a variant are every value its discriminant holds.

	Of its type, and not of its `[max]`: an accessor is asked of a message
	nothing has validated."""
	reach = let_interval(variant.written or variant.discriminant,
	                     let_field_intervals(tuple(_fields(struct.members))),
	                     env().consts)
	if reach is None or reach.hi is None or not reach.lo_known:
		return False
	if variant.written is not None:
		after = reach.lo
		for lo, hi in sorted(_stood_for(variant, env)):
			if lo > after:
				return False
			after = max(after, hi + 1)
		return after > reach.hi
	if reach.hi - reach.lo >= len(variant.arms):
		return False
	cases = set()
	for arm in variant.arms:
		if arm.value is not None:
			try:
				cases.add(evaluate(arm.value, env()))
			except SituError:
				return False
	return all(one in cases for one in range(reach.lo, reach.hi + 1))


def _check_one_variant(variant: ast.Variant, struct: ast.StructDecl,
		enums: dict[str, ast.EnumDecl], env: Callable[[], Env]) -> None:
	enum = _discriminant_enum(variant, struct, enums)
	if enum is not None and enum.width is not None \
			and variant.written is not None:
		raise error(
			f"variant `{variant.name}` has a case of several values over "
			f"`{enum.name}`, which is bytes",
			variant.written.span,
			label = "each of its cases is one run of them",
			notes = ["write a case for each (26.2029)"])
	if enum is None:
		# Not switching on an enum, so there is no set of values to be
		# exhaustive over but what so many bits hold: `switch (flags & 1)`
		# with a case for 0 and one for 1 is every one there is (26.1985).
		if variant.default_arm is None \
				and not _takes_every_value(variant, struct, env):
			raise error(
				f"variant `{variant.name}` has no `default` arm",
				variant.span,
				label = "not exhaustive",
				notes = ["the discriminant is not an enum, and it can hold a value "
				         "no case names",
				         "add `default: error;` to reject the rest, which is the "
				         "safe choice (project.md section 14.5)"],
			)
		return

	covered = {name for name in (_case_member(arm, enum) for arm in variant.arms)
	           if name is not None}
	if variant.written is not None:
		held    = _stood_for(variant, env)
		valued  = env().enums.get(enum.name, {})
		covered = {member.name for member in enum.members
		           if member.name in valued and any(
				lo <= valued[member.name] <= hi for lo, hi in held)}
	missing = [member.name for member in enum.members if member.name not in covered]

	if missing and variant.default_arm is None:
		listed = ", ".join(f"`{name}`" for name in missing)
		raise error(
			f"variant `{variant.name}` does not cover every value of `{enum.name}`",
			variant.span,
			label = f"missing: {listed}",
			notes = [
				f"add a `case {enum.name}.{missing[0]}:` arm, or a `default:` arm "
				"for the rest",
				"`default: error;` rejects an unknown discriminant, which is the "
				"safe choice (project.md section 14.5)",
			],
		)


def _discriminant_enum(variant: ast.Variant, struct: ast.StructDecl,
		enums: dict[str, ast.EnumDecl]) -> ast.EnumDecl | None:
	"""The enum the discriminant field is typed as, if it is one."""
	path = path_text(variant.written or variant.discriminant)
	if path is None:
		return None

	head = path.partition(".")[0]
	for member in _fields(struct.members):
		if member.name == head and "." not in path:
			return enums.get(member.type_ref.name)

	return None


def _case_member(arm: ast.VariantArm, enum: ast.EnumDecl) -> str | None:
	"""The enum member a `case` names, if it names one of this enum's."""
	if arm.value is None:
		return None
	if isinstance(arm.value, ast.Access) and isinstance(arm.value.base, ast.NameRef):
		if arm.value.base.name == enum.name:
			return arm.value.name
	return None


def _fields(members: tuple[ast.Member, ...]) -> list[ast.Field]:
	"""Fields in the enclosing struct's own namespace.

	Deliberately does not cross into a coded or sealed region: a discriminant or
	a length may not name a value the transform produces (section 13.3), so a
	field in there is not a candidate for anything asked of this list.
	"""
	found: list[ast.Field] = []
	for member in members:
		if isinstance(member, ast.Field):
			found.append(member)
		elif isinstance(member, TRANSPARENT_BLOCKS + (ast.Variant,)):
			found.extend(_fields(nested(member)))
	return found


# ---------------------------------------------------------------------------
# Recursion
# ---------------------------------------------------------------------------


def check_no_recursive_types(schema: ast.Schema) -> None:
	"""Reject a recursive struct that does not say how deep it goes (0054).

	Recursion makes size and capability computation non-terminating, and for a
	long time that was the whole rule. What it needs is a *bound*, not a
	prohibition: a declared depth makes the size finite, the lattice walk
	terminating and the walker's stack a quantity somebody chose. So a struct
	that names itself and declares `[depth = N]` is allowed, and one that does
	not is refused as before -- with the remedy attached, because a format
	whose nesting is unbounded is one whose worst case nobody has considered.

	**A cycle of any length**, which 0054 left open and which its own
	reasoning already covered: "nothing above needs it to be single, and the
	cycle detector already finds mutual cycles, so the bound applies to a
	strongly connected component rather than to a struct". What it left open
	was the diagnostic, on the grounds that naming one struct of a
	two-struct cycle sends the reader to whichever happened to be listed
	first. The answer is to name them all, and to require the bound of them
	all -- which is also what makes the number unambiguous wherever a walk
	enters the cycle.

	**Every struct in the cycle declares `[depth]`, and they agree.** Not
	one of them: `expr -> item -> expr` is entered at either, and a reader
	starting from `item` gets `item`'s number. Two numbers for one cycle is
	an ambiguity, and 17.0 makes an ambiguity an error rather than a
	preference. Requiring it of every member also puts the fact in front of
	whoever is reading either struct, which "at least one of them declares
	it" does not.

	**`depth` counts nested structs, not turns of the cycle.** `[depth = 8]`
	on `expr <-> item` admits eight nested structs -- four of each -- and
	not eight `expr`s. That is what bounds the stack, which is what the
	number is for, and it is what every walk already counts.

	**A cycle through a variant arm is a cycle like any other**, and is how
	a tagged tree is written: `case 0x7B: object body` is JSON's, and a
	value contains an object contains a member contains a value. It was
	refused for a day, because `_variant_is_measurable` read a variant with
	no maximum as unbounded and a recursive arm has none -- two causes
	wearing one signal, since the arm's maximum has no closed form rather
	than being the rest of the view. The arm says which it is now.
	"""
	structs = {decl.name: decl for decl in schema.structs()}

	for name in structs:
		cycle = _find_cycle(name, structs, [])
		if cycle is None:
			continue
		_check_cycle(cycle, structs)


def _check_cycle(cycle: list[str], structs: Structs) -> None:
	"""What a cycle has to say about itself before it is describable."""
	members = cycle[:-1]

	# A bound is `[depth]`, the format's, or `[limit]` alone where the
	# format sets none (26.1047): either gives the walk a stack to budget.
	undeclared = [name for name in members
	              if _declared_depth(structs[name]) is None
	              and _declared_attr(structs[name], "limit") is None]
	if undeclared:
		raise _recursion_error(cycle, structs, undeclared)

	for attr in ("depth", "limit"):
		stated = {name: _declared_attr(structs[name], attr)
		          for name in members}
		values = {value for value in stated.values() if value is not None}
		if len(values) > 1:
			shown = ", ".join(f"`{name}` says {stated[name]}"
			                  for name in members
			                  if stated[name] is not None)
			raise error(
				f"the cycle disagrees about `[{attr}]`",
				structs[members[0]].span,
				label = "declared here",
				notes = [f"cycle: {' -> '.join(cycle)}",
				         f"{shown}",
				         f"`{attr}` bounds the cycle rather than one struct "
				         "of it, so a walk entering at either end would "
				         "spend a different number",
				         "state the same one on every struct in the cycle"],
			)
		if values and len(stated) != len(
				[v for v in stated.values() if v is not None]):
			missing = [name for name in members if stated[name] is None]
			# `[depth]` partly stated was unreachable before 26.1047, when
			# every struct of a cycle had to state it.
			other = ("the format's own `[depth]`" if attr == "limit"
			         else "only this build's `[limit]`")
			raise error(
				f"the cycle states `[{attr}]` on some of its structs",
				structs[missing[0]].span,
				label = f"no `[{attr}]` here",
				notes = [f"cycle: {' -> '.join(cycle)}",
				         f"`{missing[0]}` does not state one, so a walk "
				         f"entering there would follow {other} and a walk "
				         "entering elsewhere would not",
				         "state it on every struct in the cycle, or on none"],
			)


def _recursive(name: str, structs: Structs, known: bool = False) -> bool:
	"""Whether `name` reaches itself, through a variant arm or not; through
	what a `tlv` region's `known` values are as well, for `known`."""
	def named(here: str) -> list[str]:
		"""The structs `here` names."""
		members = structs[here].members
		return _referenced_structs(members, structs, in_arm=True) \
			+ (_known_structs(members, structs) if known else [])

	seen: set[str] = set()
	todo = named(name)
	while todo:
		here = todo.pop()
		if here == name:
			return True
		if here in seen or here not in structs:
			continue
		seen.add(here)
		todo.extend(named(here))
	return False


def _known_structs(members: Sequence[ast.Member],
		structs: Structs) -> list[str]:
	"""The structs `members`' tlv regions hold as `known` values."""
	found: list[str] = []
	for member in members:
		if isinstance(member, ast.Tlv):
			found += [one.type_name for one in member.known
			          if one.type_name is not None
			          and one.type_name in structs]
		elif isinstance(member, ast.Variant):
			found += _known_structs([arm.member for arm in member.arms
			                         if arm.member is not None], structs)
	return found


def _arm_edge(cycle: list[str], structs: Structs) -> tuple[str, str] | None:
	"""The first edge of `cycle` that passes through a variant arm."""
	for here, there in zip(cycle, cycle[1:]):
		decl = structs.get(here)
		if decl is None:
			continue
		if there in _referenced_structs(decl.members, structs, in_arm=True) \
				and there not in _referenced_structs(decl.members, structs):
			return here, there
	return None


def _declared_depth(decl: ast.StructDecl) -> int | None:
	"""The `[depth = N]` a struct declares, or None."""
	return _declared_attr(decl, "depth")


#: What a named value may compute with (26.1056): the integer arithmetic
#: every backend spells alike once each read is widened to 64 bits.
LET_BINARY = ("+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^")
LET_UNARY  = ("-", "~")
#: And a comparison, which is 1 or 0 (0070): what a duration's seconds
#: need, `count * ((unit == time_unit.d) * 86400 + ...)`.
LET_COMPARE = ("==", "!=", "<", "<=", ">", ">=")


def check_lets(schema: ast.Schema) -> None:
	"""A named value reads integer fields declared before it, constants and
	integer literals, through `LET_BINARY` and `LET_UNARY` (26.1056).

	Nothing else, because every reader computes it the same way: each read
	widened to 64 bits, the operators the four languages share, the result
	held to the declared width. The struct's `parameter`s are read too, each
	the number its reader was handed (26.1545). An array, a struct, a field
	placed by `at` or a call has no such single reading, so each is refused
	by name rather than given four."""
	consts = {decl.name for decl in schema.consts()}
	tokens = {decl.name: decl for decl in schema.token_sets()}
	# And an enum, whose number is read as a size reads it (26.2039).
	varints = {decl.name for decl in schema.varints()} | {
		decl.name for decl in schema.enums()
		if decl.backing.scalar is not None}
	for struct in schema.structs():
		names = {getattr(member, "name", None) for member in struct.members}
		lets_seen: set[str] = set()
		for let in struct.lets:
			scalar = let.type_ref.scalar
			if scalar is None or scalar.bits not in (8, 16, 32, 64):
				raise error(f"`let {let.type_ref.name}` is not 8, 16, 32 or 64 "
				            "bits wide", let.type_ref.span,
				            label = "every reader holds the value in a "
				            "native integer of its declared width (26.1056)")
			if let.name in names or let.name in lets_seen:
				raise error(f"`{let.name}` is already a member of "
				            f"`{struct.name}`", let.span,
				            label = "a named value needs a name of its own")
			ahead = {getattr(member, "name", None): member
			         for member in struct.members[:let.after]}
			_check_let_expr(let, let.expr, ahead, consts, tokens, varints)
			_check_let_order(let, let.expr,
			                 let_field_intervals(struct.members[:let.after]))
			other = next((attr for attr in let.attrs if attr.name not in
			              ("time", "duration", "epoch")), None)
			if other is not None:
				raise error(f"`[{other.name}]` means nothing on a named value",
				            other.span, label = "here",
				            notes = ["a `let` occupies no bytes, so it may "
				                     "say only what time it holds (26.1165)"])
			lets_seen.add(let.name)


def _check_let_order(let: ast.Let, expr: ast.Expr,
		fields: "dict[str, Interval]") -> None:
	"""Each ordering comparison has one 64-bit order (26.1431): an operand
	that may be negative beside one that may reach 2^63 has none, since
	the bits of the two say a negative number and one past every signed
	one alike."""
	if isinstance(expr, ast.Unary):
		_check_let_order(let, expr.operand, fields)
		return
	if isinstance(expr, ast.Call) and expr.name == ast.LOOKUP:
		_check_let_order(let, expr.args[0], fields)
		return
	if not isinstance(expr, ast.Binary):
		return
	_check_let_order(let, expr.left, fields)
	_check_let_order(let, expr.right, fields)
	if expr.op in ("<", "<=", ">", ">=") \
			and comparison_order(expr.left, expr.right, fields) is None \
			or expr.op in ("/", "%", ">>") and signed_operation(
				expr.op, expr.left, expr.right, fields) is None:
		verb = "orders" if expr.op in ("<", "<=", ">", ">=") \
			else "divides or shifts"
		raise error(
			f"`let {let.name}` {verb} a value that may be negative against "
			"one that may be 2^63 or more", expr.span,
			label = "no 64-bit order holds both",
			notes = ["a named value is 64 bits, and the comparison is signed "
			         "where an operand may be negative, unsigned where "
			         "neither may, and so are `/` `%` `>>` (26.1431, "
			         "26.1433); narrow the wide side, for "
			         "example `big & 0x7FFFFFFFFFFFFFFF`"])


def _check_let_expr(let: ast.Let, expr: ast.Expr,
		ahead: dict[str | None, ast.Member], consts: set[str],
		tokens: dict[str, ast.TokensDecl] | None = None,
		varints: "set[str] | frozenset[str]" = frozenset()) -> None:
	tokens = tokens or {}
	def refuse(why: str, span: object) -> SituError:
		return error(f"`let {let.name}` {why}", span,  # type: ignore[arg-type]
		             label = "not something every reader computes alike",
		             notes = ["a named value reads integers, enums, varints, "
		                      "parameters and text numbers declared before it, "
		                      "an element of a run and a number of a "
		                      "variant's arm as a size does, a number of a "
		                      "table, constants and literals, through "
		                      + " ".join(LET_BINARY) + ", unary - ~, `min`, "
		                      "`max`, and " + " ".join(LET_COMPARE)
		                      + " && || ! as 1 or 0; a "
		                      "token member only against one of its own "
		                      "arms (26.1056, 26.1079)"])

	def token_of(side: ast.Expr) -> str | None:
		"""The token set a member read names, or None."""
		if isinstance(side, ast.NameRef):
			held = ahead.get(side.name)
			if isinstance(held, ast.Field) and held.type_ref.name in tokens:
				return held.type_ref.name
		return None

	def arm_of(side: ast.Expr) -> str | None:
		"""The token set `set.arm` names, where it names one of its arms."""
		if isinstance(side, ast.Access) and isinstance(side.base, ast.NameRef) \
				and side.base.name in tokens and any(
					arm.name == side.name
					for arm in tokens[side.base.name].members):
			return side.base.name
		return None

	if isinstance(expr, ast.IntLiteral):
		return
	if isinstance(expr, ast.Binary):
		# A token member is compared, never computed with: its reading is
		# which arm it spells, and the order the arms were declared in is
		# not a number a schema means.
		# `token`, not `held`: `held` is a member further down, and mypy
		# read the rebinding as an error that made the rest unreachable.
		token = token_of(expr.left) or token_of(expr.right)
		armed = arm_of(expr.left) or arm_of(expr.right)
		if token is not None or armed is not None:
			if expr.op not in ("==", "!="):
				raise refuse(f"uses `{expr.op}` on a token", expr.span)
			if token is None or armed is None or token != armed:
				raise refuse("compares a token member with something other "
				             "than one of its own arms", expr.span)
			return
		if expr.op not in LET_BINARY and expr.op not in LET_COMPARE:
			raise refuse(f"uses `{expr.op}`", expr.span)
		_check_let_expr(let, expr.left, ahead, consts, tokens, varints)
		_check_let_expr(let, expr.right, ahead, consts, tokens, varints)
		return
	if isinstance(expr, ast.Unary):
		if expr.op not in LET_UNARY:
			raise refuse(f"uses `{expr.op}`", expr.span)
		_check_let_expr(let, expr.operand, ahead, consts, tokens, varints)
		return
	if isinstance(expr, ast.NameRef):
		if expr.name in consts:
			return
		held = ahead.get(expr.name)
		if not isinstance(held, ast.Field):
			raise refuse(f"reads `{expr.name}`, which is not a field declared "
			             "before it", expr.span)
		scalar = held.type_ref.scalar
		if held.type_ref.name in tokens:
			raise refuse(f"reads `{expr.name}`, a token member, outside a "
			             "comparison with one of its arms", expr.span)
		# A TEXT NUMBER is one integer however many digits spell it: its
		# value, and 0 where the digits are not one, as every reader's
		# getter answers (26.1079). A scaled one is a pair, and is not.
		if held.scaled:
			raise refuse(f"reads `{expr.name}`, a scaled number, which is "
			             "a significand and an exponent rather than one "
			             "integer in the frame", expr.span)
		text = held.radix is not None
		# A varint is as much one, whose range the solver has (26.1995).
		if held.type_ref.name in varints and held.array is None \
				and getattr(held, "located", None) is None:
			return
		if (held.array is not None and not text) \
				or getattr(held, "located", None) is not None \
				or scalar is None \
				or scalar.kind.name not in ("UINT", "SINT", "BIT"):
			raise refuse(f"reads `{expr.name}`, which is not one integer "
			             "in the frame", expr.span)
		return
	if isinstance(expr, ast.Call) and expr.name == ast.LOOKUP:
		_check_let_expr(let, expr.args[0], ahead, consts, tokens, varints)
		return
	if isinstance(expr, ast.Call) and expr.name == ast.ELEMENT:
		return		# the solver's to judge, which knows what is there (26.1948)
	if isinstance(expr, ast.Access) and any(
			isinstance(member := ahead.get(root), ast.Field)
			and member.type_ref.scalar is None
			for root in [(path_text(expr) or "").split(".")[0]]):
		return		# a nested struct's number, or a refusal by the same
	raise refuse("is not integer arithmetic over its fields", expr.span)


def check_depth_bounds(schema: ast.Schema) -> None:
	"""`depth` and `limit` state facts about different things, so both are
	checked against what they can mean.

	A `limit` above a `depth` buys nothing: the format already refuses what it
	would have caught, so it sits in a schema looking like a defence and is
	not one. Refused rather than warned, because a schema that states what the
	generated code does not enforce is worse than one stating nothing (17.0).

	Both must be positive. A depth of zero describes a type that cannot
	contain itself, which is a struct without the attribute.
	"""
	structs = {decl.name: decl for decl in schema.structs()}
	for decl in schema.structs():
		depth = _declared_depth(decl)
		limit = None
		for attr in decl.attrs:
			if attr.name == "limit" and isinstance(attr.value, ast.IntLiteral):
				limit = attr.value.value

		for name, value in (("depth", depth), ("limit", limit)):
			if value is not None and value < 1:
				raise error(
					f"`[{name} = {value}]` is not a depth",
					decl.span,
					label = "declared here",
					notes = ["a depth of zero or less describes a type that "
					         "cannot contain itself, which is a struct "
					         "without the attribute"],
				)

		# `[limit]` alone is a recursion whose format sets no bound, which
		# FS2's sentinel-ended chain is (26.1047, superseding 0054's
		# refusal). It is still refused where nothing recurses, since there
		# is then nothing for it to cap.
		if depth is None and limit is not None \
				and not _recursive(decl.name, structs, known=True):
			raise error(
				"`[limit]` on a struct that does not contain itself",
				decl.span,
				label = "declared here",
				notes = ["`limit` is this build's cap on how deep a "
				         "recursion is followed, and there is no recursion "
				         "here to cap"],
			)

		if depth is not None and limit is not None and limit > depth:
			raise error(
				f"`[limit = {limit}]` is above `[depth = {depth}]`",
				decl.span,
				label = "declared here",
				notes = ["`depth` is the format's own limit, so a message "
				         "deeper than it is already refused as malformed",
				         "a `limit` above it can never fire, and a schema "
				         "that states what the generated code does not "
				         "enforce is worse than one stating nothing (17.0)"],
			)


	_check_known_cycles(schema, structs)


def _check_known_cycles(schema: ast.Schema, structs: Structs) -> None:
	"""A bound on structs that hold each other as `known` values is one bound
	(26.1957), as `_check_cycle` has it for a cycle of members: a walk
	entering at either would spend a different number."""
	for decl in schema.structs():
		mine = (_declared_depth(decl), _declared_attr(decl, "limit"))
		if mine == (None, None) or _recursive(decl.name, structs) \
				or not _recursive(decl.name, structs, known=True):
			continue
		cycle = _known_peers(decl.name, structs)
		for name in cycle:
			direct = [other for other in _referenced_structs(
				structs[name].members, structs, in_arm=True)
				if other in cycle]
			if direct:
				raise error(
					f"`{decl.name}` comes round to itself through a member",
					decl.span,
					label = "its bound counts `known` values alone",
					notes = [f"`{name}` holds `{direct[0]}` as a member, and "
					         "one of the two holds the other as a `known` "
					         "value",
					         "hold it as a `known` value at both, or state "
					         "no bound: such a value is then framed and not "
					         "looked into"],
				)
			theirs = (_declared_depth(structs[name]),
			          _declared_attr(structs[name], "limit"))
			if theirs != mine:
				raise error(
					f"`{decl.name}` and `{name}` hold each other and state "
					"different bounds",
					decl.span,
					label = "declared here",
					notes = ["`[depth]` and `[limit]` bound the cycle rather "
					         "than one struct of it",
					         "state the same on every struct in the cycle"],
				)


def _known_peers(name: str, structs: Structs) -> list[str]:
	"""The structs `name` reaches that reach it, through what `known` values
	are as well as through members."""
	def reached(start: str) -> set[str]:
		"""What `start` names, and what that names."""
		seen: set[str] = set()
		todo = [start]
		while todo:
			members = structs[todo.pop()].members
			for other in [*_referenced_structs(members, structs, in_arm=True),
			              *_known_structs(members, structs)]:
				if other in structs and other not in seen:
					seen.add(other)
					todo.append(other)
		return seen

	return [other for other in sorted(reached(name))
	        if name in reached(other)]


def _find_cycle(name: str, structs: Structs, path: list[str]) -> list[str] | None:
	if name in path:
		return path[path.index(name) :] + [name]

	decl = structs.get(name)
	if decl is None:
		return None

	# Every edge, arms included: a cycle that exists only through a variant
	# is still a cycle, and `_check_cycle` is where it is refused. Finding it
	# with the narrow set instead would leave it undetected, which is worse
	# than either answer -- an unbounded recursion nothing had objected to.
	for referenced in _referenced_structs(decl.members, structs, in_arm=True):
		found = _find_cycle(referenced, structs, path + [name])
		if found is not None:
			return found

	return None


def _referenced_structs(members: tuple[ast.Member, ...], structs: Structs,
		in_arm: bool = False) -> list[str]:
	"""The structs these members name.

	`in_arm` selects which half: False for the ones reachable without
	entering a variant, True for the ones reachable at all. The difference
	is what `_arm_edge` reads, and the two are asked separately rather than
	returned together because the caller wants set membership rather than a
	provenance per name -- a struct named both inside and outside a variant
	is named outside it, and only an edge that exists *only* through an arm
	is the one this build cannot render.
	"""
	names: list[str] = []
	for member in members:
		if isinstance(member, ast.Field) and member.type_ref.name in structs:
			names.append(member.type_ref.name)
		held = _holds_name(member)
		if held is not None and isinstance(held.value, ast.NameRef) \
				and held.value.name in structs:
			names.append(held.value.name)
		if isinstance(member, ast.Variant) and not in_arm:
			continue
		names.extend(_referenced_structs(nested(member), structs, in_arm))
	return names


def _declared_attr(decl: ast.StructDecl, name: str) -> int | None:
	"""An integer attribute a struct declares, or None."""
	for attr in decl.attrs:
		if attr.name == name and isinstance(attr.value, ast.IntLiteral):
			return attr.value.value
	return None


def _recursion_error(cycle: list[str], structs: Structs,
		undeclared: list[str]) -> SituError:
	"""A cycle with no bound, naming every struct that owes one.

	The diagnostic names the whole cycle rather than its first struct, which
	is what 0054 said had to be settled before the mutual case could be
	allowed: "naming one struct in a two-struct cycle sends the reader to
	whichever happened to be listed first". Pointing at the ones actually
	missing the attribute answers it -- for a self-cycle that is the one
	struct, and the sentence reads as it always did.
	"""
	decl  = structs[undeclared[0]]
	chain = " -> ".join(cycle)

	if len(cycle) == 2:
		summary = f"struct `{cycle[0]}` contains itself"
	else:
		summary = f"struct `{cycle[0]}` is recursive through {chain}"

	remedy = ", ".join(f"`struct {name} [depth = N]`" for name in undeclared)
	remedy += (" -- or, where the format sets no bound, `[limit = N]` for "
	           "how deep this build follows it")
	return error(
		summary,
		decl.span,
		label = "declared here",
		notes = [
			f"cycle: {chain}",
			"recursion needs a bound: size and capability computation do "
			"not terminate without one, and a walker has no stack depth to "
			"budget for",
			"say how deep the format allows it to go -- " + remedy,
		] + ([] if len(cycle) == 2 else [
			"`depth` bounds the cycle rather than one struct of it, so "
			"every struct in it states the same one -- a walk entering at "
			"either end must spend the same number",
			"it counts nested structs, not turns of the cycle: "
			f"`[depth = 8]` over {chain} admits eight nested structs",
		]),
	)


def check_endian_from(schema: ast.Schema) -> None:
	"""`[endian = from(m)]` names a marker its struct can read.

	Two things qualify: an `endian_marker` among the struct's own members,
	read from the message, or a `parameter` typed by a marker, which is the
	caller's marker handed in (`parameter magic order [stream];`). Anything
	else was accepted and meant nothing: C called an `is_little` nobody
	emits and did not compile, and the walker refused every message, so a
	misspelt marker surfaced as a C compiler's complaint about a name the
	schema never wrote.

	A handed marker must be `[stream]`. It decides how every multi-byte
	member reads, a length among them, so it moves whatever follows -- the
	rule `check_parameters` holds a size expression to, for its reason: a
	dissector carries a `[stream]` argument as a preference, and nothing in
	a capture carries any other.
	"""
	markers = {decl.name for decl in schema.markers()}
	for struct in schema.structs():
		members = _members_and_arms(struct)
		read    = {member.name for member in members
		           if isinstance(member, ast.MarkerField)}
		handed  = {member.name: member for member in struct.members
		           if isinstance(member, ast.Field) and member.parameter
		           and member.type_ref.name in markers}
		for held in handed.values():
			if not _has(held.attrs, "stream"):
				raise error(
					f"`parameter {held.name}` hands a byte order, so it "
					"must be `[stream]`",
					held.span,
					"every multi-byte member it governs reads in its order",
					[
						"a length read in the wrong order puts everything "
						"after it somewhere else, so this argument moves "
						"members, and one that moves members is fixed for a "
						"stream (decision 0050)",
						f"write `parameter {held.type_ref.name} {held.name} "
						"[stream];`",
					])
		owners: list[tuple[ast.Attr, ...]] = [struct.attrs]
		owners.extend(getattr(member, "attrs", ()) for member in members)
		for attrs in owners:
			for attr in attrs:
				if attr.name != "endian" or not isinstance(attr.value, ast.Call) \
						or attr.value.name != "from" or len(attr.value.args) != 1 \
						or not isinstance(attr.value.args[0], ast.NameRef):
					continue
				named = attr.value.args[0].name
				if named in read or named in handed:
					continue
				raise error(
					f"`from({named})` names no byte-order marker of "
					f"`{struct.name}`",
					attr.value.span,
					"nothing here says which order to read in",
					[
						"`from(m)` names an `endian_marker` among the "
						"struct's own members, or a `parameter` typed by a "
						"marker that the caller hands in",
						"a struct inside a marker's struct reads in the "
						"marker's order by taking it as an argument: "
						"`parameter <marker> order [stream];` here, "
						"`<type>(order = <marker>)` at the use",
					])


def check_encoding_from(schema: ast.Schema) -> None:
	"""`[encoding = from(f)]`: the three rules that make it decidable (0058).

	An encoding the DATA names -- MIME's `charset=`, an XML declaration --
	where `[endian = from(marker)]` is the precedent. What separates the two
	is one sentence in `EndianMarkerDecl`: a marker "travels with the data,
	so exactly one encoding is valid once the marker is known -- and
	ENDIANNESS NEVER CHANGES EXTENT, so this costs nothing on the offset or
	size axes". An encoding can change extent, so a data-named one needs
	rules a data-named byte order does not.

	The mapping needs no construct of its own: a token set is already
	variable-width text keywords with names (0055), which is exactly what a
	charset declaration is. So `f` names a token-set member and the ARM
	NAMES are the encodings.

	1. **`f` is declared before the member it governs.** The
	   no-forward-reference rule expressions already have, and what makes
	   the circular case a refusal rather than a surprise: an encoding read
	   from bytes it governs cannot be read at all.
	2. **Every arm names an encoding that has a check.** A schema declaring
	   an encoding and getting no check "would be worse off than one
	   declaring nothing" -- the rule the static form is already refused by,
	   and here it has to hold for every arm, since which one the message
	   picks is not the schema's to know.
	3. **Every arm reads the same width as the member's element**, which is
	   what "the extent must not depend on the encoding" comes to once it is
	   made concrete. `[encoding = utf16le]` on a `u8` run "validates
	   something other than what the schema means" (0044) -- and a set
	   mixing utf8 with utf16le would do that for half the messages.
	"""
	tokens = {decl.name: decl for decl in schema.token_sets()}

	for struct in schema.structs():
		seen: set[str] = set()
		for member in _walk_members(struct.members):
			named = getattr(member, "name", None)
			encoding = next((attr for attr in getattr(member, "attrs", ())
			                 if attr.name == "encoding"), None)
			source = _encoding_source(encoding) if encoding else None
			if encoding is None or source is None:
				if named:
					seen.add(named)
				continue

			_check_one_encoding_from(struct, member, encoding, source,
			                         seen, tokens)
			if named:
				seen.add(named)


def _check_one_encoding_from(struct: ast.StructDecl, member: ast.Member,
		attr: ast.Attr, source: str, seen: set[str],
		tokens: dict[str, ast.TokensDecl]) -> None:
	"""One `[encoding = from(f)]`, against the three rules above."""
	declared = {getattr(one, "name", None)
	            for one in _walk_members(struct.members)}

	if source not in declared:
		raise error(
			f"`{source}` is not a member of `{struct.name}`",
			attr.span,
			label = "no such field",
			notes = ["`from(f)` names the field that says what the encoding "
			         "is, and it has to be a field of this struct"],
		)

	# Rule 1, and the reason is not style: an encoding read from bytes it
	# governs cannot be read at all.
	if source not in seen:
		raise error(
			f"`{source}` is declared after the member it governs",
			attr.span,
			label = "read before it is written",
			notes = ["a field may only be named by what comes after it, "
			         "which is the rule every size expression has",
			         "an encoding that governed its own bytes would have to "
			         "be read before it could be read"],
		)

	holder = next((one for one in _walk_members(struct.members)
	               if getattr(one, "name", None) == source), None)
	kind   = getattr(getattr(holder, "type_ref", None), "name", None)
	arms   = tokens.get(kind or "")
	if arms is None:
		raise error(
			f"`{source}` is not a token set",
			attr.span,
			label = "not a set of names",
			notes = ["a token set is already text keywords with names "
			         "(0055), which is what a charset declaration is -- so "
			         "the arm names are the encodings and nothing else has "
			         "to declare the mapping",
			         f"give `{source}` a `tokens` type whose arms are named "
			         f"for the encodings they spell"],
		)

	want = _declared_bits(member)
	for arm in arms.members:
		bits = ENCODING_ELEMENT_BITS.get(arm.name)
		if bits is None:
			# Rule 2.
			raise error(
				f"`{arm.name}` is not an encoding situ validates",
				attr.span,
				label = f"arm `{arm.name}` of `{kind}`",
				notes = ["every arm has to be checkable, because which one "
				         "the message names is not the schema's to know",
				         "section 8.6 names `ascii` and `utf8`; decision "
				         "0044 adds `utf16le` and `utf16be`"],
			)
		if want is not None and bits != want:
			# Rule 3.
			raise error(
				f"`{arm.name}` is a {bits}-bit encoding on a "
				f"{want}-bit element",
				attr.span,
				label = f"arm `{arm.name}` of `{kind}`",
				notes = [f"`{arm.name}` reads {bits // 8}-byte code units "
				         f"and this member's element is {want} bits",
				         "the extent must not depend on which arm the "
				         "message names, or the size of what is being read "
				         "is a function of a value inside it (0058)"],
			)


#: What a registry entry may say that situ owns (0070); a declared `policy`
#: adds its own name. `min`/`max` bound the cell's value and `min_size`/
#: `max_size` its bytes; `safe` says which of two values written apart
#: stands; `window` is how often it may be written, in milliseconds.
REGISTRY_ATTRS = ("min", "max", "min_size", "max_size", "default", "unit",
                  "safe", "window")

#: A key's segments: what fuzznet's keys are spelled with, `net/budget-window`.
_KEY_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


def cell_value(struct: ast.StructDecl) -> str | None:
	"""The name of what a cell of type `struct` is worth (0070): its `let
	value`, or its one member where it has one; None where it has neither,
	which a text cell -- worth its bytes -- need not have."""
	if any(let.name == "value" for let in struct.lets):
		return "value"
	fields = [member for member in struct.members
	          if isinstance(member, ast.Field)]
	if len(fields) != 1:
		return None
	only   = fields[0]
	scalar = only.type_ref.scalar
	# One integer: a scalar, or a text number -- not a token set, whose
	# reading is which arm it spells, nor a byte run. Those say what they
	# are worth through a `let value`.
	if scalar is None or scalar.kind.name not in ("UINT", "SINT") \
			or only.scaled \
			or (only.array is not None and only.radix is None):
		return None
	return only.name


def check_registries(schema: ast.Schema) -> None:
	"""A registry's keys, types and attributes are each one a reader can act
	on (0070): a key spelled once and claimed by no family before it, a
	type that is a struct, and every attribute one situ reads or a declared
	policy names."""
	structs  = {decl.name: decl for decl in schema.structs()}
	policies = {decl.name: decl for decl in schema.policies()}
	for decl in schema.policies():
		if len(set(decl.words)) != len(decl.words) or not decl.words:
			raise error(f"`policy {decl.name}` names a word twice, or none",
			            decl.span, label = "declared here")
		if decl.name in REGISTRY_ATTRS:
			raise error(f"`policy {decl.name}` is a word situ owns", decl.span,
			            label = "a registry attribute already",
			            notes = ["situ's own: " + ", ".join(REGISTRY_ATTRS)])
	for registry in schema.registries():
		seen: dict[str, ast.RegistryEntry] = {}
		for entry in registry.entries:
			_check_registry_key(entry, seen)
			seen[entry.key] = entry
			struct = structs.get(entry.type_name)
			if struct is None:
				raise error(f"`{entry.type_name}` is not a struct",
				            entry.type_span, label = "a cell's type",
				            notes = ["a cell's bytes are a message of its "
				                     "type, so the type is a struct"])
			_check_registry_attrs(entry, struct, policies)


def _check_registry_key(entry: ast.RegistryEntry,
		seen: dict[str, ast.RegistryEntry]) -> None:
	body = entry.key[:-1] if entry.family else entry.key
	if not body or not all(_KEY_SEGMENT.fullmatch(part)
	                       for part in body.split("/")):
		raise error(f"`{entry.key}` is not a key", entry.span,
		            label = "segments of letters, digits and `._-`, by `/`",
		            notes = ["a key ending in `/` declares a family, whose "
		                     "instances add one word"])
	for key, earlier in seen.items():
		if key == entry.key:
			raise error(f"`{entry.key}` is declared twice", entry.span,
			            label = "already a cell of this registry")
		inner, outer = ((entry, earlier) if earlier.family
		                and entry.key.startswith(earlier.key)
		                else (earlier, entry))
		if outer.family and inner.key.startswith(outer.key) \
				and inner is not outer:
			raise error(f"`{inner.key}` is inside the family `{outer.key}`",
			            inner.span, label = "one cell claimed twice",
			            notes = ["a family claims every key under it, so a "
			                     "reader could not say which entry a key is"])


def _check_registry_attrs(entry: ast.RegistryEntry, struct: ast.StructDecl,
		policies: dict[str, ast.PolicyDecl]) -> None:
	value = cell_value(struct)
	for attr in entry.attrs:
		if attr.name in policies:
			# `None` first: a value that is not words -- `[access = 3]` --
			# reached the comprehension and died on a TypeError rather than
			# the diagnostic below, which already named the case.
			words = _policy_words(attr.value)
			unknown = ([] if words is None else
			           [word for word in words
			            if word not in policies[attr.name].words])
			if words is None or unknown or not words:
				raise error(f"`{attr.name}` takes words of `policy "
				            f"{attr.name}`", attr.span,
				            label = "not one of its words",
				            notes = ["its words: "
				                     + ", ".join(policies[attr.name].words),
				                     "several are `a | b`"])
			continue
		if attr.name not in REGISTRY_ATTRS:
			raise error(f"`{attr.name}` is not a registry attribute",
			            attr.span, label = "not read here",
			            notes = ["situ's: " + ", ".join(REGISTRY_ATTRS),
			                     "a word of the consumer's own is a "
			                     "`policy` declared for it"])
		if attr.name in ("default", "unit"):
			if not isinstance(attr.value, ast.StringLiteral):
				raise error(f"`{attr.name}` is written as it would be stored",
				            attr.span, label = "expected a string")
		elif attr.name == "safe":
			if not (isinstance(attr.value, ast.NameRef)
			        and attr.value.name in ("lower", "higher")):
				raise error("`safe` is `lower` or `higher`", attr.span,
				            label = "which of two values written apart stands")
		elif not isinstance(attr.value, ast.IntLiteral) \
				or attr.value.value < 0:
			raise error(f"`{attr.name}` is a number", attr.span,
			            label = "expected a non-negative integer")
		if attr.name in ("min", "max", "safe") and value is None:
			raise error(f"`{attr.name}` bounds a value `{struct.name}` has "
			            "not got", attr.span, label = "nothing to compare",
			            notes = [f"`{struct.name}` has no `let value` and not "
			                     "one member, so a cell of it is worth its "
			                     "bytes: `min_size` and `max_size` bound those"])


def _policy_words(expr: ast.Expr | None) -> list[str] | None:
	"""`a` or `a | b | c`, as words; None where it is neither."""
	if isinstance(expr, ast.NameRef):
		return [expr.name]
	if isinstance(expr, ast.Binary) and expr.op == "|":
		left, right = _policy_words(expr.left), _policy_words(expr.right)
		return None if left is None or right is None else left + right
	return None


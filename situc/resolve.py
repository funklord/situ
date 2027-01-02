"""Join the layout to the propagation table, producing capability vectors.

The layout solver says where the bytes are. The propagation table says what
that costs. This module is the seam: it builds the context each table row needs
and collects the result, so neither side has to know about the other.

Keeping it separate is what lets phase 7 add derived codecs without touching
the lattice: a new construct contributes context, and the table gains a row.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from dataclasses import dataclass, field, replace
from typing import Any

from situc import ast
from situc.expr import path_text
from situc.invariant import negative_value, value_past_the_field
from situc.capability import Axis, Value, Vector, meet_all
from situc.diagnostics import SituError, error
from situc.layout import (BITS_PER_BYTE, Placement, SchemaLayout,
                          StructLayout, regions_covered_by,
                          transform_covers)
from situc.names import elements_named
from situc.propagate import (Context, Resolved, Weakening, apply,
                             render_size)


@dataclass
class ResolvedStruct:
	name: str
	layout: StructLayout
	entries: list[Resolved]	= field(default_factory=list)
	vector: Vector		= field(default_factory=Vector)
	#: The `coded` and `sealed` regions whose length can be had from outside
	#: them, by path: the interior's through the codec's expansion. Recorded
	#: because the codec is what decides and `traverse` is handed structs.
	measured_regions: frozenset[str] = frozenset()
	#: The bit of the message's dirty word each of its obligations marks, in
	#: `traverse.obligations`' order: `traverse.dirty_bits` (26.2133).
	dirty_bits: tuple[int, ...] = ()
	#: What `traverse` has already worked out from `name`, `layout` and
	#: `entries`, none of which changes once the struct exists: an emitter asks
	#: for the same list each time it spells an expression (26.1406). Not from
	#: `measured_regions`, which does.
	facts: dict[str, Any] = field(default_factory=dict, init=False,
	                              repr=False, compare=False)


@dataclass
class ResolvedSchema:
	structs: dict[str, ResolvedStruct]	= field(default_factory=dict)
	layout: SchemaLayout			= field(default_factory=SchemaLayout)
	#: Each struct's `refuse` predicates (0051), which `validate` applies.
	#: Here because the check generators build fixtures from this and not
	#: from the AST, and a fixture a rule refuses asserts the wrong thing
	#: (26.949).
	refusals: dict[str, tuple[ast.Expr, ...]] = field(default_factory=dict)
	#: Each `endian_marker`'s two literals, `(little, big)`, for the same
	#: readers: a fixture's marker has to be one of them, or `validate`
	#: refuses it before any check has broken anything (26.964).
	markers: dict[str, tuple[int, int]] = field(default_factory=dict)
	#: By a gated region's path, the struct `situc.interior` declared for
	#: what it holds, where a code backend asked for one.
	insides: dict[str, str] = field(default_factory=dict)
	#: Those of them that are the whole message opened, over its own frame.
	opened: frozenset[str] = frozenset()
	#: Each named value a reader has a getter of, by its path, as a member
	#: that takes no bytes: what a vector names one by (26.1988).
	lets: dict[str, Resolved] = field(default_factory=dict)

	def find(self, path: str) -> Resolved | None:
		head, _, _ = path.partition(".")
		struct = self.structs.get(head)
		if struct is None:
			return None
		for entry in struct.entries:
			if entry.placement.path == path:
				return entry
		return None

	def find_struct(self, name: str) -> ResolvedStruct | None:
		return self.structs.get(name)

	def paths(self) -> list[str]:
		return [entry.placement.path
		        for struct in self.structs.values()
		        for entry in struct.entries]


def _measure_regions(result: ResolvedSchema,
		codecs: dict[str, ast.CodecDecl]) -> None:
	"""Which regions `traverse.region_extent` can measure, per struct.

	To a fixed point, a region's interior holding structs whose own regions
	have to be measured first; over a copy each round, what `traverse`
	answers being remembered by the mapping it was asked over.
	"""
	from situc.traverse import length_is_transform_output, region_extent

	def measured(struct: ResolvedStruct, held: Placement,
			known: dict[str, ResolvedStruct]) -> bool:
		rule = region_extent(struct, held, codecs.get(held.type_name), known)
		# Nor one holding a member whose length is in its own bytes, the
		# codec's output from here (26.570).
		return rule is not None \
			and not any(map(length_is_transform_output, rule.variable))

	holding = [struct for struct in result.structs.values()
	           if any(held.kind in ("coded", "sealed")
	                  for held in struct.layout.placements)]
	settled = not holding
	while not settled:
		settled = True
		known   = dict(result.structs)
		for struct in holding:
			found = frozenset(
				held.path for held in struct.layout.placements
				if held.kind in ("coded", "sealed") and not held.delimiters
				and "." not in held.path[len(struct.name) + 1:]
				and measured(struct, held, known))
			if found != struct.measured_regions:
				struct.measured_regions = found
				settled = False


def _name_the_lets(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	from situc.traverse import read_lets

	for name, struct in result.structs.items():
		for let in read_lets(result.structs, struct, structs[name]):
			scalar = let.type_ref.scalar
			assert scalar is not None
			path = f"{name}.{let.name}"
			result.lets[path] = Resolved(Placement(
				path=path, name=let.name, kind="let",
				type_name=let.type_ref.name, offset_bits=None,
				size_bits=scalar.bits, scalar=scalar, endian=None,
				bit_order=None, span=let.span), Vector())


def resolve(schema: ast.Schema, layout: SchemaLayout) -> ResolvedSchema:
	structs = {decl.name: decl for decl in schema.structs()}
	enums   = {decl.name: decl for decl in schema.enums()}
	codecs  = {decl.name: decl for decl in schema.codecs()}
	lenient = schema.strictness is ast.Strictness.LENIENT
	target, append = _target_of(schema)
	result  = ResolvedSchema(layout=layout)

	_check_file_extent(schema, layout, target, append)

	secrets = any(_has_attr(held.attrs, "secret")
	              for one in layout.structs.values()
	              for held in one.placements)
	bearing = _bearing_parameters(layout.structs) if secrets else {}
	for name, struct_layout in layout.structs.items():
		decl = structs[name]
		_check_host_dependence(decl, struct_layout)
		_check_after_has_a_fixed_struct(decl, struct_layout)
		_check_required_alignment(decl, struct_layout)
		if secrets:
			_check_secret_is_not_layout_bearing(decl, struct_layout,
			                                    layout.structs, bearing)
		_check_transform_tag_order(decl, struct_layout)
		_check_bit_coverage_direction(decl, struct_layout, codecs)

		entries = [
			apply(_context(placement, decl, structs, enums, codecs, lenient,
			               target, append))
			for placement in struct_layout.placements
		]
		_meet_aggregates(entries, structs)

		result.structs[name] = ResolvedStruct(
			name    = name,
			layout  = struct_layout,
			entries = entries,
			# A struct's vector is the meet of its members', plus whatever the
			# struct construct itself imposes -- which for a plain struct is
			# nothing (section 11.2).
			vector  = _struct_vector(struct_layout, entries),
		)

	_mark_what_is_ahead(result, structs, enums, codecs, lenient, target,
	                    append)

	_measure_regions(result, codecs)
	_name_the_lets(result, structs)

	_refuse_a_pad_arm_in_a_cycle(result, structs)
	_refuse_a_run_arm_in_a_cycle(result, structs)
	_refuse_a_run_nobody_measures(result, structs)
	_refuse_an_uncounted_run_of_nothing(result, structs)
	_refuse_a_length_a_version_lacks(result, structs)
	_refuse_a_version_out_of_reach(result, structs)

	# After the loop, because it needs the resolved struct the loop builds --
	# and here rather than in a backend, because a schema whose invariant has
	# no correct spelling in Rust is not a schema `--target c` should accept
	# either. 0047 placed the file-extent refusal on the same reasoning:
	# `wellformed` reads the AST, and this needs what `solve` computed.
	for stated in schema.invariants():
		maintains = result.structs.get(stated.derived.partition(".")[0])
		if maintains is None:
			continue
		refusal = negative_value(maintains, stated) \
			or value_past_the_field(maintains, stated)
		if refusal is not None:
			raise refusal

	from situc.traverse import dirty_bits, messages
	dirty_bits(schema, result.structs)
	_refuse_a_rule_a_version_lacks(schema, result)
	_refuse_a_size_out_of_reach(schema, result)
	_check_when_arithmetic(schema, layout, result)
	_check_when_widths(schema, result)
	_check_run_rules(schema, result)
	_check_when_sums(schema, result)
	if schema.opened_whens():
		from situc.interior import check_rules
		check_rules(schema, result)
	_check_when_extents(schema, result)
	_check_held_fit(result)
	_check_orderings(result)
	for name in result.structs:
		result.refusals[name] = tuple(
			when.expr for when in messages(schema, name)
			if when.severity is ast.Severity.REFUSE)
	for marker in schema.markers():
		little = getattr(marker.little, "value", None)
		big    = getattr(marker.big, "value", None)
		if isinstance(little, int) and isinstance(big, int):
			result.markers[marker.name] = (little, big)

	# Only `situc identify` reads what an `identify` states, and a field it
	# misspelt went unsaid by every other command (26.1932).
	if schema.identifies():
		from situc import identify
		identify.recognisers(schema, result)

	return result


def _meet_aggregates(entries: list[Resolved], structs: dict[str, ast.StructDecl]) -> None:
	"""Give a struct-typed field the meet of the members it contains.

	Section 11.2: a struct's vector is the meet of its members' plus whatever
	the struct construct itself imposes. A field of type `Flags` is
	ValueConverted because everything inside `Flags` is, even though the field
	itself declares no byte order.

	The solver has already flattened nested members into this list with dotted
	paths, so the members of `Header.flags` are the entries prefixed
	`Header.flags.`.
	"""
	# Each struct-typed path's members, in their order: asked of every path
	# for every such field, hull's manifest took a minute (26.1887).
	#
	# A run of structs is what its element is, which has a path of its own,
	# `r.xs[]`, and so met the members where the run did not: big-endian
	# numbers in it needed no conversion, by the run's line (26.1976). A
	# variant is its arms, by the same reasoning.
	within: dict[str, list[Resolved]] = {
		entry.placement.path: [] for entry in entries
		if entry.placement.type_name in structs
		or entry.placement.kind == "variant"}
	paths = {entry.placement.path: entry for entry in entries}
	for path, other in paths.items():
		at = path.find(".")
		while at >= 0:
			for held in (path[:at], path[:at].removesuffix("[]")):
				if held in within:
					within[held].append(other)
				if not path[:at].endswith("[]"):
					break
			at = path.find(".", at + 1)

	for entry in entries:
		if entry.placement.path not in within:
			continue

		# One of each kind: a meet with what it has met changes nothing.
		members = list(dict.fromkeys(
			other.vector for other in within[entry.placement.path]))
		if not members:
			continue

		# Offset, size and alignment stay the field's own: they say where it
		# sits, which its members cannot weaken.
		merged = meet_all(members)
		for axis in (Axis.OFFSET, Axis.SIZE, Axis.ALIGN):
			merged = _force(merged, axis, entry.vector.get(axis))
		# What may be done to a run or a variant as a whole is its own: a
		# PNG's chunks are replaced, and lie under no tag, though each holds
		# a checksum nobody sets. The editor asks these of it.
		if entry.placement.kind == "variant" \
				or f"{entry.placement.path}[]" in paths:
			for axis in (Axis.MUTATE, Axis.AUTH, Axis.STAGE):
				merged = _force(merged, axis, entry.vector.get(axis))

		met = entry.vector.meet(merged)
		entry.weakenings.extend(_inherited(entry, met,
		                                   within[entry.placement.path]))
		entry.vector = met


def _inherited(entry: Resolved, met: Vector,
		members: list[Resolved]) -> list[Weakening]:
	"""Why a field is weaker than its own rules made it: the first member
	that is as weak, and that member's reasons. `explain` marked the axis
	weakened with no reason, and a failed `require` said "nothing upstream
	weakened it" (26.1976)."""
	found = []
	for axis, value in met.items():
		if value == entry.vector.get(axis):
			continue
		for member in members:
			if member.vector.get(axis) != value:
				continue
			reasons = member.own_blame(axis)
			found += [replace(why, effect=replace(why.effect,
			          because=f"in `{why.subject}`: {why.effect.because}"))
			          for why in reasons]
			if reasons:
				break
	return found


def _force(vector: Vector, axis: Axis, value: Value) -> Vector:
	"""Set an axis regardless of direction, for axes a meet must not touch."""
	kept = tuple((held, held_value) for held, held_value in vector.values
	             if held is not axis)
	return Vector(kept + ((axis, value),))


def _struct_vector(layout: StructLayout, entries: list[Resolved]) -> Vector:
	"""A struct type's own vector.

	`offset` and `align` are dropped back to their strongest values: a type is
	not placed anywhere, so those axes describe a field of this type rather than
	the type itself, and reporting a member's alignment against the type would
	be meaningless.
	"""
	vector = meet_all([entry.vector for entry in entries])

	vector = _force(vector, Axis.OFFSET, Value("AbsoluteStatic"))
	vector = _force(vector, Axis.ALIGN, Value("Aligned"))
	vector = _force(vector, Axis.SIZE, _whole_struct_size(layout))
	vector = _force(vector, Axis.AUTH, _whole_struct_auth(layout))
	return vector


def _whole_struct_size(layout: StructLayout) -> Value:
	"""How far the struct reaches, as its map line says it. It was its least
	extent under the name `Fixed`, so `max_size(S, 4)` held of one that runs
	to 259 bytes (26.1972)."""
	least, most = layout.size_bits, layout.size_max_bits
	if most is None:
		return Value("Unbounded")
	if most == least:
		return Value("Fixed", (render_size(least),))
	return Value("Bounded", (render_size(least), render_size(most)))


def _whole_struct_auth(layout: StructLayout) -> Value:
	"""Only the tags that authenticate the WHOLE struct (26.522).

	The meet above unions the tag parameters, because `auth` meets toward
	Covered and mutating covered bytes marks a tag dirty -- which is the
	*writing these bytes stales which tags* reading and the right one for a
	meet over members. Rendered beside member lines that mean *which tags
	authenticate these bytes*, it said a struct was Covered when its tags
	between them reached every member and no one of them reached all of it.

	fuzznet named the cost: their `card.hop` read `Covered(signature,
	hop.signature)` over 179 bytes of which `hop.signature` covers 115. On
	the reading 26.519 settled for regions -- a line may only name a tag
	covering the whole thing -- that is the same over-claim one level up.

	**A tag's own bytes are exempt, and that is not a carve-out invented
	here.** `layout.resolve_coverage` already discards a tag from its own
	`covered_by`, because coverage means "writing these bytes leaves that
	tag stale" and that is false of the bytes the tag is written into. A
	tag therefore never covers all of a struct it sits in, so requiring it
	to would empty the axis: measured across the corpus, 22 struct lines
	read Covered and the literal rule keeps a tag on NONE of them --
	`ipv4_header` among the losses, where the checksum genuinely does cover
	the whole header but itself. With the exemption, 9 keep one and they
	are the headers anybody would name: icmp, ipv4, tcp, udp. The other 13
	become Uncovered, and those are fuzznet's shape.
	"""
	# Each placement by its path WITHIN this struct, which is the spelling
	# `covered_by` uses for a tag. Comparing that exactly, not by dotted
	# suffix: the first version asked `path.endswith("." + tag)` to find a
	# tag's own placement, and for a tag called `sig` that also matches a
	# nested member's `held.sig`. It exempted one placement too many, so
	# `mid` -- whose `sig` genuinely covers everything but itself -- named
	# no tag. The flat fixtures passed throughout and the nested one was
	# not asserted, which is what let it through.
	local = {id(held): held.path[len(layout.name) + 1:]
	         for held in layout.placements}

	covered: dict[str, int] = {}
	for held in layout.placements:
		for tag in held.covered_by:
			covered[tag] = covered.get(tag, 0) + 1

	whole = tuple(sorted(
		tag for tag, seen in covered.items()
		if seen == sum(1 for held in layout.placements
		               if local[id(held)] != tag)))

	return Value("Covered", whole) if whole else Value("Uncovered")


def _check_file_extent(schema: ast.Schema, layout: SchemaLayout,
		target: ast.TargetKind, append: bool) -> None:
	"""A message with no end, in a medium that has one.

	The first struct is what a driver acquires, so its extent is the file's.
	Unbounded is a coherent thing to say about a stream and an incoherent one
	about a file that is not being appended to: nothing would ever decide
	where it stops. `example/sqlite` is the one schema of the seven measured
	for 0047 that has an unbounded top-level extent, and it is exactly the
	format that grows.
	"""
	if target is not ast.TargetKind.FILE or append:
		return

	first = next((decl for decl in schema.structs()), None)
	if first is None:
		return

	struct_layout = layout.structs.get(first.name)
	if struct_layout is None or struct_layout.size_max_bits is not None:
		return

	raise error(
		f"`struct {first.name}` has no upper bound under `target file`",
		first.span,
		label = "the file would have no end",
		notes = ["the first struct is what a reader acquires, so its extent is "
		         "the file's, and nothing here decides where it stops",
		         "write `target file append` where the file grows, or bound "
		         "the member that does not end (decision 0047)"],
	)


def _target_of(schema: ast.Schema) -> tuple[ast.TargetKind, bool]:
	"""Where the bytes are worked on, and whether the file may grow.

	`buffer` when the schema says nothing, which is what every schema written
	before `target file` existed says.
	"""
	# The ROOT file's. `_target_of` returned the FIRST directive in the
	# merged list and `import` splices the imported file's declarations in
	# ahead, so a schema declaring `target file` on its own first line
	# resolved to `buffer` -- the importer's claim discarded outright
	# rather than merely overridden. `wellformed` refuses an imported
	# directive that disagrees with this one.
	for decl in schema.decls:
		if isinstance(decl, ast.TargetDirective) \
				and decl.span.source.path == schema.root:
			return decl.kind, decl.append
	return ast.TargetKind.BUFFER, False


def _mark_what_is_ahead(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl],
		enums: dict[str, ast.EnumDecl],
		codecs: dict[str, ast.CodecDecl], lenient: bool,
		target: ast.TargetKind, append: bool) -> None:
	"""Re-apply the rows to a member behind one that has to be walked.

	A second pass, because the questions -- is this arm's element a struct
	with no single size, does this member's type hold a delimiter -- are
	about another struct, and the first pass resolves them in declaration
	order. A codec is the other way a member becomes unplaceable and has its
	own row already (26.689, 26.779).

	A run whose elements an argument sizes is none of these: its first element
	says how long each is, and arithmetic does the rest (26.1990).

	Two answers. Behind an arm holding a run whose records nobody can measure,
	nothing places the member. Behind any other member found by walking, a run
	of records in an arm among them (26.1877), the accessor walks, and the map
	says so rather than promising arithmetic (26.1746).
	"""
	from situc.traverse import (arm_members, found_by_walking,
	                            is_unmeasured_run, measures_an_arms_run,
	                            offset_unresolvable, one_size, own_members)

	# The two questions `offset_unresolvable` asks of an arm: a run of
	# records a condition or a terminator ends is one too, and asking
	# `is_counted_run` here left the member after such a variant claiming a
	# setter no backend emits (26.788).
	resolved = dict(result.structs)
	for name, struct in resolved.items():
		own      = own_members(struct)
		ends     = [(held, found_by_walking(resolved, struct, held))
		            for held in own]
		walked   = {}
		scanned  = set()
		for at, (held, _how) in enumerate(ends):
			before = [(one.path, how) for one, how in ends[:at]
			          if how is not None]
			if before:
				walked[held.path] = next(
					(path for path, how in before if how == "walk"), None)
			if any(how == "scan" for _path, how in before):
				scanned.add(held.path)
		variants = [held for held in own
		            if held.kind == "variant" and held.size_expr is None
		            and any(member is not None
		                    and is_unmeasured_run(result.structs, member)
		                    and not measures_an_arms_run(
		                        result.structs, struct, held, member)
		                    for _arm, member in arm_members(struct, held))]
		alike = {path for entry in struct.entries
		         if one_size(resolved, entry.placement)
		         for path in (entry.placement.path,
		                      f"{entry.placement.path}[]")}
		if not variants and not walked and not alike:
			continue
		decl = structs[name]
		entries = []
		for entry in struct.entries:
			placement = entry.placement
			context   = replace(
				_context(placement, decl, structs, enums, codecs, lenient,
				         target, append), one_size=placement.path in alike)
			# The member of the struct this one is, or is inside of at the
			# struct's own coordinates: an arm starts where its variant does.
			holder = next((held.path for held in own
			               if placement.path == held.path
			               or placement.path.startswith(f"{held.path}.")), None)
			placed = (placement.located is None and placement.from_end is None
			          and entry.vector.get(Axis.OFFSET).base == "Dynamic")
			if variants and placement.dynamic_cause_codec is None \
					and offset_unresolvable(result.structs, struct,
					                        placement):
				entry = apply(replace(context, unwalked_arm=variants[0].path))
			elif placed and holder in walked:
				entry = apply(replace(
					context,
					walked_ahead  = walked[holder],
					scanned_ahead = holder in scanned))
			elif context.one_size:
				entry = apply(context)
			entries.append(entry)
		_meet_aggregates(entries, structs)
		result.structs[name] = ResolvedStruct(
			name    = name,
			layout  = struct.layout,
			entries = entries,
			vector  = _struct_vector(struct.layout, entries),
		)


def _context(placement: Placement, decl: ast.StructDecl,
		structs: dict[str, ast.StructDecl],
		enums: dict[str, ast.EnumDecl],
		codecs: dict[str, ast.CodecDecl],
		lenient: bool,
		target: ast.TargetKind = ast.TargetKind.BUFFER,
		append: bool = False) -> Context:
	enum = enums.get(placement.type_name)

	return Context(
		placement         = placement,
		scalar            = placement.scalar,
		is_aggregate      = placement.type_name in structs,
		struct_attrs      = decl.attrs,
		enum_default_pass = (enum is not None
		                     and enum.effective_default is ast.EnumDefault.PASS),
		reserved_unknown  = (placement.kind == "reserved"
		                     and _has_attr(placement.attrs, "unknown")),
		codec             = codecs.get(placement.codec or ""),
		lenient           = lenient,
		target            = target,
		append            = append,
	)


def _check_after_has_a_fixed_struct(decl: ast.StructDecl,
		layout: StructLayout) -> None:
	"""`covers(after)` starts where its own struct ends (26.1117), so the
	struct has to say where that is without being walked: every reader
	finds the start from the struct's fixed size, as a header -- U-Boot's,
	FS2's -- has one. A variable struct is refused here rather than summed
	from a guessed end."""
	if layout.is_fixed_size:
		return
	for placement in layout.placements:
		if placement.tag_after and len(placement.path.split(".")) == 2:
			raise error(
				f"`{placement.name}` covers the message after "
				f"`{decl.name}`, which has no fixed size",
				decl.span,
				label = "a struct whose end is found by walking it",
				notes = ["`covers(after)` begins where this struct ends, and "
				         "every reader takes that from the struct's fixed "
				         "size (26.1117)",
				         "keep the checksum in a fixed-size header, as U-Boot "
				         "and FS2 do, or cover named regions instead"],
			)


def _check_host_dependence(decl: ast.StructDecl, layout: StructLayout) -> None:
	"""`endian native` has to be reached deliberately (section 11.3).

	Host-order encoding is legitimate for in-memory and same-machine IPC
	formats, and catastrophic for anything that leaves the machine. The
	attribute makes the choice greppable and puts it in the capability map.
	"""
	if _has_attr(decl.attrs, "allow_host_dependent"):
		return

	for placement in layout.placements:
		scalar = placement.scalar
		if (placement.endian is ast.Endian.NATIVE
				and scalar is not None
				and scalar.bits > BITS_PER_BYTE):
			raise error(
				f"`{placement.name}` is host-order without `[allow_host_dependent]`",
				placement.span,
				label = "multi-byte scalar in `endian native`",
				notes = [
					"host-order encoding makes the struct non-canonical: the "
					"same value has a different byte sequence on a machine of "
					"the other order",
					"`native` is the order of the machine the generated code is "
					"compiled for, which is not necessarily the peer's: a server "
					"writing frames for a weaker client wants the client's order "
					"named outright, not its own",
					f"add `[allow_host_dependent]` to `struct {decl.name}` if "
					"this format never leaves the machine",
					"otherwise declare `endian big` or `endian little`, or use "
					"an `endian_marker` so the order travels with the data "
					"(project.md section 8.3)",
				],
			)


TAG_ORDER = ("after", "before")


def _check_transform_tag_order(decl: ast.StructDecl,
		layout: StructLayout) -> None:
	"""Whether a tag covers the transformed or untransformed bytes (14.1b).

	Only where a `covers` clause reaches bytes some tag also covers. Then two
	orders are coherent and they disagree about what is on the wire:

	- `after`  -- the tag is computed first, over untransformed bytes, and the
	  transform goes on top. QUIC's header protection: the AEAD's associated
	  data is the *unprotected* header, and the mask is applied afterwards.
	- `before` -- the transform runs first and the tag covers its output, so
	  the tag authenticates what a peer actually reads off the wire.

	Situ settles orderings that are data dependencies with one terminating
	answer -- decision 0011 does exactly that for nested tags, innermost
	first, because no other order converges. This one has two answers that
	both terminate, and which is right is the protocol's choice rather than a
	consequence of the structure. So it is 17.0's case instead: an ambiguity
	the schema must resolve, and an error until it does.

	The wrong choice is undetectable at run time by construction -- both
	produce a message of the same length with the same fields in the same
	places, and the peer that disagrees reports a failed tag rather than a
	misordered transform. That is exactly the class 17.0 exists for.
	"""
	for region in layout.placements:
		if region.kind != "coded" or not region.coded_covers:
			continue

		tags = sorted({tag for placement in transform_covers(layout.placements, region)
		               for tag in placement.covered_by})
		order = next((attr for attr in region.attrs
		              if attr.name == "tag_order"), None)

		if order is not None and not tags:
			raise error(
				f"`{region.name}` has `tag_order` and no tag covers what it"
				" transforms",
				region.span,
				label = "nothing to be ordered against",
				notes = ["the attribute says whether a tag covers this"
				         " transform's input or its output, and here no tag"
				         " covers either",
				         "drop it: an attribute that decides nothing is a"
				         " construct whose meaning is silently nothing"
				         " (project.md section 14.1b)"],
			)

		if not tags:
			continue

		named = ", ".join(f"`{one}`" for one in tags)
		if order is None:
			raise error(
				f"`{region.name}` transforms bytes that {named} covers, and"
				" the schema does not say in which order",
				region.span,
				label = "add `[tag_order = after]` or `[tag_order = before]`",
				notes = ["`after`: the tag is computed first and the transform"
				         " goes on top, so the tag covers untransformed bytes"
				         " -- QUIC's header protection, whose associated data"
				         " is the unprotected header",
				         "`before`: the transform runs first and the tag"
				         " covers its output, so the tag authenticates what a"
				         " peer reads off the wire",
				         "both orders produce the same bytes in the same"
				         " places, so a peer that disagrees reports a failed"
				         " tag rather than a misordered transform -- which is"
				         " why this is an error rather than a default"
				         " (project.md sections 14.1b and 17.0)"],
			)

		value = order.value
		# A bare identifier is the spelling the grammar gives here; a quoted
		# one is accepted rather than reported as an unknown value, since the
		# author plainly meant the word they wrote.
		spelled = (value.name if isinstance(value, ast.NameRef)
		           else value.value if isinstance(value, ast.StringLiteral)
		           else None)
		if spelled not in TAG_ORDER:
			raise error(
				f"`{region.name}` has an unknown `tag_order`",
				order.span,
				label = f"expected `after` or `before`, found `{spelled}`",
				notes = ["`after` puts the transform on top of the tag,"
				         " `before` puts it underneath (14.1b)"],
			)


def _check_bit_coverage_direction(decl: ast.StructDecl, layout: StructLayout,
		codecs: dict[str, ast.CodecDecl]) -> None:
	"""A coverage that is not whole bytes has to be counted the way the code
	reads it.

	A span of eleven bits is eleven bit POSITIONS, and which bits those are
	depends on the direction: the schema numbers them by its `bit_order`, and
	a polynomial code consumes them least-significant-first when it is
	reflected and most-significant-first when it is not. Where the two
	disagree, "bits 0 to 10" names one set of bits to the layout and another
	to the algorithm, and the two overlap the check field itself.

	Measured rather than reasoned: USB's token written `bit_order msb_first`
	computed a CRC over three of its own check bits, stored it, and then
	refused its own message -- the only reason it was caught is that `check`
	recomputes. USB is least-significant-first on the wire, which is what the
	packet says when it is written down correctly, and then every token
	verifies (26.374).

	Whole-byte coverage is not affected and is not asked about: a code
	defines its own order within a byte, and every byte of the span is
	whole.
	"""
	for placement in layout.placements:
		if placement.kind not in ("tag", "checksum") or not placement.tag_covers:
			continue
		if placement.size_bits is None or placement.offset_bits is None:
			continue

		# Scoped, because the span below decides whether this guard
		# applies AT ALL: byte-aligned means skip. A nested struct whose
		# type declares a region of the same name widened the span from
		# 11 bits to 24, and the schema that should have been refused
		# compiled clean -- the guard silenced by a member that has
		# nothing to do with it (26.529).
		covered = [held for held in regions_covered_by(
		                   layout.placements, placement)
		           if held.offset_bits is not None]
		if not covered:
			continue

		# A span with no fixed end is not a bit span: ICMP's checksum covers
		# a region whose extent the message decides, and `max()` over no
		# fixed member raised a ValueError out of the compiler -- an
		# internal error where section 17 asks for a diagnostic, in a guard
		# whose whole subject is a condition standing for two causes.
		fixed = [held for held in covered if held.is_fixed_size]
		if not fixed:
			continue

		start = min(held.offset_bits or 0 for held in covered)
		end   = max((held.offset_bits or 0) + held.size_bits for held in fixed)
		if start % BITS_PER_BYTE == 0 and end % BITS_PER_BYTE == 0:
			continue

		codec = codecs.get(placement.tag_codec or "")
		if codec is None or codec.kernel is None:
			continue
		if codec.kernel.family is not ast.KernelFamily.POLYNOMIAL:
			continue

		reflected = codec.kernel.flag("reflect")
		wanted    = (ast.BitOrder.LSB_FIRST if reflected
		             else ast.BitOrder.MSB_FIRST)
		if placement.bit_order is wanted:
			continue

		direction = ("reflected, so it consumes each byte least significant "
		             "bit first" if reflected else
		             "not reflected, so it consumes each byte most "
		             "significant bit first")
		raise error(
			f"`{placement.name}` covers {end - start} bits and "
			f"`{placement.tag_codec}` reads them the other way round",
			placement.span,
			label = (f"this schema is `bit_order "
			         f"{(placement.bit_order or wanted).value}`"),
			notes = [f"`{placement.tag_codec}` is {direction}",
			         "a span of whole bytes does not raise this: the code "
			         "decides the order inside a byte, and every byte of "
			         "such a span is whole",
			         f"write the struct `bit_order {wanted.value}`, which is "
			         "the order the wire carries (0046)"],
		)


def _check_secret_is_not_layout_bearing(decl: ast.StructDecl,
		layout: StructLayout, layouts: dict[str, StructLayout],
		bearing: dict[str, set[str]]) -> None:
	"""A `[secret]` field may not decide where anything is (section 14.6).

	A length, an offset or a discriminant read from secret material leaks it:
	the extent of the message and the bytes an accessor touches are both
	visible without breaking anything, whatever the encryption does. This is a
	side channel the schema can rule out entirely, so it does.

	The sources are those `traverse.invalidating_members` reads, and that is
	not a coincidence worth leaving implicit: a field a writer can move the
	layout with is a field an observer can read the layout for. The two rules
	ask one question from opposite ends, so another source of layout dependence
	has to arrive in both -- which `test_crypto` asserts by deriving its sweep
	from that function rather than from a list.

	The refusal is wider than that set by one case, and deliberately.
	`invalidating_members` asks what MOVES, so a variant whose arms are all
	one width does not qualify -- nothing shifts. Reading such an arm still
	compares the discriminant, and a branch on secret material is the second
	thing 14.6 forbids. `[equalize]` evens the extent and leaves the branch,
	so it is not a remedy for a secret discriminant; nothing is, and the
	diagnostic says so rather than suggesting it.

	Asked of whole paths, in the struct that wrote the expression (26.1883):
	by a member's last name alone, `u8 x[head.key]` passed, a public `key`
	beside `head` was refused, and what a parameter carried went unseen.
	"""
	own    = _own_placements(layout, layouts)
	secret = _secret_paths(layout)
	for placement in own:
		# The secret's OWN extent, before asking what reads it. A delimited
		# run, a `while` run and a varint each end where their bytes say, so
		# the length is a function of the value: an observer counting bytes
		# reads part of the secret off the wire, and everything after it sits
		# at an offset that moves with it. Finding the end means scanning the
		# secret as well, which is the branch half of 14.6.
		if _has_attr(placement.attrs, "secret") \
				and placement.extent_from_own_bytes:
			raise error(
				f"`{placement.name}` is `[secret]` and its own length is read "
				f"from its own bytes",
				placement.span,
				label = "layout depends on secret material",
				notes = [
					"the encoded length is a function of the value, so it is "
					"visible to anyone counting bytes and everything after it "
					"moves with the secret",
					"give it a fixed width, or a length in a public field; "
					"`[remaining]` is fine, its length being the frame's "
					"rather than the secret's",
				],
			)
		for name, how, why, remedy in _layout_reads(placement, bearing):
			if _is_secret(name, secret):
				_refuse_secret_layout(placement, name, how, why, remedy)
		# Whether a run goes on is asked of each element, whose field the
		# condition names.
		element = layouts.get(placement.type_name or "")
		if placement.repeat_while is None or element is None:
			continue
		within = _secret_paths(element)
		for name in _paths_written(placement.repeat_while):
			if _is_secret(name, within):
				_refuse_secret_layout(
					placement, name, "goes on or ends by",
					"how many records there are is visible to anyone counting "
					"bytes", "end the run by a public field")


#: A path as an expression writes it. A string's contents are no names.
_PATHS = re.compile(r'"[^"]*"|\'[^\']*\'|((?<![\w.])[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)')


def _paths_written(source: str) -> list[str]:
	"""Every path an expression names, an element's field as the map has it:
	`table[k].key` reads `table[].key` (26.1895), and an arm's `opt.key`,
	which is written as `opt[0].key` here, under its own (26.1896)."""
	return [name for name in _PATHS.findall(source) if name] + [
		f"{run}{of}.{path}" for run, path in elements_named(source) if path
		for of in ("[]", "")]


def _is_secret(name: str, secret: set[str]) -> bool:
	"""`name`, or what it is a part of, is marked `[secret]`."""
	parts = name.split(".")
	return any(".".join(parts[:count]) in secret
	           for count in range(1, len(parts) + 1))


def _own_placements(layout: StructLayout,
		layouts: dict[str, StructLayout]) -> list[Placement]:
	"""The members this struct declares, its regions' and its arms' too, and
	none a nested struct does: what sizes one of those is written in the
	nested struct's names, and asked there."""
	inside = tuple(f"{held.path}{end}" for held in layout.placements
	               if held.type_name in layouts for end in (".", "["))
	return [held for held in layout.placements
	        if not held.path.startswith(inside)]


def _secret_paths(layout: StructLayout) -> set[str]:
	"""What an expression in this struct may call each `[secret]` it reaches,
	in a nested struct too. A member of a coded region is named without the
	region from inside it (26.1833), where no other member has that name."""
	local = {held.path[len(layout.name) + 1:]: held
	         for held in layout.placements}
	found = {name for name, held in local.items()
	         if _has_attr(held.attrs, "secret")}
	regions = [f"{name}." for name, held in local.items()
	           if held.kind in ("coded", "sealed", "authenticated")]
	return found | {name[len(region):] for name in found for region in regions
	                if name.startswith(region)
	                and name[len(region):] not in local}


def _layout_reads(placement: Placement, bearing: dict[str, set[str]],
		) -> list[tuple[str, str, str, str]]:
	"""Each path that decides where `placement` or what follows it is, with
	how it does, why that is seen, and what to do instead."""
	counted = ("the encoded length is visible to anyone counting bytes, so a "
	           "secret-dependent length leaks the secret however strong the "
	           "cipher is")
	found: list[tuple[str, str, str, str]] = []
	driver = placement.sized_by
	if driver is not None:
		found.append((driver, "takes its size from", counted,
		              "size this member from a public field"))
	# Arithmetic, where `sized_by` holds a path and holds nothing for
	# `u8 body[n * 2]`: the commonest shape there is walked past a check
	# whose whole purpose it was (26.315). And an OFFSET: which bytes are
	# touched depends on it, the access pattern 14.6 forbids in the same
	# breath as the length.
	for source, how, why, remedy in (
			(placement.size_expr, "computes its size from", counted,
			 "size this member from public fields only"),
			(placement.located, "is placed at an offset from",
			 "which bytes an accessor touches is visible to anyone "
			 "watching memory, so a secret-dependent offset leaks the "
			 "secret without any length changing",
			 "place this member at a public offset")):
		found.extend((name, how, why, remedy)
		             for name in _paths_written(source or ""))
	# A DISCRIMINANT, whatever the arms' widths. `[equalize]` pads them to
	# one, the extent stops depending on the choice, and that is half the
	# rule. Reading an arm emits
	#
	#	if (situ_d_kind_get(view) != 1u) return SITU_ERR_ARM;
	#
	# so the accessor BRANCHES on the secret, which no attribute removes.
	found.extend((
		name, "selects an arm using",
		"reading an arm compares the discriminant, so the accessor "
		"branches on secret material -- a timing and cache channel "
		"whatever the arms are shaped like"
		+ (", and the arms differ in width, so the message's extent "
		   "says which was chosen as well"
		   if len(placement.arm_widths) > 1 else ""),
		"select the arm from a public field; `[equalize]` evens the "
		"extent but leaves the branch, so it is not the remedy here")
		for name in _paths_written(placement.discriminant or ""))
	if placement.since is not None and placement.version_field:
		found.append((
			placement.version_field, "is there or not by",
			"a member an older message lacks moves all that follows it, so "
			"the message's length says which version it is",
			"keep the version public"))
	# What a parameter carries, where the struct it is handed to lays itself
	# out by it, or hands it on to one that does.
	reads = bearing.get(placement.type_name or "", set())
	for param, source in placement.arguments:
		if param in reads:
			found.extend((
				name, f"is handed, and lays itself out by its `{param}`,",
				"what a struct is sized, placed or chosen by is visible in "
				"the message, whichever name it has there",
				"hand it a public field")
				for name in _paths_written(source))
	return found


def _bearing_parameters(layouts: dict[str, StructLayout],
		) -> dict[str, set[str]]:
	"""Each struct's parameters that decide a layout, there or in a struct
	they are handed on to, found by going round until nothing is added."""
	taken = {name: {held.name for held in layout.placements if held.parameter
	                and held.path == f"{name}.{held.name}"}
	         for name, layout in layouts.items()}
	bearing: dict[str, set[str]] = {name: set() for name in taken}
	own = {name: _own_placements(layouts[name], layouts)
	       for name, parameters in taken.items() if parameters}
	more = True
	while more:
		more = False
		for name, members in own.items():
			found = {read for held in members
			         for read, *_ in _layout_reads(held, bearing)
			         if read in taken[name]}
			more |= found != bearing[name]
			bearing[name] = found
	return bearing


def _refuse_secret_layout(placement: Placement, driver: str, how: str,
		why: str, remedy: str) -> None:
	raise error(
		f"`{placement.name}` {how} the secret field `{driver}`",
		placement.span,
		label = "layout depends on secret material",
		notes = [why, f"drop `[secret]` from `{driver}` if it is not really "
		              f"secret, or {remedy}"],
	)


def _names_a_field(source: str, local: str) -> bool:
	"""Whether an expression's source reads the field called `local`.

	Whole identifiers, so `n` does not match `nlattr`. The same match the
	backends make when they substitute a field into an emitted length, which
	is what keeps this check and the code it protects talking about the same
	set of fields.
	"""
	return re.search(rf"(?<![A-Za-z0-9_.]){re.escape(local)}"
	                 rf"(?![A-Za-z0-9_])", source) is not None


def _refuse_a_pad_arm_in_a_cycle(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	"""A struct that holds itself has to be measured, and this cannot be.

	Framing declines a pad arm at a run-time offset in all four (26.889),
	which a top-level struct survives, since nothing asks it for its length.
	A recursive one is asked by its own parent. All its later accessors were
	declined while its setters still named them, so what came out did not
	compile.
	"""
	from situc.traverse import arm_alignments, is_recursive, own_members

	for name, struct in result.structs.items():
		if not is_recursive(result.structs, name):
			continue
		for member in own_members(struct):
			if arm_alignments(struct, member) is not None:
				raise error(
					f"`{name}.{member.name}` pads by its arm, behind a length "
					"the message sets, in a struct that holds itself",
					structs[name].span,
					label = "a recursive struct has to be measured",
					notes = ["how far a pad arm reaches depends on where it "
					         "starts, and framing measures a member by "
					         "itself (26.889)",
					         "`pad_to` as a member of the struct is built, "
					         "and so is a pad arm in a struct outside the "
					         "cycle"])


def _refuse_a_run_arm_in_a_cycle(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	"""A run in an arm whose elements recurse cannot be measured here.

	A run of a struct outside the cycle is walked for whoever asks how long
	the arm is (26.1877), by a function that starts the depth over. One whose
	elements lead back to the struct
	holding the variant is what the recursion is measured through, and
	the four disagreed over it: C++ and Rust named `_count` and `extent`
	functions they never wrote and did not compile, Python raised
	`AttributeError` from `validate`, and C one-pass crashed `situc build`
	(26.1318). The run in a struct of its own, that struct in the arm, is
	built in all four and held alike (26.1326).
	"""
	from situc.traverse import arm_members, descends, is_recursive, \
		is_struct_run, own_members

	for name, struct in result.structs.items():
		if not is_recursive(result.structs, name):
			continue
		for member in own_members(struct):
			if member.kind != "variant":
				continue
			for _, arm in arm_members(struct, member):
				if arm is None or not is_struct_run(result.structs, arm) \
						or not descends(result.structs, struct,
						                arm.type_name or ""):
					continue
				run = arm.path.rsplit(".", 1)[-1]
				raise error(
					f"`{arm.path}` is a run of `{arm.type_name}` in an arm, "
					f"and `{arm.type_name}` holds `{name}` again",
					structs[name].span,
					label = "a recursive struct has to be measured",
					notes = ["no backend counts the depth through a run in an "
					         "arm, and this one is the recursion's own step "
					         "(26.1326)",
					         f"put the run in a struct of its own -- `struct "
					         f"{name}_{run} {{ {arm.type_name} {run}[...]; }}` "
					         "-- and that struct in the arm, which all four "
					         "walk"])


def _refuse_an_uncounted_run_of_nothing(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	"""An element of no bytes ends a run no count ends, and where each is
	handed what its own `index` decides the next may have some: the readers
	would stop at the first empty one and leave the rest of the message to
	whatever follows (26.1897)."""
	from situc.traverse import arm_members, ends_by_count, \
		hands_its_index, may_be_empty, own_members

	for name, struct in result.structs.items():
		arms = [arm for member in own_members(struct)
		        if member.kind == "variant"
		        for _, arm in arm_members(struct, member) if arm is not None]
		for member in (*own_members(struct), *arms):
			if not hands_its_index(member) or ends_by_count(member) \
					or not may_be_empty(result.structs,
					                    member.type_name or ""):
				continue
			raise error(
				f"`{member.path}` ends where the bytes say, and an element "
				"of it may have none",
				member.span or structs[name].span,
				label = "an element of no bytes ends such a run",
				notes = [f"`index` decides how long each "
				         f"`{member.type_name}` is, so one of no bytes may "
				         "stand before one that has some (26.1897)",
				         "help: say how many there are, "
				         f"`{member.type_name}(...) {member.name}[count];`"])


def _refuse_a_run_nobody_measures(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	"""A run is walked by what each element measures, and checked by the walk.

	An element that pads by its arm behind a length the message sets has no
	extent in any backend, so the four declined the accessor and left a
	comment where `validate` would hold the run to the frame: a message
	declaring more elements than it has was OK to all four and BOUNDS to the
	walkers (26.1594). Nobody's schema had one: refused. An element whose
	codec states no length keeps its schema and its comment (26.1382), the
	rest of such a message being worth reading.

	Not where the run states a `max`, in an arm too: the readers count such
	elements to hold it, and none could (26.1802).
	"""
	from situc.traverse import arm_alignments, arm_members, \
		has_computable_extent, is_struct_run, own_members

	for name, struct in result.structs.items():
		arms = [arm for member in own_members(struct)
		        if member.kind == "variant"
		        for _, arm in arm_members(struct, member) if arm is not None]
		for member in (*own_members(struct), *arms):
			element = result.structs.get(member.type_name or "")
			if element is None or member.remaining_cap is None \
					or has_computable_extent(result.structs, element):
				continue
			raise error(
				f"`{member.path}` may hold {member.remaining_cap} of "
				f"`{element.name}` at most, and nothing can count them",
				structs[name].span,
				label = "a `max` is held to by walking the elements",
				notes = [f"how long one `{element.name}` is cannot be read "
				         "from its own bytes, so where the next begins is "
				         "not known (26.1802)",
				         "help: leave out the `max`, and count them in the "
				         "program that reads them"])
		for member in own_members(struct):
			element = result.structs.get(member.type_name or "")
			if element is None or member.kind != "field" \
					or not is_struct_run(result.structs, member) \
					or has_computable_extent(result.structs, element):
				continue
			for one in own_members(element):
				if arm_alignments(element, one) is None:
					continue
				raise error(
					f"`{member.path}` is a run of `{element.name}`, whose "
					"length nothing can work out",
					structs[name].span,
					label = "a run is walked by what each element measures",
					notes = [f"`{one.path}` pads by its arm, behind a length "
					         "the message sets, and how far that reaches "
					         "depends on where it starts (26.889): `pad_to` "
					         "as a member of the struct is measured"])


def _lacked_by_a_version(result: ResolvedSchema, name: str,
		inside: tuple[str, ...] = ()) -> list[tuple[str, Placement]]:
	"""The fields of struct `name` some version lacks, by path from it."""
	from situc.traverse import local_name, own_members

	struct = result.structs.get(name)
	if struct is None or name in inside:
		return []
	found = []
	for member in own_members(struct):
		local = local_name(struct, member)
		if member.since is not None:
			found.append((local, member))
		elif member.type_name in result.structs:
			found += [(f"{local}.{path}", held) for path, held in
			          _lacked_by_a_version(result, member.type_name,
			                               (*inside, name))]
	return found


def _refuse_a_rule_a_version_lacks(schema: ast.Schema,
		result: ResolvedSchema) -> None:
	"""A `when` reads what every version has (26.1757).

	No language could ask one over a `[since]` member: its getter has an
	error to hand back and the rule nowhere to put it, so C, C++ and Rust did
	not compile and Python's `validate` raised for an older message. The
	walkers read the bytes after it.
	"""
	from situc.traverse import _nodes, messages
	from situc.unparse import expr_to_source

	for name in result.structs:
		held = messages(schema, name)
		if not held:
			continue
		missing = [(f"{name}.{path}", member) for path, member in
		           _lacked_by_a_version(result, name)]
		for when in held:
			# An element's member as the rule spells it, `r.m` for each `r in
			# s.run`, and by its position, `s.run[0].m`.
			spelled = list(missing)
			for node in _nodes(when.expr):
				if not isinstance(node, ast.Quantified):
					continue
				run = expr_to_source(node.run)
				for path, member in missing:
					if path.startswith(f"{run}."):
						spelled += [(var + path[len(run):], member)
						            for var in (node.var, node.prior) if var]
			source = re.sub(r"\[[^\]]*\]", "", expr_to_source(when.expr))
			for path, member in spelled:
				if _names_a_field(source, path):
					raise error(
						f"`{when.name}` reads `{member.path}`, which a message "
						f"before version {member.since} does not have",
						when.span,
						label = f"reads `{path}`",
						notes = ["a bound on the member itself, `[max]`, "
						         "`[min]` or `[must_eq]`, is asked only of a "
						         "message that has it"])


def _refuse_a_size_out_of_reach(schema: ast.Schema,
		result: ResolvedSchema) -> None:
	"""`size(member)` in a `when` is of a member of the struct the rule is
	over, or of its run's element (26.2050).

	Of one further in there is a getter for its value and nothing for its
	size: `size(s.v.arm.m)` and `size(s.h.name)` left all four backends
	raising `UnknownName` at whoever ran `situc`, and `size(s.t)` of a `tlv`
	region three of them. One of a fixed size is that number wherever it
	stands, and stays.
	"""
	from situc.traverse import own_members

	def reached(path: ast.Expr, within: dict[str, ResolvedStruct]
			) -> tuple[ResolvedStruct, Placement, int, bool] | None:
		"""The member a path names: what holds it, how many steps in, and
		whether an arm is among them."""
		steps: list[str] = []
		while isinstance(path, (ast.Access, ast.Index)):
			if isinstance(path, ast.Access):
				steps.insert(0, path.name)
			path = path.base
		if not isinstance(path, ast.NameRef) or not steps:
			return None
		holder = within.get(path.name) or result.structs.get(path.name)
		arm, at = False, 0
		while holder is not None:
			named = f"{holder.name}.{steps[at]}"
			member = next((one for one in own_members(holder)
			               if one.path == named), None)
			if member is not None and member.kind == "variant" \
					and at + 1 < len(steps):
				arm, at = True, at + 1
				member = next((one for one in holder.layout.placements
				               if one.path == f"{named}.{steps[at]}"), None)
			if member is None:
				return None
			if at + 1 == len(steps):
				return holder, member, at, arm
			holder, at = result.structs.get(member.type_name or ""), at + 1
		return None

	def asked(expr: ast.Expr, within: dict[str, ResolvedStruct],
			rule: str) -> None:
		if isinstance(expr, ast.Quantified):
			run = reached(expr.run, within)
			element = result.structs.get(run[1].type_name or "") \
				if run is not None else None
			inner = dict(within)
			if element is not None:
				inner |= {name: element for name in (expr.var, expr.prior)
				          if name}
			for stage in ast.stages(expr.body, expr.parts):
				asked(stage, inner, rule)
			return
		if isinstance(expr, ast.Binary):
			asked(expr.left, within, rule)
			asked(expr.right, within, rule)
		elif isinstance(expr, ast.Unary):
			asked(expr.operand, within, rule)
		elif isinstance(expr, ast.Call):
			for arg in expr.args:
				asked(arg, within, rule)
			found = reached(expr.args[0], within) \
				if expr.name == "size" and len(expr.args) == 1 else None
			if found is None:
				return
			holder, member, depth, arm = found
			if member.kind == "tlv" or arm \
					or depth and not member.is_fixed_size:
				from situc.unparse import expr_to_source
				what = "a `tlv` region" if member.kind == "tlv" \
					else "a member of an arm" if arm \
					else f"a member of `{holder.name}`"
				raise error(
					f"`{rule}` measures {what}, which a `when` cannot",
					expr.span,
					label = f"`{expr_to_source(expr.args[0])}`",
					notes = [f"a `when` over `{holder.name}` itself can measure "
					         f"`{member.name}`, and is asked of each one"]
					if depth and not arm and member.kind != "tlv" else
					["it reads the value of what an arm holds, and the size "
					 "of a member of its own"])

	for when in schema.whens():
		asked(when.expr, {}, when.name)


def _refuse_a_length_a_version_lacks(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	"""What says where a member ends has to be in every version (26.1748).

	A field present `[since]` a version is not there in an older message, so
	a length or a choice of arm read from it was whatever stood in its place:
	the first bytes of the member it measures. As the condition of a `while`
	run it generated C that did not compile, the getter there having an error
	to hand back and the walk nowhere to put it.
	"""
	from situc.traverse import local_name, members_in_scope, own_members

	for name, struct in result.structs.items():
		nested = [(f"{local_name(struct, member)}.{path}", held)
		          for member in own_members(struct)
		          if member.type_name in result.structs
		          for path, held in _lacked_by_a_version(result,
		                                                 member.type_name)]
		for member in members_in_scope(struct):
			reads = [(source, nested) for source in (
				member.size_expr, member.sized_by, member.located,
				member.discriminant,
				*(source for _name, source in member.arguments)) if source]
			if member.repeat_while is not None:
				reads.append((member.repeat_while,
				              _lacked_by_a_version(result,
				                                   member.type_name or "")))
			for source, missing in reads:
				for path, held in missing:
					if not _names_a_field(source, path):
						continue
					raise error(
						f"`{member.path}` is measured by `{held.path}`, which "
						f"a message before version {held.since} does not have",
						member.span or structs[name].span,
						label = f"reads `{path}`",
						notes = ["in an older message its place is taken by "
						         "the bytes after it, which would be read as "
						         "the length, the choice or the condition",
						         "read a field every version has"])


def _refuse_a_version_out_of_reach(result: ResolvedSchema,
		structs: dict[str, ast.StructDecl]) -> None:
	"""A `[since]` run or struct asks for the version before anything after
	it is found, so the version stands at one place and is a plain number
	(26.1792). A scalar at the end of a struct asks for less and keeps what
	it had."""
	from situc.traverse import carried_arm, handed_version, own_members

	for name, struct in result.structs.items():
		members = own_members(struct)
		carried = next((arm for held in members
		                if (arm := carried_arm(struct, held)
		                    or (held if held.since
		                        and handed_version(struct, held) else None))
		                is not None), None)
		field = next((held for held in members if carried is not None
		              and held.name == carried.version_field), None)
		if carried is None or field is None or field.scalar is None:
			continue
		because = (
			("is a number written in text", "its bytes are no version until"
			 " they are read as digits")
			if field.radix is not None else
			("stands behind a member of no fixed size", "it is asked before"
			 " anything after it is found: put it before the first member the"
			 " message sizes")
			if field.offset_bits is None and not field.parameter else None)
		if because is None:
			continue
		raise error(
			f"`{field.name}` {because[0]}, so `{carried.path}` cannot be "
			"counted from it",
			field.span or structs[name].span,
			label = "the version field",
			notes = [because[1]])


def _check_required_alignment(decl: ast.StructDecl, layout: StructLayout) -> None:
	"""`[require_aligned]` turns a misalignment into an error (section 8.4).

	Section 17.0 lists a field's alignment as an ambiguity when the target may
	fault on unaligned access: either the schema demands alignment, or it
	accepts the consequence. Absence of the attribute is the acceptance, and
	the align axis then records what was accepted. The attribute is the demand,
	and it has to actually refuse.
	"""
	from situc.propagate import alignment_of

	for placement in layout.placements:
		if not _has_attr(placement.attrs, "require_aligned"):
			continue

		scalar = placement.scalar
		if scalar is None or scalar.is_bit_packed:
			raise error(
				f"`{placement.name}` cannot be `[require_aligned]`",
				placement.span,
				label = "not a whole-byte scalar",
				notes = ["a bit-packed field has no byte address to align",
				         "widen it to a whole number of bytes, or drop the "
				         "attribute"],
			)

		natural = min(scalar.bits // BITS_PER_BYTE, 8)

		if placement.offset_bits is None:
			raise error(
				f"`{placement.name}` is `[require_aligned]` but has no static offset",
				placement.span,
				label = "placed after a dynamically sized member",
				notes = ["where it lands depends on the data, so alignment cannot "
				         "be promised at compile time",
				         "move it before the dynamic member, or drop the attribute "
				         "and handle the unaligned access"],
			)

		actual = alignment_of(placement.offset_bits)
		if actual >= natural:
			continue

		raise error(
			f"`{placement.name}` is `[require_aligned]` but lands at "
			f"{actual}-byte alignment",
			placement.span,
			label = f"needs {natural}-byte alignment",
			notes = [
				f"it sits at offset {placement.offset_bits // BITS_PER_BYTE}, and "
				f"a {scalar.bits}-bit scalar wants a multiple of {natural}",
				"reorder the preceding members, or insert `reserved` padding, to "
				"move it onto its natural boundary",
				"unaligned access faults on some targets and is split on others "
				"(project.md section 8.4)",
			],
		)


def _has_attr(attrs: tuple[ast.Attr, ...], name: str) -> bool:
	return any(attr.name == name for attr in attrs)


#: The refusals `_check_when_arithmetic` raises; anything else `interval_of`
#: says about a `when` is about what the solver can see, not the rule.
_ARITHMETIC_REFUSALS = ("the left operand of", "the shift amount of",
                        "division by zero")


def _check_orderings(result: ResolvedSchema) -> None:
	"""`[ascending]` on a run the backends can hold to it (26.985)."""
	from situc.traverse import run_ordering

	for struct in result.structs.values():
		for entry in struct.entries:
			held = run_ordering(result.structs, entry.placement)
			if not isinstance(held, str):
				continue
			attr = next(one for one in entry.placement.attrs
			            if one.name == "ascending")
			raise error(
				f"`{entry.placement.path}` cannot be held in order",
				attr.span,
				label = held,
				notes = ["`[ascending = key]` on a counted run of structs of "
				         "one size, or `[ascending]` on a counted run of "
				         "integers: each key above the one before"],
			)


def _check_run_rules(schema: ast.Schema, result: ResolvedSchema) -> None:
	"""A rule over a run's elements is over one a reader can walk, and
	`unique`'s key is one it can compare, bounded (26.1170)."""
	from situc.invariant import paths_in
	from situc.traverse import rule_run_fault, unique_key_fault, \
		_over_element
	from situc.wellformed import quantifiers_in

	for when in schema.whens():
		for rule in quantifiers_in(when.expr):
			run_path = paths_in(rule.run)[0]
			struct = result.structs.get(run_path.partition(".")[0])
			held = next((entry.placement for entry in struct.entries
			             if entry.placement.path == run_path), None) \
				if struct is not None else None
			fault = rule_run_fault(result.structs, held)
			if fault is None and rule.kind == "unique" and held is not None:
				fault = unique_key_fault(result.structs, held,
				                         _over_element(rule.body, rule.var))[1]
			if fault is not None:
				raise error(
					f"`{rule.kind}` cannot walk `{run_path}`",
					rule.span, label = fault,
					notes = ["a rule over a run's elements walks a counted "
					         "or `while` run of structs that measure "
					         "themselves, once (26.1170)"])


def _check_when_sums(schema: ast.Schema, result: ResolvedSchema) -> None:
	"""`sum(r in s.run: r.n)` is of numbers whose total 63 bits hold over as
	many elements as a message can have (26.1571)."""
	from situc.exact import rule_spans
	from situc.traverse import RunRule, messages, run_equalities

	for name, struct in result.structs.items():
		for when in messages(schema, name):
			_, held = run_equalities(when.expr, struct, result.structs,
			                         when.name)
			for rule in held.values():
				if not isinstance(rule, RunRule) or rule.kind != "sum":
					continue
				spans = rule_spans(schema, result, rule.element, rule.body,
				                   held, rule, struct)
				got  = spans.of(rule.body)
				most = rule.most_elements()
				if got.low >= 0 and got.high * most < 1 << 63:
					continue
				raise error(
					"`sum` may pass 63 bits" if got.low >= 0 else
					"`sum` adds what may be negative",
					rule.body.span,
					label = f"up to {got.high}, of {most} elements"
					        if got.low >= 0 else "here",
					notes = ["a total is kept in 64 bits from one element to "
					         "the next: add a narrower number, or one no "
					         "element can have below zero (26.1571)"])


def _check_when_widths(schema: ast.Schema, result: ResolvedSchema) -> None:
	"""Refuse a rule whose arithmetic may pass 127 bits: it is computed
	exactly, and C, C++ and Rust have no wider whole number (26.1490)."""
	from situc.exact import never, too_wide
	from situc.traverse import messages

	for name, struct in result.structs.items():
		for when in messages(schema, name):
			wide = too_wide(schema, result, struct, when)
			if wide is not None:
				raise error(
					"the arithmetic of this rule is too wide to compute",
					wide.span,
					label = "this may need more than 127 bits",
					notes = ["a rule is computed exactly over the whole "
					         "range of the types it reads: compare before "
					         "multiplying, or read narrower fields"])
			held = never(schema, result, struct, when)
			if held is not None:
				test, (low, high) = held
				raise error(
					"this comparison has one answer for every message",
					test.span,
					label = f"what is read holds {low} to {high}",
					notes = [f"so `{when.name}` does not ask what it was "
					         "written to: compare with a number that is "
					         "among those (26.1974)"])


def _check_held_fit(result: ResolvedSchema) -> None:
	"""`u8 m[1] [holds = pair]` of a `pair` of two bytes: no message has room
	for it, and every reader refused each one (26.2106)."""
	from situc.traverse import holds_of, size_floor

	for struct in result.structs.values():
		for placement in struct.layout.placements:
			held = holds_of(placement)
			room = placement.array_count
			if held is None or room is None:
				continue
			least = size_floor(result.structs, held)
			if room < least:
				raise error(
					f"`{placement.path}` has {room} byte"
					f"{'s' * (room != 1)}, and a `{held}` takes {least} "
					"at least",
					next(attr.span for attr in placement.attrs
					     if attr.name == "holds"),
					label = "no message has room for it")


def _check_when_extents(schema: ast.Schema, result: ResolvedSchema) -> None:
	"""`size(s)` in a `when` names a struct a reader can measure (26.981).

	`wellformed` lets the struct's own name through as `size`'s argument and
	cannot say more without the layout: a struct whose length is not a whole
	number of bytes, or one with a member nothing measures, has no extent a
	backend could render, and it would reach the generator as a name. So
	would a region whose own members say how long it is, behind a seal
	(26.2093).
	"""
	from situc.traverse import measured_extent, messages, region_extent, \
		region_extent_parts

	codecs = {decl.name: decl for decl in schema.codecs()}
	for name, struct in result.structs.items():
		for when in messages(schema, name):
			for member in _measured(when.expr, name):
				if member is None:
					if measured_extent(result.structs, struct) is not None:
						continue
					raise error(
						f"`size({struct.name})` cannot be measured",
						when.span,
						label = "no reader can say how long this struct is",
						notes = ["a struct is measured from its members, and "
						         "one of these has no length a reader "
						         "computes, or the whole is not a whole "
						         "number of bytes",
						         "`size(s.m)` measures one member"],
					)
				region = next((one for one in struct.layout.placements
				               if one.name == member and one.kind in (
					               "authenticated", "coded", "sealed")), None)
				if region is None or region.is_fixed_size:
					continue
				held = region_extent_parts(result.structs, struct, region) \
					if region.kind == "authenticated" else region_extent(
						struct, region, codecs.get(region.type_name or ""),
						result.structs)
				if held is None:
					raise error(
						f"`size({struct.name}.{member})` cannot be measured",
						when.span,
						label = "no reader can say how long this region is",
						notes = ["its bytes are a transform's, or a length in "
						         "it is read only once it is opened"])


def _measured(expr: ast.Expr, name: str) -> Iterator[str | None]:
	"""The member of each `size(name.member)` in `expr`, None for `size(name)`.
	What an element of a run is asked needs no such check: a run of what
	nobody measures is walked by no rule."""
	if isinstance(expr, ast.Call):
		path = path_text(expr.args[0]) \
			if expr.name == "size" and len(expr.args) == 1 else None
		if path == name:
			yield None
		elif path is not None and path.startswith(name + "."):
			yield path[len(name) + 1:]
		for arg in expr.args:
			yield from _measured(arg, name)
	elif isinstance(expr, ast.Binary):
		yield from _measured(expr.left, name)
		yield from _measured(expr.right, name)
	elif isinstance(expr, ast.Unary):
		yield from _measured(expr.operand, name)


def _arithmetic_in(expr: ast.Expr) -> list[ast.Expr]:
	"""Every `/`, `%`, `<<` and `>>` in `expr`, innermost first: the nodes
	the arithmetic refusals are about (26.1488)."""
	found: list[ast.Expr] = []
	if isinstance(expr, ast.Binary):
		found.extend(_arithmetic_in(expr.left))
		found.extend(_arithmetic_in(expr.right))
		if expr.op in ("/", "%", "<<", ">>"):
			found.append(expr)
	elif isinstance(expr, ast.Unary):
		found.extend(_arithmetic_in(expr.operand))
	elif isinstance(expr, ast.Call):
		for arg in expr.args:
			found.extend(_arithmetic_in(arg))
	return found


def _refuse_arithmetic(node: ast.Expr, env: Any) -> None:
	"""`interval_of`, of whose complaints only the arithmetic ones are a
	`when`'s: it may read what no compile-time range can say, which
	`interval_of` reports as an unknown path."""
	from situc.expr import interval_of

	try:
		interval_of(node, env)
	except SituError as refused:
		if refused.diagnostic.message.startswith(_ARITHMETIC_REFUSALS):
			raise


def _calls_named(node: ast.Expr, result: ResolvedSchema, layout: SchemaLayout,
		) -> "tuple[ast.Expr, dict[str, Any]]":
	"""`node` with a name for each thing it asks of the message, and what
	each can be: a count, a size and an offset are none of them negative, a
	sum is where a term is, and one element's member is its struct's."""
	from situc.expr import Interval, interval_of, scalar_interval
	from situc.invariant import paths_in

	ranges: dict[str, Interval] = {}

	def named(span: Any, held: Interval) -> ast.Expr:
		name = f"situ_asked_{len(ranges)}"
		ranges[name] = held
		return ast.NameRef(span, name)

	def member(element: str, below: str) -> Interval | None:
		holder = layout.structs.get(element)
		if holder is None:
			return None
		if below in holder.value_ranges:
			return holder.value_ranges[below]
		found  = result.find(f"{element}.{below}")
		scalar = found.placement.scalar if found is not None else None
		return scalar_interval(scalar.bits, scalar.signed) \
			if scalar is not None else None

	def asked(expr: ast.Expr) -> ast.Expr:
		if isinstance(expr, ast.Binary):
			return replace(expr, left = asked(expr.left),
			               right = asked(expr.right))
		if isinstance(expr, ast.Unary):
			return replace(expr, operand = asked(expr.operand))
		if isinstance(expr, ast.Quantified):
			held = None
			runs = paths_in(expr.run)
			run  = result.find(runs[0]) if len(runs) == 1 else None
			if expr.kind == "sum":
				term = re.fullmatch(re.escape(expr.var) + r"\.(.+)",
				                    path_text(expr.body) or "")
				held = member(run.placement.type_name or "", term[1]) \
					if run is not None and term is not None else None
				if held is None or held.lo < 0 or not held.lo_known:
					return named(expr.span, Interval.unknown())
				return named(expr.span, Interval(0, None))
			return named(expr.span, Interval(
				0, run.placement.array_count if run is not None else None))
		if isinstance(expr, ast.Call):
			try:
				return named(expr.span, interval_of(
					expr, replace(layout.env, layout = layout.lookup)))
			except SituError:
				return named(expr.span, Interval(0, None))
		at = re.fullmatch(r"(\w+\.[\w.]+)\[\d+\]\.(.+)", path_text(expr) or "")
		if at is not None:
			run  = result.find(at[1])
			held = member(run.placement.type_name or "", at[2]) \
				if run is not None else None
			if held is not None:
				return named(expr.span, held)
		return expr

	return asked(node), ranges


def _check_when_arithmetic(schema: ast.Schema, layout: SchemaLayout,
		result: ResolvedSchema) -> None:
	"""A `when` rule's arithmetic, held to what a size's is (26.956).

	`interval_of` refuses `/`, `%` and `>>` over a left operand that may be
	negative, because C truncates and shifts by the compiler's grace where
	Python floors -- but it ran only on layout expressions. A `when` rule
	reads the same fields and was asked nothing: `when s.a / 2 == -1` over
	an `i8 a` refused -3 in C, C++ and Rust and accepted it in Python.

	Each path the rule names takes the range the solver kept for it, or
	failing that its placement's scalar range -- wider, and never wrong
	about whether the value can be negative, which is all these refusals
	ask. A path neither knows is left out, and `interval_of` says nothing
	worse about it than it says of any field it cannot see.
	"""
	from dataclasses import replace as _replace
	from situc.expr import scalar_interval
	from situc.invariant import paths_in
	from situc.traverse import messages
	from situc.wellformed import quantifiers_in

	for name, struct in layout.structs.items():
		fields = {f"{name}.{path}": held
		          for path, held in struct.value_ranges.items()}
		for when in messages(schema, name):
			named = dict(fields)
			for path in paths_in(when.expr):
				if path in named:
					continue
				found = result.find(path)
				scalar = found.placement.scalar if found is not None else None
				if scalar is not None:
					named[path] = scalar_interval(scalar.bits, scalar.signed)
			# Each arithmetic node on its own, as a body's below: a `when`
			# that names a run or asks `offset()` is nothing `interval_of`
			# resolves, and its complaint ended the asking before the
			# arithmetic beside it was reached (26.2018).
			for node in _arithmetic_in(when.expr):
				asked, called = _calls_named(node, result, layout)
				_refuse_arithmetic(asked, _replace(
					layout.env, fields = {**layout.env.fields, **named, **called},
					layout = layout.lookup))
			# And each rule's body over a run's elements, which the walk
			# above does not enter: `x.n > 3 << x.d` over a `u8 d` was
			# refused nowhere, and at 32 C and C++ refused what Rust and
			# Python accepted (26.1488). Its element's members take the
			# element's ranges, under the rule's own name for it.
			for rule in quantifiers_in(when.expr):
				runs = paths_in(rule.run)
				run = result.find(runs[0]) if len(runs) == 1 else None
				element = layout.structs.get(run.placement.type_name or "") \
					if run is not None else None
				if element is None:
					continue
				inner = dict(named)
				inner.update({f"{var}.{path}": held
				              for var in (rule.var, rule.prior)
				              for path, held
				              in element.value_ranges.items()})
				for path in paths_in(rule.body):
					head, _, rest = path.partition(".")
					if path in inner:
						continue
					# One element's member by position (26.1488), as the
					# element's own member.
					spelled = re.fullmatch(r"(\w+\.\w+)\[\d+\]\.(.+)", path)
					held_run = result.find(spelled.group(1)) \
						if spelled is not None else None
					if held_run is not None:
						holder = layout.structs.get(
							held_run.placement.type_name or "")
						if holder is not None and spelled is not None:
							ranged = holder.value_ranges.get(spelled.group(2))
							if ranged is not None:
								inner[path] = ranged
								continue
							head, rest = rule.var, spelled.group(2)
							found = result.find(f"{holder.name}.{rest}")
							scalar = found.placement.scalar \
								if found is not None else None
							if scalar is not None:
								inner[path] = scalar_interval(scalar.bits,
								                              scalar.signed)
							continue
					found = result.find(f"{element.name}.{rest}"
					                    if head in (rule.var, rule.prior)
					                    else path)
					scalar = found.placement.scalar \
						if found is not None else None
					if scalar is not None:
						inner[path] = scalar_interval(scalar.bits,
						                              scalar.signed)
				env = _replace(layout.env,
				               fields={**layout.env.fields, **inner},
				               layout=layout.lookup)
				# Each arithmetic node on its own: a comparison with a
				# byte-run enum's member beside it, `p.kind != plte ||`, is
				# nothing `interval_of` resolves, and its complaint ended
				# the asking before the shift it sat beside was reached.
				for node in _arithmetic_in(rule.body):
					_refuse_arithmetic(node, env)

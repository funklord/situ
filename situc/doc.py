"""`situc doc` -- the schema as documentation.

Section 20.3 asks for "RFC-style packet diagrams straight from the schema; what
protocol documentation always needs". The reason it belongs in the compiler
rather than in a wiki is that a hand-drawn diagram is a second description of
the layout, and second descriptions drift. This one cannot: it is rendered from
the same placements the accessors are generated from, so a field that moved has
moved in the picture too.

The diagram is the RFC 791 convention -- 32 bits to a row, two characters to a
bit -- because that is what protocol documentation has looked like for forty
years and what a reader will already know how to read.

What it draws is the struct's own members, not their interiors. A nested struct
appears as one box under its own name, the way `Source Address` does in RFC 791
rather than as four separate octets; the nested struct gets its own diagram
further down. Bit-packed fields are drawn at bit granularity, which is the
whole point of the format.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from situc import ast
from situc.layout import BITS_PER_BYTE, KnownTag, Placement, ValueRule
from situc.invariant import paths_in
from situc.names import render_delimiter
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (
	bit_run, element_bytes, indexed_elements, is_own_member, local_name,
	own_members, tlv_single_tags,
)
from situc.unparse import expr_shown, expr_to_source, use_to_source
from situc import __version__

#: The RFC convention. Everything below assumes two characters to a bit; the
#: cell borders line up with the ruler only at that scale.
BITS_PER_ROW = 32


def _row_width(struct: ResolvedStruct) -> int:
	"""How wide a row should be for this struct.

	32 bits is the convention and the right answer for a packet header. It is
	the wrong answer for a one-byte register or flags word: three empty bytes
	of row read as three bytes of struct. Narrow structs get a narrow diagram.

	**What the struct can be, not what it starts at.** Keyed on `size_bytes`,
	which is the *minimum*, a struct that merely begins small got a narrow
	diagram however large it grows -- 21 of the tree's 31 narrow diagrams
	were of that kind, including `sqlite/table_leaf_cell`, whose maximum is
	18 quintillion bytes, drawn in 16-bit rows. That misleads in the
	direction the narrow case exists to prevent, and by more.

	A fixed struct is unaffected: its minimum and maximum are the same
	number, which is the case the narrow row was written for.
	"""
	if struct.layout.size_max_bits is None:
		return BITS_PER_ROW		# unbounded: the widest row is the honest one

	bits = struct.layout.size_max_bits
	if 0 < bits <= 8:
		return 8
	if bits <= 16:
		return 16
	return BITS_PER_ROW


def render(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		fmt: str = "ascii") -> str:
	"""The whole schema as a document."""
	from situc.versions import described

	schema, resolved = described(schema, resolved)
	lines = _preamble(basename, fmt)
	lines.extend(_vocabulary(schema, fmt))

	for name in sorted(resolved.structs):
		struct = resolved.structs[name]
		lines.extend(_struct(struct, fmt))
		lines.extend(_messages(schema, struct, fmt))

	lines.extend(_exchanges(schema, fmt))
	lines.extend(_sequences(schema, resolved, fmt))
	return "\n".join(lines).rstrip() + "\n"


#: What each access of a `sequence` step does, for a reader of the document.
_DOES = {
	"lock":   "read until it reads 0",
	"unlock": "write 0",
	"write":  "write",
	"read":   "read once",
	"poll":   "read until",
}


def _step_line(step: ast.SequenceStep, resolved: ResolvedSchema) -> str:
	struct = resolved.structs.get(step.register)
	info   = None if struct is None else struct.layout.register
	where  = ("" if info is None or info.address is None
	          else f" @ {info.address:#x}")
	fields = ", ".join(str(held) for held in step.fields)
	does   = _DOES[step.action]
	if step.action == "poll":
		does += f" {fields}"
	elif fields:
		does += f" with {fields}"
	if step.where is not None:
		does += f", where {expr_to_source(step.where)}"
	if step.bound is not None:
		does += f", at most {step.bound} reads"
	return f"{step.action} {step.register}{where} -- {does}"


def _sequence_items(items: "tuple[ast.SequenceItem, ...]",
		resolved: ResolvedSchema, pad: str) -> list[str]:
	"""One numbered line an item, a group's members indented beneath it
	(26.1272)."""
	lines: list[str] = []
	for number, item in enumerate(items, 1):
		head = f"{pad}{number}. "
		inner = pad + " " * len(f"{number}. ")
		if isinstance(item, ast.SequenceStep):
			lines.append(head + _step_line(item, resolved))
		elif isinstance(item, ast.SequenceUse):
			said = (f" with {use_to_source(item)[len(item.name) + 2:-1]}"
			        if item.conditions else "")
			lines.append(f"{head}the accesses of `{item.name}`{said}")
		elif isinstance(item, ast.SequenceAny):
			lines.append(f"{head}any of these, each at most once, in any order:")
			lines.extend(f"{inner}- {_step_line(step, resolved)}"
			             for step in item.steps)
		elif isinstance(item, ast.SequenceRepeat):
			lines.append(f"{head}zero or more times:")
			lines.extend(_sequence_items(item.items, resolved, inner))
		else:
			lines.append(f"{head}one of {len(item.branches)}:")
			for letter, branch in zip("abcdefghijklmnopqrstuvwxyz",
			                          item.branches):
				lines.append(f"{inner}{letter})")
				lines.extend(_sequence_items(branch, resolved, inner + "   "))
	return lines


def _sequences(schema: ast.Schema, resolved: ResolvedSchema,
		fmt: str) -> list[str]:
	"""The order a driver accesses the registers in (26.1265): what keeps
	the hardware safe, which the register diagrams cannot say, and which
	`situc verify --trace` holds a recorded trace to."""
	sequences = schema.sequences()
	if not sequences:
		return []
	heading = "Access sequences"
	lines   = ([f"## {heading}", ""] if fmt == "markdown"
	           else [heading, "-" * len(heading), ""])
	for sequence in sequences:
		lines.extend([f"sequence {sequence.name}:", ""])
		lines.extend(_sequence_items(sequence.steps, resolved, "  "))
		lines.append("")
	return lines


def _attrs_text(attrs: "Sequence[ast.Attr]") -> str:
	return (" [" + ", ".join(f"{attr.name} = {_attr_value(attr)}"
	                         if attr.value is not None else attr.name
	                         for attr in attrs) + "]") if attrs else ""


def _exchanges(schema: ast.Schema, fmt: str) -> list[str]:
	"""What the schema says about messages taken together: which answers
	which, and the windows a receiver keeps.

	A relation is protocol semantics -- a reply's id is its query's, within
	5000 ms, retried twice -- and a replay window or a reassembly is what
	a receiver must keep; none of it was in the document, which described
	each message alone.
	"""
	relations = schema.relations()
	replays   = schema.replays()
	pieces    = schema.reassemblies()
	if not (relations or replays or pieces):
		return []
	heading = "Exchanges"
	lines   = ([f"## {heading}", ""] if fmt == "markdown"
	           else [heading, "-" * len(heading), ""])
	for relation in relations:
		params = ", ".join(f"{one.name}: {one.type_name}"
		                   for one in relation.params)
		lines.append(f"relation {relation.name}({params})"
		             f"{_attrs_text(relation.attrs)}:")
		lines.extend(f"  - {expr_to_source(must.expr)}"
		             for must in relation.body)
		lines.append("")
	for replay in replays:
		lines.extend([f"replay {replay.name}({replay.param.name}: "
		              f"{replay.param.type_name}){_attrs_text(replay.attrs)}",
		              ""])
	for piece in pieces:
		lines.extend([f"reassemble {piece.name}({piece.param.name}: "
		              f"{piece.param.type_name}) by {piece.relation}"
		              f"{_attrs_text(piece.attrs)}", ""])
	return lines


def _preamble(basename: str, fmt: str) -> list[str]:
	title = f"{basename}.situ"
	if fmt == "markdown":
		return [f"# {title}", "",
		        "Generated by `situc doc`. Every offset here comes from the same",
		        "layout the accessors are generated from, so the diagrams cannot",
		        "drift from the code.", ""]
	return [title, "=" * len(title), "",
	        f"Generated by situc {__version__} doc. Every offset here comes from the same layout",
	        "the accessors are generated from, so the diagrams cannot drift from",
	        "the code.", ""]


def _struct(struct: ResolvedStruct, fmt: str) -> list[str]:
	heading = f"struct {struct.name}"
	lines   = [f"## {heading}", ""] if fmt == "markdown" else [heading,
	                                                           "-" * len(heading), ""]

	lines.extend(_size_note(struct))
	lines.append("")

	if struct.layout.register is not None:
		lines.extend(_register_note(struct))
		lines.append("")

	diagram = (_register_diagram(struct) if struct.layout.register is not None
	           else _diagram(struct))
	if diagram:
		lines.extend(["```"] if fmt == "markdown" else [])
		lines.extend(diagram)
		lines.extend(["```"] if fmt == "markdown" else [])
		lines.append("")

	lines.extend(_table(struct, fmt))
	lines.append("")

	regions = _regions(struct, fmt)
	if regions:
		lines.extend(regions)
		lines.append("")

	for entry in struct.entries:
		if "." in local_name(struct, entry.placement):
			continue
		if entry.placement.tlv_grammar is not None:
			lines.extend(_tlv_items(struct, entry.placement, fmt))
			lines.append("")
		if entry.placement.kind == "variant" and entry.placement.arm_cases:
			lines.extend(_arms(struct, entry.placement, fmt))
			lines.append("")
	return lines


def _grid(headers: tuple[str, ...], rows: Sequence[tuple[str, ...]],
		fmt: str) -> list[str]:
	"""A table, in markdown or as aligned columns."""
	if fmt == "markdown":
		return (["| " + " | ".join(headers) + " |",
		         "|" + "|".join(["---"] * len(headers)) + "|"]
		        + ["| " + " | ".join(row) + " |" for row in rows])
	widths = [max(len(headers[i]), *(len(row[i]) for row in rows))
	          for i in range(len(headers))]
	return [line.rstrip() for line in
	        ["  ".join(headers[i].ljust(widths[i])
	                   for i in range(len(headers))),
	         "  ".join("-" * widths[i] for i in range(len(headers))),
	         *("  ".join(row[i].ljust(widths[i])
	                     for i in range(len(headers))) for row in rows)]]


def _vocabulary(schema: ast.Schema, fmt: str) -> list[str]:
	"""Each enum's values, each registry's keys and each token set's
	spellings.

	The field table names a member's type -- `kind`, `greeting` -- and the
	values that type admits were nowhere in the document, so a reader met
	`k  1 byte  kind` and could not say what 2 means.
	"""
	lines: list[str] = []
	for decl in schema.enums():
		backing = decl.backing.name if decl.backing is not None else "?"
		if decl.width is not None:
			backing = f"{backing}[{decl.width}]"
		heading = f"enum {decl.name} : {backing}"
		lines.extend([f"## {heading}", ""] if fmt == "markdown"
		             else [heading, "-" * len(heading), ""])
		lines.extend(_grid(("Name", "Value"),
		                   [(one.name, expr_to_source(one.value))
		                    for one in decl.members], fmt))
		lines.extend(["", ("Any other value is accepted and kept."
		                   if decl.effective_default is ast.EnumDefault.PASS
		                   else "Any other value is refused."), ""])
	for registry in schema.registries():
		heading = f"registry {registry.name}"
		lines.extend([f"## {heading}", ""] if fmt == "markdown"
		             else [heading, "-" * len(heading), ""])
		lines.extend(_grid(
			("Key", "Cell", "Bounds and default", "Summary"),
			[(entry.key + ("*" if entry.family else ""), entry.type_name,
			  ", ".join(f"{attr.name} = {_attr_value(attr)}"
			            if attr.value is not None else attr.name
			            for attr in entry.attrs) or "-",
			  entry.summary or "-")
			 for entry in registry.entries], fmt))
		if any(entry.family for entry in registry.entries):
			lines.extend(["", "A key ending in `/*` is a family: each "
			              "instance adds one word to it."])
		lines.append("")
	for tokens in schema.token_sets():
		heading = f"tokens {tokens.name}"
		lines.extend([f"## {heading}", ""] if fmt == "markdown"
		             else [heading, "-" * len(heading), ""])
		lines.extend(_grid(("Name", "Spelling"),
		                   [(one.name, expr_to_source(one.value))
		                    for one in tokens.members], fmt))
		lines.extend(["", ("Spelled in any case. " if tokens.case_insensitive
		                   else "")
		              + ("Any other spelling is accepted."
		                 if tokens.effective_default is ast.EnumDefault.PASS
		                 else "Any other spelling is refused."), ""])
	return lines


def _arms(struct: ResolvedStruct, variant: Placement, fmt: str) -> list[str]:
	"""Which member each value of a variant's discriminant selects.

	The field table says `body  by k  variant`, and which bytes follow for
	which `k` was in no part of the document.
	"""
	by_path = {held.path: held for held in struct.layout.placements}
	rows = []
	for arm in variant.arm_cases:
		case = (arm.source or str(arm.value)) if arm.value is not None \
			else "other"
		held = by_path.get(arm.member or "")
		if held is not None:
			member = held.path[len(variant.path) + 1:] or held.name
			rows.append((case, member, held.type_name or "-", _size(held)))
		elif arm.opaque:
			rows.append((case, "-", "bytes", "the rest"))
		else:
			rows.append((case, "-", "refused", "-"))
	name = local_name(struct, variant)
	return [f"Arms of `{name}`, by `{variant.chosen_by}`:", "",
	        *_grid(("Case", "Member", "Type", "Size"), rows, fmt)]


def _rule_text(rule: ValueRule) -> str:
	"""How far one value rule says a value reaches, in words."""
	if rule.kind == "fixed":
		return _bytes(rule.size or 0)
	if rule.kind == "prefixed":
		return f"a {rule.length_type} length, then that many bytes"
	if rule.kind == "self_delimiting":
		return "a value that ends itself"
	if rule.kind == "computed":
		return ("bytes as the tag says: "
		        + (expr_to_source(rule.value) if rule.value else "?"))
	return "refused"


def _tlv_items(struct: ResolvedStruct, placement: Placement,
		fmt: str) -> list[str]:
	"""A tlv region's items: how each is read, and the tags it knows.

	The field table gives the region one row and no size, which is all a
	partition of the struct can say about it -- and a reader writing an
	encoder from this document needs the tag, how a value is sized, what
	a tag it does not know does, and each known tag's name and type
	(26.1167). None of it was anywhere in the output.
	"""
	grammar = placement.tlv_grammar
	if grammar is None:
		return []
	name = local_name(struct, placement)
	tag  = placement.tlv_tag_varint or (
		f"u{placement.tlv_tag_bits}" if placement.tlv_tag_bits else "tag")
	said = [f"Items of `{name}`: a {tag} tag"]
	if grammar.tag_decode:
		said.append("decoded as " + ", ".join(
			f"{part.name} = {part.source}" for part in grammar.tag_decode))
	if grammar.length_type is not None and not grammar.rules:
		said.append(f"then a {grammar.length_type} length and that many "
		            "bytes of value")
	elif grammar.rules:
		by = grammar.selector or "tag"
		said.append(f"the value sized by `{by}`: " + "; ".join(
			f"{'other' if rule.label is None else rule.label}: "
			f"{_rule_text(rule)}" for rule in grammar.rules))
	policies = []
	if placement.tlv_unknown:
		policies.append(f"an unknown tag: {placement.tlv_unknown}")
	if placement.tlv_duplicates:
		policies.append(f"a repeated tag: {placement.tlv_duplicates}")
	if placement.tlv_ordered:
		policies.append("tags in ascending order")
	stated = "; ".join(policies)
	lines = ["; ".join(said) + "." + (
		f" {stated[:1].upper()}{stated[1:]}." if policies else "")]
	if not grammar.known:
		return lines

	def value(known: KnownTag) -> str:
		if known.type_name is None:
			return "bytes"
		if known.form == "run":
			return f"a run of {known.type_name}"
		if known.form == "number":
			return f"one {known.type_name}, in as few bytes as it needs"
		return known.type_name

	# Once at most where `validate` refuses a second (26.740), as the
	# region's policy and a tag's own `T[]` decide between them.
	once    = set(tlv_single_tags(placement))
	headers = ("Tag", "Name", "Value", "Repeats")
	rows = [(str(known.tag), known.name, value(known),
	         "once at most" if known.tag in once else "yes")
	        for known in grammar.known]
	return [*lines, "", *_grid(headers, rows, fmt)]


def _messages(schema: ast.Schema, struct: ResolvedStruct,
		fmt: str) -> list[str]:
	"""What this struct says about itself beyond its layout (0051).

	The cheapest consumer of `when`, and the record picked it as the first
	for that reason: a document is where a reader looks to find out what a
	format means, and a message is the schema saying something a diagram
	cannot.

	Both parts of each one, because they are different things. The NAME is
	what a consumer keys on and what a bug report can quote; the text is a
	default rendering that a consumer with its own catalogue replaces. A
	document that printed only the sentence would be showing the half that
	is allowed to change.
	"""
	held = [when for when in (*schema.whens(), *(
	            one for one, _, _ in schema.opened_whens()))
	        if any(path.partition(".")[0] == struct.name
	               for path in paths_in(when.expr))]
	if not held:
		return []

	heading = "messages"
	lines   = ([f"### {heading}", ""] if fmt == "markdown"
	           else [heading, "~" * len(heading), ""])

	# `refuse` first, then `warn`, then `note`: a reader wants to know what
	# makes a message illegal before what makes it remarkable, and the
	# severities are a scale rather than a set.
	order = {ast.Severity.REFUSE: 0, ast.Severity.WARN: 1, ast.Severity.NOTE: 2}
	for when in sorted(held, key=lambda one: (order[one.severity], one.name)):
		rule = expr_shown(when.expr)
		if fmt == "markdown":
			lines.extend([f"- **{when.severity.value} `{when.name}`** --"
			              f" {when.text}", f"  - `when {rule}`"])
		else:
			lines.extend([f"  {when.severity.value:<7} {when.name}",
			              f"          when {rule}",
			              f"          \"{when.text}\""])
	lines.append("")

	# What `validate` does with them, which is the part a reader cannot
	# infer from a severity word.
	refuses = any(one.severity is ast.Severity.REFUSE for one in held)
	lines.append("A `refuse` makes `validate` fail; `warn` and `note` leave"
	             " its verdict alone."
	             if refuses else
	             "None of these changes `validate`'s verdict: they are"
	             " reported, not enforced.")
	lines.append("")
	return lines


def _bytes(count: int) -> str:
	return f"{count} byte" if count == 1 else f"{count} bytes"


def _size_note(struct: ResolvedStruct) -> list[str]:
	layout = struct.layout
	if layout.is_fixed_size:
		return [f"Size: {_bytes(layout.size_bytes)}, fixed."]

	# `layout.size_max_bytes`, not `getattr(..., None)`: it is a property
	# that exists, so the default could never fire -- and if the name ever
	# changed, every bounded struct would quietly print "no upper bound",
	# which is the reassuring direction to be wrong in.
	most = layout.size_max_bytes
	if most is not None:
		return [f"Size: {layout.size_bytes} to {_bytes(most)}."]
	return [f"Size: {_bytes(layout.size_bytes)} and up; no upper bound."]


def _register_note(struct: ResolvedStruct) -> list[str]:
	register = struct.layout.register
	assert register is not None

	where = "at no fixed address" if register.address is None \
		else f"at {register.address:#x}"
	notes = [f"{register.width} bits",
	         f"{register.access_width}-bit bus access"]
	if register.volatile:
		notes.append("volatile")
	if register.no_rmw:
		notes.append("no read-modify-write")
	if register.reset is not None:
		notes.append(f"reset value {register.reset:#0{(register.width + 3) // 4 + 2}x}")

	return [f"Memory-mapped register {where} ({', '.join(notes)})."]


# ---------------------------------------------------------------------------
# The diagram
# ---------------------------------------------------------------------------


def _label(struct: ResolvedStruct, placement: Placement) -> str:
	local = local_name(struct, placement)
	if placement.kind == "reserved":
		return "reserved"
	# `name...`, because there is no count to show and no length either: where
	# it stops is in the data. It read `name[1]` while the solver claimed a
	# count of one, and somebody implementing from that diagram writes a
	# fixed-width parser.
	if placement.delimiters:
		return f"{local}..."
	# A text number's bracket is a width in bytes, not a count of elements
	# (8.6.2), so `magic[6]` reads as six magics where there is one number in
	# six digits. The Size column already says six bytes; the name saying it
	# again, in the notation an array uses, is the `name[1]` mistake in its
	# other form.
	if placement.radix is not None:
		return local
	if placement.array_count is not None:
		return f"{local}[{placement.array_count}]"
	if placement.sized_by is not None:
		return f"{local}[{placement.sized_by}]"
	# ...and the same array with its count written as arithmetic, which came
	# out bare: `a[n]` beside `b`, for two members of the same kind, in the
	# column a reader identifies fields by. The Size column has said
	# `[n + 1]` for it all along, so the diagram named a scalar and the table
	# beside it named an array (invariant 69).
	if placement.size_expr is not None:
		# `size_shown`, not `size_expr`: the picture is for reading and the
		# stored form is parenthesised at every operator so that four host
		# compilers cannot disagree about it.
		return f"{local}[{placement.size_shown or placement.size_expr}]"
	return local


def _diagram(struct: ResolvedStruct) -> list[str]:
	"""Rows of `_row_width` bits, in the RFC 791 convention.

	Cells accumulate into the row they belong to and the row is emitted once it
	is full, because a row is one line however many fields share it -- which is
	the entire point of drawing bit-packed fields this way.
	"""
	# Not a `parameter`, which occupies no bytes: it sits at the offset of
	# the member after it, and was drawn there as a field of its own width
	# -- a pcap record's handed byte order as four bytes the record does
	# not have (26.972).
	members = [placement for placement in own_members(struct)
	           if placement.offset_bits is not None
	           and not placement.parameter]
	if not members:
		return []

	width = _row_width(struct)
	lines: list[str] = [*_ruler(width), _rule(width)]
	row: list[tuple[int, str]] = []		# (bits, label), left to right

	def flush() -> None:
		"""Emit the row under construction, padding a partial one."""
		if not row:
			return
		filled = sum(bits for bits, _ in row)
		if filled < width:
			row.append((width - filled, ""))
		lines.append("|" + "|".join(_cell(text, bits) for bits, text in row) + "|")
		lines.append(_rule(width))
		row.clear()

	at = 0
	for placement in members:
		start = placement.offset_bits
		assert start is not None

		if start > at:
			_place(row, flush, width, at, start - at, "unused")
			at = start

		# One question, asked once: does this member have a single size? It
		# used to enumerate three ways of not having one -- sized by a field,
		# zero bits, delimited -- which missed two more. A `while` run was
		# drawn as a one-byte box, and a variant reached the right branch only
		# because its smallest arm happens to be empty; one whose smallest arm
		# were two bytes would have been drawn as a two-byte field.
		if not placement.is_fixed_size:
			# A variable member starting mid-row takes the rest of that row.
			# Flushing first would pad it with blanks, which reads as unused
			# space exactly where the member actually begins.
			name   = _label(struct, placement)
			filled = sum(bits for bits, _ in row)
			if row and filled < width:
				row.append((width - filled, name))
			flush()
			lines.extend(_slanted(name, width))
			continue

		bits = placement.size_bits
		name = _label(struct, placement)

		# Whole rows and more than one of them: a box with the name in the
		# middle, rather than the same name repeated on every line.
		if start % width == 0 and bits % width == 0 and bits > width:
			flush()
			lines.extend(_tall(name, bits // width, width))
		else:
			_place(row, flush, width, start, bits, name)

		at = start + bits

	flush()
	return lines


def _register_bits(struct: ResolvedStruct,
		placement: Placement) -> tuple[int, int] | None:
	"""A register field's lowest and highest bit, as its datasheet numbers
	them: bit 0 the word's least significant, whatever `bit_order` says
	about where a field's offset counts from."""
	register = struct.layout.register
	if register is None or placement.offset_bits is None \
			or placement.size_bits is None:
		return None
	low = placement.offset_bits
	if placement.bit_order is ast.BitOrder.MSB_FIRST:
		low = register.width - placement.offset_bits - placement.size_bits
	return low, low + placement.size_bits - 1


def _register_diagram(struct: ResolvedStruct) -> list[str]:
	"""A register as its datasheet draws it: the highest bit at the left.

	The RFC 791 ruler puts the first bit on the wire at column 0, which is
	right for a message and wrong for a word: a `bit_order lsb_first`
	register drew bit 0 under column 0 of the same ruler a message draws
	its MSB under, so BUSY at bit 30 appeared where a reader of the
	message diagrams beside it expected bit 1 (openmlx4, inbox
	20261205T1938Z; 26.1259). Numbered from the top bit down, as every
	register map is, the two cannot be read for each other.
	"""
	register = struct.layout.register
	assert register is not None
	width = min(register.width, 32)
	cells: list[tuple[int, int, str]] = []		# (from the left, bits, name)
	for placement in own_members(struct):
		bits = _register_bits(struct, placement)
		if bits is None:
			continue
		low, high = bits
		cells.append((register.width - 1 - high, high - low + 1,
		              _label(struct, placement)))
	if not cells:
		return []
	cells.sort()

	lines: list[str] = []
	row: list[tuple[int, str]] = []
	drawn = [0]		# rows emitted, each with its own ruler

	def flush() -> None:
		if not row:
			return
		top = register.width - 1 - drawn[0] * width
		numbers = [top - column for column in range(width)]
		# The tens digit where it changes, read left to right as the
		# numbers fall: over bit 31, 29, 19 and 9 of a 32-bit word.
		tens = " ".join(str(n // 10) if column == 0 or n % 10 == 9 else " "
		                for column, n in enumerate(numbers))
		lines.extend([" " + tens.rstrip(),
		              " " + " ".join(str(n % 10) for n in numbers),
		              _rule(width),
		              "|" + "|".join(_cell(text, bits) for bits, text in row)
		              + "|",
		              _rule(width)])
		drawn[0] += 1
		row.clear()

	at = 0
	for left, wide, name in cells:
		if left > at:
			_place(row, flush, width, at, left - at, "unused")
		_place(row, flush, width, left, wide, name)
		at = left + wide
	if at < register.width:
		_place(row, flush, width, at, register.width - at, "unused")
	flush()
	return lines


def _place(row: list[tuple[int, str]], flush: Callable[[], None], width: int,
		start: int, bits: int, name: str) -> None:
	"""Add a member to the row being built, splitting it at row boundaries."""
	remaining = bits
	at        = start
	first     = True

	while remaining > 0:
		take = min(width - at % width, remaining)

		# A continuation says so before it says which member it continues:
		# where the box is too narrow for both, the marker is the half a
		# reader needs, and the member above it is right there.
		if first:
			label = name
		else:
			label = f"{name} (cont.)"
			if len(label) > 2 * take - 1:
				label = "(cont.)"
		row.append((take, label))
		at        += take
		remaining -= take
		first      = False

		if at % width == 0:
			flush()


def _ruler(width: int) -> list[str]:
	tens = " ".join(str(bit // 10) if bit % 10 == 0 else " " for bit in range(width))
	ones = " ".join(str(bit % 10) for bit in range(width))
	return [" " + tens.rstrip(), " " + ones]


def _rule(width: int) -> str:
	return "+" + "-+" * width


def _cell(text: str, bits: int) -> str:
	"""A member's own space between two borders: two characters to a bit, less one.

	A label that does not fit is cut, and the cut is *marked*. It was silent,
	so `cell_count (cont.)` in a fifteen-character box came out as
	`cell_count (con` -- a field name that is not any field's name, in the one
	artifact whose whole purpose is that somebody implements from it. The
	table below the diagram carries the full name; the diagram says when it is
	not showing it.
	"""
	room = 2 * bits - 1
	if len(text) > room:
		# A narrow box gets a prefix and no marker, which is the convention
		# RFC 791 uses for its own one-bit flags: `R`, `D`, `M`, and the
		# reader looks below. There is no room for a marker there and a
		# lone `~` says less than a letter does.
		#
		# A box with room gets the marker, because a name that is *nearly*
		# right is the one a reader retypes. `cell_count (cont.)` came out as
		# `cell_count (con`, which is not any field's name.
		text = text[:room - 1] + "~" if room >= 4 else text[:room]
	return text.center(room)


def _tall(name: str, rows: int, width: int) -> list[str]:
	"""A member occupying whole rows: one box, named in the middle."""
	blank  = "|" + " " * (2 * width - 1) + "|"
	titled = "|" + _cell(name, width) + "|"
	middle = rows // 2

	return [titled if row == middle else blank for row in range(rows)] + [_rule(width)]


def _slanted(name: str, width: int) -> list[str]:
	"""A member with no fixed extent, in the convention RFCs use for one."""
	return ["/" + _cell(name, width) + "/",
	        "/" + _cell("(variable)", width) + "/",
	        _rule(width)]


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------


def _table(struct: ResolvedStruct, fmt: str) -> list[str]:
	"""What the diagram cannot say: types, constraints and byte order."""
	# `is_own_member`, not a second spelling of it. This filtered
	# `element` and tested the path shape, which is two of the three
	# things that predicate does and misses `authenticated`: such a
	# region names bytes its members already own and consumes none
	# itself, so listing it beside them put the same bytes in the table
	# twice. An eight-byte struct's Size column summed to twelve, and
	# the diagram directly above -- which is drawn from a partition and
	# so cannot include it -- disagreed with the table under it (26.531).
	rows = [_row(struct, entry.placement) for entry in struct.entries
	        if is_own_member(struct, entry.placement)]
	if not rows:
		return []

	headers = ("Field", "Offset", "Size", "Type", "Notes")
	if fmt == "markdown":
		lines = ["| " + " | ".join(headers) + " |",
		         "|" + "|".join(["---"] * len(headers)) + "|"]
		lines.extend("| " + " | ".join(row) + " |" for row in rows)
		return lines

	widths = [max(len(headers[i]), max(len(row[i]) for row in rows))
	          for i in range(len(headers))]
	lines  = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))),
	          "  ".join("-" * widths[i] for i in range(len(headers)))]
	lines.extend("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip()
	             for row in rows)
	return [line.rstrip() for line in lines]


def _regions(struct: ResolvedStruct, fmt: str) -> list[str]:
	"""The named spans a tag can cover, and how far each one reaches.

	Its own section because a region is not a field. The table above
	partitions the struct -- every byte once, and its Size column sums to
	the struct's own -- and an `authenticated` region names bytes its
	members already own, so listing it there put the same bytes in twice
	and made an eight-byte struct sum to twelve (26.531).

	What that cost was the extent: a reader could no longer see how far
	`body` reaches without adding up the members inside it. This gives it
	back where the arithmetic is not a partition, which is what the field
	table's header promises and this one does not.

	All three kinds, and they deliberately OVERLAP the table above: a
	`sealed` or `coded` region is bytes on the wire and appears in both,
	an `authenticated` one only here. A section that showed the third
	kind alone would be a "Regions" heading that omits most regions.
	"""
	# The dotted path, NOT `is_own_member`: that predicate excludes an
	# `authenticated` region by kind, and such a region is exactly what
	# this section exists to show. `traverse.coded_spans` declines it for
	# the same reason and says so, which is why this says so too -- the
	# sweep that found `_table` reimplementing the predicate would
	# otherwise flag this line as the next instance of it (26.537).
	held = [entry.placement for entry in struct.entries
	        if entry.placement.kind in ("authenticated", "sealed", "coded")
	        and "." not in local_name(struct, entry.placement)]
	if not held:
		return []

	rows = [(_label(struct, one), _offset(one), _size(one),
	         one.kind, ", ".join(one.covered_by) or "-")
	        for one in held]
	headers = ("Region", "Offset", "Size", "Kind", "Covered by")

	if fmt == "markdown":
		lines = ["| " + " | ".join(headers) + " |",
		         "|" + "|".join(["---"] * len(headers)) + "|"]
		lines.extend("| " + " | ".join(row) + " |" for row in rows)
		return lines

	widths = [max(len(headers[i]), max(len(row[i]) for row in rows))
	          for i in range(len(headers))]
	lines  = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))),
	          "  ".join("-" * widths[i] for i in range(len(headers)))]
	lines.extend("  ".join(row[i].ljust(widths[i])
	                       for i in range(len(headers))).rstrip()
	             for row in rows)
	return [line.rstrip() for line in lines]


def _row(struct: ResolvedStruct, placement: Placement) -> tuple[str, ...]:
	# A `parameter` is the caller's, not the message's: no offset and no
	# bytes. Listed at offset 0 with its type's width, a pcap record read
	# as a struct whose first four bytes are a byte order (26.972).
	if placement.parameter:
		return (_label(struct, placement), "-", "argument",
		        placement.type_name or "-",
		        "; ".join(_notes(placement)) or "")
	# A register field by its bit numbers, as the diagram above it draws
	# them: `0.6` was byte 0 bit 6 counted in whichever order `bit_order`
	# set, which a register map never says (26.1259).
	bits = _register_bits(struct, placement)
	offset = (_offset(placement) if bits is None
	          else f"bit {bits[0]}" if bits[0] == bits[1]
	          else f"bits {bits[1]}..{bits[0]}")
	return (
		_label(struct, placement),
		offset,
		_size(placement),
		placement.type_name or "-",
		"; ".join(_notes(placement)) or "",
	)


def _offset(placement: Placement) -> str:
	if placement.offset_bits is None:
		return "dynamic"
	if placement.offset_bits % BITS_PER_BYTE == 0:
		return str(placement.offset_bits // BITS_PER_BYTE)
	return f"{placement.offset_bits // BITS_PER_BYTE}.{placement.offset_bits % BITS_PER_BYTE}"


def _stride(placement: Placement) -> str:
	"""How wide one element is, where a count alone would not say.

	Nothing for a byte element, where the count *is* the byte count, and for
	an element of a struct type, whose name the Type column carries.
	"""
	if not indexed_elements(placement):
		return ""
	if bit_run(placement):
		wide = placement.element_bits
		return f" x {wide} bit" + ("s" if wide != 1 else "")
	return f" x {element_bytes(placement)} bytes"


def _size(placement: Placement) -> str:
	# A lead is part of what the member occupies, so it belongs in the
	# column somebody sizes a buffer from -- and it is unbounded, which is
	# the fact a reader most needs and the one a byte count cannot carry.
	if placement.skip:
		# Named here too, and for the same reason: a member preceded by
		# whitespace frames differently from one that is not, and WHICH
		# bytes may stand there is what somebody sizing a buffer or writing
		# a parser has to know.
		return (f"{_byte_set(placement.skip)} + "
		        + _size_without_lead(placement))
	return _size_without_lead(placement)


def _size_without_lead(placement: Placement) -> str:
	if placement.delimiters:
		# What a reader needs is where it stops, not how many bytes the
		# delimiter takes -- which is what the fixed-size branch below
		# reported, and it is the one number nobody wants.
		shown = " or ".join(render_delimiter(one).strip("`")
		                    for one in placement.delimiters)
		# "to" against "up to": the first says the delimiter is inside the
		# member and the second that it is not, which is the whole
		# difference between `until` and `before` and is what a reader of
		# this column is sizing a buffer against.
		word = "to" if placement.delimiter_consumed else "up to"
		if placement.delimiter_cap is not None:
			return f"{word} {shown}, max {placement.delimiter_cap}"
		return f"{word} {shown}"
	# The count is in elements, and this column is otherwise in bytes: a
	# constant array two rows down says "8 bytes" for four `u16`s. So `[n]`
	# beside a `u16` read as n bytes, and half the array was invisible to
	# somebody sizing a buffer from the table. The two coincide for a byte
	# element, which is every data-sized array anybody had written.
	if placement.sized_by is not None:
		return f"[{placement.sized_by}]{_stride(placement)}"
	if placement.size_expr is not None and placement.array_count is None:
		# The same question `sized_by` answers, for a length written as
		# arithmetic rather than as a bare field reference. Without it this
		# fell to the fixed-size branch below and printed the *minimum* --
		# "0 bytes" for a payload that is `nla_len - 4`, beside a diagram
		# saying "(variable)". Three constructs above have their own comment
		# recording this same mistake; the fourth is here because the
		# predicate was `sized_by` rather than `traverse.data_sized`.
		return (f"[{placement.size_shown or placement.size_expr}]"
		        f"{_stride(placement)}")
	if placement.kind == "variant" and placement.discriminant is not None:
		# The fixed-size branch below reported `size_bits`, which for a
		# variant is the *smallest* arm -- printed as "0 bytes" beside a
		# diagram saying "(variable)", in a column where every other variable
		# member says how its length is decided. A true number answering a
		# question nobody asked, which is the `array_count` lesson again.
		return f"by {placement.chosen_by}"
	if placement.repeat_while is not None:
		return f"while {placement.repeat_shown or placement.repeat_while}"
	if placement.size_bits % BITS_PER_BYTE:
		bits = placement.size_bits
		return f"{bits} bit" if bits == 1 else f"{bits} bits"
	return _bytes(placement.size_bits // BITS_PER_BYTE)


#: Attributes this module says in words rather than passing through.
RENDERED_IN_PROSE = ("since", "trim")


#: Whitespace bytes a reader would rather see named than in hex. A document
#: is read by somebody implementing the format, and `20 09 0d 0a` asks them
#: to decode four numbers to learn that a newline counts.
WHITESPACE_NAMES = {0x20: "space", 0x09: "tab", 0x0D: "CR", 0x0A: "LF",
                    0x0B: "VT", 0x0C: "FF"}


def _byte_set(values: "Sequence[int]") -> str:
	"""A set of bytes, named where a name exists and hex otherwise."""
	return ", ".join(WHITESPACE_NAMES.get(one, f"0x{one:02X}")
	                 for one in values)


def _notes(placement: Placement) -> list[str]:
	notes = []
	scalar = placement.scalar
	if scalar is not None and scalar.is_fixed_point:
		notes.append(f"fixed point, /{scalar.scale}")
	if scalar is not None and scalar.is_bcd:
		notes.append(f"{scalar.digits} packed digits, 0 to {scalar.decimal_max}")
	# Byte order is a property of a multi-byte *number*, and the test was the
	# member's total width -- so a two-byte marker, a four-byte address and a
	# 110-byte nested struct all carried it. `bmp.signature` is the sharpest
	# case: its own comment says it is bytes rather than a `u16` so that its
	# value does not depend on byte order, and the document said it did.
	#
	# The element's width is the question, which also keeps the note where it
	# belongs on `u16 samples[4]`. A number written as digits has no byte
	# order at all: the bytes are characters, and `repr = TextConverted` is
	# the axis saying so.
	if placement.marker is not None and placement.kind != "marker" \
			and scalar is not None and scalar.bits > BITS_PER_BYTE:
		# A field whose byte order the *message* decides. The column said
		# nothing, which reads as host order beside every neighbour that names
		# one -- and the fact a reader most needs about such a field is which
		# other field to read first.
		notes.append(f"byte order from {placement.marker}")
	elif placement.endian is not None and placement.radix is None \
			and scalar is not None and not scalar.is_bit_packed \
			and scalar.bits > BITS_PER_BYTE:
		notes.append(f"{placement.endian.value} endian")
	for attr in placement.attrs:
		# Skip the ones rendered in prose above. `since = 2` and "from version
		# 2" in one row is the same fact twice, and a reader who sees a
		# document repeat itself starts skimming it.
		if attr.name in RENDERED_IN_PROSE:
			continue
		notes.append(attr.name if attr.value is None
		             else f"{attr.name} = {_attr_value(attr)}")
	# `[trim]` with the bytes it removes, not the bare word. Which bytes is
	# the whole of what a reader needs: `trim` alone cannot tell them
	# whether a trailing newline is part of the value, and the answer is
	# the file's own `whitespace` rather than a constant (26.300). The wire
	# signature had the same omission and lost it for the same reason.
	if placement.trimmed:
		notes.append("trim: " + _byte_set(placement.trim_set))
	if placement.covered_by:
		notes.append("covered by " + ", ".join(placement.covered_by))
	if placement.radix is not None:
		base = {8: "octal digits", 10: "decimal digits",
		        16: "hexadecimal digits",
		        ast.BYTES: "one number, its high byte first",
		        ast.BYTES_LOW: "one number, its low byte first"}.get(
			placement.radix, f"base {placement.radix} digits")
		notes.append(base)
		# Where the digits stop is part of the encoding (26.948): somebody
		# writing an encoder from this table needs to know `644` and a NUL
		# is a spelling a reader accepts.
		if placement.radix_padded:
			notes.append("the digits end at a NUL or a space")
	if placement.since is not None:
		notes.append(f"from version {placement.since}")
	if placement.derived_by is not None:
		# The half of section 16.1 a reader of this table most needs. The
		# fields an invariant *reads* already showed up here, through
		# `covered_by`, so the dependency was documented from one end only --
		# and the end that was missing is the one somebody writing an encoder
		# from this table has to know about, because it says the value is not
		# theirs to choose.
		notes.append(f"derived: {placement.derived_by} computes it")
	if placement.sealed_by is not None:
		notes.append(f"sealed by {placement.sealed_by}")
	return notes


def _attr_value(attr: ast.Attr) -> str:
	"""The attribute's value as a user wrote it.

	Through the unparser rather than `str()`: an expression node is a dataclass
	holding its own span, and its span holds the whole source file, so the
	default repr renders the entire schema into one table cell.
	"""
	if attr.raw is not None:
		return str(attr.raw)
	return "" if attr.value is None else expr_to_source(attr.value)

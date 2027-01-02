"""Render an AST back to situ source.

Exists so "dump-ast round-trips example 5.1 exactly" (project.md section 26.1)
is a property that can be tested rather than eyeballed: parsing, unparsing and
reparsing must reach the same tree.

Output follows the project's own conventions -- tabs for structural indent,
spaces for alignment within a level -- because the same renderer will be the
starting point for `situc doc`.
"""

from __future__ import annotations

from dataclasses import replace

from situc import ast, namespaces
from situc.types import BITS_PER_BYTE, pinned_shown

# Loosest first, matching parser.PRECEDENCE. A child is parenthesised only when
# it binds more loosely than its parent, so the output stays readable and still
# reparses to an identical tree.
_BINDING = {
	"||": 0, "&&": 1, "|": 2, "^": 3, "&": 4,
	"==": 5, "!=": 5,
	"<": 6, ">": 6, "<=": 6, ">=": 6,
	"<<": 7, ">>": 7,
	"+": 8, "-": 8,
	"*": 9, "/": 9, "%": 9,
}

_UNARY_BINDING = 10
_ATOM_BINDING  = 99

_COMPARISONS   = ("==", "!=", "<", ">", "<=", ">=")


def step_to_source(step: ast.SequenceStep) -> str:
	"""One step of a `sequence`, as written and without its `;`."""
	fields = ", ".join(str(held) for held in step.fields)
	return (f"{step.action} {step.register}"
	        + (f" [{fields}]" if fields else "")
	        + (f" where ({expr_to_source(step.where)})"
	           if step.where is not None else "")
	        + (f" max {step.bound}" if step.bound is not None else ""))


def use_to_source(use: ast.SequenceUse) -> str:
	"""A sequence's use, with its conditions (26.1315), without its `;`."""
	if not use.conditions:
		return use.name
	said = []
	for condition in use.conditions:
		fields = ", ".join(str(held) for held in condition.fields)
		said.append(condition.register
		            + (f" [{fields}]" if fields else "")
		            + (f" where ({expr_to_source(condition.where)})"
		               if condition.where is not None else ""))
	return f"{use.name} [{', '.join(said)}]"


def items_to_source(items: tuple[ast.SequenceItem, ...],
		depth: int) -> list[str]:
	"""A sequence's items as written, one statement a line (26.1272)."""
	pad   = "\t" * depth
	lines: list[str] = []
	for item in items:
		if isinstance(item, ast.SequenceStep):
			lines.append(f"{pad}{step_to_source(item)};")
		elif isinstance(item, ast.SequenceUse):
			lines.append(f"{pad}{use_to_source(item)};")
		elif isinstance(item, ast.SequenceAny):
			lines += [f"{pad}any {{",
			          *[f"{pad}\t{step_to_source(step)};"
			            for step in item.steps], f"{pad}}}"]
		elif isinstance(item, ast.SequenceRepeat):
			lines += [f"{pad}repeat {{",
			          *items_to_source(item.items, depth + 1), f"{pad}}}"]
		else:
			for number, branch in enumerate(item.branches):
				lines += [f"{pad}{'either' if number == 0 else 'or'} {{",
				          *items_to_source(branch, depth + 1), f"{pad}}}"]
	return lines


def unparse(schema: ast.Schema) -> str:
	"""Render a schema as source that reparses to the same tree.

	Namespaces were flattened away at parse time, so they are reconstructed
	here from the qualified names: a run of declarations sharing one becomes a
	block again, with the qualification stripped back off inside it. That is
	what keeps the round-trip property true for a namespaced schema rather than
	true only for a flat one.
	"""
	lines: list[str] = []
	previous: str | None = None

	# As written: a `from` is printed as the author wrote it and not as the
	# parameters it was threaded through (26.1608).
	written = schema.as_written if schema.as_written is not None \
		else schema.decls
	for namespace, decls in _by_namespace(written):
		if namespace:
			if lines:
				lines.append("")
			lines.append(f"namespace {namespace} {{")
			lines.extend(_indent(_render(
				[namespaces.unqualify(decl, namespace) for decl in decls])))
			lines.append("}")
			previous = "block"
			continue

		for decl in decls:
			group = _group(decl)
			# One-line declarations of the same kind cluster; blocks always
			# stand apart, and so does a change of kind.
			if previous is not None and (group != previous or group == "block"):
				lines.append("")
			lines.extend(decl_lines(decl))
			previous = group

	return "\n".join(lines) + "\n"


def _render(decls: list[ast.Decl]) -> list[str]:
	lines: list[str] = []
	for index, decl in enumerate(decls):
		if index:
			lines.append("")
		lines.extend(decl_lines(decl))
	return lines


def _indent(lines: list[str]) -> list[str]:
	return [f"\t{line}" if line else line for line in lines]


def _by_namespace(decls: list[ast.Decl]) -> list[tuple[str, list[ast.Decl]]]:
	"""Consecutive declarations grouped by the namespace they were written in.

	Consecutive, not gathered: a schema that opened a namespace twice wrote two
	blocks, and rendering them as one would change the source it came from more
	than it has to.
	"""
	grouped: list[tuple[str, list[ast.Decl]]] = []

	for decl in decls:
		namespace = namespaces.namespace_of(getattr(decl, "name", ""))
		# An `impl` stands behind its codec, and one that parted the block
		# left a pipeline's stages in another (26.2123). By itself it is no
		# block, which has to declare something.
		if isinstance(decl, ast.ImplDecl) and grouped and grouped[-1][0] \
				== namespaces.namespace_of(decl.codec):
			namespace = grouped[-1][0]
		if grouped and grouped[-1][0] == namespace:
			grouped[-1][1].append(decl)
		else:
			grouped.append((namespace, [decl]))

	return grouped


def _group(decl: ast.Decl) -> str:
	if isinstance(decl, (ast.TargetDirective, ast.EndianDirective,
	                     ast.BitOrderDirective, ast.EncodingDirective,
	                     ast.ImportDirective, ast.StrictnessDirective)):
		return "directive"
	if isinstance(decl, ast.ConstDecl):
		return "const"
	if isinstance(decl, ast.Requirement):
		return "requirement"
	return "block"


def decl_lines(decl: ast.Decl) -> list[str]:
	if isinstance(decl, ast.TargetDirective):
		# `append` is part of the directive, not decoration: it says the
		# message may grow at its end, which is what lets a coverage run to
		# EOF. Dropped here, and nothing noticed because PNG is the tree's
		# first `target file append` -- an unparser that loses a word can
		# only be caught by a schema that uses it (26.244).
		grows = " append" if decl.append else ""
		return [f"target {decl.kind.value}{grows};"]

	if isinstance(decl, ast.EndianDirective):
		return [f"endian {decl.endian.value};"]

	if isinstance(decl, ast.BitOrderDirective):
		return [f"bit_order {decl.bit_order.value};"]

	if isinstance(decl, ast.EncodingDirective):
		return ["encoding " + " | ".join(decl.encodings) + ";"]

	if isinstance(decl, ast.WhitespaceDirective):
		return ["whitespace " + _byte_set_to_source(decl.values,
		                                            decl.shown) + ";"]

	if isinstance(decl, ast.ImportDirective):
		where = "std " if decl.library else ""
		return [f'import {where}"{_escape(decl.path)}";']

	if isinstance(decl, ast.StrictnessDirective):
		return [f"strictness = {decl.strictness.value};"]

	if isinstance(decl, ast.ConstDecl):
		return [f"const {decl.name} = {expr_to_source(decl.value)};"]

	if isinstance(decl, ast.GrammarDecl):
		return [f"grammar {decl.name} = {expr_to_source(decl.pattern)};"]

	if isinstance(decl, ast.EnumDecl):
		return _enum_lines(decl)

	if isinstance(decl, ast.TokensDecl):
		return _tokens_lines(decl)

	if isinstance(decl, ast.PolicyDecl):
		return [f"policy {decl.name} {{ {', '.join(decl.words)} }}"]

	if isinstance(decl, ast.RegistryDecl):
		lines = [f"registry {decl.name} {{"]
		for entry in decl.entries:
			summary = ("" if entry.summary is None
			           else f' "{_escape(entry.summary)}"')
			lines.append(f'\t"{_escape(entry.key)}" : {entry.type_name}'
			             f"{_attrs_to_source(entry.attrs)}{summary};")
		lines.append("}")
		return lines

	if isinstance(decl, ast.StructDecl):
		return _struct_lines(decl)

	if isinstance(decl, ast.VarintDecl):
		lines = [f"varint_type {decl.name} {{",
		         f"\tencoding = {decl.encoding.value};"]
		if decl.transform is not None \
				and decl.encoding is not ast.VarintEncoding.SLEB128:
			lines.append(f"\ttransform = {decl.transform.value};")
		lines.append(f"\tmax_bits = {decl.max_bits};")
		if decl.prefix is not None:
			lines.append(f"\tprefix = {decl.prefix};")
		if decl.declared_max_bytes is not None:
			lines.append(f"\tmax_bytes = {decl.declared_max_bytes};")
		if decl.minimal:
			lines.append("\tminimal;")
		lines.append("}")
		return lines

	if isinstance(decl, ast.EndianMarkerDecl):
		return [
			f"endian_marker {decl.name} : {decl.backing.name} {{",
			*(f"\t{order} = {expr_to_source(one)},"
			  for order in ("little", "big")
			  for one in decl.literals(order)),
			"}",
		]

	if isinstance(decl, ast.CodecDecl):
		return _codec_lines(decl)

	if isinstance(decl, ast.ImplDecl):
		if decl.kind is ast.ImplKind.EXTERN:
			return [f'impl {decl.codec} extern "{_escape(decl.symbol or "")}";']
		return [f"impl {decl.codec} derived;"]

	if isinstance(decl, ast.Requirement):
		return [f"{decl.kind.value} {expr_to_source(decl.expr)};"]

	if isinstance(decl, ast.Invariant):
		return [f"invariant {decl.derived} == {expr_to_source(decl.expr)};"]

	if isinstance(decl, ast.Follow):
		return [f"follow {expr_to_source(decl.run)} when "
		        f"({expr_to_source(decl.condition)}) at "
		        f"({expr_to_source(decl.offset)})"
		        f"{_attrs_to_source(decl.attrs)};"]

	if isinstance(decl, ast.Join):
		return [f"join {expr_to_source(decl.run)} when "
		        f"({expr_to_source(decl.condition)}) take "
		        f"({expr_to_source(decl.take)})"
		        f"{_attrs_to_source(decl.attrs)};"]

	if isinstance(decl, ast.When):
		# The text back in quotes, escaped the way the lexer reads it: a
		# message carrying a quote of its own round-trips or the schema this
		# prints is not the schema that was read (0051).
		text = decl.text.replace("\\", "\\\\").replace('"', '\\"')
		return [f"when {expr_to_source(decl.expr)} {decl.severity.value} "
		        f'{decl.name} "{text}";']

	if isinstance(decl, ast.Relation):
		params = ", ".join(f"{param.name}: {param.type_name}"
		                   for param in decl.params)
		return [f"relation {decl.name}({params})"
		        f"{_attrs_to_source(decl.attrs)} {{",
		        *[f"\tmust {expr_to_source(must.expr)};" for must in decl.body],
		        "}"]

	if isinstance(decl, ast.Identify):
		head = ("" if decl.param is None else
		        f"({decl.param.name}: {decl.param.type_name})")
		return [f"identify {decl.name}{head}{_attrs_to_source(decl.attrs)} {{",
		        *[f"\t{evidence_to_source(line)};" for line in decl.evidence],
		        "}"]

	if isinstance(decl, ast.Sequence):
		return [f"sequence {decl.name} {{",
		        *items_to_source(decl.steps, 1), "}"]

	if isinstance(decl, ast.Reassemble):
		return [f"reassemble {decl.name}({decl.param.name}: "
		        f"{decl.param.type_name}) by {decl.relation}"
		        f"{_attrs_to_source(decl.attrs)};"]

	if isinstance(decl, ast.Replay):
		return [f"replay {decl.name}({decl.param.name}: "
		        f"{decl.param.type_name}){_attrs_to_source(decl.attrs)};"]

	raise TypeError(f"cannot unparse {type(decl).__name__}")


def evidence_to_source(line: ast.Evidence) -> str:
	"""One line of an `identify`, without its semicolon (26.1124)."""
	if line.text is not None:
		return f"{line.role} text {line.text}"
	if line.extensions:
		return (f"{line.role} extension "
		        + ", ".join(f'"{one}"' for one in line.extensions))
	assert line.expr is not None
	return f"{line.role} {expr_to_source(line.expr)}"


def _codec_lines(decl: ast.CodecDecl) -> list[str]:
	"""A property signature, rendered as the section 13.2 vocabulary.

	Every property is written out, including the ones that were defaulted. A
	signature is the entire interface to the lattice, so a round-tripped one
	that dropped a silent default would say something different from what it
	came from.
	"""
	if decl.pipeline:
		# `codec framed = crc32 |> interleave_16 |> manchester_802_3;`. A
		# pipeline declares no properties at all -- they compose from the
		# stages (13.4) -- so rendering one as a property body states the
		# composed answer as though it had been written, and drops the stages
		# that produced it. `framed` came back with `expansion = +0` and no
		# stages, which is a different codec.
		return [f"codec {decl.name} = {' |> '.join(decl.pipeline)};"]

	lines = [f"codec {decl.name} {{"]
	# Before the properties, because that is where the schemas write them and
	# because they are the primitive's sizes rather than the lattice's
	# properties: `expansion` says nothing about the tag beside the ciphertext
	# (0038).
	if decl.tag_bytes is not None:
		lines.append(f"\ttag_bytes = {decl.tag_bytes};")
	if decl.nonce_bytes is not None:
		lines.append(f"\tnonce_bytes = {decl.nonce_bytes};")
	if decl.key_bytes is not None:
		lines.append(f"\tkey_bytes = {decl.key_bytes};")
	if decl.kernel is not None:
		lines.append(f"\tkernel = {kernel_to_source(decl.kernel)};")

	lines += [f"\t{codec_expansion(decl)};",
	          f"\tgranularity = {codec_granularity(decl)};"]

	if decl.seekable is ast.Seekable.NONE:
		lines.append("\tnot seekable;")
	else:
		lines.append(f"\tseekable = {codec_seekable(decl)};")

	for flag in ("systematic", "authenticated", "invertible", "deterministic",
	             "error_propagating"):
		if getattr(decl, flag):
			lines.append(f"\t{flag};")

	lines.append("}")
	return lines


def kernel_to_source(kernel: ast.Kernel) -> str:
	"""`stuffing(worst_case = 2, per = 1, unit = byte, code = slip)`.

	The family and its arguments, which are what name the code generated for
	a codec rather than merely its signature. Dropping them left 38 of
	`std/kernels.situ`'s codecs round-tripping into signatures with no kernel
	-- declarations that say what a transform costs and no longer say what it
	is.
	"""
	return f"{kernel.family.value}({_args_to_source(kernel.args)})"


def _added_to_source(bits: int) -> str:
	"""`+2` or `+5 bits`, whichever the growth is a whole number of.

	Bytes wherever they work, so every codec written before 0046 round-trips
	to the text it was written as. `+N bits` is the spelling a sub-byte code
	needs and nothing else writes.
	"""
	if bits % BITS_PER_BYTE == 0:
		return f"+{bits // BITS_PER_BYTE}"
	return f"+{bits} bits"


def codec_expansion(decl: ast.CodecDecl) -> str:
	if decl.expansion is ast.Expansion.PRESERVING:
		return "length_preserving"
	if decl.expansion is ast.Expansion.FIXED_ADD:
		return f"expansion = {_added_to_source(decl.expansion_add)}"
	if decl.expansion is ast.Expansion.UNBOUNDED:
		return "expansion = unbounded"

	assert decl.ratio is not None
	# The addend rides with the ratio (0048): a code that expands by `a/b`
	# and then appends `k` bytes says both, and a consumer sizes a buffer as
	# `len * a / b + k`. Omitted where it is zero, which is what every
	# declaration written before this one means.
	added = (f" {_added_to_source(decl.expansion_add)}"
	         if decl.expansion_add else "")
	return (f"expansion = {decl.expansion.value}"
	        f"({decl.ratio[0]}, {decl.ratio[1]}){added}")


def codec_seekable(decl: ast.CodecDecl) -> str:
	"""`blockwise(16)`, or the bare form, as `codec_granularity` below."""
	if decl.seekable_size is None:
		return decl.seekable.value
	return f"{decl.seekable.value}({decl.seekable_size})"


def codec_granularity(decl: ast.CodecDecl) -> str:
	"""`block(16)`, or the bare form.

	`block(any)` carries no size, so it renders as `block` and reparses to the
	same signature. The round-trip property is over the tree, not the text.
	"""
	if decl.granularity_size is None:
		return decl.granularity.value
	return f"{decl.granularity.value}({decl.granularity_size})"


def _tokens_lines(decl: ast.TokensDecl) -> list[str]:
	# No backing type and no width: a token set takes its extent from the
	# member's delimiter, so there is nothing here to round-trip (0055).
	head = f"tokens {decl.name}"
	if decl.case_insensitive:
		head += " [case_insensitive]"
	lines = [head + " {"]
	for member in decl.members:
		lines.append(f"\t{member.name} = {expr_to_source(member.value)},")
	if decl.default is not None:
		lines.append(f"\tdefault = {decl.default.value},")
	lines.append("}")
	return lines


def _enum_lines(decl: ast.EnumDecl) -> list[str]:
	# The width belongs to the backing type, because that is what it
	# describes: how wide one value of this enum is (0052). Dropping it
	# round-trips a byte-run enum into a scalar one whose arms are strings.
	width = "" if decl.width is None else f"[{decl.width}]"
	lines = [f"enum {decl.name} : {decl.backing.name}{width} {{"]
	for member in decl.members:
		lines.append(f"\t{member.name} = {expr_to_source(member.value)},")
	if decl.default is not None:
		lines.append(f"\tdefault = {decl.default.value},")
	lines.append("}")
	return lines


def _struct_lines(decl: ast.StructDecl) -> list[str]:
	if decl.register is not None:
		return _register_lines(decl, decl.register)

	header = f"struct {decl.name}{_attrs_to_source(decl.attrs)} {{"
	lines  = [header]
	# Each value where it was written: `after` counts the members before it
	# and is part of the tree, so a value moved to the end reparses as a
	# different struct. A member already reads a value's definition rather
	# than its name (26.1056), so where the value sits changes no member.
	start = 0
	for let in decl.lets:
		lines.extend(member_lines(decl.members[start:let.after], depth=1))
		lines.append(f"\tlet {let.type_ref.name} {let.name}"
		             f"{_attrs_to_source(let.attrs)} = "
		             f"{expr_to_source(let.shown)};")
		start = let.after
	lines.extend(member_lines(decl.members[start:], depth=1))
	lines.append("}")
	return lines


def _register_lines(decl: ast.StructDecl, register: ast.RegisterInfo) -> list[str]:
	"""A register renders as one, not as the struct it lowered to.

	A `register_block` does not come back: it declares scoped defaults and
	nothing else, so its registers reparse identically with the defaults
	written out on each. The round-trip property is over the tree.
	"""
	where = "" if register.address is None else f" @ 0x{register.address:02X}"
	lines = [f"register {decl.name}{where} {{",
	         f"	width        = {register.width};",
	         f"	access_width = {register.access_width};"]

	if register.volatile:
		lines.append("	volatile;")
	if register.no_rmw:
		lines.append("	no_rmw;")
	if register.reset is not None:
		lines.append(f"	reset        = {register.reset:#x};")

	lines.append("")
	lines.extend(member_lines(decl.members, depth=1))
	lines.append("}")
	return lines


def member_lines(members: tuple[ast.Member, ...], depth: int) -> list[str]:
	indent = "\t" * depth
	lines: list[str] = []

	for member in members:
		if isinstance(member, ast.PositionalBlock):
			lines.append(f"{indent}positional {{")
			lines.extend(member_lines(member.members, depth + 1))
			lines.append(f"{indent}}}")
		elif isinstance(member, ast.Indexed):
			lines.append(f"{indent}indexed({_args_to_source(member.args)}) {{")
			lines.extend(member_lines(member.members, depth + 1))
			lines.append(f"{indent}}}")
		elif isinstance(member, ast.Coded):
			lines.append(f"{indent}coded {member.name}"
			             f"({_codec_args(member.codec, member.args)})"
			             f"{_until_to_source(member.until)}"
			             f"{_covers_to_source(member.covers)}"
			             f"{_attrs_to_source(member.attrs)} {{")
			lines.extend(member_lines(member.members, depth + 1))
			lines.append(f"{indent}}}")
		elif isinstance(member, ast.Sealed):
			# `until` where `coded` puts it, which is where the parser
			# reads it. Omitting it here parsed, unparsed and reparsed to
			# a DIFFERENT tree -- the round trip is what noticed, and it
			# noticed because `edges.situ` carries the construct (26.535).
			lines.append(f"{indent}sealed{_region_name(member.name, 'sealed')}"
			             f"({_codec_args(member.codec, member.args)})"
			             f"{_until_to_source(member.until)}"
			             f"{_attrs_to_source(member.attrs)} {{")
			lines.extend(member_lines(member.members, depth + 1))
			lines.append(f"{indent}}}")
		elif isinstance(member, ast.Authenticated):
			lines.append(f"{indent}authenticated"
			             f"{_region_name(member.name, 'authenticated')}"
			             f"{_attrs_to_source(member.attrs)} {{")
			lines.extend(member_lines(member.members, depth + 1))
			lines.append(f"{indent}}}")
		elif isinstance(member, ast.Variant):
			lines.extend(_variant_lines(member, depth))
		else:
			lines.append(indent + member_to_source(member))

	return lines


def member_to_source(member: ast.Member) -> str:
	if isinstance(member, ast.Field):
		# `parameter` and `peek` first, because each is the member's KIND and
		# sits where
		# `reserved` and `preamble` do. Dropped here, the round-trip wrote
		# an ordinary member whose bytes the arm no longer owns -- caught
		# by the same test that caught `scaled` being written `decimal`,
		# which is what that test is for.
		parts = ["parameter " if getattr(member, "parameter", False) else "",
		         "peek " if getattr(member, "peek", False) else "",
		         _radix_to_source(getattr(member, "radix", None),
		                          bool(getattr(member, "scaled", False))),
		         member.type_ref.name,
		         _member_arguments_to_source(getattr(member, "arguments", ())),
		         " ", member.name,
		         _array_to_source(member.array) if member.tally is None
		         else f"[] {tally_to_source(member)}",
		         _skip_to_source(getattr(member, "skip", None)),
		         _until_to_source(getattr(member, "until", None)),
		         _while_to_source(getattr(member, "repeat", None))]
		if member.located is not None:
			parts.append(f" at {expr_to_source(member.located)}")
			if getattr(member, "located_from", None):
				parts.append(f" from {member.located_from}")
		from_end = getattr(member, "from_end", None)
		if from_end is not None:
			back = expr_to_source(from_end)
			parts.append(" at end" if back == "0" else f" at end - {back}")
		if member.pin is not None:
			parts.append(f" @ {expr_to_source(member.pin)}")
		parts.append(_attrs_to_source(member.attrs))
		parts.append(";")
		return "".join(parts)

	if isinstance(member, ast.MarkerField):
		return f"endian_marker {member.name}{_attrs_to_source(member.attrs)};"

	if isinstance(member, ast.Opaque):
		return (f"opaque {member.name} [{expr_to_source(member.size)}]"
		        f"{_attrs_to_source(member.attrs)};")

	if isinstance(member, ast.Tlv):
		return f"tlv {member.name} ({_args_to_source(member.args)});"

	if isinstance(member, ast.Reserved):
		# A preamble is a reserved run whose content is stated rather than
		# governed by a policy (0052), so it prints as what it was written
		# as. Printing it as `reserved` would round-trip to a run checked
		# for zeros -- the schema saying one thing and the tree another.
		if member.pinned is not None:
			return (f"preamble {member.type_ref.name}"
			        f"{_array_to_source(member.array)} = "
			        f'"{pinned_shown(member.pinned)}"'
			        f"{_attrs_to_source(member.attrs)};")
		# And a pad prints as what it was written as, for the same reason
		# one line up (0045): `reserved` would round-trip to a run with no
		# bounds, which is the schema saying one thing and the tree another.
		# The bounds are the whole of what the construct adds.
		keyword = ("reserved" if member.bounds is None
		           else f"pad_random({member.bounds[0]}, {member.bounds[1]})")
		return (f"{keyword} {member.type_ref.name}"
		        f"{_array_to_source(member.array)}"
		        f"{_attrs_to_source(member.attrs)};")

	if isinstance(member, ast.TagField):
		prefix = (f" prefix({member.prefix})"
		          if member.prefix is not None else "")
		# After `prefix`, which is where the parser reads it: the codec runs
		# over the prefix as well as this message's bytes (0053). Dropped
		# here at first, and the round trip caught it -- the same way it
		# caught `target file append`, and for the same reason: a clause no
		# schema used was a clause nothing round-tripped.
		codec = f" is {member.codec}" if member.codec else ""
		# `covers(before)` names no region and stands alone (26.1050), so
		# the tuple is empty and printing it alone dropped the clause: a
		# sum over the message ahead reparsed as a tag covering nothing.
		covers = (" covers(before)" if member.before
		          else " covers(after)" if member.after
		          else " covers(message)" if member.message
		          else _covers_to_source(member.covers))
		return (f"{member.kind.value} {member.type_ref.name}"
		        f"{_region_name(member.name, member.kind.value)}"
		        f"{_array_to_source(member.array)}{covers}"
		        f"{prefix}{codec}{_attrs_to_source(member.attrs)};")

	if isinstance(member, ast.Pad):
		return f"pad_to({member.to}){_attrs_to_source(member.attrs)};"

	raise TypeError(f"cannot unparse {type(member).__name__}")


def _region_name(name: str, default: str) -> str:
	"""A region's name, omitted where it is the one the parser would infer."""
	return "" if name == default else f" {name}"


def _covers_to_source(covers: tuple[str, ...]) -> str:
	return f" covers({', '.join(covers)})" if covers else ""


def _codec_args(codec: str, args: tuple[ast.Attr, ...]) -> str:
	rendered = _args_to_source(args)
	return f"{codec}, {rendered}" if rendered else codec


def switched_to_source(variant: ast.Variant) -> str:
	"""What a variant switches on, as its schema says it."""
	return variant.named or expr_shown(
		variant.written or variant.discriminant)


def case_to_source(arm: ast.VariantArm) -> str:
	"""The values of a `case`, as the schema says them: `1, 4 .. 7`."""
	assert arm.value is not None
	return ", ".join(
		expr_to_source(one.lo) + ("" if one.hi is None
		                          else f" .. {expr_to_source(one.hi)}")
		for one in arm.stands) or expr_to_source(arm.value)


def _variant_lines(variant: ast.Variant, depth: int) -> list[str]:
	indent = "\t" * depth
	sized  = ("" if variant.size is None
	          else f"[{expr_to_source(variant.size)}]")
	lines  = [f"{indent}variant {variant.name}{sized} switch "
	          f"({switched_to_source(variant)})"
	          f"{_attrs_to_source(variant.attrs)} {{"]

	for arm in variant.arms:
		label = ("default" if arm.value is None
		         else f"case {case_to_source(arm)}")
		if arm.is_error:
			lines.append(f"{indent}\t{label}: error;")
		elif arm.is_opaque:
			lines.append(f"{indent}\t{label}: opaque;")
		else:
			assert arm.member is not None
			lines.append(f"{indent}\t{label}: {member_to_source(arm.member)}")

	lines.append(f"{indent}}}")
	return lines


def _member_arguments_to_source(args: tuple[ast.Attr, ...]) -> str:
	"""`(block = hdr.block)`, or nothing for a member whose type takes none."""
	return f"({_args_to_source(args)})" if args else ""


def _args_to_source(args: tuple[ast.Attr, ...]) -> str:
	rendered = []
	for arg in args:
		if arg.raw is not None:
			rendered.append(f"{arg.name} = {arg.raw}")
		elif arg.value is None:
			rendered.append(arg.name)
		else:
			rendered.append(f"{arg.name} = {expr_to_source(arg.value)}")
	return ", ".join(rendered)


def _array_to_source(array: ast.ArraySpec | None) -> str:
	if array is None:
		return ""
	# The cap goes with the brackets, because that is where it was written
	# and the parser reads it there. `cap` is stored independently rather
	# than derived from anything already printed, so a round trip drops it
	# unless this renders it -- which is the rule 26.144's checklist states
	# and `Sealed.until` is the entry that paid for (0059).
	cap  = f" max {expr_to_source(array.cap)}" if array.cap is not None else ""
	size = expr_to_source(array.size) if array.size is not None else ""
	return f"[{size}]{cap}"


def tally_to_source(member: ast.Field) -> str:
	"""`until sum(slots) == count - 1` (26.1979)."""
	assert member.tally is not None and member.array is not None
	size = member.array.size
	assert isinstance(size, ast.Call)
	return (f"until sum({expr_to_source(member.tally.each)})"
	        f" {'==' if member.tally.exact else '>='}"
	        f" {expr_to_source(size.args[0])}")


def _attrs_to_source(attrs: tuple[ast.Attr, ...]) -> str:
	if not attrs:
		return ""
	rendered = ", ".join(
		attr.name if attr.value is None else f"{attr.name} = {expr_to_source(attr.value)}"
		for attr in attrs
	)
	return f" [{rendered}]"


def expr_to_source(expr: ast.Expr, *, explicit: bool = False) -> str:
	"""An expression as situ source.

	`explicit` parenthesises every operator but a chain of one `&&` or `||`,
	and exists because this text is not only read back by situ. `layout` carries a `while` predicate and a
	computed size as *source*, and each backend rewrites the leaf names and
	hands the rest to a host compiler -- which reparses it under its own
	precedence table.

	Situ's table is C's. Python's and Rust's are not: they bind `&`, `^` and
	`|` tighter than the comparisons, where situ and C bind them looser. So
	`kind & 3 == 2` is `kind & (3 == 2)` here and `(kind & 3) == 2` there --
	one schema, two meanings, in the four backends whose agreement is the
	whole claim. Python adds a second: it *chains* comparisons, so `a > b < c`
	is `(a > b) and (b < c)` and not `(a > b) < c`.

	Measured rather than reasoned: comparing situ's grouping against Python's
	reading of the same flat text finds 39 operator pairs that disagree. No
	committed schema writes one -- which is why nothing had noticed, and is
	26.37's observation about this language's operators over again.

	Every operator, rather than the pairs that are known to differ. A rule
	that parenthesises only where two named tables disagree has to be right
	about four languages and stay right; parentheses everywhere are correct
	in any language that has them, and the cost is a few characters in
	generated code nobody edits.
	"""
	return _expr(expr, parent_binding=0, explicit=explicit, wrap=False)


def expr_shown(expr: ast.Expr) -> str:
	"""An expression for somebody to read: a number of a table as the schema
	has it, `kbps[i]`, where `expr_to_source` has every number (26.2038)."""
	def named(node: ast.Expr) -> ast.Expr:
		if isinstance(node, ast.Lookup) and node.table:
			return ast.Index(node.span, ast.NameRef(node.span, node.table),
			                 named(node.args[0]))
		if isinstance(node, ast.Call):
			return replace(node, args=tuple(map(named, node.args)))
		if isinstance(node, ast.Unary):
			return replace(node, operand=named(node.operand))
		if isinstance(node, ast.Binary):
			return replace(node, left=named(node.left),
			               right=named(node.right))
		return node

	return expr_to_source(named(expr))


def _expr(expr: ast.Expr, parent_binding: int, explicit: bool = False,
		wrap: bool = True) -> str:
	if isinstance(expr, ast.IntLiteral):
		return expr.text

	if isinstance(expr, ast.CharLiteral):
		# `explicit` means "this text is going to a host compiler", which is
		# the flag the precedence note above is about -- and a character is
		# the other thing a host compiler spells differently. Rust reads
		# `','` as a `char` and Python as a `str`; neither compares to an
		# integer, and the schema's own answer is the number. So the number
		# is what crosses that boundary, and the character is what comes
		# back when situ prints its own source.
		if explicit:
			return str(expr.code)
		return f"'{_escape(expr.value, quote=chr(39))}'"

	if isinstance(expr, ast.StringLiteral):
		return f'"{_escape(expr.value)}"'

	if isinstance(expr, ast.NameRef):
		return expr.name

	if isinstance(expr, ast.Remaining):
		return "remaining"

	if isinstance(expr, ast.Access):
		return f"{_expr(expr.base, _ATOM_BINDING, explicit)}.{expr.name}"

	if isinstance(expr, ast.Index):
		inner = ("" if expr.index is None
		         else expr_to_source(expr.index, explicit=explicit))
		return f"{_expr(expr.base, _ATOM_BINDING, explicit)}[{inner}]"

	if isinstance(expr, ast.Quantified):
		return (f"{expr.kind}({expr.prior + ', ' if expr.prior else ''}"
		        f"{expr.var} in "
		        f"{expr_to_source(expr.run, explicit=explicit)}: "
		        + ", ".join(expr_to_source(one, explicit=explicit)
		                    for one in ast.stages(expr.body, expr.parts))
		        + ")")

	if isinstance(expr, ast.Call) and expr.name == ast.EACH \
			and not expr.args and not explicit:
		return ast.EACH
	if isinstance(expr, ast.Call) and expr.name == ast.ELEMENT:
		run, index, path = ast.element_parts(expr)
		if isinstance(index, ast.OnlyOne) and not explicit:
			return f"{_expr(run, _ATOM_BINDING)}.{path}"
		return (f"{_expr(run, _ATOM_BINDING, explicit)}"
		        f"[{expr_to_source(index, explicit=explicit)}]"
		        + (f".{path}" if path else ""))

	if isinstance(expr, ast.Call) and expr.name == ast.TABLE:
		return "{ " + ", ".join(map(expr_to_source, expr.args)) + " }"

	if isinstance(expr, ast.Call):
		args = ", ".join(expr_to_source(arg, explicit=explicit)
		                 for arg in expr.args)
		# A key of several members is written as the parser read it.
		return f"({args})" if expr.name == "tuple" else f"{expr.name}({args})"

	if isinstance(expr, ast.Unary):
		rendered = f"{expr.op}{_expr(expr.operand, _UNARY_BINDING, explicit)}"
		if explicit:
			return f"({rendered})" if wrap else rendered
		return _wrap(rendered, _UNARY_BINDING, parent_binding)

	if isinstance(expr, ast.Binary):
		binding  = _BINDING[expr.op]
		# A chain of `&&` or of `||` means the same in every host however it
		# is grouped, and is written flat: nested, a hundred terms were a
		# hundred parentheses deep, past what Python reads, and mypy took
		# twice as long for each (26.2083).
		chained  = expr.op in ("&&", "||") \
			and isinstance(expr.left, ast.Binary) and expr.left.op == expr.op
		# A comparison beside `&`, `^` or `|` is read only in parentheses,
		# and what reads a truth by name stands here written out.
		def beside(operand: ast.Expr, bound: int) -> int:
			return _ATOM_BINDING if expr.op in ("&", "^", "|") \
				and isinstance(operand, ast.Binary) \
				and operand.op in _COMPARISONS else bound

		left     = _expr(expr.left, beside(expr.left, binding), explicit,
		                 wrap=not chained)
		# The right operand of a left-associative operator needs a parenthesis
		# at equal binding, or `a - (b - c)` would reparse as `(a - b) - c`.
		right    = _expr(expr.right, beside(expr.right, binding + 1), explicit)
		rendered = f"{left} {expr.op} {right}"
		if explicit:
			# Not the outermost pair. Every *nested* operator is grouped, so
			# no host's precedence can regroup it -- and the outer one is
			# redundant by construction, because whatever encloses the whole
			# expression already delimits it. Rust says so: `-D unused-parens`
			# rejects `min(((a / 2) + 1))` and the suite compiles with
			# `-D warnings`.
			return f"({rendered})" if wrap else rendered
		return _wrap(rendered, binding, parent_binding)

	raise TypeError(f"cannot unparse {type(expr).__name__}")


def _wrap(rendered: str, binding: int, parent_binding: int) -> str:
	return f"({rendered})" if binding < parent_binding else rendered


#: `decimal`/`hex`/`octal`, by the radix the parser recorded (8.6.2).
#: `octal` was missing from 26.756 until 26.948's ustar example
#: round-tripped through here: an unknown radix rendered as nothing, so
#: `octal u32 mode[8]` came back a binary `u32[8]`. A radix this table
#: lacks is now a KeyError rather than a silent change of construct.
RADIX_KEYWORDS = {8: "octal", 10: "decimal", 16: "hex",
                  ast.BYTES: "number"}


def _radix_to_source(radix: int | None, scaled: bool = False) -> str:
	"""The keyword that put the digits there.

	`scaled` carries `radix = 10` beside it rather than instead of it
	(0056), so reading the radix alone renders it as `decimal` -- which
	round-trips into a different construct. The round-trip test is what
	said so, which is the whole reason that test exists.
	"""
	if scaled:
		return "scaled "
	return "" if radix is None else f"{RADIX_KEYWORDS[radix]} "


def _byte_set_to_source(values: tuple[int, ...],
		shown: tuple[str, ...]) -> str:
	"""`' ' | '\\t'` -- the set as the schema wrote it.

	The spelling rather than the bytes, for `_until_to_source`'s reason and
	with its fallback: a set that arrived without one is printed as escaped
	characters, and everything outside printable ASCII is escaped rather
	than emitted as the character its byte happens to be.
	"""
	if shown:
		return " | ".join(shown)
	return " | ".join(f"'{_escape(chr(one), quote=chr(39))}'"
	                  for one in values)


def _skip_to_source(skip: "ast.Skip | None") -> str:
	"""`skip`, or `skip ' ' | '\\t'` where the member named its own set.

	The bare form is printed bare. A schema that wrote `skip` against the
	file's `whitespace` said one thing in one place, and printing the
	expansion back at every member would turn one declaration into four
	copies of it -- the same round trip `Until.shown` exists to keep.
	"""
	if skip is None:
		return ""
	if skip.declared:
		return " skip"
	return " skip " + _byte_set_to_source(skip.values, skip.shown)


def _until_to_source(until: "ast.Until | None") -> str:
	"""`until "\\r\\n"`, and the cap where one was written.

	Absent entirely until an attribute-placement check found it: a delimited
	`decimal` field reprinted as a plain binary scalar, which parses, means
	something else, and says so nowhere. `quoted` and `escape` are not here
	because the grammar carries them as attributes, which are printed already.
	"""
	if until is None:
		return ""

	# Every alternative, as the schema wrote it. Round-tripping the BYTES
	# would print `","` for a schema that wrote `','` -- the same delimiter
	# and not the same source, and the spelling is the author's.
	body = " | ".join(until.shown) if until.shown else " | ".join(
		f'"{_escape(one.decode("latin-1"))}"' for one in until.delimiters)
	cap  = f" max {expr_to_source(until.cap)}" if until.cap is not None else ""
	word = "until" if until.consumed else "before"
	end  = " | end" if until.or_end else ""
	return f" {word} {body}{end}{cap}"


def _while_to_source(repeat: "ast.While | None") -> str:
	"""`while (cond)`, and the cap where one was written.

	Parenthesised for the reason the parser gives: the parentheses are what
	stop a following `max` reading as part of the condition. Absent until the
	round trip was compared over the tree rather than over the dump -- a
	`while` run reprinted as a bare array is a member the frame ends instead
	of the data, which parses and means something else.
	"""
	if repeat is None:
		return ""

	cap = f" max {expr_to_source(repeat.cap)}" if repeat.cap is not None else ""
	end = " | end" if repeat.or_end else ""
	return f" while ({expr_to_source(repeat.predicate)}){end}{cap}"


def _escape(text: str, quote: str = '"') -> str:
	"""Escaped for a literal delimited by `quote`.

	The two literals escape their own quote and not the other's: `'"'` is a
	character literal holding a double quote and needs no backslash, and
	writing one produces `\\"` inside single quotes, which the lexer refuses
	as an unknown escape. JSON's string delimiter is that character, so the
	round trip found it the first time a schema used one.
	"""
	out = []
	for char in text:
		if char == "\\" or char == quote:
			out.append("\\" + char)
		elif char == "\n":
			out.append("\\n")
		elif char == "\t":
			out.append("\\t")
		elif char == "\r":
			out.append("\\r")
		elif char == "\0":
			out.append("\\0")
		elif " " <= char <= "~":
			out.append(char)
		else:
			# Everything else is a byte with no printable spelling -- a SLIP
			# delimiter, a control character in a magic.
			#
			# The lexer would accept it raw: non-ASCII is refused outside a
			# string literal and permitted inside one. What refuses it is the
			# rule a level up, that situ source is ASCII, and the practical
			# consequence that several tools here read and write `.situ` with
			# the ascii codec and would fail on the byte rather than on
			# anything a reader could act on.
			out.append(f"\\x{ord(char):02X}")
	return "".join(out)

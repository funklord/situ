"""Render an AST as a stable structural dump.

This is what `situc dump-ast` prints. Spans are deliberately excluded: the dump
has to be comparable between a schema and the same schema reparsed from
unparsed source, which is how the phase 1 round-trip property is tested. It is
also the debugging aid called for in project.md section 21, so it is line-based
and diffable rather than nested punctuation.
"""

from __future__ import annotations

import dataclasses
import enum

from situc import ast
from situc.unparse import (case_to_source, evidence_to_source, expr_to_source, items_to_source,
                           tally_to_source,
                           switched_to_source)
from situc.versions import as_declared


def dump(schema: ast.Schema) -> str:
	lines = ["schema"]
	for decl in as_declared(schema).decls:
		lines.extend(_decl(decl, depth=1))
	return "\n".join(lines) + "\n"


def _indent(depth: int, text: str) -> str:
	return "\t" * depth + text


def _decl(decl: ast.Decl, depth: int) -> list[str]:
	if isinstance(decl, ast.TargetDirective):
		return [_indent(depth, f"target {decl.kind.value}")]

	if isinstance(decl, ast.EndianDirective):
		return [_indent(depth, f"endian {decl.endian.value}")]

	if isinstance(decl, ast.BitOrderDirective):
		return [_indent(depth, f"bit_order {decl.bit_order.value}")]

	if isinstance(decl, ast.EncodingDirective):
		return [_indent(depth, "encoding " + " | ".join(decl.encodings))]

	if isinstance(decl, ast.WhitespaceDirective):
		return [_indent(depth, "whitespace "
		                + " | ".join(decl.shown or
		                             tuple(hex(one) for one in decl.values)))]

	if isinstance(decl, ast.ImportDirective):
		where = "std " if decl.library else ""
		return [_indent(depth, f"import {where}{decl.path!r}")]

	if isinstance(decl, ast.StrictnessDirective):
		return [_indent(depth, f"strictness {decl.strictness.value}")]

	if isinstance(decl, ast.ConstDecl):
		return [_indent(depth, f"const {decl.name} = {expr_to_source(decl.value)}")]

	if isinstance(decl, ast.GrammarDecl):
		return [_indent(depth, f"grammar {decl.name} = "
		                       f"{expr_to_source(decl.pattern)}")]

	if isinstance(decl, ast.EnumDecl):
		return _enum(decl, depth)

	if isinstance(decl, ast.TokensDecl):
		return _tokens(decl, depth)

	if isinstance(decl, ast.PolicyDecl):
		return [_indent(depth, f"policy {decl.name} {{ "
		                       f"{', '.join(decl.words)} }}")]

	if isinstance(decl, ast.RegistryDecl):
		return _registry(decl, depth)

	if isinstance(decl, ast.StructDecl):
		return _struct(decl, depth)

	if isinstance(decl, ast.VarintDecl):
		detail = f"encoding={decl.encoding.value} max_bits={decl.max_bits}"
		if decl.transform is not None:
			detail += f" transform={decl.transform.value}"
		detail += f" minimal={'yes' if decl.minimal else 'no'}"
		return [_indent(depth, f"varint_type {decl.name} {detail}")]

	if isinstance(decl, ast.EndianMarkerDecl):
		return [
			_indent(depth, f"endian_marker {decl.name} : {decl.backing.name}"),
			*(_indent(depth + 1, f"{order} = {expr_to_source(one)}")
			  for order in ("little", "big") for one in decl.literals(order)),
		]

	if isinstance(decl, ast.CodecDecl):
		return _codec(decl, depth)

	if isinstance(decl, ast.ImplDecl):
		symbol = f" {decl.symbol!r}" if decl.symbol is not None else ""
		return [_indent(depth, f"impl {decl.codec} {decl.kind.value}{symbol}")]

	if isinstance(decl, ast.Requirement):
		return [_indent(depth, f"{decl.kind.value} {expr_to_source(decl.expr)}")]

	# An invariant is a declaration like any other and this dumper did not
	# know it, so `situc dump-ast` -- a debugging aid, and phase 1's own
	# deliverable -- died with a Python traceback on any schema carrying one.
	# `test/schema/edges.situ` has carried one since invariants landed, and
	# nothing ran the subcommand over it (26.35).
	if isinstance(decl, ast.Invariant):
		return [_indent(depth,
		                f"invariant {decl.derived} == {expr_to_source(decl.expr)}")]

	if isinstance(decl, ast.Join):
		bounds = ", ".join(f"{attr.name} = {expr_to_source(attr.value)}"
		                   for attr in decl.attrs if attr.value is not None)
		return [_indent(depth, f"join {expr_to_source(decl.run)}"),
		        _indent(depth + 1, f"when {expr_to_source(decl.condition)}"),
		        _indent(depth + 1, f"take {expr_to_source(decl.take)}"),
		        _indent(depth + 1, f"[{bounds}]")]

	if isinstance(decl, ast.Follow):
		bounds = ", ".join(f"{attr.name} = {expr_to_source(attr.value)}"
		                   for attr in decl.attrs if attr.value is not None)
		return [_indent(depth, f"follow {expr_to_source(decl.run)}"),
		        _indent(depth + 1, f"when {expr_to_source(decl.condition)}"),
		        _indent(depth + 1, f"at {expr_to_source(decl.offset)}"),
		        _indent(depth + 1, f"[{bounds}]")]

	if isinstance(decl, ast.When):
		# The severity and the name before the text, which is the order the
		# source reads in and the order a consumer cares about: the identity
		# is the contract and the sentence is a default (0051).
		return [_indent(depth, f"when {expr_to_source(decl.expr)}"),
		        _indent(depth + 1, f"{decl.severity.value} {decl.name}"),
		        _indent(depth + 1, f"\"{decl.text}\"")]

	if isinstance(decl, ast.Sequence):
		return [_indent(depth, f"sequence {decl.name}"),
		        *[_indent(depth + 1, line.strip().rstrip(";"))
		          for line in items_to_source(decl.steps, 0)
		          if line.strip() != "}"]]

	if isinstance(decl, ast.Identify):
		head = ("" if decl.param is None else
		        f"({decl.param.name}: {decl.param.type_name})")
		return [_indent(depth, f"identify {decl.name}{head}"),
		        *_attrs(decl.attrs, depth + 1),
		        *[_indent(depth + 1, evidence_to_source(line))
		          for line in decl.evidence]]

	if isinstance(decl, ast.Reassemble):
		return [_indent(depth, f"reassemble {decl.name}({decl.param.name}: "
		                       f"{decl.param.type_name}) by {decl.relation}"),
		        *_attrs(decl.attrs, depth + 1)]

	if isinstance(decl, ast.Replay):
		return [_indent(depth, f"replay {decl.name}({decl.param.name}: "
		                       f"{decl.param.type_name})"),
		        *_attrs(decl.attrs, depth + 1)]

	if isinstance(decl, ast.Relation):
		params = ", ".join(f"{param.name}: {param.type_name}"
		                   for param in decl.params)
		return [_indent(depth, f"relation {decl.name}({params})"),
		        *_attrs(decl.attrs, depth + 1),
		        *[_indent(depth + 1, f"must {expr_to_source(must.expr)}")
		          for must in decl.body]]

	# Every kind the parser can produce has a case above. This is not one, so
	# it is a construct that arrived without its dump -- which is a compiler
	# bug rather than a schema error, and says so.
	raise TypeError(f"cannot dump {type(decl).__name__}: every declaration the "
	                "parser produces needs a case in situc/dump.py")


def _codec(decl: ast.CodecDecl, depth: int) -> list[str]:
	"""Every property, including the defaulted ones.

	The signature is the entire interface between an algorithm and the lattice
	(section 13.1), so the dump shows all of it: a property that is absent
	because it defaulted is exactly as load-bearing as one that was written.
	"""
	from situc.unparse import (codec_expansion, codec_granularity,
	                           codec_seekable)

	flags = [flag for flag in ("systematic", "authenticated", "invertible",
	                           "deterministic", "error_propagating")
	         if getattr(decl, flag)]

	return [
		_indent(depth, f"codec {decl.name}"),
		_indent(depth + 1, f"expansion = {codec_expansion(decl)}"),
		_indent(depth + 1, f"granularity = {codec_granularity(decl)}"),
		_indent(depth + 1, f"seekable = {codec_seekable(decl)}"),
		_indent(depth + 1, f"flags = {', '.join(flags) or 'none'}"),
	]


def _enum(decl: ast.EnumDecl, depth: int) -> list[str]:
	# The effective default is shown rather than the written one, because
	# "unknown values are rejected" is the fact a reader needs and it holds
	# whether or not the schema spelled it out (project.md section 8.7).
	lines = [_indent(depth, f"enum {decl.name} : {decl.backing.name} "
	                        f"default={decl.effective_default.value}")]
	for member in decl.members:
		lines.append(_indent(depth + 1, f"{member.name} = {expr_to_source(member.value)}"))
	return lines


def _tokens(decl: ast.TokensDecl, depth: int) -> list[str]:
	head = f"tokens {decl.name} default={decl.effective_default.value}"
	if decl.case_insensitive:
		head += " case_insensitive"
	lines = [_indent(depth, head)]
	for member in decl.members:
		lines.append(_indent(depth + 1,
		                     f"{member.name} = {expr_to_source(member.value)}"))
	return lines


def _registry(decl: ast.RegistryDecl, depth: int) -> list[str]:
	lines = [_indent(depth, f"registry {decl.name}")]
	for entry in decl.entries:
		said = ", ".join(attr.name if attr.value is None
		                 else f"{attr.name} = {expr_to_source(attr.value)}"
		                 for attr in entry.attrs)
		line = f"{entry.key!r} : {entry.type_name}"
		if said:
			line += f" [{said}]"
		if entry.family:
			line += " family"
		if entry.summary is not None:
			line += f" -- {entry.summary}"
		lines.append(_indent(depth + 1, line))
	return lines


def _struct(decl: ast.StructDecl, depth: int) -> list[str]:
	lines = [_indent(depth, f"struct {decl.name}")]
	lines.extend(_attrs(decl.attrs, depth + 1))
	lines.extend(_members(decl.members, depth + 1))
	return lines


def _members(members: tuple[ast.Member, ...], depth: int) -> list[str]:
	lines: list[str] = []
	for member in members:
		lines.extend(_member(member, depth))
	return lines


#: What each member kind's own lines already render, so the tail below does
#: not repeat it. Everything NOT listed here is printed generically, which is
#: what makes the dump complete BY CONSTRUCTION: a field added to the AST
#: appears without anybody teaching this file to print it.
#:
#: Listed conservatively on purpose. A field wrongly listed here is dropped
#: and a field wrongly omitted is merely printed twice, so the bias is
#: towards printing -- which is the direction the audit in 26.551 found this
#: file wrong in. It rendered 5 of `Field`'s 13 fields, and `until`, `peek`,
#: `radix`, `located`, `skip`, `repeat`, `prefix`, `args` and `register`
#: appeared nowhere at all.
RENDERED_BY_HAND: dict[str, frozenset[str]] = {
	"PositionalBlock": frozenset({"members"}),
	"Field":           frozenset({"name", "type_ref", "array", "pin", "attrs"}),
	"MarkerField":     frozenset({"name", "attrs"}),
	"Opaque":          frozenset({"name", "size"}),
	"Tlv":             frozenset({"name", "unknown", "duplicates", "ordered",
	                              "tag_decode", "value_size", "known"}),
	"Indexed":         frozenset({"name", "base", "base_member", "members"}),
	"Variant":         frozenset({"name", "discriminant", "arms"}),
	"Reserved":        frozenset({"type_ref", "array", "attrs"}),
	"Pad":             frozenset({"to", "attrs"}),
	"Coded":           frozenset({"name", "codec", "attrs", "members"}),
	"Sealed":          frozenset({"name", "codec", "attrs", "members"}),
	"Authenticated":   frozenset({"name", "attrs", "members"}),
	"TagField":        frozenset({"name", "kind", "type_ref", "array",
	                              "covers", "attrs"}),
}


def _absent(value: object) -> bool:
	"""Whether a field holds nothing, so the tail stays quiet about it.

	`False` counts as absent because every boolean here is a flag that is
	either set or not -- `peek`, `scaled`, `parameter`, `ordered` -- and a
	dump listing `peek no` on every field would bury what it is for.
	"""
	return value is None or value is False or value == ()


def _fields(node: object) -> tuple[dataclasses.Field[object], ...]:
	"""A node's fields, declared over `object` so the narrowing type-checks.

	`ast.Member` is a union, which `dataclasses.fields` does not accept even
	though every member of it is a dataclass; narrowing from `object` is what
	satisfies both the checker and the reader.
	"""
	assert dataclasses.is_dataclass(node) and not isinstance(node, type)
	return dataclasses.fields(node)


def _flat(value: object) -> str:
	"""A value as text, with spans dropped so the dump stays comparable.

	The round-trip property is that a schema and the same schema reparsed
	from unparsed source dump identically, so a renderer that printed a
	`Span` would break it -- which is why this walks dataclasses rather than
	using `repr`.
	"""
	if isinstance(value, enum.Enum):
		return str(value.value)
	# An expression reads as the source it came from. `expr_to_source` is
	# already this module's, and a dump is a VIEW rather than the witness to
	# the unparser's faithfulness -- `test_examples` holds that with its own
	# generic dataclass walk, precisely because a witness sharing code with
	# `unparse` agrees with it wherever both are silent.
	if isinstance(value, ast.Expr):
		return expr_to_source(value)
	if dataclasses.is_dataclass(value) and not isinstance(value, type):
		inner = ", ".join(
			f"{field.name}={_flat(getattr(value, field.name))}"
			for field in dataclasses.fields(value)
			if field.name != "span"
			and not _absent(getattr(value, field.name)))
		return f"{type(value).__name__}({inner})"
	if isinstance(value, (tuple, list)):
		return "[" + ", ".join(_flat(item) for item in value) + "]"
	if isinstance(value, bytes):
		return value.hex()
	if isinstance(value, bool):
		return "yes" if value else "no"
	return str(value)


def _rest(member: ast.Member, depth: int) -> list[str]:
	"""Every field the member's own lines do not render.

	This is the whole of the fix in 26.552. The branches below each print
	what somebody taught them to print, and `situc dump-ast` showed a reader
	less than the tree held -- 5 of 13 fields on a `Field`. The tail is
	derived from the dataclass, so the gap cannot reopen.
	"""
	shown = RENDERED_BY_HAND.get(type(member).__name__, frozenset())
	return [_indent(depth, f"{field.name} {_flat(getattr(member, field.name))}")
	        for field in _fields(member)
	        if field.name != "span" and field.name not in shown
	        and not _absent(getattr(member, field.name))]


def _member(member: ast.Member, depth: int) -> list[str]:
	"""A member's own lines, then whatever they left out.

	The tail goes directly after the head line rather than at the end, so a
	container's own fields are not separated from it by a nested subtree.
	"""
	lines = _member_lines(member, depth)
	lines[1:1] = _rest(member, depth + 1)
	return lines


def _member_lines(member: ast.Member, depth: int) -> list[str]:
	if isinstance(member, ast.PositionalBlock):
		lines = [_indent(depth, "positional")]
		lines.extend(_members(member.members, depth + 1))
		return lines

	if isinstance(member, ast.Field):
		head  = f"field {member.name} : {member.type_ref.name}{_count(member)}"
		lines = [_indent(depth, head)]
		if member.pin is not None:
			lines.append(_indent(depth + 1, f"pin {expr_to_source(member.pin)}"))
		lines.extend(_attrs(member.attrs, depth + 1))
		return lines

	if isinstance(member, ast.MarkerField):
		lines = [_indent(depth, f"endian_marker {member.name}")]
		lines.extend(_attrs(member.attrs, depth + 1))
		return lines

	if isinstance(member, ast.Opaque):
		return [_indent(depth, f"opaque {member.name} [{expr_to_source(member.size)}]")]

	if isinstance(member, ast.Tlv):
		lines = [_indent(depth, f"tlv {member.name} unknown={member.unknown.value} "
		                        f"duplicates={member.duplicates.value} "
		                        f"ordered={'yes' if member.ordered else 'no'}")]
		lines.extend(_tlv_grammar(member, depth + 1))
		return lines

	if isinstance(member, ast.Indexed):
		described = f"indexed {member.name} base={member.base.value}"
		if member.base_member is not None:
			described += f"({member.base_member})"
		lines = [_indent(depth, described)]
		lines.extend(_members(member.members, depth + 1))
		return lines

	if isinstance(member, ast.Variant):
		lines = [_indent(depth,
		                 f"variant {member.name} switch "
		                 f"{switched_to_source(member)}")]
		for arm in member.arms:
			label = ("default" if arm.value is None
			         else f"case {case_to_source(arm)}")
			if arm.member is None:
				policy = "error" if arm.is_error else "opaque"
				lines.append(_indent(depth + 1, f"{label} -> {policy}"))
			else:
				lines.append(_indent(depth + 1, label))
				lines.extend(_member(arm.member, depth + 2))
		return lines

	if isinstance(member, ast.Reserved):
		head  = f"reserved {member.type_ref.name}{_array(member.array)}"
		lines = [_indent(depth, head)]
		lines.extend(_attrs(member.attrs, depth + 1))
		return lines

	if isinstance(member, ast.Pad):
		lines = [_indent(depth, f"pad_to({member.to})")]
		lines.extend(_attrs(member.attrs, depth + 1))
		return lines

	if isinstance(member, ast.Coded):
		lines = [_indent(depth, f"coded {member.name} codec={member.codec}")]
		lines.extend(_attrs(member.attrs, depth + 1))
		lines.extend(_members(member.members, depth + 1))
		return lines

	if isinstance(member, ast.Sealed):
		lines = [_indent(depth, f"sealed{_named(member.name, 'sealed')} "
		                        f"codec={member.codec}")]
		lines.extend(_attrs(member.attrs, depth + 1))
		lines.extend(_members(member.members, depth + 1))
		return lines

	if isinstance(member, ast.Authenticated):
		lines = [_indent(depth, f"authenticated{_named(member.name, 'authenticated')}")]
		lines.extend(_attrs(member.attrs, depth + 1))
		lines.extend(_members(member.members, depth + 1))
		return lines

	if isinstance(member, ast.TagField):
		# Inferred coverage is shown as what it infers rather than as absence:
		# the dump is read to answer "which bytes does this cover", and
		# "covers=" would leave that question with the reader.
		covers = ", ".join(member.covers) if member.covers else "<inferred>"
		head   = (f"{member.kind.value}{_named(member.name, member.kind.value)}"
		          f" : {member.type_ref.name}"
		          f"{_array(member.array)} covers={covers}")
		lines  = [_indent(depth, head)]
		lines.extend(_attrs(member.attrs, depth + 1))
		return lines

	raise TypeError(f"cannot dump {type(member).__name__}")


def _named(name: str, default: str) -> str:
	"""A region's name, left out where it is the one the parser infers."""
	return "" if name == default else f" {name}"


def _count(member: ast.Field) -> str:
	"""How many of the member there are: `[n]`, or `[] until sum(n) == k`."""
	return (f"[] {tally_to_source(member)}" if member.tally is not None
	        else _array(member.array))


def _array(array: ast.ArraySpec | None) -> str:
	if array is None:
		return ""
	return f"[{expr_to_source(array.size)}]" if array.size is not None else "[]"


def _tlv_grammar(region: ast.Tlv, depth: int) -> list[str]:
	"""The item grammar: how a tag decodes, how a value is sized, what is named.

	Printed because it is now structure rather than the source text of three
	arguments. A reader asking what situ made of a `switch (wire)` gets an
	answer here instead of having to read the schema back.
	"""
	lines = [_indent(depth, f"tag part {part.name} = {expr_to_source(part.value)}")
	         for part in region.tag_decode]
	lines += [_indent(depth, f"tag running {part.name} = "
	                  f"{expr_to_source(part.value)}")
	          for part in region.tag_running]

	if region.value_size is not None:
		lines.append(_indent(depth, f"value_size switch {region.value_size.selector}"))
		for case in region.value_size.cases:
			label = "default" if case.label is None else f"case {case.label}"
			lines.append(_indent(depth + 1, f"{label}: {_value_rule(case.rule)}"))

	for tag in region.known:
		described = f"known {tag.tag} {tag.name}"
		if tag.wire is not None:
			described += f" wire={tag.wire}"
		if tag.type_name is not None:
			described += f" type={tag.type_name}{'[]' if tag.repeated else ''}"
		if tag.form is not None:
			described += f" form={tag.form}"
		lines.append(_indent(depth, described))

	return lines


def _value_rule(rule: ast.ValueRule) -> str:
	if isinstance(rule, ast.FixedValue):
		return f"{rule.size} bytes"
	if isinstance(rule, ast.ComputedValue):
		return f"{expr_to_source(rule.expr)} bytes"
	if isinstance(rule, ast.PrefixedValue):
		return f"prefixed({rule.length_type})"
	if isinstance(rule, ast.SelfDelimiting):
		return "self_delimiting"
	return "error"


def _attrs(attrs: tuple[ast.Attr, ...], depth: int) -> list[str]:
	lines = []
	for attr in attrs:
		rendered = (attr.name if attr.value is None
		            else f"{attr.name} = {expr_to_source(attr.value)}")
		lines.append(_indent(depth, f"attr {rendered}"))
	return lines

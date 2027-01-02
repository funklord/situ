"""Flatten namespaces away, immediately after parsing.

A namespace scopes type names and nothing else, so it has no business surviving
into the layout solver or the lattice. Every declaration inside one comes out
with a qualified name -- `outer::Header` -- and every reference to it inside the
same namespace is rewritten to match. After this pass a namespaced schema is
indistinguishable from one whose author happened to write long names, and no
later pass learns that namespaces exist.

`::` rather than `.` is what makes that work. A path is already `Type.field.sub`
and a dot already means two things there; a third would make the head of a path
ambiguous, and every pass that splits a path on its first dot would have to
learn the rule. With `::` the head of `outer::Header.seq` is still one token's
worth of name, and those passes are untouched.

Unqualified names resolve in the current namespace and nowhere else. There is
deliberately no fallback to the enclosing file: a schema that silently picked
the wrong `Header` would produce a layout that looks right and is not, and
guessing between two candidates is what section 17.0 forbids.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Mapping
from dataclasses import replace

from situc import ast
from situc.diagnostics import error

SEPARATOR = "::"


def qualify(namespace: str, name: str) -> str:
	return f"{namespace}{SEPARATOR}{name}"


def namespace_of(name: str) -> str:
	"""The namespace a qualified name sits in, or the empty string."""
	head, separator, _ = name.rpartition(SEPARATOR)
	return head if separator else ""


def flatten(schema: ast.Schema) -> ast.Schema:
	"""Replace every namespace with its contents, qualified."""
	decls: list[ast.Decl] = []

	for decl in schema.decls:
		if not isinstance(decl, ast.NamespaceDecl):
			decls.append(decl)
			continue

		decls.extend(_flatten_one(decl))

	schema.decls = decls
	return schema


def _flatten_one(namespace: ast.NamespaceDecl) -> list[ast.Decl]:
	declared = set(_declared_names(namespace.decls))
	fields   = _Fields(
		enums   = frozenset(decl.name for decl in namespace.decls
		                    if isinstance(decl, ast.EnumDecl)),
		structs = {decl.name: _member_names(decl) for decl in namespace.decls
		           if isinstance(decl, ast.StructDecl)})

	if not declared:
		raise error(
			f"namespace `{namespace.name}` declares no types",
			namespace.span,
			label = "nothing to scope",
			notes = ["a namespace exists to keep two types of the same name "
			         "apart; one holding only directives or requirements says "
			         "nothing"],
		)

	def qualified(name: str) -> str:
		return qualify(namespace.name, name) if name in declared else name

	# A rule's name is an identity a consumer keys on (0051), and the
	# block's as much as a type's is: MQTT's and MQTT 5's both name one
	# `no_subscription` (26.1558). Qualified here rather than through
	# `declared`, which would qualify a field of the same name in a path.
	return [replace(found, name = qualify(namespace.name, found.name))
	        if isinstance(found, ast.When) else found
	        for found in (rewrite(decl, qualified, fields)
	                      for decl in namespace.decls)]


def unqualify(decl: ast.Decl, namespace: str) -> ast.Decl:
	"""The inverse, for rendering a flattened schema back as source.

	Only the unparser needs this. Flattening is what every other pass sees, and
	reconstructing the blocks is the one place the original shape matters.
	"""
	prefix = namespace + SEPARATOR

	def stripped(name: str) -> str:
		return name[len(prefix):] if name.startswith(prefix) else name

	found = rewrite(decl, stripped)
	if isinstance(found, ast.When):
		return replace(found, name = stripped(found.name))
	return found


def _member_names(decl: ast.StructDecl) -> frozenset[str]:
	"""Every member name in `decl`, arms and blocks included: what a bare
	name in an argument reads before a type of the same name."""
	found: set[str] = set()

	def walk(value: object) -> None:
		if isinstance(value, ast.Member):
			named = getattr(value, "name", None)
			if isinstance(named, str):
				found.add(named)
		if isinstance(value, (list, tuple)):
			for one in value:
				walk(one)
		elif dataclasses.is_dataclass(value) and not isinstance(value, type):
			for field in dataclasses.fields(value):
				if field.name != "span":
					walk(getattr(value, field.name))

	walk(decl.members)
	return frozenset(found)


def _declared_names(decls: list[ast.Decl]) -> list[str]:
	found = []
	for decl in decls:
		if isinstance(decl, (ast.StructDecl, ast.EnumDecl, ast.TokensDecl,
		                     ast.VarintDecl,
		                     ast.EndianMarkerDecl, ast.CodecDecl, ast.ConstDecl,
		                     ast.Relation, ast.Replay, ast.Identify,
		                     ast.Reassemble, ast.Sequence)):
			found.append(decl.name)
	return found


def rewrite(decl: ast.Decl, name_of: Callable[[str], str],
		fields: _Fields | None = None) -> ast.Decl:
	"""Rename a declaration and every reference it makes, by one rule.

	`fields` is what the namespace declares of enums and structs: within a
	struct whose member has an enum's name, `kind.a` is the enum's and `kind`
	the member's.

	The declaration's own name goes through the same function as the names it
	refers to, so qualifying and unqualifying are the same walk with different
	arguments rather than two walks that have to agree.
	"""
	def expr_of(expr: ast.Expr | None) -> ast.Expr | None:
		return None if expr is None else _rewrite_expr(expr, name_of)

	if isinstance(decl, ast.StructDecl):
		own = replace(fields or _Fields(), names = _member_names(decl))
		return replace(decl,
		               name    = name_of(decl.name),
		               members = tuple(_rewrite_member(member, name_of, own)
		                               for member in decl.members),
		               lets    = tuple(replace(let, expr = _rewrite_expr(
		                                       let.expr, name_of, own))
		                               for let in decl.lets),
		               attrs   = _rewrite_attrs(decl.attrs, name_of))

	if isinstance(decl, ast.EnumDecl):
		named = _Fields(frozenset(one.name for one in decl.members))
		return replace(decl, name = name_of(decl.name), members = tuple(
			replace(one, value = _rewrite_expr(one.value, name_of, named))
			for one in decl.members))

	if isinstance(decl, (ast.TokensDecl, ast.VarintDecl,
	                     ast.EndianMarkerDecl)):
		return replace(decl, name = name_of(decl.name))

	if isinstance(decl, ast.CodecDecl):
		# `codec line = crc32 |> framing` names the block's own (26.2123).
		return replace(decl, name = name_of(decl.name), pipeline = tuple(
			name_of(stage) for stage in decl.pipeline))

	if isinstance(decl, ast.ImplDecl):
		return replace(decl, codec = name_of(decl.codec))

	if isinstance(decl, ast.ConstDecl):
		value = expr_of(decl.value)
		assert value is not None
		return replace(decl, name = name_of(decl.name), value = value)

	if isinstance(decl, ast.Requirement):
		expr = expr_of(decl.expr)
		assert expr is not None
		return replace(decl, expr = expr)

	if isinstance(decl, ast.Invariant):
		# `derived` is a path rather than an expression -- an invariant names
		# the one field it maintains -- so the head is qualified here while
		# the right-hand side goes through the expression rewriter like every
		# other. Only the head, for the reason `_rewrite_expr` gives: `s` is
		# the name being scoped and `total` is a field of whatever it
		# resolves to.
		#
		# Falling through to the directive case below left an invariant
		# inside a namespace naming a struct that flattening had renamed, so
		# `check_invariants` refused it with "unknown struct" -- a construct
		# that could not be written at all rather than one that read wrong.
		head, dot, rest = decl.derived.partition(".")
		expr = expr_of(decl.expr)
		assert expr is not None
		return replace(decl,
		               derived = name_of(head) + dot + rest,
		               expr    = expr)

	if isinstance(decl, ast.When):
		# Its paths start at a struct, as a requirement's do; they fell
		# through to the directive case below, so a `when` inside a namespace
		# named a struct flattening had renamed and was refused with "unknown
		# struct" (26.1558).
		expr = expr_of(decl.expr)
		assert expr is not None
		return replace(decl, expr = expr)

	if isinstance(decl, ast.Follow):
		run, condition, offset = (expr_of(decl.run), expr_of(decl.condition),
		                          expr_of(decl.offset))
		assert run is not None and condition is not None and offset is not None
		return replace(decl, run = run, condition = condition, offset = offset)

	if isinstance(decl, ast.Join):
		run, condition, take = (expr_of(decl.run), expr_of(decl.condition),
		                        expr_of(decl.take))
		assert run is not None and condition is not None and take is not None
		return replace(decl, run = run, condition = condition, take = take)

	if isinstance(decl, ast.Identify) and decl.param is None:
		return replace(decl, name=name_of(decl.name))

	if isinstance(decl, ast.Reassemble):
		assert decl.param is not None
		return replace(decl, name=name_of(decl.name),
		               relation=name_of(decl.relation),
		               param=replace(decl.param,
		                             type_name=name_of(decl.param.type_name)))

	if isinstance(decl, (ast.Replay, ast.Identify)):
		# As a relation: the name and the parameter's type are scoped, the
		# attribute paths are rooted at the parameter and left alone.
		assert decl.param is not None
		return replace(decl, name=name_of(decl.name),
		               param=replace(decl.param,
		                             type_name=name_of(decl.param.type_name)))

	if isinstance(decl, ast.Relation):
		# The name and the parameter *types* are namespace-scoped. The body's
		# paths are rooted at parameter names, which are local to the relation
		# and mean nothing outside it, so those are left alone whatever the
		# namespace declares of the name. What else it names is the
		# namespace's: a constant in it was "not a message this relation was
		# given" (26.2024).
		params = {param.name for param in decl.params}

		def within(name: str) -> str:
			return name if name in params else name_of(name)

		return replace(
			decl,
			name   = name_of(decl.name),
			body   = tuple(replace(must, expr = _rewrite_expr(must.expr, within))
			               for must in decl.body),
			params = tuple(replace(param, type_name = name_of(param.type_name))
			               for param in decl.params),
		)

	if isinstance(decl, ast.Sequence):
		# Its steps name registers, which are declarations like any struct.
		return replace(decl, name=name_of(decl.name),
		               steps=_rewrite_items(decl.steps, name_of))

	# A directive inside a namespace refers to nothing and scopes nothing; it
	# keeps its file-wide meaning, which is the one it already had.
	return decl


def _rewrite_items(items: tuple[ast.SequenceItem, ...],
		name_of: Callable[[str], str]) -> tuple[ast.SequenceItem, ...]:
	"""A sequence's items, each register and each sequence it names
	through the same rule (26.1272)."""
	def one(item: ast.SequenceItem) -> ast.SequenceItem:
		if isinstance(item, ast.SequenceStep):
			return replace(item, register=name_of(item.register))
		if isinstance(item, ast.SequenceAny):
			return replace(item, steps=tuple(
				replace(step, register=name_of(step.register))
				for step in item.steps))
		if isinstance(item, ast.SequenceRepeat):
			return replace(item, items=_rewrite_items(item.items, name_of))
		if isinstance(item, ast.SequenceEither):
			return replace(item, branches=tuple(
				_rewrite_items(branch, name_of) for branch in item.branches))
		return replace(item, name=name_of(item.name))
	return tuple(one(item) for item in items)


@dataclasses.dataclass(frozen = True)
class _Fields:
	"""The members of the struct an expression stands in, and the enums of its
	namespace. A field is read before any type of the same name, so in
	`family family; variant v switch (family) { case family.ipv4: ... }` the
	switch reads the field and the case the enum (26.1774)."""
	names:   frozenset[str] = frozenset()
	enums:   frozenset[str] = frozenset()
	structs: Mapping[str, frozenset[str]] = dataclasses.field(
		default_factory = dict)

	def of(self, type_ref: ast.TypeRef | None) -> _Fields:
		"""The same for the struct a member is a run of."""
		return replace(self, names = frozenset() if type_ref is None
		               else self.structs.get(type_ref.name, frozenset()))

	def hides(self, name: str, dotted: bool) -> bool:
		"""Whether `name`, or the head of `name.x`, is the struct's own."""
		return name in self.names and not (dotted and name in self.enums)


def _rewrite_member(member: ast.Member,
		name_of: Callable[[str], str],
		fields: _Fields = _Fields()) -> ast.Member:

	def expr_of(expr: ast.Expr | None) -> ast.Expr | None:
		return None if expr is None else _rewrite_expr(expr, name_of, fields)

	def attrs_of(attrs: tuple[ast.Attr, ...]) -> tuple[ast.Attr, ...]:
		"""An attribute names a type where it names either, `[holds = body]`
		on a member `body`, so a field hides nothing here."""
		return _rewrite_attrs(attrs, name_of)

	def array_of(array: ast.ArraySpec | None) -> ast.ArraySpec | None:
		if array is None or array.size is None:
			return array
		return replace(array, size = _rewrite_expr(array.size, name_of, fields))

	def until_of(until: ast.Until | None) -> ast.Until | None:
		"""`until D max N` -- the cap is an expression and may name a
		`const` the namespace has qualified (26.549)."""
		if until is None or until.cap is None:
			return until
		return replace(until, cap = _rewrite_expr(until.cap, name_of, fields))

	def repeat_of(repeat: ast.While | None) -> ast.While | None:
		"""`while (cond) max N` -- both halves are expressions."""
		if repeat is None:
			return repeat
		# A condition reads the element's fields, not the struct's.
		element = fields.of(getattr(member, "type_ref", None))
		return replace(repeat,
		               predicate = _rewrite_expr(repeat.predicate, name_of,
		                                         element),
		               cap       = None if repeat.cap is None
		                           else _rewrite_expr(repeat.cap, name_of, fields))

	def tally_of(tally: ast.Tally | None) -> ast.Tally | None:
		"""What each element adds reads the element, as a condition does."""
		return None if tally is None else replace(
			tally, each = _rewrite_expr(tally.each, name_of, fields.of(
				getattr(member, "type_ref", None))))

	def value_size_of(size: ast.ValueSize | None) -> ast.ValueSize | None:
		"""`value_size = switch (p) { case 2: prefixed(pb_varint) }`.

		`prefixed(...)` names a `varint_type` DECLARATION, which a namespace
		qualifies, so an unqualified reference could not see one declared
		beside it: "unknown length type `pb_varint`" (26.550).

		`selector` is left alone: it names a tag PART, which belongs to the
		`tlv` region rather than to the file. So does `identity`, and so do
		the `name`s inside `known`.
		"""
		if size is None:
			return size
		cases = tuple(
			case if not isinstance(case.rule, ast.PrefixedValue)
			else replace(case, rule = replace(
				case.rule, length_type = name_of(case.rule.length_type)))
			for case in size.cases)
		return replace(size, cases = cases)

	def type_of(type_ref: ast.TypeRef) -> ast.TypeRef:
		if type_ref.is_scalar:
			return type_ref
		return replace(type_ref, name = name_of(type_ref.name))

	if isinstance(member, ast.Field):
		return replace(member,
		               type_ref = type_of(member.type_ref),
		               array    = array_of(member.array),
		               pin      = expr_of(member.pin),
		               located  = expr_of(member.located),
		               # `peek u8 c at end - T`: a constant of the block, as in
		               # a length (26.1604).
		               from_end = expr_of(member.from_end),
		               # `at E from tiff_file` names a struct, which in a
		               # block is the block's (26.1601).
		               located_from = (None if member.located_from is None
		                               else name_of(member.located_from)),
		               until    = until_of(member.until),
		               repeat   = repeat_of(member.repeat),
		               tally    = tally_of(member.tally),
		               attrs    = attrs_of(member.attrs),
		               # `p(k = WIDE) q`: a constant the block declares, as
		               # in a length -- and a field of the struct before
		               # any type of the same name: `ifd(order = byte_order)`
		               # names TIFF's marker field, beside the marker type
		               # (26.1604).
		               arguments = _rewrite_attrs(member.arguments, name_of,
		                                          fields))

	if isinstance(member, ast.Reserved):
		return replace(member,
		               type_ref = type_of(member.type_ref),
		               array    = array_of(member.array),
		               until    = until_of(member.until),
		               attrs    = attrs_of(member.attrs))

	if isinstance(member, ast.TagField):
		# Three of the six name-bearing fields were rewritten, and the other
		# three are all "works at top level, broken inside a namespace"
		# (26.549):
		#
		#   array   OPTIONAL since 0046 -- a sub-byte checksum IS its scalar,
		#           so `checksum u5 crc covers(r)` carries no length. The
		#           `assert` here crashed on it with no diagnostic at all.
		#   codec   `is crc32` names a `codec` declaration, which a namespace
		#           qualifies, so an unqualified reference could not see a
		#           codec declared beside it: "no codec named `crc32`".
		#   prefix  `prefix(pseudo)` names a STRUCT, qualified the same way.
		#
		# `covers` is deliberately left alone: it names REGIONS, which are
		# local to the struct that declares them, and the `Coded` branch
		# below skips it for the same reason.
		return replace(member,
		               type_ref = type_of(member.type_ref),
		               array    = array_of(member.array),
		               codec    = None if member.codec is None
		                          else name_of(member.codec),
		               prefix   = None if member.prefix is None
		                          else name_of(member.prefix),
		               attrs    = attrs_of(member.attrs))

	if isinstance(member, ast.MarkerField):
		return replace(member, attrs = attrs_of(member.attrs))

	if isinstance(member, ast.Opaque):
		size = expr_of(member.size)
		assert size is not None
		return replace(member, size = size,
		               attrs = attrs_of(member.attrs))

	if isinstance(member, ast.Variant):
		discriminant = _rewrite_expr(member.discriminant, name_of, fields)
		arms = tuple(replace(
			arm,
			value  = expr_of(arm.value),
			stands = tuple(replace(one, lo = _rewrite_expr(
				one.lo, name_of, fields), hi = expr_of(one.hi))
				for one in arm.stands),
			member = None if arm.member is None
			         else _rewrite_member(arm.member, name_of, fields),
		) for arm in member.arms)
		# `variant v [W]`: a size naming the block's constant (26.1604).
		return replace(member, discriminant = discriminant, arms = arms,
		               written = expr_of(member.written),
		               size  = expr_of(member.size),
		               attrs = attrs_of(member.attrs))

	if isinstance(member, (ast.Coded, ast.Sealed)):
		return replace(member,
		               codec   = name_of(member.codec),
		               args    = attrs_of(member.args),
		               until   = until_of(member.until),
		               members = tuple(_rewrite_member(inner, name_of, fields)
		                               for inner in member.members),
		               attrs   = attrs_of(member.attrs))

	if isinstance(member, ast.Authenticated):
		return replace(member,
		               members = tuple(_rewrite_member(inner, name_of, fields)
		                               for inner in member.members),
		               attrs   = attrs_of(member.attrs))

	if isinstance(member, ast.PositionalBlock):
		return replace(member, members = tuple(_rewrite_member(inner, name_of, fields)
		                                       for inner in member.members))

	if isinstance(member, ast.Indexed):
		return replace(member,
		               args    = attrs_of(member.args),
		               members = tuple(_rewrite_member(inner, name_of, fields)
		                               for inner in member.members))

	if isinstance(member, ast.Tlv):
		# Of the eight fields this branch did not set, seven need nothing and
		# saying which is the work (26.550). `unknown` and `duplicates` are
		# enums, `ordered` a bool, `wire_types` a tuple of ints; `identity`
		# names a tag PART rather than a declaration; a `tag_decode`
		# expression may name only the parts and the raw `tag`, which is
		# refused at top level too, so a namespace changes nothing; and
		# `known`'s `type` already resolves, measured against a struct
		# declared only inside the namespace.
		#
		# `value_size` is the one that was wrong.
		return replace(member,
		               args       = attrs_of(member.args),
		               value_size = value_size_of(member.value_size),
		               attrs      = attrs_of(member.attrs))

	return member


def _rewrite_attrs(attrs: tuple[ast.Attr, ...], name_of: Callable[[str], str],
		fields: _Fields = _Fields()) -> tuple[ast.Attr, ...]:
	return tuple(
		attr if attr.value is None
		else replace(attr, value = _rewrite_expr(attr.value, name_of, fields))
		for attr in attrs)


def _rewrite_expr(expr: ast.Expr, name_of: Callable[[str], str],
		fields: _Fields = _Fields()) -> ast.Expr:
	"""Qualify the head of every reference to a name this namespace declares.

	Only the head: `MsgType.hello` names an enum and then a member of it, and
	the member belongs to the enum rather than to the namespace. The same holds
	for `Header.seq` in a requirement -- `Header` is the name being scoped and
	`seq` is a field of whatever it resolves to.
	"""
	if isinstance(expr, ast.NameRef):
		return expr if fields.hides(expr.name, dotted = False) \
			else replace(expr, name = name_of(expr.name))

	if isinstance(expr, ast.Access):
		if isinstance(expr.base, ast.NameRef) \
				and not fields.hides(expr.base.name, dotted = True):
			return replace(expr, base = replace(
				expr.base, name = name_of(expr.base.name)))
		return replace(expr, base = _rewrite_expr(expr.base, name_of, fields))

	if isinstance(expr, ast.Index):
		return replace(expr,
		               base  = _rewrite_expr(expr.base, name_of, fields),
		               index = None if expr.index is None
		                       else _rewrite_expr(expr.index, name_of, fields))

	if isinstance(expr, ast.Unary):
		return replace(expr, operand = _rewrite_expr(expr.operand, name_of, fields))

	if isinstance(expr, ast.Binary):
		return replace(expr,
		               left  = _rewrite_expr(expr.left, name_of, fields),
		               right = _rewrite_expr(expr.right, name_of, fields))

	if isinstance(expr, ast.Call):
		# `[endian = from(magic)]` and `[encoding = from(f)]` name a member
		# of the struct, which may share its name with a type the block
		# declares: pcap's marker member is `magic` of the marker `magic`.
		if expr.name == "from":
			return expr
		return replace(expr, args = tuple(_rewrite_expr(arg, name_of, fields)
		                                  for arg in expr.args))

	if isinstance(expr, ast.Quantified):
		# The element's name is bound in the body and shadows whatever the
		# namespace declares of that name there.
		def within(name: str) -> str:
			return name if name in (expr.var, expr.prior) else name_of(name)

		return replace(expr, run = _rewrite_expr(expr.run, name_of, fields),
		               body = _rewrite_expr(expr.body, within, fields))

	return expr

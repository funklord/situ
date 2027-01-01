"""`T x[] until sum(E) == N`: a run that ends where a sum reaches a number.

A class file's constant pool is counted in slots, of which a long takes two;
a glyph's flags in points, of which one flag stands for many; a TGA's packets
in pixels. The number of elements is in none of them (26.1979).

The run's size is `situ_tally_x(N)`, a term every reader answers by one walk
that stops where the sum reaches N, and one element more than the frame holds
where it never does -- which each of them refuses as it does any count that
lies. What the last element adds past N is refused by a `when` written here,
unless the schema says `>=`.
"""
from __future__ import annotations

from dataclasses import replace

from situc import ast

#: The term, before the member's name: two runs of one struct may count to one
#: number. Not a name a schema can write.
TERM = "situ_tally_"


def is_tally(size: object) -> bool:
	return isinstance(size, ast.Call) and size.name.startswith(TERM)


def parts(source: str) -> tuple[str, str] | None:
	"""The member and the number of `situ_tally_all((n - 1))`, a size's text;
	None of any other."""
	source = source.strip()
	while source.startswith("("):
		source = source[1:-1].strip()
	if not source.startswith(TERM):
		return None
	name, _, goal = source.partition("(")
	assert goal.endswith(")")
	return name[len(TERM):], goal[:-1]


def exact_rules(schema: ast.Schema) -> bool:
	"""The refusal behind each `==`, as a `when` of its own."""
	structs = {one.name: one for one in schema.structs()}
	decls: list[ast.Decl] = []
	named = {getattr(one, "name", None) for one in schema.decls}
	each  = "situ_each" if "each" in named else "each"
	for decl in schema.decls:
		decls.append(decl)
		if not isinstance(decl, ast.StructDecl):
			continue
		for member in decl.members:
			if not isinstance(member, ast.Field) or member.tally is None \
					or not member.tally.exact or member.array is None:
				continue
			size    = member.array.size
			element = structs.get(member.type_ref.name)
			if not isinstance(size, ast.Call) or element is None:
				continue	# `wellformed` says why
			span = member.tally.span
			own  = ast.NameRef(span, decl.name)
			total = ast.Quantified(span, "sum", each,
				ast.Access(span, own, member.name),
				_within(member.tally.each, element, ast.NameRef(span, each)))
			leaf = decl.name.replace("::", "_")
			decls.append(ast.When(span, ast.Severity.REFUSE,
				f"{leaf}_{member.name}_past_its_sum",
				f"{decl.name}.{member.name} goes past the number its sum ends at",
				ast.Binary(span, "!=", total, _within(size.args[0], decl, own))))
	if len(decls) == len(schema.decls):
		return False
	schema.decls[:] = decls
	return True


def _within(expr: ast.Expr, struct: ast.StructDecl,
		held: ast.NameRef) -> ast.Expr:
	"""`expr`, written inside `struct`, with each member it names reached
	through `held`."""
	names = {name for member in struct.members
	         if (name := getattr(member, "name", None))}
	names |= {let.name for let in struct.lets}	# 26.2027

	def one(node: ast.Expr) -> ast.Expr:
		if isinstance(node, ast.NameRef):
			return (ast.Access(node.span, held, node.name)
			        if node.name in names else node)
		if isinstance(node, ast.Access):
			return replace(node, base = one(node.base))
		if isinstance(node, ast.Index):
			return replace(node, base = one(node.base),
			               index = one(node.index) if node.index else None)
		if isinstance(node, ast.Binary):
			return replace(node, left = one(node.left), right = one(node.right))
		if isinstance(node, ast.Unary):
			return replace(node, operand = one(node.operand))
		if isinstance(node, ast.Call):
			return replace(node, args = tuple(one(arg) for arg in node.args))
		return node

	return one(expr)

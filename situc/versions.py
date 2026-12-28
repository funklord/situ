"""`[since = N]` on a member that is not one scalar (section 19.4, 26.1792).

Such a member is as long as the message says, or no bytes at all in a message
older than it, and what follows it moves. That is a variant's arm behind a
version, which every reader has: absent it answers VERSION and measures
nothing. So the member is put in a variant of one arm, over the field that
carries the version,

    u16 d[n] [since = 2];

    variant d switch (ver) { default: u16 <since:d>[n] [since = 2]; }

and no reader learns a second way for a member not to be there. A single
scalar stays as it is: it keeps a static offset, and its accessor has asked
the version since 19.4.

A rewrite of the parsed schema, done after it is checked, so that what is
refused is said of what the author wrote. `as_declared` is the way back, for
whoever describes the schema rather than reads a message by it.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING

from situc import ast

if TYPE_CHECKING:
	from situc.resolve import ResolvedSchema

#: The arm's name, `<since:d>`: every name in a struct is one of a kind, an
#: arm's too. `c_name` leaves it out, so its accessors are the member's own,
#: `s_d_count` and not `s_d_d_count`; the brackets are what a name the schema
#: did not write carries everywhere else.
HELD = "<since:"


def carry(schema: ast.Schema) -> bool:
	"""Put each such member in its variant, and say whether there was one."""
	from situc.wellformed import _version_field

	enums  = {decl.name for decl in schema.enums()}
	found  = False
	for index, decl in enumerate(schema.decls):
		if not isinstance(decl, ast.StructDecl):
			continue
		version = _version_field(decl)
		if version is None:
			continue
		members = _carried(decl.members, version, enums)
		if members != decl.members:
			schema.decls[index] = replace(decl, members=members)
			found = True
	return found


def _carried(members: tuple[ast.Member, ...], version: str,
		enums: set[str]) -> tuple[ast.Member, ...]:
	"""An arm the author wrote is one already, so a variant is left alone."""
	out: list[ast.Member] = []
	for member in members:
		if isinstance(member, ast.Field):
			if since_of(member) is not None and not one_scalar(member, enums):
				member = ast.Variant(
					member.span, member.name,
					ast.NameRef(member.span, version),
					(ast.VariantArm(member.span, None,
					                replace(member, name=f"{HELD}{member.name}>")),),
					carried=True)
		elif isinstance(getattr(member, "members", None), tuple):
			member = replace(  # type: ignore[type-var]
				member, members=_carried(getattr(member, "members"),
				                         version, enums))
		out.append(member)
	return tuple(out)


def one_scalar(member: ast.Field, enums: set[str]) -> bool:
	"""One number of one width, an enum's included: what a versioned
	member's own accessor answers with."""
	return member.array is None and member.until is None \
		and member.repeat is None \
		and (member.type_ref.is_scalar or member.type_ref.name in enums)


def since_of(member: ast.Member) -> int | None:
	"""The version a member arrived in, whatever holds it."""
	from situc.wellformed import _since_of

	if isinstance(member, ast.Variant) and member.carried:
		held = member.arms[0].member
		return None if held is None else _since_of(held)
	return _since_of(member)


def as_declared(schema: ast.Schema) -> ast.Schema:
	"""The schema with each such member as its author wrote it: what the
	map, the signature and the documents are about. The same object where
	there is none."""
	decls = [replace(decl, members=_declared(decl.members))
	         if isinstance(decl, ast.StructDecl) and _any(decl.members)
	         else decl for decl in schema.decls]
	if all(one is other for one, other in zip(decls, schema.decls)):
		return schema
	plain = ast.Schema(schema.span, decls)
	plain.as_written = schema.as_written
	return plain


def _any(members: tuple[ast.Member, ...]) -> bool:
	return any(isinstance(member, ast.Variant) and member.carried
	           or isinstance(getattr(member, "members", None), tuple)
	           and _any(getattr(member, "members")) for member in members)


def _declared(members: tuple[ast.Member, ...]) -> tuple[ast.Member, ...]:
	out: list[ast.Member] = []
	for member in members:
		if isinstance(member, ast.Variant) and member.carried:
			held = member.arms[0].member
			assert isinstance(held, ast.Field)
			member = replace(held, name=member.name)
		elif isinstance(getattr(member, "members", None), tuple):
			member = replace(  # type: ignore[type-var]
				member, members=_declared(getattr(member, "members")))
		out.append(member)
	return tuple(out)


#: What a backend says of an arm, and what is true of one of these.
_WORDS = (
	(re.compile(r"(<since:\w+>`?, )present when the discriminant selects"
	            r"([\s/*]+)`default`"), r"\1present from its version\2on"),
	(re.compile(r"(<since:\w+> are here,\s+)when the discriminant selects"
	            r" `default`"), r"\1in a message of a version that has it"),
	(re.compile(r"(<since:\w+>: )that arm is not the one present"),
	 r"\1this message is of a version before it"),
	(re.compile(r"(<since:\w+>, present from its version[\s*]+on\.\n \*\n)"
	            r" \* Reading another arm's bytes(?:.*\n){3} \* other end\."),
	 r"\1 * What stands there in an older message is not this member's, so the"
	 "\n * accessor asks first and refuses."),
	(re.compile(r"\b([\w.]+)\.<since:\w+>"), r"\1"),
	(re.compile(r"<since:(\w+)>"), r"\1"))


def worded(text: str) -> str:
	"""Generated code with each carried member called what its author did."""
	if HELD in text:
		for found, said in _WORDS:
			text = found.sub(said, text)
	return text


def described(schema: ast.Schema,
		resolved: ResolvedSchema) -> tuple[ast.Schema, ResolvedSchema]:
	"""Both as declared, for whoever says what the schema is: the map, the
	signature, `require`, `advise`, an editor. What was handed in where no
	member was carried."""
	from situc.layout import solve
	from situc.resolve import resolve

	plain = as_declared(schema)
	if plain is schema:
		return schema, resolved
	return plain, resolve(plain, solve(plain))

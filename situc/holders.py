"""`at E from a`, `a` a struct the member is carried in (26.1601).

Each struct between `a` and the member's own takes `a`'s start in the message
as a parameter it hands on unchanged, and `a` hands its own. The member is
then placed at that start plus `E`, an `at` measured from the message that
reads a parameter, which every reader already has. A start rather than a
distance, because one argument is evaluated for a whole run and each element
is at another distance from `a`, while `a` is in one place.

A rewrite of the parsed schema, done before it is checked, so that what it
adds is held to every rule a parameter written by hand is.
"""

from __future__ import annotations

from dataclasses import replace

from situc import ast
from situc.diagnostics import Span, error
from situc.types import lookup


def start_of(holder: str) -> str:
	"""The parameter that carries `holder`'s start down to a member."""
	return f"{holder}_start"


def hand_down(schema: ast.Schema) -> None:
	"""Thread each `at E from a` through the structs between."""
	structs = {decl.name: decl for decl in schema.structs()}
	wanted: dict[str, set[str]] = {}
	for decl in structs.values():
		for member in _members(decl.members):
			holder = getattr(member, "located_from", None)
			if holder is None or holder == decl.name:
				continue
			if holder not in structs:
				raise error(f"`at ... from {holder}` names no struct",
				            member.span, label = "counted from what?")
			between = _between(structs, holder, decl.name)
			if not between:
				raise error(
					f"`{holder}` does not hold `{decl.name}`, so "
					f"`{getattr(member, 'name', '?')}` cannot count from it",
					member.span, label = "no member of it leads here",
					notes = ["`at E from s` counts from the member's own "
					         "struct, or one it is carried in (26.1601)"])
			for one in between:
				wanted.setdefault(one, set()).add(holder)
	if not wanted:
		return

	for index, declared in enumerate(schema.decls):
		if not isinstance(declared, ast.StructDecl):
			continue
		given = wanted.get(declared.name, set())
		members = tuple(_handed(member, declared.name, wanted)
		                for member in declared.members)
		added = tuple(_parameter(declared.span, holder) for holder in sorted(given)
		              if not any(getattr(held, "name", None) == start_of(holder)
		                         for held in declared.members))
		if added or members != declared.members:
			schema.decls[index] = replace(declared, members=added + members)


def _between(structs: dict[str, ast.StructDecl], holder: str,
		inner: str) -> set[str]:
	"""Every struct `holder` leads to that leads to `inner`, `inner` among
	them and `holder` not. What gets there by another `holder` is not one:
	that one hands its own start (26.1965)."""
	def leads(start: str) -> set[str]:
		seen: set[str] = set()
		todo = [start]
		while todo:
			name = todo.pop()
			for member in _members(structs[name].members):
				held = _type_of(member)
				if held in structs and held not in seen and held != holder:
					seen.add(held)
					todo.append(held)
		return seen

	below = leads(holder)
	if inner not in below:
		return set()
	return {name for name in below
	        if name != holder and (name == inner or inner in leads(name))}


def _handed(member: ast.Member, owner: str,
		wanted: dict[str, set[str]]) -> ast.Member:
	"""The member with each start its type wants handed to it, and the place
	counted from a holder rewritten to that start."""
	if isinstance(member, ast.Variant):
		return replace(member, arms=tuple(
			replace(arm, member=_handed(arm.member, owner, wanted))
			if arm.member is not None else arm for arm in member.arms))
	inside = getattr(member, "members", None)
	if isinstance(inside, tuple) and not isinstance(member, ast.Field):
		changed: object = replace(member, members=tuple(  # type: ignore[type-var]
			_handed(one, owner, wanted) for one in inside))
		assert isinstance(changed, ast.Member)
		return changed
	if not isinstance(member, ast.Field):
		return member
	held = member
	holder = held.located_from
	if holder is not None and holder != owner and held.located is not None:
		held = replace(held, located_from=None, located_handed=holder,
		               located=ast.Binary(
			held.located.span, "+", ast.NameRef(held.span, start_of(holder)),
			held.located))
	needs = wanted.get(_type_of(held) or "", set())
	given = {arg.name for arg in held.arguments}
	# Carried where no holder is: nothing has a start to hand it, and
	# what was refused was the parameter's name, which nobody wrote.
	for one in sorted(needs):
		if start_of(one) not in given and owner != one \
				and one not in wanted.get(owner, set()):
			raise error(
				f"`{held.name}` is a `{_type_of(held)}`, which counts from "
				f"the `{one}` it is carried in, and `{owner}` carries it in "
				f"no `{one}`", held.span,
				label = f"not inside a `{one}`",
				notes = ["`at E from a` counts from a struct the member is "
				         "carried in; carried elsewhere, it has no such "
				         "start (26.1601)"])
	extra = tuple(
		ast.Attr(held.span, start_of(one), _start_here(held.span, one, owner))
		for one in sorted(needs) if start_of(one) not in given)
	return replace(held, arguments=held.arguments + extra) if extra else held


def _start_here(span: Span, holder: str, owner: str) -> ast.Expr:
	"""In `holder` itself, where it begins; below it, what it was handed."""
	if owner == holder:
		return ast.Call(span, "offset", (ast.NameRef(span, holder),))
	return ast.NameRef(span, start_of(holder))


def _parameter(span: Span, holder: str) -> ast.Field:
	"""`parameter u64 <holder>_start [stream];`: wide enough for Rust's,
	which is an address."""
	return ast.Field(span, start_of(holder), ast.TypeRef(span, "u64",
	                 lookup("u64")),
	                 attrs = (ast.Attr(span, "stream"),), parameter = True,
	                 located_handed = holder)


def _type_of(member: ast.Member) -> str | None:
	type_ref = getattr(member, "type_ref", None)
	return getattr(type_ref, "name", None)


def _members(members: tuple[ast.Member, ...]) -> list[ast.Member]:
	found: list[ast.Member] = []
	for member in members:
		found.append(member)
		if isinstance(member, ast.Variant):
			found.extend(_members(tuple(member.members_of())))
		elif isinstance(getattr(member, "members", None), tuple) \
				and not isinstance(member, ast.Field):
			found.extend(_members(getattr(member, "members")))
	return found

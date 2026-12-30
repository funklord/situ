"""A sealed region's interior as a struct of its own (26.1524).

A gate reads the scalars and byte runs of its region itself, and checks them
when it opens (26.1465). A nested struct, a run of them, a variant or a
delimited member there had nobody: no gate checked one, and the run walks --
written on the plain view, because a run's length places what follows the
region -- handed its elements out before any tag had verified.

Every backend already reads and checks those shapes in a struct. So where a
sealed region holds one, its members are declared again as a struct of that
name, beside the struct that seals them; the gate hands out a view of it and
its open asks its `validate`. A region that waives its gate is asked by the
struct's own `validate`. Only the four code backends see it: the map,
the wire contract and the walkers describe the region's members in place.

A member that reads a field outside its region -- a sealed body whose variant
the header's `kind` chooses -- has no struct of the interior alone. There the
message as it is once opened is declared: the enclosing struct with the
region's members in their place and its tag as the bytes it is, over the same
frame, since a region moves nothing.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from situc import ast, traverse
from situc.diagnostics import SituError, error
from situc.invariant import paths_in
from situc.layout import Placement, solve
from situc.names import parsed
from situc.resolve import ResolvedSchema, ResolvedStruct, resolve


def unchecked(struct: ResolvedStruct, region: Placement) -> bool:
	"""Whether the region directly holds a member its gate does not check."""
	depth = region.path.count(".") + 1
	return any(entry.placement.path.startswith(region.path + ".")
	           and entry.placement.path.count(".") == depth
	           and "[]" not in entry.placement.path
	           and entry.placement.kind not in traverse.NOT_A_MEMBER
	           and traverse.region_of(struct, entry.placement) is None
	           for entry in struct.entries)


#: The attributes a region's own member is checked for (26.1465): what
#: each backend's `validate` or open asks of a scalar or a byte run.
REGION_CHECKS = frozenset({"must_eq", "min", "max", "encoding",
                            "nul_terminated", "chars", "matches"})


def states_a_check(placement: Placement,
		enums: dict[str, ast.EnumDecl]) -> bool:
	"""Whether a sealed region's own member carries a check -- an attribute
	that is one, a closed enum, or a `reserved` that states what it holds
	(26.1834) -- rather than `[secret]` and the like."""
	held = enums.get(placement.type_name or "")
	return traverse.reserved_constraint(placement.attrs) \
			in traverse.RESERVED_STATED and placement.kind == "reserved" \
		or any(attr.name in REGION_CHECKS for attr in placement.attrs) \
		or (held is not None and held.default is not ast.EnumDefault.PASS)


def asks(schema: ast.Schema, struct: ResolvedStruct,
		region: Placement) -> bool:
	"""Whether this region's open asks more than its tag's verdict, so that
	a verified message may still be refused there."""
	enums = {decl.name: decl for decl in schema.enums()}
	return unchecked(struct, region) \
		or bool(rules(schema, struct.name, region.name)) \
		or measured_run(struct, region) \
		or any(states_a_check(entry.placement, enums)
		       for entry in struct.entries
		       if (found := traverse.region_of(struct, entry.placement))
		       is not None and found.path == region.path)


def measured_run(struct: ResolvedStruct, region: Placement) -> bool:
	"""Whether a `[remaining]` run directly in this region is held to a
	`max` or to whole elements where the region is read (26.1822). Bytes
	with no `max` are any length."""
	return any(held.sized_by == "remaining"
	           and (held.remaining_cap is not None
	                or held.scalar is None or held.varint is not None
	                or held.scalar.bits != 8)
	           for held in (entry.placement for entry in struct.entries)
	           if held.kind == "field"
	           and held.path.rpartition(".")[0] == region.path)


def rules(schema: ast.Schema, owner: str, region: str) -> list[ast.When]:
	"""The rules on `owner` that read into its sealed `region`, which no
	`validate` can ask while it is ciphertext and its open does (26.1533)."""
	return [when for when, held, name in schema.opened_whens()
	        if (held, name) == (owner, region)]


def _moved(node: Any, owner: str, region: str, name: str) -> Any:
	"""A rule's expression over the message once opened: `m.body.kind` and
	`m.version` are both members of `name` there."""
	if isinstance(node, ast.Access) and isinstance(node.base, ast.NameRef) \
			and node.base.name == owner and node.name == region:
		return dataclasses.replace(node.base, name = name)
	if isinstance(node, ast.NameRef) and node.name == owner:
		return dataclasses.replace(node, name = name)
	if isinstance(node, tuple):
		return tuple(_moved(one, owner, region, name) for one in node)
	if isinstance(node, ast.Expr):
		# Every expression node is a dataclass; their base is not one.
		held: Any = node
		return dataclasses.replace(held, **{
			one.name: _moved(getattr(held, one.name), owner, region, name)
			for one in dataclasses.fields(held)
			if one.init and one.name != "span"})
	return node


def check_rules(schema: ast.Schema, resolved: ResolvedSchema) -> None:
	"""Refuse a rule into a sealed region that its open could not ask, for
	every command and not only the one that writes the open. The first
	region's; resolving the schema with that one opened asks the next's."""
	for when, owner, name in schema.opened_whens()[:1]:
		struct = resolved.structs.get(owner)
		region = next((entry.placement for entry in struct.entries
		               if entry.placement.path == f"{owner}.{name}"),
		              None) if struct is not None else None
		sealed = {entry.placement.path for entry in struct.entries
		          if entry.placement.kind == "sealed"} \
			if struct is not None else set()
		why = ("it reads two regions, and neither open has both" if any(
			path.startswith(f"{other}.") for path in paths_in(when.expr)
			for other in sealed if other != f"{owner}.{name}") else
		       "the struct takes arguments, which the opened message would "
		       "have to be handed" if struct is not None
		       and traverse.arguments(struct) else
		       "the region ends at a delimiter" if region is not None
		       and region.delimiters else "")
		if region is None or why:
			raise error(
				f"`{when.name}` reads into `{name}`, whose open cannot ask it",
				when.span, label = why or "not a sealed region of this struct",
				notes = ["a rule over a sealed region's members is asked when "
				         "the region is opened (26.1533)"])
		_declared(schema, resolved, owner, region, True)


def _alike(outer: ResolvedStruct, region: Placement,
		inner: ResolvedStruct) -> bool:
	"""Whether the struct reads each member as the region does: a byte order
	stated in the enclosing struct would not have come along."""
	mine = {entry.placement.path[len(inner.name) + 1:]: entry.placement
	        for entry in inner.entries}
	for entry in outer.entries:
		if not entry.placement.path.startswith(region.path + "."):
			continue
		found = mine.get(entry.placement.path[len(region.path) + 1:])
		if found is None or (found.endian, found.bit_order, found.scalar,
		                     found.size_bits) != (
				entry.placement.endian, entry.placement.bit_order,
				entry.placement.scalar, entry.placement.size_bits):
			return False
	return True


def expand(schema: ast.Schema, resolved: ResolvedSchema
		) -> tuple[ast.Schema, ResolvedSchema]:
	"""The schema with each such interior declared, and `insides` naming it
	by its region's path. As given where there is none."""
	for struct in list(resolved.structs.values()):
		if traverse.arguments(struct):
			continue
		for entry in struct.entries:
			region = entry.placement
			# Once: a fuzz harness hands an emitter's schema to another.
			if region.path in resolved.insides:
				continue
			if region.kind != "sealed" \
					or region.delimiters or region.path.count(".") != 1:
				continue
			ruled = bool(rules(schema, struct.name, region.name))
			if not ruled and not unchecked(struct, region):
				continue
			for opened in (True,) if ruled else (False, True):
				schema, resolved = _declared(schema, resolved, struct.name,
				                             region, opened)
				if region.path in resolved.insides:
					break
	return schema, resolved


def _opened(members: tuple[ast.Member, ...],
		region: ast.Sealed) -> tuple[ast.Member, ...]:
	"""The message's members once `region` is open: its own in its place, an
	`authenticated` block's in theirs, and a tag as its bytes, whose coverage
	names regions that are no longer there."""
	found: list[ast.Member] = []
	for one in members:
		if one is region or isinstance(one, ast.Authenticated):
			found.extend(_opened(one.members, region)  # type: ignore[attr-defined]
			             if one is not region else region.members)
		elif isinstance(one, ast.TagField):
			found.append(ast.Field(one.span, one.name, one.type_ref,
			                       array = one.array))
		else:
			found.append(one)
	return tuple(found)


def _declared(schema: ast.Schema, resolved: ResolvedSchema, owner: str,
		region: Placement, opened: bool) -> tuple[ast.Schema, ResolvedSchema]:
	from situc import wellformed

	at, decl = next((at, one) for at, one in enumerate(schema.decls)
	                if isinstance(one, ast.StructDecl) and one.name == owner)
	sealed = next(one for one in decl.members if isinstance(one, ast.Sealed)
	              and one.name == region.name)
	name  = f"{owner}_{region.name}_inside"
	taken = {getattr(one, "name", None) for one in schema.decls}
	while name in taken:
		name += "0"
	inner = ast.StructDecl(
		sealed.span, name,
		_opened(decl.members, sealed) if opened else sealed.members)
	asked = rules(schema, owner, region.name)
	decls = [dataclasses.replace(one, expr = _moved(one.expr, owner,
	                                                region.name, name))
	         if isinstance(one, ast.When) and one in asked else one
	         for one in schema.decls]
	wider = dataclasses.replace(
		schema, decls = [*decls[:at], inner, *decls[at:]])
	try:
		wellformed.check(wider)
		again = resolve(wider, solve(wider))
	except SituError:
		if asked:
			raise
		return schema, resolved
	if not _alike(again.structs[owner], region, again.structs[name]):
		if asked:
			raise error(
				f"`{asked[0].name}` reads into `{region.name}`, whose open "
				"cannot ask it", asked[0].span,
				label = "opened, its members would not be where they are",
				notes = ["a byte order stated inside the region does not "
				         "reach the rule; state it for the schema (26.1533)"])
		return schema, resolved
	again.insides = {**resolved.insides, region.path: name}
	again.opened  = resolved.opened | ({region.path} if opened else set())
	return wider, again


def measured_arms(struct: ResolvedStruct, region: Placement,
		structs: dict[str, ResolvedStruct]) -> list[Placement]:
	"""The struct arms of a variant in `region` that a field outside it
	chooses, where one has no fixed size: the region is as long as the arm
	chosen, so its length is asked of each on the plain view. One chosen
	inside the region is measured by nobody there."""
	within = {entry.placement.name for entry in struct.entries
	          if entry.placement.path == f"{region.path}.{entry.placement.name}"}
	found: list[Placement] = []
	for entry in struct.entries:
		variant = entry.placement
		if variant.kind != "variant" \
				or variant.path != f"{region.path}.{variant.name}" \
				or any(one.split(".")[0] in within for one in paths_in(
					parsed(variant.discriminant or "0"))):
			continue
		for _, member in traverse.arm_members(struct, variant):
			inner = structs.get(member.type_name or "") \
				if member is not None else None
			if member is not None and inner is not None \
					and not inner.layout.is_fixed_size \
					and traverse.has_computable_extent(structs, inner) \
					and not traverse.arguments(inner):
				found.append(member)
	return found

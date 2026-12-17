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

from situc import ast, traverse
from situc.diagnostics import SituError
from situc.layout import Placement, solve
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
					or region.delimiters or region.path.count(".") != 1 \
					or not unchecked(struct, region):
				continue
			for opened in (False, True):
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
	wider = dataclasses.replace(
		schema, decls = [*schema.decls[:at], inner, *schema.decls[at:]])
	try:
		wellformed.check(wider)
		again = resolve(wider, solve(wider))
	except SituError:
		return schema, resolved
	if not _alike(again.structs[owner], region, again.structs[name]):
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
				or (variant.discriminant or "").split(".")[0] in within:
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

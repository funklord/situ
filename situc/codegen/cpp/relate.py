"""Cross-message relations in C++ (26.95).

The walk is `situc.relation`'s; this decides only how C++ spells one. What
differs from C is the parameter type: a view there is one `situ_view_t`
whatever it views, and here it is the struct's own class, so the predicate
cannot be handed the wrong message by accident. That is the same trade the
C++ backend already makes everywhere else, and it is why the header table in
section 26 calls out what each language can enforce rather than document.
"""

from __future__ import annotations

from situc import ast
from situc.codegen import argued_sides
from situc.codegen.c.names import bare_name, c_name
from situc.codegen.cpp.names import class_name
from situc.exact import cpp_cast, relation_test
from situc.relation import (bare, Constraint, Read, ReadBytes, SubView, plans,
                            rules, after_region, gated_rules)
from situc.relation import refusals as planned_refusals
from situc.resolve import ResolvedSchema
from situc import __version__

__all__ = ["generate", "refusals", "signature"]


def refusals(schema: ast.Schema,
		resolved: ResolvedSchema) -> list[tuple[str, str]]:
	"""`situc.relation`'s list, with a rule over a run's elements walked
	(26.1511)."""
	return planned_refusals(schema, resolved, runs=True)


def _local(name: str) -> str:
	return f"v{name}"


def _source(name: str) -> str:
	return _local(name) if name.startswith("_") else name


def signature(relation: ast.Relation, resolved: ResolvedSchema,
		what: str = "") -> str:
	params = ", ".join(
		f"const ::situ::{class_name(resolved.structs[param.type_name])} "
		f"&{param.name}"
		for param in relation.params)
	if what and after_region(relation) is not None:
		from situc.codegen.cpp.converse import reply_type

		first, second = relation.params
		params = (f"const ::situ::{class_name(resolved.structs[first.type_name])}"
		          f" &{first.name}, const ::situ::{reply_type(relation, resolved)}"
		          f" &{second.name}")
	return (f"[[nodiscard]] inline ::situ::rt::err "
	        f"rel_{c_name(relation.name)}{what}({params}) noexcept")


def _binding(bind: SubView | Read | ReadBytes, cast: str,
		resolved: ResolvedSchema, gate: str | None = None) -> list[str]:
	source = _source(bind.source)
	target = _local(bind.target)
	if gate is not None and bind.source == gate \
			and getattr(bind, "region", None) is None:
		# Clear: read through the view the gate was opened over.
		source = f"{gate}.view()"

	if isinstance(bind, SubView):
		held = f"{target}_held"
		return [
			f"\t::situ::{class_name(resolved.structs[bind.into])} {held};"
			f"\t/* {bind.path} */",
			f"\tif (const ::situ::rt::err e = {source}.{bare_name(bind.member)}"
			f"({held}); e != ::situ::rt::err::ok) {{",
			"\t\treturn e;",
			"\t}",
			f"\tconst ::situ::{class_name(resolved.structs[bind.into])} "
			f"&{target} = {held};",
		]

	if isinstance(bind, ReadBytes):
		# The accessor already returns a span; the comparison is over what it
		# points at rather than over the span object.
		return [f"\tconst ::situ::rt::bytes {target} = "
		        f"{source}.{bare_name(bind.member)}();\t/* {bind.path} */"]

	return [f"\tconst {cast} {target} = static_cast<{cast}>"
	        f"({source}.{bare_name(bind.member)}());\t/* {bind.path} */"]


def _body(constraints: list[Constraint],
		resolved: ResolvedSchema, gate: str | None = None) -> list[str]:
	lines: list[str] = []

	for constraint in constraints:
		cast  = "std::int64_t" if constraint.signed else "std::uint64_t"
		block: list[str] = []

		for bind in constraint.bindings:
			block += _binding(bind, cast, resolved, gate)

		if constraint.bytes_equal is not None:
			same = constraint.bytes_equal
			test = "!=" if not same.negated else "=="
			block += [
				f"\tif (std::memcmp({_local(same.left)}.data(), "
				f"{_local(same.right)}.data(), {same.length}u) {test} 0) {{",
				"\t\treturn ::situ::rt::err::constraint;",
				"\t}",
			]
			lines += ["\t{", *[f"\t{line}" for line in block], "\t}", ""]
			continue

		assert constraint.expr is not None
		locals_for = {path: _local(name)
		              for path, name in constraint.locals_for.items()}
		test = relation_test(constraint, locals_for, cpp_cast)
		over = constraint.over
		if over is not None:
			# The body asked of each element, the other message's fields
			# read once above; `any` wants one hit, `all` every element.
			run     = (f"{gate}.view()" if gate is not None
			           and over.source == gate else _source(over.source))
			element = _local(over.element_local)
			member  = bare_name(over.member)
			if over.through is not None:
				# The struct a `[holds]` member frames, then its run.
				held = class_name(resolved.structs[over.struct])
				block += [
					f"\t::situ::{held} situ_held;",
					f"\tif (const ::situ::rt::err e = {run}."
					f"{bare_name(over.through[1])}_view(situ_held); "
					"e != ::situ::rt::err::ok) {",
					"\t\treturn e;",
					"\t}",
				]
				run = "situ_held"
			reads   = [line for read in over.reads
			           for line in _binding(read, cast, resolved)]
			# A member of the element's arm, 0 and not there where another
			# arm is present (26.1561).
			for arm in over.arms:
				into = class_name(resolved.structs[arm.into])
				reads += [
					f"\t{cast} {_local(arm.target)} = 0;\t/* {arm.path} */",
					f"\t{cast} {_local(arm.there)} = 0;",
					"\t{",
					f"\t\t::situ::{into} situ_arm;",
					f"\t\tif ({element}.{bare_name(arm.arm)}(situ_arm)"
					" == ::situ::rt::err::ok) {",
					f"\t\t\t{_local(arm.there)} = 1;",
					f"\t\t\t{_local(arm.target)} = static_cast<{cast}>"
					f"(situ_arm.{bare_name(arm.member)}());",
					"\t\t}",
					"\t}",
				]
			block += [
				"\tstd::uint32_t situ_hits = 0u;",
				f"\tconst std::uint32_t situ_total = {run}.{member}_count();",
				*(["\t::situ::rt::cursor situ_cursor{};"]
				  if over.cursor else []),
				"\tfor (std::uint32_t situ_i = 0u; situ_i < situ_total; "
				"situ_i++) {",
				f"\t\t::situ::{class_name(resolved.structs[over.element])} "
				f"{element};\t/* {over.path}[situ_i] */",
				(f"\t\tif (const ::situ::rt::err e = {run}.{member}_next("
				 f"situ_cursor, {element}); e != ::situ::rt::err::ok) {{"
				 if over.cursor else
				 f"\t\tif (const ::situ::rt::err e = {run}.{member}_at(situ_i, "
				 f"{element}); e != ::situ::rt::err::ok) {{"),
				"\t\t\treturn e;",
				"\t\t}",
				*[f"\t{line}" for line in reads],
				f"\t\tif ({bare(test)}) {{",
				"\t\t\tsitu_hits++;",
				"\t\t}",
				"\t}",
			]
			test = ("(situ_hits != 0u)" if over.kind == "any"
			        else "(situ_hits == situ_total)")
		block += [
			f"\tif (!{test}) {{",
			"\t\treturn ::situ::rt::err::constraint;",
			"\t}",
		]

		lines += ["\t{", *[f"\t{line}" for line in block], "\t}", ""]

	return lines


def _from_bytes(relation: ast.Relation, resolved: ResolvedSchema) -> list[str]:
	"""The relation over the messages' own bytes: several in, one answer."""
	params = ",\n\t\t".join(
		f"const std::uint8_t *{param.name}, std::uint32_t {param.name}_len"
		for param in relation.params)
	lines = [
		f"/** `{relation.name}` over the two messages' own bytes: each viewed and",
		" * validated, then the pair asked, and the first refusal returned",
		" * (26.1518). */",
		f"[[nodiscard]] inline ::situ::rt::err rel_{c_name(relation.name)}_bytes(",
		f"\t\t{params}) noexcept",
		"{",
	]
	for at, param in enumerate(relation.params):
		struct = resolved.structs[param.type_name]
		sized  = "" if struct.layout.is_fixed_size else f"{param.name}_len, "
		held   = f"::situ::{class_name(struct)}"
		lines += [
			f"\tif ({param.name} == nullptr) {{",
			"\t\treturn ::situ::rt::err::bounds;",
			"\t}",
			f"\t::situ::rt::message situ_m{at}(const_cast<std::uint8_t *>"
			f"({param.name}), {param.name}_len);",
			f"\t{held} situ_w{at};",
			f"\tif (const ::situ::rt::err e = {held}::at(situ_m{at}, 0u, {sized}"
			f"situ_w{at}); e != ::situ::rt::err::ok) {{",
			"\t\treturn e;",
			"\t}",
			f"\tif (const ::situ::rt::err e = situ_w{at}.validate();"
			" e != ::situ::rt::err::ok) {",
			"\t\treturn e;",
			"\t}",
		]
	return [*lines,
	        f"\treturn rel_{c_name(relation.name)}(situ_w0, situ_w1);", "}", ""]


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> dict[str, str]:
	"""The relation header, or nothing if no relation is expressible."""
	ready = plans(schema, resolved, runs=True)
	gated = gated_rules(schema, resolved)
	if not ready and not gated:
		return {}

	guard = f"SITU_{c_name(basename).upper()}_RELATE_HPP"
	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * Cross-message relations: a pure predicate per relation, over two",
		" * views the caller already holds. A separate header on purpose --",
		" * a rung adds files rather than changing them (decision 0032).",
		" */",
		"",
		f"#ifndef {guard}",
		f"#define {guard}",
		"",
		"#include <cstdint>",
		# Only where a constraint compares bytes: a header a freestanding
		# target may not want, for a function nothing else here calls.
		*(["#include <cstring>"]
		  if any(one.bytes_equal is not None
		         for _, cs in [*ready, *gated] for one in cs) else []),
		"",
		f"#include \"{basename}.hpp\"",
		"",
		"namespace situ {",
		"",
	]

	for relation, constraints in ready:
		first, second = relation.params
		lines += [
			f"/** Whether `{second.name}` is a well-formed counterpart to "
			f"`{first.name}`.",
			" *",
			" * Pure: reads two views, holds nothing, allocates nothing. The",
			" * caller owns the pairing; this answers only whether one is well",
			f" * formed. Parameter order is temporal -- `{first.name}` is the",
			" * message seen first.",
			" */",
			signature(relation, resolved),
			"{",
			*_body(constraints, resolved),
			"\treturn ::situ::rt::err::ok;",
			"}",
			"",
			# With an argument, bytes alone do not say how to view them.
			*(_from_bytes(relation, resolved)
			  if not argued_sides(relation, resolved) else []),
		]
	for relation, beyond in [
			*((one, rules(one, resolved)) for one, _ in ready
			  if after_region(one) is None), *gated]:
		first, second = relation.params
		if beyond:
			lines += [
				f"/** `{relation.name}` but for its key: what is left to ask of a"
				f" `{second.name}`",
				f" * a driver has matched to `{first.name}` (26.1518). */",
				signature(relation, resolved, "_rules"),
				"{",
				*_body(beyond, resolved, second.name
				       if after_region(relation) is not None else None),
				"\treturn ::situ::rt::err::ok;",
				"}",
				"",
			]

	lines += ["}  /* namespace situ */", "", f"#endif /* {guard} */"]

	return {f"{basename}_relate.hpp": "\n".join(lines) + "\n"}

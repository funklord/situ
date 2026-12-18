"""Cross-message relations in C++ (26.95).

The walk is `situc.relation`'s; this decides only how C++ spells one. What
differs from C is the parameter type: a view there is one `situ_view_t`
whatever it views, and here it is the struct's own class, so the predicate
cannot be handed the wrong message by accident. That is the same trade the
C++ backend already makes everywhere else, and it is why the header table in
section 26 calls out what each language can enforce rather than document.
"""

from __future__ import annotations

import dataclasses

from situc import ast
from situc.codegen import argued_sides
from situc.codegen.c.names import bare_name, c_name
from situc.codegen.cpp.names import class_name
from situc.exact import cpp_cast, relation_test
from situc.relation import (bare, Constraint, Read, ReadBytes, RunOver, SubView, plans,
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
			walked, test = _walk(over, test, cast, gate, resolved,
			                     constraint, locals_for, 0)
			block += walked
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


def _walk(over: RunOver, test: str, cast: str, gate: str | None,
		resolved: ResolvedSchema, constraint: Constraint,
		locals_for: dict[str, str], depth: int) -> tuple[list[str], str]:
	"""The walk of one rule over a run, and what it answers: the body asked
	of each element, the other message's fields read once above; `any`
	wants one hit, `all` every element. A rule inside it is walked per
	element first, its answer a local the body reads (26.1562)."""
	d = "" if depth == 0 else str(depth)
	run = (f"{gate}.view()" if gate is not None
	       and over.source == gate else _source(over.source))
	element = _local(over.element_local)
	member  = bare_name(over.member)
	held: list[str] = []
	if over.through is not None:
		# The struct a `[holds]` member frames, then its run.
		into = class_name(resolved.structs[over.struct])
		held = [
			f"\t::situ::{into} situ_held{d};",
			f"\tif (const ::situ::rt::err e = {run}."
			f"{bare_name(over.through[1])}_view(situ_held{d}); "
			"e != ::situ::rt::err::ok) {",
			"\t\treturn e;",
			"\t}",
		]
		run = f"situ_held{d}"
	if over.outer_arm is not None:
		# An enclosing element's arm, and a run of none where it is not
		# the arm present (26.1562).
		_, arm, into_name = over.outer_arm
		held += [
			f"\t::situ::{class_name(resolved.structs[into_name])} "
			f"situ_held{d};",
			f"\tstd::uint32_t situ_total{d} = 0u;",
			f"\tif ({run}.{bare_name(arm)}(situ_held{d}) == "
			"::situ::rt::err::ok) {",
			f"\t\tsitu_total{d} = situ_held{d}.{member}_count();",
			"\t}",
		]
		run = f"situ_held{d}"
		total: list[str] = []
	else:
		total = [f"\tconst std::uint32_t situ_total{d} = {run}.{member}_count();"]
	reads = [line for read in over.reads
	         for line in _binding(read, cast, resolved)]
	# A member of an element's arm, 0 and not there where another arm is
	# present (26.1561).
	for one in over.arms:
		into = class_name(resolved.structs[one.into])
		reads += [
			f"\t{cast} {_local(one.target)} = 0;\t/* {one.path} */",
			f"\t{cast} {_local(one.there)} = 0;",
			"\t{",
			f"\t\t::situ::{into} situ_arm;",
			f"\t\tif ({_source(one.source)}.{bare_name(one.arm)}(situ_arm)"
			" == ::situ::rt::err::ok) {",
			f"\t\t\t{_local(one.there)} = 1;",
			f"\t\t\t{_local(one.target)} = static_cast<{cast}>"
			f"(situ_arm.{bare_name(one.member)}());",
			"\t\t}",
			"\t}",
		]
	for nested in over.nested:
		inner_test = relation_test(dataclasses.replace(constraint,
		                                               expr=nested.body),
		                           locals_for, cpp_cast)
		lines, answer = _walk(nested.over, inner_test, cast, gate, resolved,
		                      constraint, locals_for, depth + 1)
		reads += [f"\t{cast} {_local(nested.result)} = 0;", "\t{",
		          *[f"\t{line}" for line in lines],
		          f"\t\t{_local(nested.result)} = {answer} ? 1 : 0;", "\t}"]
	walked = [
		*held,
		f"\tstd::uint32_t situ_hits{d} = 0u;",
		*total,
		*([f"\t::situ::rt::cursor situ_cursor{d}{{}};"] if over.cursor else []),
		f"\tfor (std::uint32_t situ_i{d} = 0u; situ_i{d} < situ_total{d}; "
		f"situ_i{d}++) {{",
		f"\t\t::situ::{class_name(resolved.structs[over.element])} "
		f"{element};\t/* {over.path}[situ_i{d}] */",
		(f"\t\tif (const ::situ::rt::err e = {run}.{member}_next("
		 f"situ_cursor{d}, {element}); e != ::situ::rt::err::ok) {{"
		 if over.cursor else
		 f"\t\tif (const ::situ::rt::err e = {run}.{member}_at(situ_i{d}, "
		 f"{element}); e != ::situ::rt::err::ok) {{"),
		"\t\t\treturn e;",
		"\t\t}",
		*[f"\t{line}" for line in reads],
		f"\t\tif ({bare(test)}) {{",
		f"\t\t\tsitu_hits{d}++;",
		"\t\t}",
		"\t}",
	]
	answer = (f"(situ_hits{d} != 0u)" if over.kind == "any"
	          else f"(situ_hits{d} == situ_total{d})")
	return walked, answer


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

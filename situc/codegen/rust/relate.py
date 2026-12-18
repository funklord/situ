"""Cross-message relations in Rust (26.95).

The walk is `situc.relation`'s; this decides only how Rust spells one.

Two things differ from C. A sub-view is `Result<Head>` rather than an
out-parameter, so `?` carries the failure and there is no error local to
thread. And Rust will not compare an `i8` against a `u16` at all -- it is a
type error rather than a warning -- so the widening the C backend does to
satisfy `-Wsign-conversion` is here to satisfy the compiler outright. Same
decision, made in `situc.relation`, arriving for a different reason.
"""

from __future__ import annotations

import dataclasses

from situc import ast
from situc.codegen import argued_sides
from situc.codegen.rust.emit import clippy_allowed, _ident, _pascal, numeric_accessor
from situc.exact import rust_relation_test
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


def _member(name: str) -> str:
	"""A member's accessor. Rust keeps snake_case, which the schema already is."""
	return _ident(name)


def signature(relation: ast.Relation, what: str = "") -> str:
	params = ", ".join(f"{param.name}: &{_pascal(param.type_name)}"
	                   for param in relation.params)
	if what and after_region(relation) is not None:
		from situc.codegen.rust.converse import reply_type

		first, second = relation.params
		params = (f"{first.name}: &{_pascal(first.type_name)}, "
		          f"{second.name}: &{reply_type(relation)}")
	return f"pub fn rel_{_ident(relation.name)}{what}({params}) -> Result<()>"


#: The view a gate was opened over, bound once where a clear member of a
#: gated reply is read (26.1519).
CLEAR = "situ_clear"


def _from_bytes(relation: ast.Relation) -> list[str]:
	"""The relation over the messages' own bytes: several in, one answer."""
	params = ", ".join(f"{param.name}: &[u8]" for param in relation.params)
	lines = [
		f"/// `{relation.name}` over the two messages' own bytes: each viewed",
		"/// and validated, then the pair asked, and the first refusal",
		"/// returned (26.1518).",
		f"pub fn rel_{_ident(relation.name)}_bytes({params}) -> Result<()>",
		"{",
	]
	for at, param in enumerate(relation.params):
		lines += [f"\tlet situ_w{at} = {_pascal(param.type_name)}::new"
		          f"({param.name})?;",
		          f"\tsitu_w{at}.validate()?;"]
	return [*lines, f"\trel_{_ident(relation.name)}(&situ_w0, &situ_w1)", "}", ""]


def _binding(bind: SubView | Read | ReadBytes, cast: str,
		resolved: ResolvedSchema, gate: str | None = None) -> list[str]:
	from situc.codegen.rust.converse import _gated

	source = _source(bind.source)
	target = _local(bind.target)
	behind = getattr(bind, "region", None) is not None
	if gate is not None and bind.source == gate and not behind:
		# Clear: read through the view the gate was opened over.
		source = CLEAR

	if isinstance(bind, SubView):
		return [f"\t\tlet {target} = {source}.{_member(bind.member)}()?;"
		        f"\t// {bind.path}"]

	if isinstance(bind, ReadBytes):
		# A slice, not a widened integer: Rust compares two of them by value
		# and the length is part of that comparison.
		read = _gated(resolved, bind) if behind else _member(bind.member)
		return [f"\t\tlet {target} = {source}.{read}();"
		        f"\t// {bind.path}"]

	# `_bits` where the member is an enum: its getter answers `Option<T>`,
	# and `Option<T> as u64` is not a cast Rust has -- so `must reply.opcode
	# == query.opcode` did not compile. The comparison is between numbers,
	# which is what the schema wrote.
	read = (_gated(resolved, bind) if behind else
	        numeric_accessor(resolved, bind.struct, bind.member))
	return [f"\t\tlet {target} = {source}.{read}() as {cast};"
	        f"\t// {bind.path}"]


def _body(constraints: list[Constraint],
		resolved: ResolvedSchema, gate: str | None = None) -> list[str]:
	lines: list[str] = []

	for constraint in constraints:
		locals_for = {path: _local(name)
		              for path, name in constraint.locals_for.items()}
		test, cast = (rust_relation_test(constraint, locals_for)
		              if constraint.bytes_equal is None else ("", "u64"))
		block: list[str] = []

		for bind in constraint.bindings:
			block += _binding(bind, cast, resolved, gate)

		if constraint.bytes_equal is not None:
			same = constraint.bytes_equal
			test = "!=" if not same.negated else "=="
			block += [
				f"\t\tif {_local(same.left)} {test} {_local(same.right)} {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			]
			lines += ["\t{", *block, "\t}", ""]
			continue

		over = constraint.over
		if over is not None:
			source = (CLEAR if gate is not None and over.source == gate
			          else _source(over.source))
			walked, test = _walk(over, test, cast, source, resolved,
			                     constraint, locals_for, 0)
			block += walked
		block += [
			f"\t\tif !{test} {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		]

		lines += ["\t{", *block, "\t}", ""]

	return lines


def _walk(over: RunOver, test: str, cast: str, source: str,
		resolved: ResolvedSchema, constraint: Constraint,
		locals_for: dict[str, str], depth: int) -> tuple[list[str], str]:
	"""The walk of one rule over a run, and what it answers: the body asked
	of each element, the other message's fields read once above; `any`
	wants one hit, `all` every element. A rule inside it is walked per
	element first, its answer a local the body reads (26.1562). Lines are
	at the depth of a constraint's block, two tabs."""
	d = "" if depth == 0 else str(depth)
	lines: list[str] = []
	if over.through is not None:
		# The struct a `[holds]` member frames, then its run.
		lines.append(f"\t\tlet situ_held{d} = {source}."
		             f"{_member(over.through[1])}_view()?;")
		source = f"situ_held{d}"
	reads  = [f"\t{line}" for read in over.reads
	          for line in _binding(read, cast, resolved)]
	# A member of an element's arm, 0 and not there where another arm is
	# present (26.1561).
	for one in over.arms:
		reads += [
			f"\t\t\tlet mut {_local(one.target)}: {cast} = 0;"
			f"\t// {one.path}",
			f"\t\t\tlet mut {_local(one.there)}: {cast} = 0;",
			f"\t\t\tif let Ok(situ_arm) = {_source(one.source)}."
			f"{_member(one.arm)}() {{",
			f"\t\t\t\t{_local(one.there)} = 1;",
			f"\t\t\t\t{_local(one.target)} = situ_arm."
			f"{numeric_accessor(resolved, one.into, one.member)}()"
			f" as {cast};",
			"\t\t\t}",
		]
	for nested in over.nested:
		inner_test, _ = rust_relation_test(
			dataclasses.replace(constraint, expr=nested.body), locals_for)
		inner, answer = _walk(nested.over, inner_test, cast,
		                      _source(nested.over.source), resolved,
		                      constraint, locals_for, depth + 1)
		reads += [f"\t\t\tlet {_local(nested.result)}: {cast} = {{",
		          *[f"\t\t{line}" for line in inner],
		          f"\t\t\t\tif {bare(answer)} {{ 1 }} else {{ 0 }}",
		          "\t\t\t};"]
	element = _local(over.element_local)

	def loop(run: str) -> list[str]:
		return [
			*([f"\t\tlet mut situ_cursor{d} = crate::situ_rt::Cursor::default();",
			   f"\t\tfor _ in 0..situ_total{d} {{",
			   f"\t\t\tlet {element} = "
			   f"{run}_next(&mut situ_cursor{d})?;\t// {over.path}[]"]
			  if over.cursor else
			  [f"\t\tfor situ_i{d} in 0..situ_total{d} {{",
			   f"\t\t\tlet {element} = {run}(situ_i{d})?;"
			   f"\t// {over.path}[situ_i{d}]"]),
			*reads,
			f"\t\t\tif {bare(test)} {{",
			f"\t\t\t\tsitu_hits{d} += 1;",
			"\t\t\t}",
			"\t\t}",
		]

	lines.append(f"\t\tlet mut situ_hits{d}: usize = 0;")
	if over.outer_arm is None:
		run = f"{source}.{_member(over.member)}"
		lines += [f"\t\tlet situ_total{d} = {run}_count();", *loop(run)]
	else:
		# An enclosing element's arm, and a run of none where it is not
		# the arm present (26.1562).
		_, arm, _ = over.outer_arm
		run = f"situ_held{d}.{_member(over.member)}"
		walked = [f"\t\tlet situ_total{d} = {run}_count();", *loop(run)]
		if over.kind == "any":
			lines += [f"\t\tif let Ok(situ_held{d}) = {source}."
			          f"{_member(arm)}() {{",
			          *[f"\t{line}" for line in walked], "\t\t}"]
		else:
			lines += [f"\t\tlet situ_total{d}: usize = match {source}."
			          f"{_member(arm)}() {{",
			          f"\t\t\tOk(situ_held{d}) => {{",
			          *[f"\t\t{line}" for line in walked],
			          f"\t\t\t\tsitu_total{d}",
			          "\t\t\t}",
			          "\t\t\tErr(_) => 0,",
			          "\t\t};"]
	answer = (f"(situ_hits{d} != 0)" if over.kind == "any"
	          else f"(situ_hits{d} == situ_total{d})")
	return lines, answer


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> dict[str, str]:
	"""The relation module, or nothing if no relation is expressible."""
	ready = plans(schema, resolved, runs=True)
	gated = gated_rules(schema, resolved)
	if not ready and not gated:
		return {}

	lines = [
		f"// Generated by situc {__version__} from {basename}.situ -- do not edit.",
		"//",
		"// Cross-message relations: a pure predicate per relation, over two",
		"// views the caller already holds. A separate module on purpose -- a",
		"// rung adds files rather than changing them (decision 0032).",
		"",
		"#![allow(clippy::needless_range_loop)]",
		"",
		f"use crate::{basename}::*;",
		"use crate::situ_rt::{Error, Result};",
		"",
	]

	for relation, constraints in ready:
		first, second = relation.params
		lines += [
			f"/// Whether `{second.name}` is a well-formed counterpart to "
			f"`{first.name}`.",
			"///",
			"/// Pure: reads two views, holds nothing, allocates nothing. The",
			"/// caller owns the pairing; this answers only whether one is",
			f"/// well formed. Parameter order is temporal -- `{first.name}`",
			"/// is the message seen first.",
			signature(relation),
			"{",
			*_body(constraints, resolved),
			"\tOk(())",
			"}",
			"",
			# With an argument, bytes alone do not say how to view them.
			*(_from_bytes(relation)
			  if not argued_sides(relation, resolved) else []),
		]
	for relation, beyond in [
			*((one, rules(one, resolved)) for one, _ in ready
			  if after_region(one) is None), *gated]:
		first, second = relation.params
		if beyond:
			gate = second.name if after_region(relation) is not None else None
			body = _body(beyond, resolved, gate)
			lines += [
				f"/// `{relation.name}` but for its key: what is left to ask of a",
				f"/// `{second.name}` a driver has matched to `{first.name}`",
				"/// (26.1518).",
				signature(relation, "_rules"),
				"{",
				*([f"\tlet {CLEAR} = {gate}.view();"]
				  if any(CLEAR in line for line in body) else []),
				*body,
				"\tOk(())",
				"}",
				"",
			]

	return {f"{basename}_relate.rs": clippy_allowed("\n".join(lines).rstrip("\n") + "\n")}

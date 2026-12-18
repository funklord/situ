"""Cross-message relations in C: rung 3 of the layer ladder (26.95).

The walk lives in `situc.relation`, which decides what a relation *means* and
which ones are expressible at all; this file decides only how C spells one.
That split is what keeps four backends from disagreeing about whether a given
schema compiles.

WHAT THIS EMITS, AND WHY IT IS A SEPARATE FILE. A `<name>_relate.h` and
`<name>_relate.c` beside the ordinary output, for the reason `owned.py` gives
for the same choice and one sharper: 0032 requires a rung to add files and
change none, so folding the predicate into the ordinary header would break
additivity while still appearing to hold.

HOW IT COMPARES. Through the generated getters, never against the bytes. That
is what makes the comparison one of *values*: the getter already byte-swaps,
scales a fixed-point field and decodes a BCD one, so a big-endian `u16`
against a little-endian `u32` compares correctly with nobody thinking about
it.

WHY EVERY OPERAND IS WIDENED. Generated C is compiled with `-Wconversion
-Wsign-conversion -Werror`, so an `i8` field compared against a `u16` one is
a build failure rather than a warning. Casting both to one 64-bit type per
constraint makes every comparison same-typed by construction. Which 64-bit
type, and when there is no correct one, is `situc.relation`'s call.
"""

from __future__ import annotations

import dataclasses

from situc import ast
from situc.codegen import argued_sides
from situc.codegen.c.names import ident
from situc.codegen.c.typed import view_of
from situc.exact import c_cast, relation_test
from situc.relation import (bare, Constraint, Read, ReadBytes, RunOver, SubView, plans,
                            refusals as expressible, rules,
                            after_region, gated_rules)
from situc.resolve import ResolvedSchema
from situc import __version__

__all__ = ["generate", "refusals", "signature"]


def refusals(schema: ast.Schema,
		resolved: ResolvedSchema) -> list[tuple[str, str]]:
	"""Every relation that gets no C predicate, and why.

	`situc.relation`'s list. A side that takes a `parameter` was refused
	here and nowhere else until C's view held its arguments (26.1522).
	"""
	return expressible(schema, resolved, runs=True)


def signature(relation: ast.Relation, prefix: str, what: str = "",
		resolved: ResolvedSchema | None = None) -> str:
	params = ", ".join(f"{view_of(resolved, param.type_name, prefix)} {param.name}"
	                   for param in relation.params)
	region = after_region(relation)
	if what and region is not None:
		# The rules of a reply that comes through its region's gate.
		first, second = relation.params
		params = (f"{view_of(resolved, first.type_name, prefix)} {first.name}, "
		          f"{ident(prefix, second.type_name, region, 't')} {second.name}")
	return f"situ_err_t {ident(prefix, 'rel', relation.name, what)}({params})"


def bytes_signature(relation: ast.Relation, prefix: str) -> str:
	"""The predicate over the messages' bytes: several in, one answer."""
	params = ", ".join(f"const uint8_t *{param.name}, uint32_t {param.name}_len"
	                   for param in relation.params)
	return f"situ_err_t {ident(prefix, 'rel', relation.name, 'bytes')}({params})"


def _from_bytes(relation: ast.Relation, resolved: ResolvedSchema,
		prefix: str) -> list[str]:
	"""Each message viewed and validated, then the pair asked (26.1518)."""
	lines = [f"{bytes_signature(relation, prefix)}", "{",
	         "\tsitu_err_t err;", ""]
	for at, param in enumerate(relation.params):
		sized = ("" if resolved.structs[param.type_name].layout.is_fixed_size
		         else f"{param.name}_len, ")
		lines += [
			f"\tsitu_msg_t situ_m{at};",
			f"\tsitu_view_t situ_w{at};",
			f"\tif ({param.name} == NULL) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\tsitu_msg_init(&situ_m{at}, (uint8_t *)(uintptr_t){param.name},"
			f" {param.name}_len);",
			f"\terr = {ident(prefix, param.type_name, 'view')}(&situ_m{at}, 0u,"
			f" {sized}&situ_w{at});",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			f"\terr = {ident(prefix, param.type_name, 'validate')}(situ_w{at});",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			"",
		]
	return [*lines,
	        f"\treturn {ident(prefix, 'rel', relation.name)}(situ_w0, situ_w1);",
	        "}", ""]


def _rules_comment(relation: ast.Relation) -> list[str]:
	first, second = relation.params
	return [
		f"/** `{relation.name}` but for its key: what is left to ask of a"
		f" `{second.name}`",
		f" * a conversation table has matched to `{first.name}` (26.1518). */",
	]


def _bytes_comment(relation: ast.Relation) -> list[str]:
	return [
		f"/** `{relation.name}` over the two messages' own bytes: each viewed and",
		" * validated, then the pair asked, and the first refusal returned",
		" * (26.1518). */",
	]


def _local(name: str) -> str:
	"""A binding's local, prefixed so it cannot collide with a parameter.

	The plan names bindings `_0`, `_1` and so on; a schema identifier cannot
	begin with the project prefix followed by a digit, so `situ_v_0` is safe
	against any parameter name an author can write.
	"""
	return f"situ_v{name}"


def _source(name: str) -> str:
	"""A binding reads either a parameter, named by the author, or an earlier
	binding, named `_0` by the plan. Only the second gets the prefix."""
	return _local(name) if name.startswith("_") else name


def _binding(bind: SubView | Read | ReadBytes, cast: str,
		prefix: str, gate: str | None = None,
		resolved: ResolvedSchema | None = None) -> list[str]:
	"""`gate`: the parameter that is a sealed region's gate, whose own
	accessors read what is behind it and whose view the rest (26.1519)."""
	source = _source(bind.source)
	target = _local(bind.target)
	region = getattr(bind, "region", None)
	behind = [region] if region is not None else []
	if gate is not None and bind.source == gate and region is None:
		source = f"{gate}.view"

	if isinstance(bind, SubView):
		accessor = ident(prefix, bind.struct, bind.member, "view")
		return [
			f"\t{view_of(resolved, bind.into, prefix)} {target};"
			f"\t/* {bind.path} */",
			f"\terr = {accessor}({source}, &{target});",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
		]

	if isinstance(bind, ReadBytes):
		# `_ptr` rather than `_get`: an array has no single value, and the
		# span is what the comparison is over.
		pointer = ident(prefix, bind.struct, *behind, bind.member, "ptr")
		return [f"\tconst uint8_t *{target} = {pointer}({source});"
		        f"\t/* {bind.path} */"]

	getter = ident(prefix, bind.struct, *behind, bind.member, "get")
	return [f"\t{cast} {target} = ({cast}){getter}({source});"
	        f"\t/* {bind.path} */"]


def _body(constraints: list[Constraint], prefix: str,
		gate: str | None = None,
		resolved: ResolvedSchema | None = None) -> list[str]:
	lines: list[str] = []

	for constraint in constraints:
		cast  = "int64_t" if constraint.signed else "uint64_t"
		block: list[str] = []

		for bind in constraint.bindings:
			block += _binding(bind, cast, prefix, gate, resolved)

		if constraint.bytes_equal is not None:
			same  = constraint.bytes_equal
			test  = "!=" if not same.negated else "=="
			block += [
				f"\tif (memcmp({_local(same.left)}, {_local(same.right)}, "
				f"{same.length}u) {test} 0) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			]
			lines += ["\t{", *[f"\t{line}" for line in block], "\t}", ""]
			continue

		assert constraint.expr is not None
		locals_for = {path: _local(name)
		              for path, name in constraint.locals_for.items()}
		test = relation_test(constraint, locals_for, c_cast)
		over = constraint.over
		if over is not None:
			walked, test = _walk(over, test, cast, prefix, gate, resolved,
			                     constraint, locals_for, 0)
			block += walked
		block += [
			f"\tif (!{test}) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

		lines += ["\t{", *[f"\t{line}" for line in block], "\t}", ""]

	return lines


def _walk(over: RunOver, test: str, cast: str, prefix: str,
		gate: str | None, resolved: ResolvedSchema | None,
		constraint: Constraint, locals_for: dict[str, str],
		depth: int) -> tuple[list[str], str]:
	"""The walk of one rule over a run, and what it answers: the body asked
	of each element, the other message's fields read once above; `any`
	wants one hit, `all` every element. A rule inside it is walked per
	element first, its answer a local the body reads (26.1562)."""
	d = "" if depth == 0 else str(depth)
	run = (f"{gate}.view" if gate is not None and over.source == gate
	       else _source(over.source))
	element = _local(over.element_local)
	count = ident(prefix, over.struct, over.member, "count")
	held: list[str] = []
	if over.through is not None:
		# The struct a `[holds]` member frames, then its run.
		held = [
			f"\t{view_of(resolved, over.struct, prefix)} situ_held{d};",
			f"\terr = {ident(prefix, *over.through, 'view')}"
			f"({run}, &situ_held{d});",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
		]
		run = f"situ_held{d}"
	if over.outer_arm is not None:
		# An enclosing element's arm, and a run of none where it is not
		# the arm present (26.1562).
		holder, arm, into = over.outer_arm
		held += [
			f"\t{view_of(resolved, into, prefix)} situ_held{d};",
			f"\tuint32_t situ_total{d} = 0u;",
			f"\tif ({ident(prefix, holder, arm, 'view')}({run}, "
			f"&situ_held{d}) == SITU_OK) {{",
			f"\t\tsitu_total{d} = {count}(situ_held{d});",
			"\t}",
		]
		run = f"situ_held{d}"
		total = []
	else:
		total = [f"\tconst uint32_t situ_total{d} = {count}({run});"]
	reads = [line for read in over.reads
	         for line in _binding(read, cast, prefix)]
	# A member of an element's arm, 0 and not there where another arm is
	# present (26.1561).
	for one in over.arms:
		reads += [
			f"\t{cast} {_local(one.target)} = 0;\t/* {one.path} */",
			f"\t{cast} {_local(one.there)} = 0;",
			"\t{",
			"\t\tsitu_view_t situ_arm;",
			f"\t\tif ({ident(prefix, one.struct, one.arm, 'view')}"
			f"({_source(one.source)}, &situ_arm) == SITU_OK) {{",
			f"\t\t\t{_local(one.there)} = 1;",
			f"\t\t\t{_local(one.target)} = ({cast})"
			f"{ident(prefix, one.into, one.member, 'get')}(situ_arm);",
			"\t\t}",
			"\t}",
		]
	for nested in over.nested:
		inner_test = relation_test(dataclasses.replace(constraint,
		                                               expr=nested.body),
		                           locals_for, c_cast)
		lines, answer = _walk(nested.over, inner_test, cast, prefix, gate,
		                      resolved, constraint, locals_for, depth + 1)
		reads += [f"\t{cast} {_local(nested.result)} = 0;", "\t{",
		          *[f"\t{line}" for line in lines],
		          f"\t\t{_local(nested.result)} = {answer} ? 1 : 0;", "\t}"]
	walked = [
		*held,
		f"\tuint32_t situ_hits{d} = 0u;",
		*total,
		*([f"\tsitu_cursor_t situ_cursor{d} = {{0u, 0u, 0u}};"]
		  if over.cursor else []),
		f"\tfor (uint32_t situ_i{d} = 0u; situ_i{d} < situ_total{d}; "
		f"situ_i{d}++) {{",
		f"\t\t{view_of(resolved, over.element, prefix)} {element};"
		f"\t/* {over.path}[situ_i{d}] */",
		(f"\t\terr = {ident(prefix, over.struct, over.member, 'next')}"
		 f"({run}, &situ_cursor{d}, &{element});" if over.cursor else
		 f"\t\terr = {ident(prefix, over.struct, over.member, 'at')}"
		 f"({run}, situ_i{d}, &{element});"),
		"\t\tif (err != SITU_OK) {",
		"\t\t\treturn err;",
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


def _comment(relation: ast.Relation) -> list[str]:
	first, second = relation.params
	return [
		f"/** Whether `{second.name}` is a well-formed counterpart to "
		f"`{first.name}`.",
		" *",
		" * Pure: reads two views, holds nothing, allocates nothing, and does",
		" * not know which messages exist. The caller owns the pairing.",
		" *",
		f" * Parameter order is temporal -- `{first.name}` is the message seen",
		" * first, which is what lets a dissector say \"response to frame N\".",
		" *",
		" * SITU_OK              every constraint holds",
		" * SITU_ERR_CONSTRAINT  one did not",
		" * SITU_ERR_BOUNDS      a sub-view did not fit the view it was in",
		" */",
	]


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> dict[str, str]:
	"""The relation header and source, or nothing if none is expressible."""
	ready = plans(schema, resolved, runs=True)
	# A gate holds a plain view, so nothing of a reply's arguments.
	gated = [(relation, beyond) for relation, beyond
	         in gated_rules(schema, resolved)
	         if not argued_sides(relation, resolved)]
	if not ready and not gated:
		return {}

	guard  = ident(prefix, basename, "RELATE_H").upper()
	header = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * Cross-message relations: a pure predicate per relation, over two",
		" * views the caller already holds. No state, no allocation, and no",
		" * knowledge of which messages exist.",
		" *",
		" * A separate file on purpose. This is rung 3 of the layer ladder and",
		" * a rung adds files rather than changing them, so the ordinary",
		" * header is byte-identical whether or not this one was asked for.",
		" */",
		"",
		f"#ifndef {guard}",
		f"#define {guard}",
		"",
		"#include \"situ.h\"",
		f"#include \"{basename}.h\"",
		"",
		"#ifdef __cplusplus",
		"extern \"C\" {",
		"#endif",
		"",
	]

	for relation, _ in ready:
		header += [*_comment(relation), f"{signature(relation, prefix, '', resolved)};", ""]
		if not argued_sides(relation, resolved):
			header += [*_bytes_comment(relation),
			           f"{bytes_signature(relation, prefix)};", ""]
		if after_region(relation) is None and rules(relation, resolved):
			header += [*_rules_comment(relation),
			           f"{signature(relation, prefix, 'rules', resolved)};", ""]
	for relation, _ in gated:
		header += [*_rules_comment(relation),
		           f"{signature(relation, prefix, 'rules', resolved)};", ""]

	header += [
		"#ifdef __cplusplus",
		"}",
		"#endif",
		"",
		f"#endif /* {guard} */",
	]

	source = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit. */",
		"",
		f"#include \"{basename}_relate.h\"",
		"",
	]

	# Only where something needs it. An unconditional include is a header a
	# freestanding target may not have, for a function it does not call.
	if any(one.bytes_equal is not None
	       for _, constraints in [*ready, *gated] for one in constraints):
		source[3:3] = ["#include <string.h>", ""]

	for relation, constraints in ready:
		source += [
			f"{signature(relation, prefix, '', resolved)}",
			"{",
			"\tsitu_err_t err = SITU_OK;",
			"\t(void)err;",
			"",
			*_body(constraints, prefix, None, resolved),
			"\treturn SITU_OK;",
			"}",
			"",
			# With an argument there is nowhere for it to arrive with bytes.
			*(_from_bytes(relation, resolved, prefix)
			  if not argued_sides(relation, resolved) else []),
		]
	for relation, beyond in [
			*((one, rules(one, resolved)) for one, _ in ready
			  if after_region(one) is None), *gated]:
		if beyond:
			source += [
				f"{signature(relation, prefix, 'rules', resolved)}",
				"{",
				"\tsitu_err_t err = SITU_OK;",
				"\t(void)err;",
				"",
				*_body(beyond, prefix, relation.params[1].name
				       if after_region(relation) is not None else None,
				       resolved),
				"\treturn SITU_OK;",
				"}",
				"",
			]

	return {
		f"{basename}_relate.h": "\n".join(header) + "\n",
		f"{basename}_relate.c": "\n".join(source).rstrip("\n") + "\n",
	}

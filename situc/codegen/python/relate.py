"""Cross-message relations in Python (26.95).

The walk is `situc.relation`'s; this decides only how Python spells one.

Two differences from the other three, and the second is the interesting one.
A sub-view is a property rather than a call with an error return, and Python
raises where C returns -- `ConstraintError` rather than
`SITU_ERR_CONSTRAINT`, which is the convention `validate` already follows.

And **no widening happens here, while the refusal that goes with it still
does.** Python's integers are arbitrary precision, so a `u64` against an `i8`
would compare perfectly well. It is refused anyway, because `situc.relation`
decides what is expressible for every backend at once: a schema that a
Python consumer could use and a C one could not is a schema that means two
things, which is what the four-way agreement tests exist to catch.
"""

from __future__ import annotations

from situc import ast
from situc.codegen import argued_sides
from situc.codegen.python.emit import py_name
from situc.relation import (PYTHON, Constraint, Read, ReadBytes, RunOver, SubView, levels,
                            plans, render, rules, after_region, gated_rules)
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


def signature(relation: ast.Relation, what: str = "") -> str:
	params = ", ".join(f"{param.name}: {py_name(param.type_name)}"
	                   for param in relation.params)
	if what and after_region(relation) is not None:
		from situc.codegen.python.converse import reply_type

		first, second = relation.params
		params = (f"{first.name}: {py_name(first.type_name)}, "
		          f"{second.name}: {reply_type(relation)}")
	return f"def rel_{py_name(relation.name)}{what}({params}) -> None:"


def _from_bytes(relation: ast.Relation, resolved: ResolvedSchema) -> list[str]:
	"""The relation over the messages' own bytes: several in, one answer."""
	params = ", ".join(f"{param.name}: bytes" for param in relation.params)
	lines = [
		"",
		"",
		f"def rel_{py_name(relation.name)}_bytes({params}) -> None:",
		f'\t"""`{relation.name}` over the two messages\' own bytes: each viewed',
		"",
		"\tand validated, then the pair asked; the first refusal is raised",
		'\t(26.1518)."""',
	]
	for at, param in enumerate(relation.params):
		sized = ("" if resolved.structs[param.type_name].layout.is_fixed_size
		         else f", len({param.name})")
		lines += [f"\tv_w{at} = {py_name(param.type_name)}.at("
		          f"Message(bytearray({param.name})), 0{sized})",
		          f"\tv_w{at}.validate()"]
	return [*lines, f"\trel_{py_name(relation.name)}(v_w0, v_w1)"]


def _binding(bind: SubView | Read | ReadBytes,
		gate: str | None = None) -> list[str]:
	source = _source(bind.source)
	if gate is not None and bind.source == gate \
			and getattr(bind, "region", None) is None:
		# Clear: read through the view the gate was opened over.
		source = f"{gate}._view"
	target = _local(bind.target)
	kind   = ("sub-view" if isinstance(bind, SubView)
	          else "bytes" if isinstance(bind, ReadBytes) else "value")
	return [f"\t{target} = {source}.{py_name(bind.member)}"
	        f"\t# {bind.path} ({kind})"]


def _body(constraints: list[Constraint],
		gate: str | None = None) -> list[str]:
	lines: list[str] = []

	for constraint in constraints:
		for bind in constraint.bindings:
			lines += _binding(bind, gate)

		if constraint.bytes_equal is not None:
			same = constraint.bytes_equal
			test = "!=" if not same.negated else "=="
			lines += [
				f"\tif bytes({_local(same.left)}) {test} "
				f"bytes({_local(same.right)}):",
				"\t\traise ConstraintError(",
				f"\t\t\t{_reason(constraint)!r})",
				"",
			]
			continue

		assert constraint.expr is not None
		locals_for = {path: _local(name)
		              for path, name in constraint.locals_for.items()}
		test = render(constraint.expr, locals_for, PYTHON)
		over = constraint.over
		if over is not None:
			source = (f"{gate}._view" if gate is not None
			          and over.source == gate else _source(over.source))
			walked, test = _walk(over, test, source, locals_for, 0)
			lines += walked
		lines += [
			f"\tif not {test}:",
			"\t\traise ConstraintError(",
			f"\t\t\t{_reason(constraint)!r})",
			"",
		]

	return lines


def _walk(over: RunOver, test: str, source: str, locals_for: dict[str, str],
		depth: int) -> tuple[list[str], str]:
	"""The walk of one rule over a run, and what it answers: the body asked
	of each element, the other message's fields read once above; `any`
	wants one hit, `all` every element. A rule inside it is walked per
	element first, its answer a local the body reads (26.1562). Lines are
	at a constraint's depth, one tab."""
	d = "" if depth == 0 else str(depth)
	lines: list[str] = []
	if over.through is not None:
		# The struct a `[holds]` member frames, then its run.
		lines.append(f"\tv_held{d} = {source}.{py_name(over.through[1])}"
		             "_view")
		source = f"v_held{d}"
	reads = [line for read in over.reads for line in _binding(read)]
	# A member of an element's arm, 0 and not there where another arm is
	# present (26.1561).
	for one in over.arms:
		reads += [
			f"\t{_local(one.target)} = 0\t# {one.path}",
			f"\t{_local(one.there)} = 0",
			"\ttry:",
			f"\t\tv_arm = {_source(one.source)}.{py_name(one.arm)}",
			"\texcept SituError:",
			"\t\tpass",
			"\telse:",
			f"\t\t{_local(one.there)} = 1",
			f"\t\t{_local(one.target)} = v_arm.{py_name(one.member)}",
		]
	for nested in over.nested:
		inner, answer = _walk(nested.over,
		                      render(nested.body, locals_for, PYTHON),
		                      _source(nested.over.source), locals_for,
		                      depth + 1)
		reads += [*inner,
		          f"\t{_local(nested.result)} = 1 if {answer} else 0"]
	element = _local(over.element_local)

	def loop(run: str) -> list[str]:
		return [
			*([f"\tv_cursor{d} = Cursor()",
			   f"\tfor _ in range(v_total{d}):",
			   f"\t\t{element} = {run}_next(v_cursor{d})\t# {over.path}[]"]
			  if over.cursor else
			  [f"\tfor v_i{d} in range(v_total{d}):",
			   f"\t\t{element} = {run}(v_i{d})\t# {over.path}[v_i{d}]"]),
			*[f"\t{line}" for line in reads],
			f"\t\tif {test}:",
			f"\t\t\tv_hits{d} += 1",
		]

	lines.append(f"\tv_hits{d} = 0")
	if over.outer_arm is None:
		run = f"{source}.{py_name(over.member)}"
		lines += [f"\tv_total{d} = {run}_count", *loop(run)]
	else:
		# An enclosing element's arm, and a run of none where it is not
		# the arm present (26.1562).
		_, arm, _ = over.outer_arm
		run = f"v_held{d}.{py_name(over.member)}"
		lines += [f"\tv_total{d} = 0",
		          "\ttry:",
		          f"\t\tv_held{d} = {source}.{py_name(arm)}",
		          "\texcept SituError:",
		          "\t\tpass",
		          "\telse:",
		          f"\t\tv_total{d} = {run}_count",
		          *[f"\t{line}" for line in loop(run)]]
	answer = (f"v_hits{d} != 0" if over.kind == "any"
	          else f"v_hits{d} == v_total{d}")
	return lines, answer


def _reason(constraint: Constraint) -> str:
	"""What the exception says, which is the constraint in the schema's own
	words rather than the generated locals nobody wrote."""
	back = {name: path for path, name in constraint.locals_for.items()}
	assert constraint.expr is not None
	named = {path: path for path in back.values()}
	walks = ([constraint.over, *(one.over for one in levels(constraint.over))]
	         if constraint.over else [])
	# An arm's member by its path, and whether the arm is there by saying
	# so; a rule inside the rule by what it asks.
	for walk in walks:
		for arm in walk.arms:
			named[arm.named] = arm.path
			named[arm.there_named] = f"present({arm.path.rsplit('.', 1)[0]})"
	for one in reversed(levels(constraint.over) if constraint.over else []):
		named[one.name] = (f"{one.over.kind}({one.over.path}: "
		                   f"{render(one.body, named, PYTHON)})")
	said = render(constraint.expr, named, PYTHON)
	over = constraint.over
	return said if over is None else f"{over.kind} over {over.path}: {said}"


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> dict[str, str]:
	"""The relation module, or nothing if no relation is expressible."""
	ready = plans(schema, resolved, runs=True)
	gated = gated_rules(schema, resolved)
	if not ready and not gated:
		return {}

	lines = [
		f'"""Generated by situc {__version__} from {basename}.situ -- do not edit.',
		"",
		"Cross-message relations: a pure predicate per relation, over two",
		"views the caller already holds. A separate module on purpose -- a",
		"rung adds files rather than changing them (decision 0032).",
		'"""',
		"",
		"from __future__ import annotations",
		"",
		"from situ_runtime import ConstraintError, Message"
		+ (", Cursor" if any(one.over is not None and one.over.cursor
		                     for _, constraints in [*ready, *gated]
		                     for one in constraints) else "")
		+ (", SituError" if any(
			walk.arms or walk.outer_arm is not None
			for _, constraints in [*ready, *gated] for one in constraints
			if one.over is not None
			for walk in [one.over, *(deeper.over
			                         for deeper in levels(one.over))])
		   else ""),
		"",
		f"from {basename} import *  # noqa: F403",
		"",
	]

	for relation, constraints in ready:
		first, second = relation.params
		lines += [
			"",
			signature(relation),
			f'\t"""Whether `{second.name}` is a well-formed counterpart to '
			f'`{first.name}`.',
			"",
			"\tPure: reads two views, holds nothing. The caller owns the",
			"\tpairing; this answers only whether one is well formed, and",
			f"\tparameter order is temporal -- `{first.name}` is the message",
			"\tseen first.",
			"",
			"\tRaises ConstraintError where a constraint does not hold, which",
			"\tis what this runtime does instead of returning a code.",
			'\t"""',
			*_body(constraints),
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
				"",
				"",
				signature(relation, "_rules"),
				f'\t"""`{relation.name}` but for its key: what is left to ask of a',
				"",
				f"\t`{second.name}` a driver has matched to `{first.name}`",
				'\t(26.1518)."""',
				*_body(beyond, second.name
				       if after_region(relation) is not None else None),
			]

	return {f"{basename}_relate.py": "\n".join(lines).rstrip("\n") + "\n"}

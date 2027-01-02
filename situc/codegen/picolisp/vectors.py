"""Golden-vector tests over the PicoLisp accessors (sections 1 and 22,
26.1635).

`situc gen-tests` reached the four languages section 1 names and not the
fifth reader, so a PicoLisp consumer -- openmlx4's mfa, fuzznet's FLAC and
EXIF -- had no suite from its own vectors, and its generated file first ran
at the consumer's first call, as Python's did before its half (26.829).

**One vector file, one parser, one validator**: `parse_vectors` and `_check`
are the C backend's, as the Rust and Python halves import them, because two
answers to "is this vector well formed" is the shape this tree keeps paying
for. What each case asserts is decided from the PicoLisp file itself, which
is generated here: `validate` where it writes one taking the message alone,
and each expectation of the struct's own scalars and byte runs where it
writes the getter. The rest is counted in the suite's header with why, as
the other halves count theirs.

Run with the generated file beside it:

    pil <name>_vectors.l -bye

It prints one line per failure and a last line `ok N of M`, and exits 1
where anything failed.
"""

from __future__ import annotations

import re

from situc import __version__, ast
from situc.codegen import (byte_run, comparable, enum_constants,
                           refuse_only_arguments, refuse_parameters)
from situc.codegen.c.names import c_name
from situc.codegen.c.vectors import (Case, _check, _symbol, asked, element_step,
                                     vector_steps, written)
from situc.resolve import ResolvedSchema


def generate(schema: ast.Schema, resolved: ResolvedSchema, cases: list[Case],
		basename: str, prefix: str = "situ") -> str:
	"""A PicoLisp script testing `basename.l` against `basename`'s vectors."""
	from situc.codegen.picolisp import generate as accessors

	refuse_parameters(schema, {case.struct for case in cases})
	refuse_only_arguments(schema, resolved)

	seen: dict[str, Case] = {}
	for case in cases:
		symbol = _symbol(case)
		if symbol in seen:
			raise ValueError(
				f"vector `{case.struct} {case.name}` is declared twice")
		seen[symbol] = case
	for case in cases:
		_check(resolved, case)
	cases, left = asked(cases)

	text = accessors(schema, resolved, basename, prefix).text
	constants = enum_constants(schema, prefix)

	def defined(name: str, args: str = "(Msg At)") -> bool:
		return f"(de {name} {args}" in text

	def getter(struct: str, member: str) -> str | None:
		# A member named as its struct's own function takes a trailing `_`
		# (26.1559), which the file says by defining that spelling.
		for name in (f"{prefix}_{struct}_{member}_",
		             f"{prefix}_{struct}_{member}"):
			if re.search(rf"(?m)^\(de {re.escape(name)} \(Msg At\)", text):
				return name
		return None

	def numbered(struct: str, member: str, what: str) -> str | None:
		"""What hands out one element of a run: where it stands, `:at`, or
		its value."""
		name = f"{prefix}_{struct}_{member}:{what}"
		return name if defined(name, "(Msg At I)") else None

	def numbering(at: str, index: int | None) -> str:
		"""A getter's arguments, with the element's number behind them."""
		if index is None:
			return at
		return f"{at} NIL {index}" if at == "Msg" else f"{at} {index}"

	body: list[str] = []
	compared = 0
	declined: dict[str, int] = {}
	validated = 0

	def decline(why: str) -> None:
		declined[why] = declined.get(why, 0) + 1

	for case in cases:
		checks: list[str] = []
		validate = f"{prefix}_{case.struct}_validate"
		if defined(validate):
			# It answers T or NIL, and by what it refuses is not said.
			checks.append(f"(check \"{case.name} validates\""
			              f" ({validate} Msg))" if case.refused is None else
			              f"(check \"{case.name} is refused\""
			              f" (not ({validate} Msg)))")
			validated += 1
		for path, value in case.expectations:
			# Through each nested struct, whose getter answers its offset,
			# or NIL where the frame does not hold it, and which its own
			# getters take (26.1636).
			steps = vector_steps(resolved, case.struct, path)
			at, owner = "Msg", case.struct
			for step in steps[:-1]:
				held = written(resolved, f"{owner}.{step}")
				name, index = element_step(step)
				outer = (getter(owner, c_name(name)) if index is None else
				         numbered(owner, c_name(name), "at"))
				if held is None or outer is None \
						or held.placement.type_name not in resolved.structs \
						or held.placement.array_count is not None:
					owner = ""
					break
				at = f"Msg ({outer} {numbering(at, index)})"
				owner = held.placement.type_name
			last, index = element_step(steps[-1])
			read = None if not owner else getter(owner, c_name(last)) \
				if index is None else numbered(owner, c_name(last), "value")
			if read is None:
				decline("a field inside a nested struct" if "." in path
				        else "a field with no PicoLisp getter")
				continue
			at = numbering(at, index)
			raw = byte_run(resolved, case, path, value, nested=True)
			if raw is not None and defined(f"{read}:len"):
				want = " ".join(str(one) for one in raw)
				checks.append(f"(check \"{case.name} {path}\""
				              f" (= ({read} {at}) '({want})))")
				compared += 1
				continue
			literal = comparable(resolved, case, path, value, constants,
			                     nested=True, text=True)
			if literal is None or raw is not None:
				decline("a value this target does not compare")
				continue
			checks.append(f"(check \"{case.name} {path}\""
			              f" (= ({read} {at}) {int(literal, 0)}))")
			compared += 1
		if not checks:
			decline("a vector of a struct with no validate here")
			continue
		message = " ".join(str(one) for one in case.data)
		body.append(f"(let Msg '({message})")
		body.extend(f"\t{one}" for one in checks)
		body.append("\t)")

	head = [
		f"# Generated by situc {__version__} from {basename}.situ and its"
		" vectors -- do not edit.",
		"#",
		"# Golden-vector tests over the PicoLisp accessors, read from the",
		"# same vector file every other `--target` reads. Run beside the",
		f"# generated file: pil {basename}_vectors.l -bye",
		"#",
		f"# {validated} vector(s) asked to validate, {compared} field"
		" expectation(s) compared.",
	]
	for why, count in sorted(declined.items()):
		head.append(f"#   {count} not asked -- {why}")
	head += [f"# {one}" for one in left]
	return "\n".join([
		*head,
		"",
		f"(load (pack (car (file)) \"{basename}.l\"))",
		"",
		"(setq *Checks 0  *Failed 0)",
		"(de check (Name Ok)",
		"\t(inc '*Checks)",
		"\t(unless Ok",
		"\t\t(inc '*Failed)",
		"\t\t(prinl \"FAILED \" Name) ) )",
		"",
		*body,
		"",
		"(prinl \"ok \" (- *Checks *Failed) \" of \" *Checks)",
		"(bye (if (=0 *Failed) 0 1))",
	]) + "\n"

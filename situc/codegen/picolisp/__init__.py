"""PicoLisp accessors: the fifth target, begun (26.1505).

PicoLisp is the language respec and hembygd are written in and the one the
private trees use that situ did not generate ("PicoLisp was forgotten in
situ", the holder, 2026-12-15). tolk's message-ID catalogues are to be situ
schemas, and a PicoLisp program reading or writing one had nothing.

A message is a list of byte values, as respec reads a binary:
`(in File (make (while (rd 1) (link @))))` gives `(0 65 255 127)`.

This is the first slice, and it says so in what it emits. A member is read
where its offset is static and whole bytes and it is a plain integer --
unsigned or two's complement, big- or little-endian, of whole bytes up to
64 bits -- which is every scalar of a fixed header. Everything else is
declined in words, as the other four backends decline what they cannot
reach, never with a getter that answers something plausible. `validate`
is emitted only where every constraint the struct states is one this
checks: a partial one would accept what the others refuse.

A getter past the message's end answers 0, as the C, C++ and Rust getters
do; whether the message holds the struct is `<s>_fits`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from situc import ast
from situc.diagnostics import Diagnostic, SituError
from situc.expr import evaluate
from situc.layout import BITS_PER_BYTE, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.types import ScalarKind
from situc.traverse import arm_members, local_name
from situc.codegen.c.names import c_name
from situc import __version__

#: The constraints `validate` checks here. A struct stating any other kind
#: gets no `validate`, and the file says why.
CHECKED = ("must_eq", "min", "max")

RUNTIME = """\
# The reads every getter below shares: a message is a list of byte values.
(de {p}_byte (Msg At)
	(or (car (nth Msg (inc At))) 0) )

(de {p}_read_be (Msg At Width)
	(let N 0
		(for I Width
			(setq N (| (>> -8 N) ({p}_byte Msg (+ At I -1)))) )
		N ) )

(de {p}_read_le (Msg At Width)
	(let N 0
		(for I Width
			(setq N (| N (>> (- (* 8 (dec I))) ({p}_byte Msg (+ At I -1))))) )
		N ) )

# Two's complement of an unsigned WIDTH-byte value.
(de {p}_signed (N Width)
	(if (bit? (>> (- (dec (* 8 Width))) 1) N)
		(- N (>> (- (* 8 Width)) 1))
		N ) )
"""


@dataclass
class Emitted:
	text: str
	name: str
	#: Diagnostics, as the other backends hand back: none yet.
	warnings: list[Diagnostic] = field(default_factory=list)

	def files(self) -> dict[str, str]:
		return {f"{self.name}.l": self.text}


def _order(placement: Placement) -> str | None:
	"""`big` or `little`, whatever spelling the layout holds it in."""
	if placement.endian is None:
		return None
	return str(getattr(placement.endian, "value", placement.endian))


def _readable(struct: ResolvedStruct, placement: Placement) -> str | None:
	"""Why this member has no getter here, or None where it has one."""
	scalar = placement.scalar
	if placement.path != f"{struct.name}.{placement.name}":
		return "it is inside another member, which this slice does not reach"
	if placement.kind != "field" or scalar is None:
		return "it is not a scalar"
	if placement.codec is not None:
		return "it is behind a codec"
	if placement.array_count is not None or placement.sized_by is not None \
			or placement.size_expr is not None or placement.varint:
		return "it is a run, or the data sizes it"
	if placement.parameter:
		return "it is an argument"
	if placement.radix is not None or placement.scaled:
		return "it is a number written in digits"
	if placement.peek or placement.skip or placement.trimmed:
		return "something leads or trails it on the wire"
	if placement.located is not None or placement.delimiters \
			or placement.from_end is not None:
		return "where it sits is the data's to say"
	if placement.since is not None or placement.shares_byte \
			or getattr(placement.on_read, "value", "none") != "none" \
			or placement.register is not None:
		return "reading it is more than a load"
	if scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT) \
			or scalar.is_bcd or scalar.frac_bits:
		return f"`{placement.type_name}` is not a plain integer"
	if placement.offset_bits is None:
		return "its offset is not static"
	if placement.offset_bits % BITS_PER_BYTE or scalar.bits % BITS_PER_BYTE \
			or scalar.bits > 64 or placement.size_bits != scalar.bits:
		return "it is not whole bytes"
	if scalar.bits > BITS_PER_BYTE and _order(placement) not in ("big", "little"):
		return "its byte order is the host's"
	return None


def _getter(prefix: str, struct: ResolvedStruct, placement: Placement) -> str:
	scalar = placement.scalar
	assert scalar is not None and placement.offset_bits is not None
	at    = placement.offset_bits // BITS_PER_BYTE
	width = scalar.bits // BITS_PER_BYTE
	order = "le" if _order(placement) == "little" else "be"
	read  = f"({prefix}_read_{order} Msg (+ At {at}) {width})"
	if scalar.signed:
		read = f"({prefix}_signed {read} {width})"
	return (f"# {struct.name}.{placement.name}: {placement.type_name} at byte"
	        f" {at} of the struct\n"
	        f"(de {prefix}_{struct.name}_{placement.name} (Msg At)\n"
	        f"\t(default At 0)\n\t{read} )\n")


def _constraints(struct: ResolvedStruct, placement: Placement,
		env: object) -> list[tuple[str, int]] | None:
	"""`(kind, value)` for each constraint on this member, or None where one
	is a kind or a value this slice does not check."""
	found = []
	for attr in placement.attrs:
		if attr.name not in CHECKED:
			if attr.name in ("must_be_zero", "must_be_one", "matches",
			                 "chars", "encoding"):
				return None
			continue
		if attr.value is None:
			return None
		try:
			value = evaluate(attr.value, env)  # type: ignore[arg-type]
		except SituError:
			return None
		found.append((attr.name, value))
	return found


def _enums(prefix: str, schema: ast.Schema, env: object) -> list[str]:
	"""An integer enum's members as constants: what an arm's case is
	compared with, and what a caller names a message ID by."""
	lines: list[str] = []
	for decl in schema.decls:
		if not isinstance(decl, ast.EnumDecl):
			continue
		for member in decl.members:
			try:
				value = evaluate(member.value, env)  # type: ignore[arg-type]
			except SituError:
				value = None
			if not isinstance(value, int):
				lines.append(f"# No constant for {decl.name}.{member.name}:"
				             " its value is not a number.")
				continue
			lines.append(f"(de {prefix}_{decl.name}_{member.name} () {value})")
	return lines


def _arms(prefix: str, struct: ResolvedStruct, variant: Placement,
		structs: dict[str, ResolvedStruct]) -> list[str]:
	"""Which arm a variant selects, and where each struct arm's struct
	sits: an offset where it is the one selected, NIL where it is not --
	as the generated Python's arm raises."""
	by_path = {held.path: held for held in struct.layout.placements}
	chooser = by_path.get(f"{struct.name}.{variant.discriminant}")
	if chooser is None or _readable(struct, chooser) is not None:
		return [f"# No arms for {variant.path}: its discriminant is not a"
		        " member this slice reads."]
	ask   = f"({prefix}_{struct.name}_{chooser.name} Msg At)"
	named = [arm.value for arm in variant.arm_cases if arm.value is not None]
	lines = [f"# {variant.path}: which arm `{chooser.name}` selects."]
	for arm, member in arm_members(struct, variant):
		if member is None or member.type_name not in structs:
			continue
		local = c_name(local_name(struct, member))
		if member.offset_bits is None or member.offset_bits % BITS_PER_BYTE \
				or member.array_count is not None or member.arguments:
			lines.append(f"# No arm {local}: it is not one struct at a"
			             " static offset.")
			continue
		inner = structs[member.type_name or ""].layout
		if not inner.is_fixed_size or inner.size_bytes is None:
			# Every backend refuses an arm whose struct overruns the frame,
			# which means measuring it -- a run, a length -- and this
			# slice measures nothing.
			lines.append(f"# No arm {local}: its struct has no one size,"
			             " and this slice does not measure one.")
			continue
		at = member.offset_bits // BITS_PER_BYTE
		if arm.value is None:
			chosen = (f"(not (member {ask} '({' '.join(map(str, named))})))"
			          if named else "T")
		else:
			chosen = f"(= {ask} {arm.value})"
		# Held to its struct's minimum, as every backend's arm view is
		# (26.1466): an arm the frame cannot hold is not handed out.
		least = inner.size_bytes
		lines.append(f"(de {prefix}_{struct.name}_{local} (Msg At)\n"
		             f"\t(default At 0)\n"
		             f"\t(and {chosen}\n"
		             f"\t\t(>= (- (length Msg) At {at}) {least})\n"
		             f"\t\t(+ At {at}) ) )")
	return lines


def _ruled(schema: ast.Schema, names: set[str]) -> set[str]:
	"""The structs some `when` reads: their `validate` would have to ask
	it, which this slice does not."""
	found: set[str] = set()
	for decl in schema.decls:
		if isinstance(decl, ast.When):
			text = decl.span.source.text[decl.span.start:decl.span.end]
			found |= {word for word in re.findall(r"[A-Za-z_]\w*", text)
			          if word in names}
	return found


def generate(schema: ast.Schema, resolved: ResolvedSchema, name: str,
		prefix: str = "situ") -> Emitted:
	env  = resolved.layout.env
	enums = {decl.name for decl in schema.decls if isinstance(decl, ast.EnumDecl)}
	ruled = _ruled(schema, set(resolved.structs))
	out_enums = _enums(prefix, schema, env)
	out  = [f"# Generated by situc {__version__} from {name}.situ: PicoLisp"
	        " accessors,",
	        "# first slice (26.1505). Do not edit.", "",
	        RUNTIME.format(p=prefix), *out_enums, ""]
	for struct in resolved.structs.values():
		layout = struct.layout
		out.append(f"# -- struct {struct.name}")
		if layout.is_fixed_size and layout.size_bytes is not None:
			out.append(f"(de {prefix}_{struct.name}_size () {layout.size_bytes})")
			out.append(f"(de {prefix}_{struct.name}_fits (Msg At)\n"
			           f"\t(default At 0)\n"
			           f"\t(>= (- (length Msg) At) {layout.size_bytes}) )")
		checks: list[str] = []
		# Only where every member is one this slice reads, none of them an
		# enum (a closed one is a check) and no `when` names the struct: a
		# member it cannot read may carry a check it would then skip.
		complete = struct.name not in ruled
		for placement in layout.placements:
			reason = _readable(struct, placement)
			if reason is not None:
				out.append(f"# No getter for {placement.path}: {reason}.")
				complete = False
				continue
			out.append(_getter(prefix, struct, placement))
			stated = _constraints(struct, placement, env)
			if stated is None or placement.type_name in enums:
				complete = False
				continue
			call = f"({prefix}_{struct.name}_{placement.name} Msg At)"
			for kind, value in stated:
				test = {"must_eq": f"(= {call} {value})",
				        "min": f"(>= {call} {value})",
				        "max": f"(<= {call} {value})"}[kind]
				checks.append(f"\t\t{test}")
		for placement in layout.placements:
			if placement.kind == "variant" \
					and placement.path == f"{struct.name}.{placement.name}":
				out.extend(_arms(prefix, struct, placement,
				                 resolved.structs))
		if complete and layout.is_fixed_size:
			body = "\n".join(checks) if checks else "\t\tT"
			out.append(f"# Every constraint {struct.name} states, each a"
			           " comparison.\n"
			           f"(de {prefix}_{struct.name}_validate (Msg At)\n"
			           f"\t(default At 0)\n"
			           f"\t(and\n\t\t({prefix}_{struct.name}_fits Msg At)\n"
			           f"{body} ) )")
		else:
			out.append(f"# No validate for {struct.name}: it states what this"
			           " slice does not check, or has no one size.")
		out.append("")
	return Emitted("\n".join(out) + "\n", name)

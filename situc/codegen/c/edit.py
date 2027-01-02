"""Owned decode against caller-supplied backing: rung 2 (26.99, 0031 C/D).

`--owned` (26.69) emits a fixed-size C struct and refuses a variable-length
member, for a reason worth quoting because this is what answers it: "a
pointer reintroduces exactly the lifetime the caller was escaping, and an
array of the worst case is a decision about memory nobody asked for". Both
halves are true, and both stop being true once the caller supplies the
backing.

So this is the two-pass shape 0031 describes for cases C and D. `backing`
says how many bytes the variable members need, from the bytes themselves;
`decode` copies them into storage the caller owns and points the struct at
that. The buffer may go; the backing outlives it, which is the whole trade.

**Nothing here allocates**, which is what keeps rung 2 honest for cases C and
D. Case E -- a codec that expands without a bound -- is refused before
codegen by the layer check, because no measure pass exists for it at all.

WHAT IT READS THROUGH. The generated `_len` and `_ptr` accessors, never
offsets recomputed here. A delimited member's span and a length-prefixed
run's extent are questions the ordinary header already answers, and a second
answer would eventually disagree with the first.
"""

from __future__ import annotations

import re

from situc import ast
from situc.codegen import arguments
from situc.codegen.c.emit import Emitter
from situc.codegen.c.names import header_guard, ident, is_linked, macro
from situc.codegen.c.names import keyword_safe as bare_name
from situc.codegen.c.owned import owned_structs
from situc.layout import Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (argument_name, carried_arm, is_own_member, local_name,
                            offset_unresolvable)
from situc.types import ScalarKind, ScalarType
from situc import __version__

__all__ = ["editable", "generate", "refusals"]


def _unused(emitter: Emitter, args: list[Placement],
		body: list[str]) -> list[str]:
	"""`(void)` for each argument this function took and did not read.

	The tail is uniform across `backing` and `decode` so that a caller has
	one shape to remember, and an argument no accessor in the body reached is
	then an unused parameter -- an error under this project's flags. The same
	`(void)view;` the ordinary emitter writes for the same reason.
	"""
	text = "\n".join(body)
	return [f"\t(void){emitter._argument_name(held)};" for held in args
	        if not re.search(rf"\b{emitter._argument_name(held)}\b", text)]


def _runs(struct: ResolvedStruct) -> list[Placement]:
	"""Members whose length the data decides and whose bytes are copyable.

	A length-prefixed run or a delimited one. Both have a `_ptr` and a `_len`
	in the ordinary header, which is exactly what makes them copyable without
	this file learning where they start.
	"""
	found = []
	for entry in struct.entries:
		placement = entry.placement
		if not is_own_member(struct, placement) or not _holds_value(placement):
			continue
		if placement.scalar is None or placement.scalar.bits != 8:
			continue
		# `hex u8 n until ";"` is a number, and its accessor answers one
		# (26.1415).
		if placement.radix is not None:
			continue
		# A length an expression gives -- `u8 data[length - 1 - pad]` --
		# is a run as much as one a field gives, with the same `_ptr` and
		# `_len`; read as a scalar it called a `_get` nobody emits, and
		# http2, mpegts, ogg and quic did not compile (26.1241).
		if placement.sized_by is None and placement.size_expr is None \
				and not placement.delimiters:
			continue
		# A count the schema fixes, `u8 id[DEVICE_ID_BYTES]`, is no run:
		# it carries no `_len`, and the owned copy holds no array.
		if placement.array_count is not None:
			continue
		found.append(placement)
	return found


def _wide_run(placement: Placement) -> bool:
	"""A run the data sizes whose elements are wider than a byte. The copy
	holds byte runs alone -- they have a `_ptr` to copy from -- and read
	as a scalar, edges' `marked.samples` called an indexed `_get` with no
	index (26.1241)."""
	return (placement.scalar is not None and placement.scalar.bits != 8
	        and placement.array_count is None
	        and (placement.sized_by is not None
	             or placement.size_expr is not None
	             or bool(placement.delimiters)
	             or placement.repeat_while is not None))


def _holds_value(placement: Placement) -> bool:
	"""Whether a member is one the owned copy holds. A pad or a reserved
	member is unnamed -- `<pad>`, `<reserved0>` -- and holds nothing a
	caller reads: copied under that name it was not C, and seven schemas'
	edit headers did not compile (26.1241)."""
	return not placement.name.startswith("<")


def fixed_run(placement: Placement) -> bool:
	"""A run the schema counts, of plain values: copied whole into an array
	of the copy's own (26.1390). fuzznet's records are keys, identifiers and
	signatures of thirty-two bytes, and the copies held none of them. Not an
	enum's, whose getter returns each language's own type."""
	scalar = placement.scalar
	return scalar is not None and bool(placement.array_count) \
		and placement.radix is None and placement.since is None \
		and placement.type_name == scalar.name \
		and not scalar.is_bit_packed and not placement.delimiters \
		and placement.repeat_while is None


def fixed_bytes(placement: Placement) -> bool:
	"""A `fixed_run` every backend hands out as bytes, with no getter by
	index."""
	return fixed_run(placement) and placement.element_bits == 8 \
		and placement.scalar is not None and not placement.scalar.is_bcd


def left_out(placement: Placement) -> str:
	"""What an owned copy says of a member it does not hold. It said nothing:
	a nested struct and a fixed array were absent from all four, and a copy
	looked whole that was not (26.1388)."""
	what = ("a text number" if placement.radix is not None
	        else "a fixed array" if placement.scalar is not None
	        else f"a {placement.type_name or placement.kind}")
	return f"`{placement.name}`, {what}, is not copied: read it from the view"


def editable(resolved: ResolvedSchema) -> list[ResolvedStruct]:
	"""Structs `--owned` refuses only because the data decides a length.

	Deliberately narrow. A variant, a region or a TLV run is refused here too
	-- those are shapes rather than lengths, and giving them a backing buffer
	would not make an honest owned form of them.
	"""
	ownable = {struct.name for struct in owned_structs(resolved)}
	found   = []
	for struct in resolved.structs.values():
		if struct.name in ownable or struct.layout.register is not None:
			continue
		runs = _runs(struct)
		if not runs:
			continue
		if any(entry.placement.kind in ("variant", "region", "tlv", "opaque",
		                                "coded", "sealed", "authenticated")
		       or entry.placement.located is not None
		       or entry.placement.since is not None
		       or _wide_run(entry.placement)
		       or offset_unresolvable(resolved.structs, struct,
		                              entry.placement)
		       for entry in struct.entries
		       if is_own_member(struct, entry.placement)):
			continue
		found.append(struct)
	return found


def refusals(resolved: ResolvedSchema) -> list[tuple[str, str]]:
	"""Every struct that gets neither an owned nor an edit form, and why."""
	ownable  = {struct.name for struct in owned_structs(resolved)}
	editable_ = {struct.name for struct in editable(resolved)}
	found = []
	for name, struct in resolved.structs.items():
		if name in ownable or name in editable_ or struct.layout.register \
				or is_linked(name):
			continue
		blocked = [entry.placement for entry in struct.entries
		           if is_own_member(struct, entry.placement)
		           and entry.placement.kind in ("variant", "region", "tlv",
		                                        "opaque", "coded", "sealed",
		                                        "authenticated")]
		late = carried_arm(struct, blocked[0]) if blocked else None
		dated = next((entry.placement for entry in struct.entries
		              if is_own_member(struct, entry.placement)
		              and entry.placement.since is not None), None)
		if late is not None:
			found.append((name, f"`{blocked[0].name}` is in a message from "
			                    f"version {late.since} on, and a copy has no "
			                    "way to be without it"))
			continue
		if dated is not None:
			# Its getter can say it is not there and the copy cannot: what
			# was emitted did not compile (26.2057).
			found.append((name, f"`{dated.name}` is in a message from "
			                    f"version {dated.since} on, and a copy has no "
			                    "way to be without it"))
			continue
		if blocked:
			kind = ("an opaque region" if blocked[0].kind == "opaque"
			        else f"a {blocked[0].kind}")
			found.append((name, f"`{blocked[0].name}` is {kind}, "
			                    f"which is a shape the data decides rather "
			                    f"than a length; backing does not make an "
			                    f"honest owned form of it"))
			continue
		# A member placed by `at` is reached through the message, not this
		# view, and the copy here reads only the view: decoding bmp's
		# `bitmap_file` called a `pixels_len` nobody emits (26.1241).
		located = [entry.placement for entry in struct.entries
		           if is_own_member(struct, entry.placement)
		           and entry.placement.located is not None]
		if located and _runs(struct):
			found.append((name, f"`{located[0].name}` is placed by `at`, "
			                    f"from the message rather than this view, "
			                    f"and the owned copy reads only the view"))
			continue
		lost = [entry.placement for entry in struct.entries
		        if is_own_member(struct, entry.placement)
		        and offset_unresolvable(resolved.structs, struct,
		                                entry.placement)]
		if lost and _runs(struct):
			found.append((name, f"`{lost[0].name}` stands behind a member "
			                    f"nobody can measure, so no accessor reads it "
			                    f"to copy"))
			continue
		wide = [entry.placement for entry in struct.entries
		        if is_own_member(struct, entry.placement)
		        and _wide_run(entry.placement)]
		if wide and _runs(struct):
			found.append((name, f"`{wide[0].name}` is a run of elements wider "
			                    f"than a byte, and the owned copy holds byte "
			                    f"runs only"))
	return found


def _length_member(struct: ResolvedStruct, local: str) -> str:
	"""The owned copy's member holding run `local`'s length: `<run>_len`,
	or `<run>_span` where a member of the struct already has that name,
	and the first of `<run>_run_len`, `<run>_len2` ... free after that.
	`u8 card_len; u8 card[card_len]` is the commonest way to write a
	length, and the copy declared `card_len` twice -- the field and the
	run's length -- so the header did not compile (found in fuzznet's
	contact request, 2026-11-21)."""
	taken = {local_name(struct, entry.placement) for entry in struct.entries
	         if is_own_member(struct, entry.placement)}
	for suffix in ("len", "span", "run_len"):
		if f"{local}_{suffix}" not in taken:
			return f"{local}_{suffix}"
	count = 2
	while f"{local}_len{count}" in taken:
		count += 1
	return f"{local}_len{count}"


def _fields(struct: ResolvedStruct, runs: list[Placement],
		prefix: str) -> list[str]:
	lines = []
	for entry in struct.entries:
		placement = entry.placement
		if not is_own_member(struct, placement) or not _holds_value(placement):
			continue
		local = local_name(struct, placement)
		if placement.parameter:
			# THE ARGUMENT'S SPELLING, NOT THE MEMBER'S (0050). The value
			# reaches the owned copy from the caller, so the field holding
			# it carries the name the caller already passes it under -- and
			# the four backends' owned copies then agree, which is why the
			# prefix is `traverse`'s rather than each backend's.
			local = argument_name(placement)
		# The field by itself, so a keyword takes `bare_name`'s underscore:
		# `uint32_t int;` is not C, and edges' `keywords` did not compile
		# (26.1241). The accessors keep the path, which is never one.
		field = bare_name(local)
		if placement in runs:
			lines += [
				f"\tconst uint8_t *{field};\t/* into your backing */",
				f"\tuint32_t {_length_member(struct, local)};",
			]
		elif placement.scalar is not None and placement.array_count is None:
			lines.append(f"\t{_owned_type(placement)} {field};")
		elif fixed_run(placement):
			lines.append(f"\t{_owned_type(placement)} {field}"
			             f"[{placement.array_count}u];")
		else:
			lines.append(f"\t/* {left_out(placement)}. */")
	return lines


def _float_type(scalar: ScalarType) -> str | None:
	"""What the view's getter returns of a float, which is one: taken for the
	integer of its width, an `f32` of 1.5 was copied out as 1 (26.1388).
	`f16` has no C type and stays its bits."""
	return {32: "float", 64: "double"}.get(scalar.bits) \
		if scalar.kind is ScalarKind.FLOAT else None


def _owned_type(placement: Placement) -> str:
	"""The owned copy's integer for a scalar member: the narrowest of C's
	fixed widths that holds it, signed as the member is."""
	assert placement.scalar is not None
	held = _float_type(placement.scalar)
	if held is not None:
		return held
	width = max(8, placement.scalar.bits)
	width = 8 if width <= 8 else 16 if width <= 16 else \
		32 if width <= 32 else 64
	sign  = "int" if placement.scalar.signed else "uint"
	return f"{sign}{width}_t"


def _one(struct: ResolvedStruct, prefix: str, emitter: Emitter) -> list[str]:
	runs  = _runs(struct)
	name  = ident(prefix, struct.name, "edit")
	view  = ident(prefix, struct.name, "view")

	# THE TAILS ARE THE EMITTER'S ANSWER, NOT A SECOND ONE (0050). Which
	# accessors take the caller's argument is decided per member over the
	# arithmetic that was emitted, so asking the emitter is the only way the
	# call here and the definition there cannot disagree -- the same reason
	# this file reads `_len` and `_ptr` rather than recomputing an offset.
	args  = arguments(struct)
	taken = emitter._argument_tail(struct)
	given = emitter._argument_args(struct)
	note  = ([" *",
	          " * Both take the argument(s) this struct's layout follows, in",
	          " * the order and spelling the accessors take them."]
	         if args else [])

	# A fixed struct's view knows its own extent and takes no length, so
	# `len` is the caller's to give and the view's to ignore: passed as
	# the third argument it was a length where a pointer goes, and bmp and
	# telemetry did not compile (26.1241).
	fixed    = struct.layout.is_fixed_size
	acquire  = "" if fixed else "len, "
	fixed_len = ["\t(void)len;"] if fixed else []
	lines = [
		f"/* `{struct.name}`, decoded into storage you own.",
		" *",
		" * Call `backing` for how many bytes the variable members need, then",
		" * `decode` with that much storage. Both take the length you have,",
		" * because this struct's extent is decided by its own bytes. The",
		" * message may go afterwards;",
		" * the backing is yours and outlives it, which is the whole trade.",
		*note,
		" */",
		"typedef struct {",
		*_fields(struct, runs, prefix),
		f"}} {name}_t;",
		"",
		"/* How much backing a whole one needs, from the bytes. */",
		f"static inline situ_err_t {name}_backing(const situ_msg_t *msg,",
		f"                                        uint32_t len, uint32_t *need"
		f"{taken})",
		"{",
		"\tsitu_view_t view;",
		f"\tconst situ_err_t err = {view}(msg, 0u, {acquire}&view);",
		"\tif (err != SITU_OK) {",
		"\t\treturn err;",
		"\t}",
		*fixed_len,
		"",
		"\t*need = 0u;",
	]
	sums = [f"\t*need += {ident(prefix, struct.name, local, 'len')}"
	        f"(view{emitter._member_args(struct, placement)});"
	        for local, placement in ((local_name(struct, one), one)
	                                 for one in runs)]
	# `backing` takes the whole tail so that it and `decode` have one shape,
	# which is what `validate` does for the same reason -- and an argument no
	# run's length reaches is then an unused parameter under `-Werror`.
	#
	# Asked of the BODY and not of the whole function: the signature names
	# every argument by construction, so a search that included it would
	# find each one used and emit nothing -- a guard that cannot fire,
	# which is what the first version of this was.
	lines.extend(_unused(emitter, args, sums))
	lines.extend(sums)
	lines += [
		"\treturn SITU_OK;",
		"}",
		"",
		"/* Copy into your backing. SITU_ERR_BOUNDS where it does not fit,",
		" * which `backing` above answers before you have to guess. */",
		f"static inline situ_err_t {name}_decode(const situ_msg_t *msg,",
		"                                       uint32_t len,",
		"                                       uint8_t *backing, uint32_t cap,",
		f"                                       {name}_t *out{taken})",
		"{",
		"\tsitu_view_t view;",
		f"\tsitu_err_t err = {view}(msg, 0u, {acquire}&view);",
		"\tif (err != SITU_OK) {",
		"\t\treturn err;",
		"\t}",
		"",
		"\tuint32_t need = 0u;",
		f"\terr = {name}_backing(msg, len, &need{given});",
		"\tif (err != SITU_OK) {",
		"\t\treturn err;",
		"\t}",
		"\tif (need > cap) {",
		"\t\treturn SITU_ERR_BOUNDS;",
		"\t}",
		"",
		"\tuint32_t at = 0u;",
		*(["\tconst uint8_t *first;"] if runs else []),
	]

	for entry in struct.entries:
		placement = entry.placement
		if not is_own_member(struct, placement) or not _holds_value(placement):
			continue
		local = local_name(struct, placement)
		if placement.parameter:
			local = argument_name(placement)
		if placement in runs:
			reach  = emitter._member_args(struct, placement)
			length = f"{ident(prefix, struct.name, local, 'len')}(view{reach})"
			source = f"{ident(prefix, struct.name, local, 'ptr')}(view{reach})"
			held = _length_member(struct, local)
			lines += [
				f"\tout->{held} = {length};",
				f"\tout->{bare_name(local)}     = backing + at;",
				# Asked once: the backing may be the message as far as a
				# compiler knows, so it found the member again for each byte.
				f"\tfirst = {source};",
				f"\tfor (uint32_t i = 0u; i < out->{held}; i++) {{",
				"\t\tbacking[at + i] = first[i];",
				"\t}",
				f"\tat += out->{held};",
			]
		elif placement.parameter:
			# THE ARGUMENT IS THE VALUE, so the owned copy takes it from the
			# caller and not from a getter -- which is what 26.398 records
			# the Rust backend having got wrong, live, in work that had just
			# removed the whole-schema refusal. A parameter occupies nothing,
			# so `_get` would read the first byte of the member it sizes, and
			# the accessor it would call is one the header deliberately does
			# not emit. Carried rather than dropped, for the map's reason
			# (26.390): a copy decoded under an assumption should say so.
			lines.append(f"\tout->{bare_name(local)} = "
			             f"{emitter._argument_name(placement)};")
		elif placement.scalar is not None and placement.array_count is None:
			# A varint's and a text number's `_get` are fallible and take
			# an out-parameter; `_value` is the read that cannot fail,
			# which is what the emitter's own arithmetic reads (26.1241).
			which = ("value" if placement.varint is not None
			         or placement.radix is not None else "get")
			# Cast to the field's own type: an enum field's getter returns
			# the enum, which clang's -Wconversion will not narrow into a
			# `uint16_t` unasked (26.1252) -- C++ casts here for the same
			# reason (26.1241).
			lines.append(f"\tout->{bare_name(local)} = "
			             f"({_owned_type(placement)})"
			             f"{ident(prefix, struct.name, local, which)}"
			             f"(view{emitter._member_args(struct, placement)});")
		elif fixed_run(placement):
			field = bare_name(local)
			reach = emitter._member_args(struct, placement)
			lines.append("\t{")
			if fixed_bytes(placement):
				# Nothing to point at where the frame stops short of it, and
				# zeros then, as a value behind such a member reads.
				lines += [
					"\t\tconst uint8_t *from = "
					f"{ident(prefix, struct.name, local, 'ptr')}(view{reach});",
					"",
				]
				read = (f"({_owned_type(placement)})"
				        "(from == NULL ? 0u : from[i])")
			else:
				read = (f"({_owned_type(placement)})"
				        f"{ident(prefix, struct.name, local, 'get')}"
				        f"(view{reach}, i)")
			lines += [
				f"\t\tfor (uint32_t i = 0u; i < {placement.array_count}u; i++) {{",
				f"\t\t\tout->{field}[i] = {read};",
				"\t\t}",
				"\t}",
			]

	# No `(void)` sweep here, and that is a statement rather than an
	# omission: `decode` assigns every argument to its own field above, so
	# there is no argument its body can fail to name. A guard that cannot
	# fire would read exactly like one that never had to.
	lines += ["\t(void)at;", "\treturn SITU_OK;", "}", ""]
	return lines


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> dict[str, str]:
	"""The edit header, or nothing where no struct needs backing."""
	structs = [struct for struct in editable(resolved)
	           if not is_linked(struct.name)]
	if not structs:
		return {}

	guard = header_guard(prefix, basename, "EDIT_H")
	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * Owned decode against backing you supply: rung 2 of the layer",
		" * ladder. `--owned` refuses a variable-length member because a",
		" * pointer would reintroduce the lifetime the caller was escaping",
		" * and a worst-case array is a decision about memory nobody asked",
		" * for. Both stop being true once the backing is yours.",
		" *",
		" * Nothing here allocates. A separate header -- a rung adds files",
		" * rather than changing them (decision 0032).",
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

	emitter = Emitter(schema, resolved, basename, prefix)
	for struct in structs:
		lines.extend(_one(struct, prefix, emitter))

	lines += ["#ifdef __cplusplus", "}", "#endif", "",
	          f"#endif /* {guard} */"]

	return {f"{basename}_edit.h": "\n".join(lines) + "\n"}

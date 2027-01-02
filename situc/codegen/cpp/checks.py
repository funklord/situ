"""`gen-checks --target cpp`: the capability map held to the C++ accessors.

**A plain `main` counting failures rather than a framework**, which is the
same decision `cpp/vectors.py` records -- and the C suite's since 26.977,
which dropped cmocka for the same reason -- so each check is a function that prints
`FAIL` and increments a counter. `main` returns non-zero if any did.

The arithmetic is not here. Which value a member must hold, where its bytes
land, which arm a message carries and what a probe pattern is all live in
`situc/codegen`, shared with `--target c` and `--target python` -- so the
three backends cannot disagree about the question, only about how C++
spells the answer. That sharing is what made this port the statement
vocabulary rather than the logic, and 26.838 and 26.842 are where the
helpers moved.

The kinds and their reasons are `--target python`'s, which carries the full
account; what is written here is only what C++ does differently.
"""

from __future__ import annotations

from situc import __version__, ast, interior, traverse
from situc.codegen import (checked_extent, class_break, class_run,
                           viewing_extent,
                           grammar_break, grammar_run, CHECK_KINDS,
                           INSTANCE_CEILING,
                           enum_round_trip_member, enum_run_bytes,
                           PROBE_BYTES, arguments, register_action,
                           worst_case,
                           digit_pattern,
                           passes_unknown, placed_bytes, refuse_only_arguments,
                           takes_arguments,
                           no_baseline_stands, required_pattern,
                           required_run, reserved_policy, selected_arms)
from situc.codegen.c.checks import _outside as inside_claim
from situc.codegen.c.checks import (Subject, conversation_subjects,
                                    relation_subjects)
from situc.codegen.c.frame import framed_structs
from situc.codegen import instance, message_offset
from situc.capability import Axis
from situc.codegen.c.names import bare_name, c_name
from situc.codegen.cpp.names import class_name
from situc.layout import BITS_PER_BYTE, Placement
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (behind_the_gate,
                            data_sized, enclosing_arm, selected_arm,
                            has_computable_extent,
                            inside_an_unresolved_arm,
                            at_no_one_offset, own_entries,
                            recursion_is_not_in_the_minimum,
                            selected_by_a_peek)
from situc.types import ScalarKind

OK = "::situ::rt::err::ok"


def _fail(label: str, why: str) -> list[str]:
	"""The one way this suite reports: print and count."""
	return [f'\t\tstd::printf("FAIL {label}: {why}\\n");',
	        "\t\tsitu_failures++;",
	        "\t\treturn;"]


def _acquire(struct: ResolvedStruct, extent: int, label: str) -> list[str]:
	"""A zeroed buffer, a message over it, and a view.

	A variable struct's `at` takes the message length and a fixed one's does
	not -- the C++ backend's own branch, written down here rather than
	re-derived, since the Python vector emitter got exactly this wrong for
	13 of 27 schemas before it was run (26.829).
	"""
	length = "" if struct.layout.is_fixed_size else f", {extent}u"
	return [
		f"\tstd::uint8_t raw[{extent}u] = {{}};",
		f"\t::situ::rt::message msg(raw, {extent}u);",
		f"\t::situ::{class_name(struct)} view;",
		"",
		f"\tif (::situ::{class_name(struct)}::at(msg, 0u{length}, view) != {OK}) {{",
		*_fail(label, "the bytes take no view"),
		"\t}",
	]


def _register_checks(struct: ResolvedStruct) -> list[str]:
	"""A register's fields compose and decode, and its actions leave the
	other fields alone on the bus (26.1276), as `--target c` checks them.
	A register past the check ceiling gets a word of its own and a base
	its address below it, the API's own model (26.1275)."""
	info = struct.layout.register
	assert info is not None
	owner = f"::situ::{class_name(struct)}"
	wide  = info.access_width // BITS_PER_BYTE
	block = (info.address or 0) + wide
	lines: list[str] = []
	for check in register_action.register_checks(struct):
		name = bare_name(check.field)
		test = f"check_{c_name(struct.name)}_{c_name(check.field)}"
		if check.kind == "validate":
			lines += [
				f"/* `{struct.name}`: a word with the reserved bits at their",
				" * policy validates, and one with a reserved bit flipped does not. */",
				f"static void check_{c_name(struct.name)}_validate_holds_the_reserved_bits"
				"(void)",
				"{",
				f"\tif ({owner}::validate({owner}::word({check.expected:#x}u))"
				" != ::situ::rt::err::ok",
				*(f"\t    || {owner}::validate({owner}::word({one:#x}u))"
				  " != ::situ::rt::err::constraint" for one in check.refused),
				"\t) {",
				*_fail(struct.name, "validate misjudged a reserved bit"),
				"\t}",
				"}",
				"",
			]
			continue
		if check.kind == "compose":
			placed = check.mask << check.shift
			value  = (f"static_cast<decltype({owner}::word(0u).{name}())>"
			          f"({check.mask:#x}u)")
			zero   = f"static_cast<decltype({owner}::word(0u).{name}())>(0u)"
			lines += [
				f"/* `{check.path}` placed at its bits, read back, and cleared",
				" * without touching another. */",
				f"static void {test}_composes_and_decodes(void)",
				"{",
				f"\tconst auto placed = {owner}::word(0u).with_{name}({value});",
				f"\tif (placed.raw() != {placed:#x}u",
				f"\t    || static_cast<unsigned long long>(placed.{name}()) "
				f"!= {check.mask:#x}ull) {{",
				*_fail(check.path, "the builder or the getter is off its bits"),
				"\t}",
				f"\tconst auto cleared = {owner}::word({check.full:#x}u)"
				f".with_{name}({zero});",
				f"\tif (cleared.raw() != {check.cleared:#x}u) {{",
				*_fail(check.path, "clearing it touched another field"),
				"\t}",
				"}",
				"",
			]
			continue
		if block <= INSTANCE_CEILING:
			memory = [f"\talignas(8) static std::uint8_t memory[{block}u];",
			          "\tstd::uint8_t *const base = memory;"]
		else:
			memory = [f"\talignas(8) static std::uint8_t memory[{wide}u];",
			          "\tstd::uint8_t *const base = reinterpret_cast<std::uint8_t *>("
			          "reinterpret_cast<std::uintptr_t>(memory) - "
			          f"static_cast<std::uintptr_t>({info.address:#x}u));"]
		zero = f"static_cast<decltype({owner}::word(0u).{name}())>(0u)"
		run  = (f"\treg.update_{name}({zero});" if check.kind == "update"
		        else f"\treg.{check.verb}_{name}();")
		lines += [
			f"/* `{check.path}`: the {check.verb} acts on its own bits and leaves",
			" * every other field at the value that leaves it alone. */",
			f"static void {test}_{check.verb}_leaves_the_others(void)",
			"{",
			*memory,
			f"\tconst {owner} reg(base);",
			"",
			f"\treg.write({owner}::word({check.full:#x}u));",
			run,
			f"\tif (reg.read().raw() != {check.expected:#x}u) {{",
			*_fail(check.path, f"the {check.verb} wrote over another field"),
			"\t}",
			"}",
			"",
		]
	return lines


def _gates(schema: ast.Schema, struct: ResolvedStruct, header: str,
		extent: int) -> list[str]:
	"""A sealed region gives no view of its interior before its tag
	verifies, and gives one after (26.1309), C's check: the half of the
	stage gate (14.3) a running test can reach."""
	body  = _class_text(header, struct)
	lines: list[str] = []
	for entry in struct.entries:
		placement = entry.placement
		if (placement.kind != "sealed" or placement.unverified_ok
				or "." in placement.path[len(struct.name) + 1:]):
			continue
		name = bare_name(placement.path[len(struct.name) + 1:])
		if f" with_{name}(bool verified" not in body:
			continue
		label = placement.path
		lines += [
			f"/* `{label}` opens only once its tag verifies. */",
			f"static void check_{c_name(placement.path)}_refuses_before_verification(void)",
			"{",
			*_acquire(struct, extent, label),
			"\tbool reached = false;",
			f"\tif (view.with_{name}(false, [&](auto) {{ reached = true; }})"
			f" != ::situ::rt::err::tag || reached) {{",
			*_fail(label, "opened before its tag verified"),
			"\t}",
			# Its interior's own checks may refuse zeros (26.1533).
			*([f"\tif (view.with_{name}(true, [&](auto) {{ reached = true; }})"
			   " == ::situ::rt::err::tag) {"]
			  if interior.asks(schema, struct, placement) else
			  [f"\tif (view.with_{name}(true, [&](auto) {{ reached = true; }})"
			   f" != {OK} || !reached) {{"]),
			*_fail(label, "did not open once verified"),
			"\t}",
			"}",
			"",
		]
	return lines


def _spans(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, header: str, extent: int) -> list[str]:
	"""Each tag's `_covered` span reaches every byte the map says it
	covers and stays inside the message (26.1308), C's check, on an
	instance that satisfies the schema: a zeroed IPv4 header breaks
	`ihl >= 5` and puts the options' end before their start. A span that
	collapsed or started past the first covered byte fails."""
	from situc.traverse import obligations
	body  = _class_text(header, struct)
	lines: list[str] = []
	for one in obligations(schema, struct):
		if one.kind != "tag":
			continue
		base = _baseline(resolved, struct, extent)
		span = instance.covered_span(resolved, struct, one.local,
		                             admitted=base is not None)
		name = bare_name(one.local)
		if span is None or f" {name}_covered(std::uint32_t &offset" not in body:
			continue
		begins, ends = span
		label = f"{struct.name}.{one.local}"
		lines += [
			f"/* `{label}` covers bytes {begins}..{ends} of named members. */",
			f"static void check_{c_name(struct.name)}_{c_name(one.local)}"
			"_covers_what_it_claims(void)",
			"{",
			*_acquire(struct, extent, label),
			*(base or []),
			"\tstd::uint32_t offset = 0u;",
			"\tstd::uint32_t len = 0u;",
			f"\tif (view.{name}_covered(offset, len) != {OK}",
			f"\t    || offset > {begins}u || offset + len < {ends}u"
			f" || offset + len > {extent}u) {{",
			*_fail(label, "does not cover what the map says"),
			"\t}",
			"}",
			"",
		]
	return lines


def _dirty_mask(schema: ast.Schema, struct: ResolvedStruct) -> list[str]:
	"""`DIRTY_MASK` is exactly the union of this struct's obligation bits
	(26.1305), C's check: a caller asks about a struct's obligations
	through it, and a deliberate off-by-one in it went unnoticed until C
	checked. Each bit distinct and inside, and nothing else."""
	from situc.traverse import obligations
	held = obligations(schema, struct)
	if not held:
		return []
	owner = f"::situ::{class_name(struct)}"
	bits  = [f"{owner}::dirty_{c_name(one.local)}" for one in held]
	union = " | ".join(bits)
	distinct = [f"({a} & {b}) != 0u" for i, a in enumerate(bits)
	            for b in bits[i + 1:]]
	return [
		f"/* `{struct.name}`: {len(held)} obligation(s), each its own bit, and",
		" * `dirty_mask` exactly their union. */",
		f"static void check_{c_name(struct.name)}_dirty_mask_names_every_obligation(void)",
		"{",
		f"\tif ({owner}::dirty_mask != ({union})"
		+ "".join(f"\n\t    || {one}" for one in distinct) + ") {",
		*_fail(struct.name, "dirty_mask does not name its obligations"),
		"\t}",
		"}",
		"",
	]


def _covered_writes(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, header: str, extent: int) -> list[str]:
	"""A covered write marks its tag stale and the message
	untransmittable, and finalizing clears both (26.1304), C's check over
	the field `instance.covered_writes` picks; tags only."""
	body  = _class_text(header, struct)
	owner = f"::situ::{class_name(struct)}"
	lines: list[str] = []
	for tag, member, marks in instance.tag_writes(schema, resolved, struct):
		name = bare_name(member)
		if (f"void set_{name}(::situ::rt::message &owner" not in body
				or any(f"bool {bare_name(mark)}_is_dirty(" not in body
				       or f"void {bare_name(mark)}_finalize(" not in body
				       for mark in marks)):
			continue
		dirty = f"{owner}::{bare_name(tag)}_is_dirty(msg)"
		lines += [
			f"/* `{struct.name}.{member}` is covered by `{tag}`: writing it",
			" * leaves the tag stale until it is finalized. */",
			f"static void check_{c_name(struct.name)}_covered_write_marks_"
			f"{c_name(tag)}(void)",
			"{",
			*_acquire(struct, extent, struct.name),
			f"\tif (msg.transmittable() != {OK}) {{",
			*_fail(f"{struct.name}.{member}", "a fresh message is not transmittable"),
			"\t}",
			f"\tview.set_{name}(msg, 1);",
			f"\tif (!{dirty} || msg.transmittable() == {OK}) {{",
			*_fail(f"{struct.name}.{member}", f"the write left `{tag}` clean"),
			"\t}",
			*(f"\t{owner}::{bare_name(mark)}_finalize(msg);" for mark in marks),
			f"\tif ({dirty} || msg.transmittable() != {OK}) {{",
			*_fail(f"{struct.name}.{member}", f"finalize left `{tag}` stale"),
			"\t}",
			"}",
			"",
		]
	return lines


def _stride(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""An array's elements one stride apart (26.1303), C's checks: a
	wide scalar's last element read back from the bytes its index puts
	it on, and a struct array's second element one element size past
	its first. A stride that drifted leaves element zero right and every
	other quietly wrong, so only a later one can tell."""
	count = placement.array_count
	if (count is None or count < 2 or placement.offset_bits is None
			or placement.offset_bits % BITS_PER_BYTE
			or placement.sized_by is not None or placement.kind != "field"
			or not struct.layout.is_fixed_size):
		return []
	owner = f"::situ::{class_name(struct)}"
	name  = bare_name(placement.path[len(struct.name) + 1:])
	test  = f"check_{c_name(struct.name)}_{c_name(name)}"
	size  = struct.layout.size_bytes
	first = placement.offset_bits // BITS_PER_BYTE
	take  = [f"\tstd::uint8_t raw[{size}u] = {{}};",
	         f"\t::situ::rt::message msg(raw, {size}u);",
	         f"\t{owner} view;",
	         f"\tif ({owner}::at(msg, 0u, view) != {OK}) {{",
	         *_fail(placement.path, "the bytes take no view"),
	         "\t}"]
	scalar = placement.scalar
	if scalar is not None:
		if (scalar.bits == BITS_PER_BYTE or scalar.bits % BITS_PER_BYTE
				or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT)
				or scalar.frac_bits or placement.radix is not None
				or placement.endian not in (ast.Endian.BIG, ast.Endian.LITTLE)):
			return []
		width   = scalar.bits // BITS_PER_BYTE
		at      = first + (count - 1) * width
		pattern = bytes(PROBE_BYTES[:width])
		order   = "big" if placement.endian is ast.Endian.BIG else "little"
		value   = int.from_bytes(pattern, order,  # type: ignore[arg-type]
		                         signed=scalar.signed)
		cast, suffix = (("std::int64_t", "ll") if scalar.signed
		                else ("std::uint64_t", "ull"))
		if at + width > size:
			return []
		return [
			f"/* `{placement.path}[{count - 1}]` at the bytes its index puts it on. */",
			f"static void {test}_element_lands_on_its_stride(void)",
			"{",
			*take,
			*(f"\traw[{at + i}u] = {byte:#04x}u;" for i, byte in enumerate(pattern)),
			f"\tif (static_cast<{cast}>(view.{name}({count - 1}u))"
			f" != {value}{suffix}) {{",
			*_fail(placement.path, "an element is off its stride"),
			"\t}",
			"}",
			"",
		]
	element = resolved.structs.get(placement.type_name or "")
	if element is None or not element.layout.is_fixed_size:
		return []
	return [
		f"/* `{placement.path}`: element 1 one element past element 0. */",
		f"static void {test}_elements_are_one_stride_apart(void)",
		"{",
		*take,
		f"\t::situ::{class_name(element)} first;",
		f"\t::situ::{class_name(element)} second;",
		f"\tif (view.{name}(0u, first) != {OK} || view.{name}(1u, second) != {OK}",
		"\t    || static_cast<std::uint32_t>(situ_base(second.raw())"
		f" - situ_base(first.raw())) != {element.layout.size_bytes}u) {{",
		*_fail(placement.path, "elements are not one stride apart"),
		"\t}",
		"}",
		"",
	]


def _decodes_bits(struct: ResolvedStruct, placement: Placement) -> list[str]:
	"""A bit field reads the number a known pattern encodes (26.1307)."""
	from situc.codegen.c.checks import _probe_pattern, _signed_value
	scalar = placement.scalar
	if (scalar is None or placement.offset_bits is None
			or placement.marker is not None or placement.radix is not None
			or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT)
			or scalar.frac_bits or scalar.is_bcd
			or not struct.layout.is_byte_sized or struct.layout.size_bytes == 0
			or placement.offset_bits + placement.size_bits
			> struct.layout.size_bytes * BITS_PER_BYTE):
		return []
	raw    = _probe_pattern(scalar.bits)
	placed = placed_bytes(placement.offset_bits, scalar.bits, raw,
	                      placement.endian, placement.bit_order,
	                      scalar.is_bit_packed)
	if placed is None:
		return []
	extent = struct.layout.size_bytes
	label  = placement.path
	name   = c_name(placement.path)
	cast, value = (("std::int64_t", f"{_signed_value(raw, scalar.bits)}ll")
	               if scalar.signed else ("std::uint64_t", f"{raw}ull"))
	return [
		f"/* {placement.path}: {scalar.bits} bit(s) at bit {placement.offset_bits}. */",
		f"static void check_{name}_decodes_a_known_encoding(void)",
		"{",
		*_acquire(struct, extent, label),
		"",
		*(f"\traw[{at}u] = {placed[at]:#04x}u;" for at in sorted(placed)),
		"",
		f"\tif (static_cast<{cast}>(view.{bare_name(placement.name)}()) != {value}) {{",
		*_fail(label, "does not decode its own bits"),
		"\t}",
		"}",
		"",
	]


def _delimited(struct: ResolvedStruct, placement: Placement) -> list[str]:
	"""A delimited member stops at a planted delimiter and says so, and
	says when there is none (26.1301), C's pair of checks."""
	if (not placement.delimiters or placement.delimiter is None
			or placement.offset_bits != 0 or placement.scalar is None):
		return []
	delim = bytes(placement.delimiter)
	# Room for the struct's least extent past the content: edges'
	# `declared_fixed` holds sixteen bytes after its delimiter.
	room  = max(3 + len(delim) + 4, struct.layout.size_bytes + 3)
	owner = f"::situ::{class_name(struct)}"
	name  = bare_name(placement.path[len(struct.name) + 1:])
	test  = f"check_{c_name(struct.name)}_{c_name(name)}"
	planted = [*(f"\traw[{i}u] = {0x41 + i:#04x}u;" for i in range(3)),
	           *(f"\traw[{3 + i}u] = {byte:#04x}u;"
	             for i, byte in enumerate(delim))]
	def body(lines: list[str]) -> list[str]:
		return [
			f"\tstd::uint8_t raw[{room}u];",
			f"\tfor (std::uint32_t i = 0u; i < {room}u; i++) {{",
			"\t\traw[i] = 0x2Eu;",
			"\t}",
			*lines,
			f"\t::situ::rt::message msg(raw, {room}u);",
			f"\t{owner} view;",
			f"\tif ({owner}::at(msg, 0u, {room}u, view) != {OK}) {{",
			*_fail(placement.path, "the bytes take no view"),
			"\t}",
		]
	return [
		f"/* `{placement.path}` runs to its delimiter and stops there. */",
		f"static void {test}_stops_at_its_delimiter(void)",
		"{",
		*body(planted),
		f"\tif (view.{name}_len() != 3u || !view.{name}_terminated()) {{",
		*_fail(placement.path, "does not stop at its delimiter"),
		"\t}",
		"}",
		"",
		f"/* `{placement.path}` says when its delimiter is not there. */",
		f"static void {test}_reports_a_missing_delimiter(void)",
		"{",
		*body([]),
		f"\tif (view.{name}_terminated()) {{",
		*_fail(placement.path, "reported a delimiter that is not there"),
		"\t}",
		"}",
		"",
	]


def _class_text(header: str, struct: ResolvedStruct) -> str:
	"""The emitted class of `struct`, so a check calls only what is there."""
	head  = f"\nclass {class_name(struct)} "
	start = header.find(head)
	if start < 0:
		return ""
	end = header.find("\nclass ", start + len(head))
	return header[start:] if end < 0 else header[start:end]


def _instance(resolved: ResolvedSchema, struct: ResolvedStruct,
		header: str) -> list[str]:
	"""One instance of a struct with no worst case (26.1300), C's check:
	every driver given `INSTANCE_COUNT`, each run asked its `_offset()`
	and each nested struct where its sub-view starts, against
	`instance.plan`'s sum of the chosen sizes."""
	held = instance.plan(resolved, struct)
	if isinstance(held, str):
		return []
	body  = _class_text(header, struct)
	owner = f"::situ::{class_name(struct)}"
	label = struct.name
	if any(f"set_{bare_name(path)}(" not in body for path in held.drivers):
		return []
	asks: list[str] = []
	for placement, offset in held.offsets:
		local = placement.path[len(struct.name) + 1:]
		if placement.kind != "field" or "." in local or local in held.drivers:
			continue
		name = bare_name(local)
		if f" {name}_offset() const" in body:
			asks += [
				f"\tif (view.{name}_offset() != {offset}u) {{",
				*_fail(f"{placement.path}", f"does not start at {offset}"),
				"\t}",
			]
			continue
		nested = resolved.structs.get(placement.type_name or "")
		if (placement.scalar is None and nested is not None
				and placement.array_count is None
				and placement.sized_by is None
				and placement.repeat_while is None
				and not placement.delimiters
				and f" {name}(::situ::{class_name(nested)} &out) const" in body):
			inner = f"inner_{c_name(local)}"
			asks += [
				f"\t::situ::{class_name(nested)} {inner};",
				f"\tif (view.{name}({inner}) != {OK}"
				f"\n\t    || static_cast<std::uint32_t>(situ_base({inner}.raw())"
				f" - situ_base(view.raw())) != {offset}u) {{",
				*_fail(f"{placement.path}", f"does not start at {offset}"),
				"\t}",
			]
	if not asks:
		return []
	acquire = [
		f"\tif ({owner}::at(msg, 0u, {held.total}u, view) != {OK}) {{",
		*_fail(label, "the instance takes no view"),
		"\t}",
	]
	return [
		f"/* `{struct.name}` has no worst case: one instance, every variable",
		f" * member given {instance.INSTANCE_COUNT} elements, and each member asked where",
		" * it starts -- in layout order, since each driver moves what",
		" * follows it and bumps the message generation. */",
		f"static void check_{c_name(struct.name)}_places_its_members_in_one_instance(void)",
		"{",
		f"\tstd::uint8_t raw[{held.total}u] = {{}};",
		*(f"\traw[{at + index}u] = {byte:#04x}u;"
		  for at, delimiter in held.delimiters
		  for index, byte in enumerate(delimiter)),
		f"\t::situ::rt::message msg(raw, {held.total}u);",
		f"\t{owner} view;",
		*acquire,
		*(line for path in held.drivers for line in (
			f"\tview.set_{bare_name(path)}(msg, {held.chosen[path]});",
			*acquire)),
		*asks,
		"}",
		"",
	]


def _short_buffer(struct: ResolvedStruct) -> list[str]:
	"""One byte short of the minimum must yield no view.

	Section 12.3 calls this the single check everything after it trusts.
	"""
	minimum = struct.layout.size_bytes
	short   = minimum - 1
	length  = "" if struct.layout.is_fixed_size else f", {short}u"
	name    = c_name(struct.name)

	return [
		f"/* `{struct.name}` needs {minimum} bytes; {short} must refuse. */",
		f"static void check_{name}_refuses_a_short_buffer(void)",
		"{",
		f"\tstd::uint8_t raw[{max(short, 1)}u] = {{}};",
		f"\t::situ::rt::message msg(raw, {short}u);",
		f"\t::situ::{class_name(struct)} view;",
		"",
		f"\tif (::situ::{class_name(struct)}::at(msg, 0u{length}, view) == {OK}) {{",
		*_fail(f"{struct.name}", f"{short} bytes yielded a view"),
		"\t}",
		"}",
		"",
	]


def _decodes(enums: set[str], struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A byte-aligned integer reads the number its bytes mean.

	The expectation is computed here with Python's own `int.from_bytes`
	rather than by the rule the accessor reads with, which is what keeps
	the check independent of the thing it checks (26.832). The whitelist
	and the positive byte-order test are that entry's too.
	"""
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.radix is not None:
		return []
	if placement.size_max_bits != placement.size_bits:
		return []
	# An enum-typed field is asked too, through the same cast: C has
	# checked one's encoding all along, and the other three declined it
	# without a reason (26.1286).
	if placement.array_count is not None:
		return []
	# A bit field, placed the way C's check places one (26.1307): the
	# pattern's bytes from `placed_bytes`, the map's own bit arithmetic,
	# since `int.from_bytes` has nothing to say about bits. 208 corpus
	# fields were asked in C and nowhere else.
	if placement.offset_bits % BITS_PER_BYTE or placement.size_bits % BITS_PER_BYTE:
		return _decodes_bits(struct, placement)
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []
	if placement.scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
		return []
	if placement.scalar.frac_bits:
		return []

	width = placement.size_bits // BITS_PER_BYTE
	if not 1 <= width <= 8:
		return []
	first  = placement.offset_bits // BITS_PER_BYTE
	extent = struct.layout.size_bytes
	if first + width > extent:
		return []

	if placement.endian is ast.Endian.BIG:
		order = "big"
	elif placement.endian is ast.Endian.LITTLE:
		order = "little"
	else:
		return []

	pattern  = bytes(PROBE_BYTES[:width])
	expected = int.from_bytes(pattern, order,  # type: ignore[arg-type]
	                          signed=placement.scalar.signed)
	label = f"{placement.path}"
	name  = c_name(placement.path)
	return [
		f"/* {placement.path}: {width} byte(s) at {first}, {order} order,",
		f" * signed={placement.scalar.signed}. {expected} is what those",
		" * bytes mean, computed by Python's `int.from_bytes` rather than",
		" * by the rule the accessor reads with. */",
		f"static void check_{name}_decodes_a_known_encoding(void)",
		"{",
		*_acquire(struct, extent, label),
		"",
		*(f"\traw[{first + i}u] = {byte:#04x}u;"
		  for i, byte in enumerate(pattern)),
		"",
		# Unsigned, both sides: a `u64` whose top bit is set is past every
		# `int64_t`, and the pattern's last byte sets it in little endian.
		f"\tif (static_cast<std::uint64_t>(view.{bare_name(placement.name)}())"
		f" != {expected & (1 << 64) - 1}ull) {{",
		*_fail(label, "does not decode its own bytes"),
		"\t}",
		"}",
		"",
	]


def _baseline(resolved: ResolvedSchema, struct: ResolvedStruct,
		extent: int, inside: str | None = None) -> list[str] | None:
	"""Statements making a zeroed buffer satisfy every constraint.

	Without it a constraint check is vacuous: a zeroed buffer already
	breaks `must_be_one`, so the check would pass against a validator that
	did nothing (26.838). `None` where some constraint cannot be satisfied.
	"""
	writes: list[str] = []
	carried = selected_arms(resolved, struct, inside)
	if no_baseline_stands(resolved, struct, carried, extent):
		return None

	for entry in struct.entries:
		placement = entry.placement
		if message_offset(placement) is None or not placement.size_bits:
			continue
		assert placement.offset_bits is not None, "message_offset asked"

		digits = digit_pattern(resolved, struct, placement)
		if digits is not None:
			if placement.offset_bits % BITS_PER_BYTE:
				return None
			at = placement.offset_bits // BITS_PER_BYTE
			if at + len(digits) > extent:
				return None
			writes.extend(f"\traw[{at + i}u] = {byte:#04x}u;"
			              for i, byte in enumerate(digits))
			continue

		run = required_run(placement) or class_run(placement) \
			or grammar_run(placement, resolved.layout.env.grammars)
		if run is not None:
			if placement.offset_bits % BITS_PER_BYTE:
				return None
			at = placement.offset_bits // BITS_PER_BYTE
			if at + len(run) > extent:
				return None
			writes.extend(f"\traw[{at + i}u] = {byte:#04x}u;"
			              for i, byte in enumerate(run))
			continue

		each = enum_run_bytes(resolved, struct, placement)
		if each:
			around = enclosing_arm(struct, placement)
			if around is not None and around[1].member not in carried:
				continue
			if max(each) >= extent:
				return None
			writes.extend(f"\traw[{at}u] = static_cast<std::uint8_t>"
			              f"(raw[{at}u] | {each[at]:#04x}u);"
			              for at in sorted(each) if each[at])
			continue

		if placement.array_count is not None or placement.sized_by is not None:
			continue
		if "[]" in placement.path:
			continue

		held = enclosing_arm(struct, placement)
		if held is not None and held[1].member not in carried:
			continue

		value = required_pattern(resolved, struct, placement)
		if value in (None, 0):
			continue
		assert value is not None

		placed = placed_bytes(
			placement.offset_bits, placement.size_bits, value,
			placement.endian, placement.bit_order,
			bool(placement.scalar and placement.scalar.is_bit_packed))
		if placed is None or max(placed) >= extent:
			return None

		writes.extend(f"\traw[{at}u] = static_cast<std::uint8_t>"
		              f"(raw[{at}u] | {placed[at]:#04x}u);"
		              for at in sorted(placed) if placed[at])

	return writes


def _break_to(placement: Placement, wrong: int) -> list[str] | None:
	"""Statements setting this member's bits to `wrong`, leaving the rest.

	Read-modify-write, because a member narrower than a byte shares one
	with its neighbours: storing would break theirs too and the refusal
	would be true of the wrong field.
	"""
	if placement.offset_bits is None or not placement.size_bits:
		return None

	packed = bool(placement.scalar and placement.scalar.is_bit_packed)
	placed = placed_bytes(placement.offset_bits, placement.size_bits, wrong,
	                      placement.endian, placement.bit_order, packed)
	mask = placed_bytes(placement.offset_bits, placement.size_bits,
	                    (1 << placement.size_bits) - 1,
	                    placement.endian, placement.bit_order, packed)
	if placed is None or mask is None:
		return None

	return [f"\traw[{at}u] = static_cast<std::uint8_t>((raw[{at}u] & "
	        f"{0xFF ^ mask[at]:#04x}u) | {placed[at]:#04x}u);"
	        for at in sorted(mask)]


def _select_arm(struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str] | None:
	"""Statements putting the discriminant where this member exists."""
	found = selected_arm(struct, placement)
	if found is None:
		return []

	variant, arm = found
	if traverse.carried_arm(struct, variant) is not None:
		return []		# the version the baseline reaches has it
	if arm.value is None:
		return None

	held = next((entry.placement for entry in struct.entries
	             if entry.placement.name == variant.discriminant), None)
	if held is None or held.offset_bits is None or held.scalar is None:
		return None

	placed = placed_bytes(held.offset_bits, held.size_bits, arm.value,
	                      held.endian, held.bit_order,
	                      held.scalar.is_bit_packed)
	mask = placed_bytes(held.offset_bits, held.size_bits,
	                    (1 << held.size_bits) - 1, held.endian,
	                    held.bit_order, held.scalar.is_bit_packed)
	if placed is None or mask is None or max(placed) >= extent:
		return None

	# Cleared and written rather than OR-ed: the baseline may already have
	# left a value in the discriminant, and OR-ing 0x02 over a 0x01 selects
	# arm three.
	return [f"\t/* Select the arm this member is in:"
	        f" {variant.discriminant} = {arm.value}. */",
	        *(f"\traw[{at}u] = {placed[at]:#04x}u;" if mask[at] == 0xFF
	          else f"\traw[{at}u] = static_cast<std::uint8_t>((raw[{at}u] & "
	               f"{0xFF ^ mask[at]:#04x}u) | {placed[at]:#04x}u);"
	          for at in sorted(mask))]


def _reach_version(struct: ResolvedStruct, extent: int) -> list[str] | None:
	"""Put the version field where every versioned member is present."""
	versioned = [held.placement.since for held in struct.entries
	             if held.placement.since is not None]
	if not versioned:
		return []

	name = next((held.placement.version_field for held in struct.entries
	             if held.placement.version_field is not None), None)
	held = next((held.placement for held in struct.entries
	             if held.placement.name == name), None)
	held = traverse.stated_version(struct, held)
	if held is None or held.offset_bits is None or held.scalar is None:
		return None

	placed = placed_bytes(held.offset_bits, held.size_bits, max(versioned),
	                      held.endian, held.bit_order,
	                      held.scalar.is_bit_packed)
	if placed is None or max(placed) >= extent:
		return None

	return [f"\t/* Version {max(versioned)}, so every versioned member is"
	        " here. */",
	        *(f"\traw[{at}u] = {placed[at]:#04x}u;"
	          for at in sorted(placed))]


def _prelude(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int) -> list[str] | None:
	"""Every constraint satisfied, the version reached, the arm selected."""
	select = _select_arm(struct, placement, extent)
	if select is None:
		return None

	found  = enclosing_arm(struct, placement)
	inside = found[1].member if found is not None else None
	base   = _baseline(resolved, struct, extent, inside)
	if base is None:
		return None

	reach = _reach_version(struct, extent)
	if reach is None:
		return None

	lines: list[str] = []
	if base:
		lines += ["\t/* Every constraint satisfied, so the refusal below is",
		          "\t * about the field this check breaks and nothing"
		          " else. */",
		          *base, ""]
	if reach:
		lines += [*reach, ""]
	if select:
		lines += [*select, ""]
	return lines


def _constraint(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int, suffix: str, note: list[str],
		wrong: int, broke: str,
		broken: list[str] | None = None) -> list[str] | None:
	"""The shape every constraint check here has.

	Acquire, satisfy everything, `validate` must accept, break one field,
	`validate` must refuse. The three callers differ only in which value
	they write and what they say about it, so the sequence is written once:
	three copies of "accept then refuse" would be three chances to leave
	out the accept, which is the half that gives the refusal meaning.
	"""
	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return None
	# `broken` given rather than derived, for a pinned byte RUN: there is
	# no number to place into its bits, so the caller writes a byte that
	# begins none of the admitted pins. Everything else about the shape --
	# the acquisition, the baseline, the accept before the refuse -- is
	# what this function exists to keep in one place, and a second copy of
	# it for runs would be a second chance to leave the accept out.
	broken = broken if broken is not None else _break_to(placement, wrong)
	if broken is None:
		return None

	label = placement.path
	name  = c_name(placement.path)
	return [
		*note,
		f"static void check_{name}_{suffix}(void)",
		"{",
		*_acquire(struct, extent, label),
		"",
		*prelude,
		"\t/* The control: without it a refusal below proves nothing, a",
		"\t * buffer the schema already refuses refusing whatever this",
		"\t * wrote into it. */",
		f"\tif (view.validate() != {OK}) {{",
		*_fail(label, "the baseline does not validate"),
		"\t}",
		"",
		f"\t/* {broke} */",
		*broken,
		f"\tif (view.validate() == {OK}) {{",
		*_fail(label, "a value the schema forbids was accepted"),
		"\t}",
		"}",
		"",
	]


def _reserved(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int) -> list[str]:
	"""A reserved field holds what its policy says.

	Section 8.8: reserved bits are malleability control, not pedantry -- a
	receiver that ignores them lets a sender vary bytes the format calls
	fixed, which is a bypass primitive in anything authenticated.
	"""
	policy = reserved_policy(placement)
	if policy is None or placement.offset_bits is None:
		return []
	if not placement.size_bits or "[]" in placement.path:
		return []
	# `validate` does not read a sealed interior (26.564, 26.1452).
	if behind_the_gate(placement):
		return []
	if placement.pinned_runs:
		# A preamble: a reserved run pinned to its bytes, held by the pin
		# (26.1310). This declined it as the pin's business, and the pin
		# path skips reserved members, so nothing checked png's signature.
		return _pinned_run(resolved, struct, placement, extent,
		                   "preamble_is_enforced")
	if placement.offset_bits + placement.size_bits > extent * BITS_PER_BYTE:
		return []
	if inside_an_unresolved_arm(struct, placement) \
			or at_no_one_offset(placement):
		return []

	wrong = 0 if policy == "must_be_one" else (1 << placement.size_bits) - 1
	body  = _constraint(
		resolved, struct, placement, extent, f"{policy}_is_enforced",
		[f"/* {placement.path} is reserved [{policy}]. Section 8.8:",
		 " * reserved bits are malleability control, not pedantry. */"],
		wrong, f"{placement.path} declares {policy}.")
	return body or []


def _pinned_run(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int,
		kind: str = "must_eq_is_enforced") -> list[str]:
	"""A pinned byte run, broken by a byte that begins none of its pins.

	**A number cannot break one.** `"BM"` has no integer to increment, and
	a schema admitting several alternatives needs a byte outside every one
	of them -- so the first byte of each admitted pin is collected and a
	byte beginning none of them is written at the run's start. Wrong for
	every pin the schema admits, and still wrong for one nobody has
	written yet.

	`--target c` records why that beats writing all-ones: all-ones is
	right for `\r\n` by luck and vacuous for a preamble pinned to
	0xffff.

	Nothing where the run does not start on a byte, or where the schema
	has taken all 256 first bytes -- a check that cannot break its subject
	is worse than none.
	"""
	runs = required_run(placement, every=True)
	if not runs or placement.offset_bits is None:
		return []
	if placement.offset_bits % BITS_PER_BYTE:
		return []
	if inside_an_unresolved_arm(struct, placement) \
			or at_no_one_offset(placement):
		return []

	at = placement.offset_bits // BITS_PER_BYTE
	if at >= extent:
		return []

	taken = {run[0] for run in runs if run}
	wrong = next((one for one in range(256) if one not in taken), None)
	if wrong is None:
		return []

	shown = ", ".join(run.hex() or "(empty)" for run in runs)
	return _constraint(
		resolved, struct, placement, extent, kind,
		[f"/* {placement.path} is pinned, to one of: {shown}.",
		 " *",
		 " * A value the schema does not admit has to be refused on",
		 " * parse (section 8.8), and a run is broken by a byte that",
		 " * begins none of the pins rather than by arithmetic. */"],
		0, f"{placement.path}: the byte below begins none of its pins.",
		broken=[f"\traw[{at}u] = {wrong:#04x}u;"]) or []


def _class_run(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int) -> list[str]:
	"""A fixed `[chars]` run, broken by a byte outside its class at its
	start (26.1495), or a fixed `[matches]` run by a first byte no word
	of its length begins with (26.1497) -- `--target c` writes the same."""
	classed = class_break(placement)
	wrong = classed if classed is not None else \
		grammar_break(placement, resolved.layout.env.grammars)
	kind = "class" if classed is not None else "matches"
	if wrong is None or placement.offset_bits is None \
			or placement.offset_bits % BITS_PER_BYTE \
			or inside_an_unresolved_arm(struct, placement) \
			or at_no_one_offset(placement):
		return []
	at = placement.offset_bits // BITS_PER_BYTE
	if at >= extent:
		return []
	return _constraint(
		resolved, struct, placement, extent, f"{kind}_is_enforced",
		[f"/* {placement.path} holds bytes of its `[chars]` class, and a",
		 " * byte outside it is refused (26.1099, 26.1495). */"]
		if kind == "class" else
		[f"/* {placement.path} holds a word of its `[matches]` grammar, and",
		 " * a run that cannot be one is refused (26.1473, 26.1497). */"],
		0, f"{placement.path}: the byte below "
		+ ("is outside its class." if kind == "class"
		   else "begins no word of its grammar this long."),
		broken=[f"\traw[{at}u] = {wrong:#04x}u;"]) or []


def _must_eq(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int) -> list[str]:
	"""A pinned value, broken by adding one inside its own width."""
	from situc.expr import evaluate

	must = next((attr for attr in placement.attrs
	             if attr.name == "must_eq"), None)
	# A pin reaches here two ways: written on the member, and carried by a
	# byte run whose value the schema states -- an enum over runs, or
	# `[must_eq = "BM"]`, which the solver folds into the same field. A
	# reserved run is the third and belongs to `_reserved`.
	run = bool(required_run(placement, every=True))
	# A fixed run's class, broken as a pin is (26.1495).
	if must is None and not run and (
			class_break(placement) is not None
			or grammar_break(placement, resolved.layout.env.grammars)
			is not None):
		return _class_run(resolved, struct, placement, extent)
	if must is None and not (run and placement.kind != "reserved"):
		return []
	if must is not None and must.value is None:
		return []
	if run and placement.kind != "reserved":
		return _pinned_run(resolved, struct, placement, extent)
	assert must is not None and must.value is not None
	if placement.offset_bits is None or not placement.size_bits:
		return []
	if inside_an_unresolved_arm(struct, placement) \
			or at_no_one_offset(placement) \
			or selected_by_a_peek(struct, placement) \
			or recursion_is_not_in_the_minimum(resolved.structs, struct):
		return []
	if (placement.offset_bits + placement.size_bits - 1) \
			// BITS_PER_BYTE >= extent:
		return []
	try:
		demanded = int(evaluate(must.value, resolved.layout.env))
	except Exception:	# noqa: BLE001 - unfoldable is unbreakable
		return []

	wrong = (demanded + 1) & ((1 << placement.size_bits) - 1)
	body  = _constraint(
		resolved, struct, placement, extent, "must_eq_is_enforced",
		[f"/* {placement.path} is pinned to {demanded}. A value the",
		 " * schema does not admit has to be refused on parse (8.8). */"],
		wrong, f"{placement.path} is pinned to {demanded}; {wrong} is not.")
	return body or []


def _enum(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
	"""An enum admits its members and, with `default = error`, no more."""
	values = resolved.layout.env.enums.get(placement.type_name or "")
	if not values or "[]" in placement.path:
		return []
	if passes_unknown(schema, placement.type_name):
		return []		# section 8.7's escape hatch: nothing to reject
	if placement.offset_bits is None or not placement.size_bits:
		return []
	if inside_an_unresolved_arm(struct, placement) \
			or at_no_one_offset(placement):
		return []
	if (placement.offset_bits + placement.size_bits - 1) \
			// BITS_PER_BYTE >= extent:
		return []

	taken   = set(values.values())
	unknown = next((v for v in range(1 << placement.size_bits)
	                if v not in taken), None)
	if unknown is None:
		return []		# the enum names every value its bits can hold

	body = _constraint(
		resolved, struct, placement, extent,
		"rejects_a_value_no_member_names",
		[f"/* {placement.path} is a `{placement.type_name}`, which rejects",
		 " * unknown values (8.7). A field declared to admit a handful of",
		 " * values that takes all 256 is not the field described. */"],
		unknown, f"{unknown} names no member of `{placement.type_name}`.")
	return body or []


def _occupies(struct: ResolvedStruct, placement: Placement) -> list[str]:
	"""A field occupies exactly the bytes the map claims.

	Each byte of its claim must reach the value and no other byte may,
	which is asked by flipping every byte of the buffer in turn.
	"""
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.size_max_bits != placement.size_bits:
		return []
	if placement.array_count is not None or placement.radix is not None:
		return []
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	extent = struct.layout.size_bytes
	first  = placement.offset_bits // BITS_PER_BYTE
	last   = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	if last >= extent:
		return []

	label  = placement.path
	name   = c_name(placement.path)
	getter = bare_name(placement.name)
	# A float by its bits: as a number, half of them compare equal (26.1421).
	wide   = traverse.float_bits(placement)
	read   = (f"situ_f{wide}_to_bits(view.{getter}())" if wide
	          else f"view.{getter}()")
	return [
		f"/* {placement.path} claims bytes {first}..{last}. Every byte of",
		" * the claim must reach it and no other byte may. */",
		f"static void check_{name}_occupies_its_claimed_bytes(void)",
		"{",
		*_acquire(struct, extent, label),
		f"\tconst std::int64_t base ="
		f" static_cast<std::int64_t>({read});",
		"",
		f"\tfor (std::uint32_t i = 0u; i < {extent}u; i++) {{",
		"\t\traw[i] = static_cast<std::uint8_t>(~raw[i]);",
		"",
		"\t\tconst bool moved ="
		f" static_cast<std::int64_t>({read}) != base;",
		"",
		f"\t\tif ({inside_claim(first, last)}) {{",
		"\t\t\tif (!moved) {",
		f'\t\t\t\tstd::printf("FAIL {label}: byte %u is claimed and does'
		' not reach it\\n", i);',
		"\t\t\t\tsitu_failures++;",
		"\t\t\t}",
		"\t\t} else if (moved) {",
		f'\t\t\tstd::printf("FAIL {label}: byte %u is not claimed and'
		' reaches it\\n", i);',
		"\t\t\tsitu_failures++;",
		"\t\t}",
		"",
		"\t\traw[i] = static_cast<std::uint8_t>(~raw[i]);",
		"\t}",
		"}",
		"",
	]


def _messages(subjects: list[Subject], fill: int, label: str) -> list[str]:
	"""One view per message, the first over bytes of `fill` and the rest
	over zeroes. Every subject is fixed-size, so `at` takes no length."""
	lines: list[str] = []
	for index, (name, struct, extent) in enumerate(subjects):
		byte = fill if index == 0 else 0x00
		kind = f"::situ::{class_name(struct)}"
		lines.append(f"\tstd::uint8_t {name}_raw[{extent}u] = {{}};")
		if byte:
			lines.append(f"\tfor (std::uint32_t i = 0u; i < {extent}u; i++) "
			             f"{name}_raw[i] = 0x{byte:02X}u;")
		lines += [
			f"\t::situ::rt::message {name}_msg({name}_raw, {extent}u);",
			f"\t{kind} {name}_view;",
			f"\tif ({kind}::at({name}_msg, 0u, {name}_view) != {OK}) {{",
			*_fail(label, f"`{name}` takes no view"),
			"\t}",
		]
	return lines


def _relations(schema: ast.Schema, resolved: ResolvedSchema) -> list[str]:
	"""A relation's predicate, run on a pair that agrees and one that does
	not (26.1313): two zeroed messages satisfy every equality a key can
	state, and one of 0xff beside a zeroed one satisfies none. **Both or
	neither** -- a predicate answering `ok` to everything passes the first
	alone. C's pair, from the same `relation_subjects`."""
	lines: list[str] = []
	for name, why, subjects, key in relation_subjects(schema, resolved):
		if why is not None:
			lines += [f"/* relation {name}: not checked -- {why}. */", ""]
			continue
		args    = ", ".join(f"{label}_view" for label, _, _ in subjects)
		call    = f"::situ::rel_{c_name(name)}({args})"
		spelled = ", ".join(f"{left} == {right}" for left, right in key)
		lines += [
			f"/* {name} says {spelled}. Two zeroed messages agree on every",
			" * one of those, so the predicate must accept the pair. */",
			f"static void check_relation_{c_name(name)}_holds_when_the_key_"
			"matches(void)",
			"{",
			*_messages(subjects, 0x00, f"relation {name}"),
			f"\tif ({call} != {OK}) {{",
			*_fail(f"relation {name}", "a pair agreeing on the key was refused"),
			"\t}",
			"}",
			"",
			"/* The first message filled with 0xff: every equality now compares",
			" * a nonzero value against a zero one, so the predicate must refuse",
			" * the pair. Without this a predicate accepting everything passes. */",
			f"static void check_relation_{c_name(name)}_refuses_a_mismatched_"
			"key(void)",
			"{",
			*_messages(subjects, 0xFF, f"relation {name}"),
			f"\tif ({call} != ::situ::rt::err::constraint) {{",
			*_fail(f"relation {name}", "a pair disagreeing on the key was "
			       "not refused"),
			"\t}",
			"}",
			"",
		]
	return lines


def _conversations(schema: ast.Schema, resolved: ResolvedSchema) -> list[str]:
	"""A conversation table matches a reply to its request, forgets it once
	matched, and refuses a reply nobody asked for (26.1313). The three
	discriminate in different directions: a table answering `ok` to
	anything passes the first and fails the last, and one that recorded and
	never removed passes the first and fails the second. C's three."""
	lines: list[str] = []
	for name, why, subjects in conversation_subjects(schema, resolved):
		if why is not None:
			lines += [f"/* conversation {name}: not checked -- {why}. */", ""]
			continue
		label = f"conversation {name}"
		table = f"::situ::{c_name(name)}_table"
		asked, answered = (one for one, _, _ in subjects)
		setup = [
			*_messages(subjects, 0x00, label),
			f"\t{table}::slot slots[2u] = {{}};",
			f"\t{table} table(slots, 2u);",
			"\tstd::uint32_t id = 0u;",
		]
		record = [
			f"\tif (table.record({asked}_view, 7u) != {OK}) {{",
			*_fail(label, "a request was not recorded"),
			"\t}",
		]
		take = (f"table.take({answered}_view, id)")
		lines += [
			f"/* {name}: a request recorded under its key, and the reply that",
			" * answers it handed back the caller's own handle for it. */",
			f"static void check_conv_{c_name(name)}_matches_a_reply_to_its_"
			"request(void)",
			"{",
			*setup, *record,
			f"\tif ({take} != {OK} || id != 7u) {{",
			*_fail(label, "the reply did not find its request"),
			"\t}",
			"}",
			"",
			"/* A second copy of the same reply is not a second exchange: a",
			" * table that recorded and never removed would fill up in service. */",
			f"static void check_conv_{c_name(name)}_forgets_once_matched(void)",
			"{",
			*setup, *record,
			f"\tif ({take} != {OK}) {{",
			*_fail(label, "the reply did not find its request"),
			"\t}",
			f"\tif ({take} == {OK}) {{",
			*_fail(label, "a second copy of the reply matched again"),
			"\t}",
			"}",
			"",
			"/* Nothing was recorded, so nothing can match. */",
			f"static void check_conv_{c_name(name)}_refuses_a_reply_nobody_"
			"asked_for(void)",
			"{",
			*setup,
			f"\tif ({take} == {OK}) {{",
			*_fail(label, "a reply nobody asked for was matched"),
			"\t}",
			"}",
			"",
		]
	return lines


def _framing(resolved: ResolvedSchema, basename: str) -> list[str]:
	"""A reader reassembles a stream whatever the arrival boundaries are.

	The pair discriminates: a reader announcing a message on every push
	satisfies "two whole messages arrive" and fails the stream a byte
	short, and one announcing nothing passes the short case and fails the
	whole one (26.843).
	"""
	lines: list[str] = []
	for struct in framed_structs(resolved):
		if takes_arguments(struct):
			continue
		if arguments(struct):
			continue
		if not (struct.layout.is_byte_sized and struct.layout.is_fixed_size):
			continue
		if struct.layout.size_bytes < 2:
			continue

		extent = struct.layout.size_bytes
		whole  = extent * 2
		name   = c_name(struct.name)
		reader = f"::situ::{class_name(struct)}_reader"
		lines += [
			f"/* Two whole {struct.name} messages pushed one byte at a time,",
			" * which cuts the stream at every boundary it has. Exactly two",
			" * must come out, and the loop is bounded by the ANSWER: a",
			" * reader announcing one every time would spin for ever, and a",
			" * test that hangs is worse than one that fails. */",
			f"static void check_{name}_reader_reassembles_across_every_"
			"boundary(void)",
			"{",
			f"\tstd::uint8_t stream[{whole}u] = {{}};",
			f"\tstd::uint8_t back[{whole}u];",
			f"\t{reader} reader(back, static_cast<std::uint32_t>"
			"(sizeof back));",
			f"\t::situ::{class_name(struct)} view;",
			"\tstd::uint32_t seen = 0u;",
			"",
			"\tfor (std::uint32_t i = 0u; i < "
			f"static_cast<std::uint32_t>(sizeof stream); i++) {{",
			f"\t\tif (reader.push(&stream[i], 1u) != {OK}) {{",
			*_fail(struct.name, "a push was refused"),
			"\t\t}",
			f"\t\twhile (seen <= 2u && reader.next(view) == {OK}) {{",
			"\t\t\tseen++;",
			"\t\t\treader.advance();",
			"\t\t}",
			"\t}",
			"",
			"\tif (seen != 2u) {",
			f'\t\tstd::printf("FAIL {struct.name}: a byte-at-a-time stream'
			' of two messages yielded %u\\n", seen);',
			"\t\tsitu_failures++;",
			"\t}",
			"}",
			"",
			f"/* One byte short of a whole {struct.name}. A reader handing",
			" * this out would be handing out a message that has not",
			" * arrived -- and without this case a reader announcing one on",
			" * every push would still satisfy the check above. */",
			f"static void check_{name}_reader_yields_nothing_from_a_partial_"
			"message(void)",
			"{",
			f"\tstd::uint8_t stream[{extent - 1}u] = {{}};",
			f"\tstd::uint8_t back[{extent}u];",
			f"\t{reader} reader(back, static_cast<std::uint32_t>"
			"(sizeof back));",
			f"\t::situ::{class_name(struct)} view;",
			"",
			"\tif (reader.push(stream, static_cast<std::uint32_t>"
			f"(sizeof stream)) != {OK}) {{",
			*_fail(struct.name, "a push was refused"),
			"\t}",
			f"\tif (reader.next(view) != ::situ::rt::err::truncated) {{",
			*_fail(struct.name, "a partial message was handed out"),
			"\t}",
			"}",
			"",
		]
	return lines


def _round_trip(resolved: ResolvedSchema, enums: set[str],
		struct: ResolvedStruct, entry: Resolved) -> list[str]:
	"""A field the map calls writable in place round-trips and moves nothing.

	**The gate is two axes, not one**, and the second cost the Python
	backend five schemas before it was there. `mutate = InPlaceFixed` says
	writing the field moves no bytes; `auth = Covered` says writing it
	leaves an authentication tag stale, and the backend withholds the plain
	setter for that reason (section 14.2) -- so a field can be writable in
	place and have no setter at all.
	"""
	placement = entry.placement
	if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
		return []
	if entry.vector.get(Axis.AUTH).base != "Uncovered":
		return []
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.radix is not None:
		return []
	if placement.size_max_bits != placement.size_bits:
		return []
	# An enum field is written with a member whose value is not its
	# position (26.1306), cast to the enum the setter takes.
	member = enum_round_trip_member(resolved, placement.type_name)
	if placement.array_count is not None or (placement.type_name in enums
	                                         and member is None):
		return []
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	extent = struct.layout.size_bytes
	first  = placement.offset_bits // BITS_PER_BYTE
	last   = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	if last >= extent:
		return []

	# **A driving field's setter takes the message**, because writing it
	# moves where the members after it start and the write has to bump
	# the generation. `set_nla_len(int)` is what the first version
	# emitted for three such schemas and g++ refused all three -- the
	# corpus doing what the corpus is for. `invalidating_members` is the
	# same predicate the emitter branches on, so this cannot drift from
	# the signature it is calling.
	from situc.traverse import invalidating_members, local_name

	moves = local_name(struct, placement) in invalidating_members(
		resolved.structs).get(struct.name, set())
	hand  = "msg, " if moves else ""

	label  = placement.path
	name   = c_name(placement.path)
	getter = bare_name(placement.name)
	value  = 1 if member is None else member[1]
	written = (str(value) if member is None else
	           f"static_cast<decltype(view.{getter}())>({value})")
	length = "" if struct.layout.is_fixed_size else f", {extent}u"
	return [
		f"/* The map calls {placement.path} writable in place: writing it",
		" * must read back and must move no byte outside its own claim. */",
		f"static void check_{name}_round_trips_in_place(void)",
		"{",
		*_acquire(struct, extent, label),
		"",
		f"	view.set_{getter}({hand}{written});",
		"",
		"	/* Read back through a FRESH view. `InPlaceFixed` says",
		"	 * writing this field moves no bytes; it does not say a",
		"	 * view taken before the write survives it, and a driving",
		"	 * field bumps the message generation. Whether bytes",
		"	 * MOVED is asked of `raw` below, which no generation",
		"	 * affects. */",
		f"	if (::situ::{class_name(struct)}::at(msg, 0u{length}, view)"
		f" != {OK}) {{",
		*_fail(label, "no view after the write"),
		"	}",
		f"	if (static_cast<std::int64_t>(view.{getter}()) != {value}) {{",
		*_fail(label, f"did not take {value}"),
		"	}",
		"",
		f"	for (std::uint32_t i = 0u; i < {extent}u; i++) {{",
		f"		if ({inside_claim(first, last)}) {{",
		"			continue;",
		"		}",
		"		if (raw[i] != 0u) {",
		f'			std::printf("FAIL {label}: writing it moved byte'
		' %u\\n", i);',
		"			situ_failures++;",
		"		}",
		"	}",
		"}",
		"",
	]


def _nested_start(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""Where a nested struct sits inside its parent.

	Its interior is checked under its own struct, against a buffer where it
	begins at zero, which says nothing about where the parent puts it --
	the hole mutation testing found (26.834).
	"""
	if placement.kind != "field" or placement.type_name is None:
		return []
	nested = resolved.structs.get(placement.type_name)
	if nested is None:
		return []
	if placement.offset_bits is None or placement.array_count is not None:
		return []
	if placement.sized_by is not None or placement.sealed_by is not None:
		return []
	if data_sized(placement):
		return []		# `T x[n / 200]`, a run counted by arithmetic
	if placement.repeat_while is not None or placement.delimiters:
		return []
	if placement.offset_bits % BITS_PER_BYTE:
		return []
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []
	if not nested.layout.is_fixed_size \
			and not has_computable_extent(resolved.structs, nested):
		return []
	if instance.zeros_overrun(resolved, nested):
		return []		# zero bytes hold no whole one to view

	# Wide enough for a child an argument sizes, which the minimum has not got.
	extent = viewing_extent(resolved, struct)
	offset = placement.offset_bits // BITS_PER_BYTE
	label  = placement.path
	name   = c_name(placement.path)
	return [
		f"/* {placement.path} starts {offset} byte(s) into"
		f" `{struct.name}`. Its own fields are checked under its own",
		" * struct, where it begins at zero; only this says where the",
		" * parent actually puts it. */",
		f"static void check_{name}_starts_where_the_map_says(void)",
		"{",
		*_acquire(struct, extent, label),
		f"\t::situ::{class_name(nested)} inner;",
		"",
		f"\tif (view.{bare_name(placement.name)}(inner) != {OK}) {{",
		*_fail(label, "no sub-view"),
		"\t}",
		"\t/* The map's offset, measured from the parent rather than",
		"\t * recomputed from it. */",
		"\tif (static_cast<std::uint32_t>(situ_base(inner.raw())"
		f" - situ_base(view.raw())) != {offset}u) {{",
		*_fail(label, "does not start where the map says"),
		"\t}",
		"}",
		"",
	]


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, prefix: str = "situ") -> str:
	"""The capability map held to the C++ accessors, as one `main`."""
	refuse_only_arguments(schema, resolved)

	enums  = {decl.name for decl in schema.enums()}
	bodies: list[str] = []
	names:  list[str] = []

	def take(lines: list[str]) -> None:
		if not lines:
			return
		bodies.extend(lines)
		names.extend(one.split("(")[0].split()[-1] for one in lines
		             if one.startswith("static void check_"))

	framed = _framing(resolved, basename)

	header: str | None = None
	for struct in resolved.structs.values():
		if takes_arguments(struct):
			continue
		if struct.layout.register is not None:
			# A bus transaction, with no view to acquire: its own kind.
			take(_register_checks(struct))
			continue
		if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
			continue
		# **The MAXIMUM extent, not the minimum**, which the three
		# constraint kinds below need rather than prefer: a baseline
		# writes the value every driving member must hold, and a driving
		# text number's smallest admitted value can still declare a
		# length the minimum does not reach. `example/cpio` is thirteen
		# text numbers around one pinned magic, and over its minimum the
		# baseline's own `validate` refuses before anything has been
		# broken -- the control arm failing, which is the control arm
		# working. `--target c` has used this rule since its checks were
		# written; the other three took `size_bytes` and were going to
		# meet the same wall one struct at a time (26.849).
		#
		# **And the minimum where there is no maximum**, rather than
		# declining the struct. Written as a bare `buffer_size(...) or
		# return` in `--target python` first, and that LOST checks: a
		# struct with no computable maximum went from some checks over
		# its minimum to none at all. A wider buffer is an improvement
		# where one can be had and the narrow one was never wrong, only
		# sometimes too small.
		extent = checked_extent(resolved, struct)

		take(_short_buffer(struct))
		for entry in own_entries(struct):
			if not data_sized(entry.placement):
				take(_occupies(struct, entry.placement))
				take(_round_trip(resolved, enums, struct, entry))
				take(_decodes(enums, struct, entry.placement))
			take(_nested_start(resolved, struct, entry.placement))
			take(_delimited(struct, entry.placement))
			take(_stride(resolved, struct, entry.placement))
		for entry in struct.entries:
			take(_reserved(resolved, struct, entry.placement, extent))
			take(_must_eq(resolved, struct, entry.placement, extent))
			take(_enum(schema, resolved, struct, entry.placement, extent))
		if header is None:
			from situc.codegen.cpp import generate as generate_cpp
			header = generate_cpp(schema, resolved, basename).header
		take(_covered_writes(schema, resolved, struct, header, extent))
		take(_dirty_mask(schema, struct))
		take(_spans(schema, resolved, struct, header, extent))
		take(_gates(schema, struct, header, extent))
		if worst_case(resolved, struct) is None:
			take(_instance(resolved, struct, header))

	take(framed)
	related   = _relations(schema, resolved)
	conversed = _conversations(schema, resolved)
	take(related)
	take(conversed)

	lines = [
		f"/* Generated by situ {__version__} from {basename}.situ"
		" -- do not edit.",
		" *",
		" * Capability-conformance checks over the C++ accessors: the",
		" * accessors held to the map they were generated beside.",
		" *",
		" * A plain `main` counting failures rather than a framework, which",
		" * is `cpp/vectors.c`'s decision and for its reason: a suite",
		" * handed to a user asks no more than the compiler does.",
		" *",
		" * The arithmetic is shared with `--target c` and",
		" * `--target python` -- which value a member must hold, where its",
		" * bytes land, which arm a message carries -- so the three cannot",
		" * disagree about the question, only about how each language",
		" * spells the answer.",
		" *",
		f" * All {len(CHECK_KINDS)} kinds:",
		" *",
		*(f" *   - {kind}" for kind in CHECK_KINDS),
		" *",
		" * Nothing is left out at the level of KINDS. What each kind",
		" * declines for a particular member is said where that member",
		" * would have been checked, because a suite that checks one of",
		" * nine things and does not say so reads as the whole map having",
		" * been checked -- and so does one that checks a kind for some",
		" * members and not others.",
		" */",
		"",
		"#include <cstdint>",
		"#include <cstdio>",
		"",
		f'#include "{basename}.hpp"',
		*([f'#include "{basename}_frame.hpp"'] if framed else []),
		# Only where a check reaches them: each is its own `--layer`, and a
		# suite including one unconditionally would need a layer the
		# caller did not build (26.1313).
		*([f'#include "{basename}_relate.hpp"']
		  if any(one.startswith("static void check_relation_")
		         for one in related) else []),
		*([f'#include "{basename}_converse.hpp"']
		  if any(one.startswith("static void check_conv_")
		         for one in conversed) else []),
		"",
		"static int situ_failures = 0;",
		"",
		*bodies,
		"int main(void)",
		"{",
		*(f"\t{one}();" for one in names),
		"",
		# **The empty case says so rather than printing a ratio of
		# nothing.** `example/register` is every struct a bus transaction
		# and `example/protobuf` has none with a minimum, so both produced
		# a `main` announcing "0 of 0 check(s) failed" -- which is the
		# vacuous pass this tree names everywhere, and which the corpus
		# gate refuses by that exact string. A suite that checked nothing
		# has to be distinguishable from one that checked everything and
		# found nothing wrong.
		*([f'\tstd::printf("%d of {len(names)} check(s) failed\\n",'
		   " situ_failures);"] if names else
		  ['\tstd::printf("no check applies to this schema: every struct'
		   ' is a register,\\n");',
		   '\tstd::printf("or none has a minimum extent to acquire'
		   ' a view over\\n");']),
		"\treturn situ_failures == 0 ? 0 : 1;",
		"}",
	]
	return "\n".join(lines) + "\n"

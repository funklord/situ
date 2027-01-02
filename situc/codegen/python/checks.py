"""Capability-conformance checks over the Python accessors (sections 18, 22).

26.829 found that section 1's four artifacts reach different numbers of its
four languages, and `gen-checks` reached C alone: `situc/codegen/c/checks.py`
is 3239 lines over 70 functions, emitting nine kinds of check and asserting
the `MUTATE`, `OFFSET` and `SIZE` axes of the capability map.

**This is the first of those nine kinds, in Python, and the file it emits
says so.** Porting all nine is a port rather than an increment and does not
belong at the tail of a run; starting with one that stands alone does. The
kind chosen is the bounds check, for three reasons: it is one assertion per
struct rather than per field, it needs nothing but the acquiring call, and it
is the one section 12.3 calls the single check everything after it trusts --
so a backend that got it wrong would have every other guarantee resting on
nothing.

`unittest` rather than pytest, for the reason `python/vectors.py` gives:
section 24 requires `situc` to run from a bare interpreter with no
third-party packages, and a suite handed to a user should ask no more.
"""

from __future__ import annotations

from typing import Literal

from situc import __version__, ast, interior, traverse
from situc.capability import Axis
from situc.codegen import (checked_extent, class_break, class_run,
                           viewing_extent,
                           grammar_break, grammar_run, CHECK_KINDS,
                           PROBE_BYTES, arguments,
                           enum_round_trip_member, enum_run_bytes,
                           buffer_size, worst_case,
                           digit_pattern, passes_unknown, placed_bytes,
                           refuse_only_arguments, required_pattern,
                           takes_arguments,
                           no_baseline_stands, required_run,
                           reserved_policy, selected_arms)
from situc.codegen.c.checks import (Subject, conversation_subjects,
                                    relation_subjects)
from situc.codegen.c.frame import framed_structs
from situc.codegen import instance, message_offset, register_action
from situc.codegen.python.emit import py_composed, py_name
from situc.layout import BITS_PER_BYTE, Placement
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (behind_the_gate,
                            data_sized, enclosing_arm, selected_arm,
                            has_computable_extent, indexed_elements,
                            inside_an_unresolved_arm,
                            at_no_one_offset, own_entries,
                            recursion_is_not_in_the_minimum,
                            selected_by_a_peek)
from situc.types import ScalarKind

#: `CHECK_KINDS` under this module's own name, the generated prose
#: citing it as `C_KINDS` in several places. One tuple, two spellings of
#: the reference to it -- which is not the drift the shared list is
#: against, that being two different tuples.
C_KINDS = CHECK_KINDS


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, prefix: str = "situ") -> str:
	"""A `unittest` module holding each struct to its own minimum extent."""
	refuse_only_arguments(schema, resolved)

	enums   = {decl.name for decl in schema.enums()}
	checked = [struct for struct in resolved.structs.values()
	           if _has_a_minimum(struct) and not takes_arguments(struct)]

	# Built before the preamble because the preamble decides whether to
	# import the frame module, and that depends on whether any framing
	# check was emitted at all.
	framing = _framing_checks(basename, resolved)
	framed  = any(line.lstrip().startswith("def test_") for line in framing)
	related   = _relation_checks(basename, schema, resolved)
	conversed = _conversation_checks(basename, schema, resolved)
	lines   = _preamble(basename, len(checked), framed,
	                    _tests_in(related), _tests_in(conversed))

	registers = [one for struct in resolved.structs.values()
	             for one in _register_checks(basename, struct, enums)]
	if not checked and not registers:
		# A class with no methods is an `IndentationError`, which is how
		# `example/protobuf` failed before this existed. Said rather than
		# left empty: a module that imports and defines nothing reads as a
		# suite that passed.
		lines.extend([
			"\tdef test_nothing_here_has_a_minimum(self) -> None:",
			'\t\t"""No struct in this schema has a view with a minimum'
			' extent."""',
			"\t\tself.skipTest(\"every struct is a register, or its"
			" minimum is zero\")",
			"",
		])

	lines.extend(registers)

	for struct in checked:
		lines.extend(_short_buffer(basename, struct))
		for entry in own_entries(struct):
			if not data_sized(entry.placement):
				lines.extend(_occupies(basename, struct, entry.placement))
				lines.extend(_round_trip(basename, resolved, enums, struct, entry))
				lines.extend(_decodes(basename, enums, struct,
				                      entry.placement))
			lines.extend(_nested_start(basename, resolved, struct,
			                           entry.placement))
		# **Once per struct and over `struct.entries`, not `own_entries`**,
		# which is what reaches a reserved field inside a variant arm --
		# and `--target c` has always iterated the same way. The arm is
		# selected by `_prelude` before the field is broken, so the
		# refusal is about that field in a message that carries it.
		lines.extend(_covered_writes(basename, schema, resolved, struct,
		                             emitted_module(schema, resolved, basename)))
		lines.extend(_dirty_mask(basename, schema, struct))
		lines.extend(_spans(basename, schema, resolved, struct,
		                    emitted_module(schema, resolved, basename)))
		lines.extend(_gates(basename, schema, struct,
		                    emitted_module(schema, resolved, basename)))
		for entry in own_entries(struct):
			lines.extend(_delimited(basename, struct, entry.placement))
			lines.extend(_stride(basename, resolved, struct, entry.placement))
		lines.extend(_reserved_checks(basename, resolved, struct))
		lines.extend(_must_eq_checks(basename, resolved, struct))
		lines.extend(_enum_checks(basename, schema, resolved, struct))

	# A struct with no worst case, held to one instance (26.1300).
	for struct in resolved.structs.values():
		if (worst_case(resolved, struct) is not None
				or not struct.layout.is_byte_sized
				or struct.layout.register is not None
				or takes_arguments(struct)):
			continue
		lines.extend(_instance_check(basename, resolved, struct,
		                             emitted_module(schema, resolved, basename)))

	# Per SCHEMA rather than per struct, and after them: a reader is a
	# stream over one struct, and `framed_structs` answers for the schema.
	lines.extend(framing)
	lines.extend(related)
	lines.extend(conversed)

	lines.extend([
		"",
		'if __name__ == "__main__":',
		"\tunittest.main()",
	])
	return "\n".join(lines) + "\n"


_EMITTED: dict[int, str] = {}


def emitted_module(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> str:
	"""The Python module this suite checks, generated once per schema."""
	key = id(resolved)
	if key not in _EMITTED:
		from situc.codegen.python import generate as generate_py
		made = generate_py(schema, resolved, basename)
		_EMITTED.clear()
		_EMITTED[key] = str(getattr(made, "module", made))
	return _EMITTED[key]


def _gates(basename: str, schema: ast.Schema, struct: ResolvedStruct,
		module: str) -> list[str]:
	"""A sealed region gives no view of its interior before its tag
	verifies, and gives one after (26.1309), C's check: the half of the
	stage gate (14.3) a running test can reach."""
	body    = _class_text(module, struct)
	extent  = buffer_size(struct.layout) or struct.layout.size_bytes
	acquire = (f"{basename}.{py_name(struct.name)}.at(msg, 0"
	           + ("" if struct.layout.is_fixed_size else f", {extent}") + ")")
	lines: list[str] = []
	for entry in struct.entries:
		placement = entry.placement
		if (placement.kind != "sealed" or placement.unverified_ok
				or "." in placement.path[len(struct.name) + 1:]):
			continue
		name = py_name(placement.path[len(struct.name) + 1:])
		if f"def open_{name}(self, verified" not in body:
			continue
		lines += [
			f"\tdef test_{py_name(struct.name)}_{name}_refuses_before_verification"
			"(self) -> None:",
			f'\t\t"""`{placement.path}` opens only once its tag verifies."""',
			f"\t\traw = bytearray({extent})",
			"\t\tmsg = situ_runtime.Message(raw)",
			f"\t\tview = {acquire}",
			"\t\twith self.assertRaises(situ_runtime.TagError):",
			f"\t\t\tview.open_{name}(False)",
			# Its interior's own checks may refuse zeros (26.1533).
			*(["\t\ttry:",
			   f"\t\t\tview.open_{name}(True)",
			   "\t\texcept situ_runtime.SituError as refused:",
			   "\t\t\tself.assertNotIsInstance(refused,"
			   " situ_runtime.TagError)"]
			  if interior.asks(schema, struct, placement) else
			  [f"\t\tview.open_{name}(True)"]),
			"",
		]
	return lines


def _spans(basename: str, schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, module: str) -> list[str]:
	"""Each tag's `_covered` span reaches every byte the map says it
	covers and stays inside the message (26.1308), C's check, on an
	instance that satisfies the schema: a zeroed IPv4 header breaks
	`ihl >= 5` and puts the options' end before their start. A span that
	collapsed or started past the first covered byte fails."""
	from situc.traverse import obligations
	extent = checked_extent(resolved, struct)
	body   = _class_text(module, struct)
	cls    = f"{basename}.{py_name(struct.name)}"
	acquire = (f"{cls}.at(msg, 0" + ("" if struct.layout.is_fixed_size
	                                 else f", {extent}") + ")")
	lines: list[str] = []
	for one in obligations(schema, struct):
		if one.kind != "tag":
			continue
		base = _baseline(resolved, struct, extent)
		span = instance.covered_span(resolved, struct, one.local,
		                             admitted=base is not None)
		name = py_name(one.local)
		# Only where the class has the accessor: a sealed region's tag
		# (edges' `sealed_self_sized`) is reached through its gate.
		if span is None or f"def {name}_covered(self)" not in body:
			continue
		begins, ends = span
		lines += [
			f"\tdef test_{py_name(struct.name)}_{name}_covers_what_it_claims"
			"(self) -> None:",
			f'\t\t"""`{struct.name}.{one.local}` covers bytes {begins}..{ends}."""',
			f"\t\traw = bytearray({extent})",
			*(base or []),
			"\t\tmsg = situ_runtime.Message(raw)",
			f"\t\tview = {acquire}",
			f"\t\tat, n = view.{name}_covered()",
			f"\t\tself.assertLessEqual(at, {begins})",
			f"\t\tself.assertGreaterEqual(at + n, {ends})",
			f"\t\tself.assertLessEqual(at + n, {extent})",
			"",
		]
	return lines


def _dirty_mask(basename: str, schema: ast.Schema,
		struct: ResolvedStruct) -> list[str]:
	"""`DIRTY_MASK` is exactly the union of this struct's obligation bits
	(26.1305), C's check: a caller asks about a struct's obligations
	through it, and a deliberate off-by-one in it went unnoticed until C
	checked. Each bit distinct and inside, and nothing else."""
	from situc.traverse import obligations
	held = obligations(schema, struct)
	if not held:
		return []
	cls  = f"{basename}.{py_name(struct.name)}"
	bits = [f"{cls}.DIRTY_{py_name(one.local).upper()}" for one in held]
	return [
		f"\tdef test_{py_name(struct.name)}_dirty_mask_names_every_obligation"
		"(self) -> None:",
		f'\t\t"""`{struct.name}`: {len(held)} obligation(s), each its own bit."""',
		f"\t\tbits = [{', '.join(bits)}]",
		"\t\tself.assertEqual(len(set(bits)), len(bits))",
		"\t\tunion = 0",
		"\t\tfor bit in bits:",
		"\t\t\tself.assertEqual(bin(bit).count('1'), 1)",
		"\t\t\tunion |= bit",
		f"\t\tself.assertEqual({cls}.DIRTY_MASK, union)",
		"",
	]


def _covered_writes(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema, struct: ResolvedStruct,
		module: str) -> list[str]:
	"""A covered write marks its tag stale and the message
	untransmittable, and finalizing clears both (26.1304), C's check over
	the field `instance.covered_writes` picks. Tags only: a derived
	field's recompute writes bytes, and C asks that one alone."""
	found = instance.tag_writes(schema, resolved, struct)
	body  = _class_text(module, struct)
	cls   = f"{basename}.{py_name(struct.name)}"
	size  = checked_extent(resolved, struct)
	acquire = (f"{cls}.at(msg, 0" + ("" if struct.layout.is_fixed_size
	                                 else f", {size}") + ")")
	lines: list[str] = []
	for tag, member, marks in found:
		setter = f"set_{py_name(member)}"
		if (f"def {setter}(self, msg" not in body
				or any(f"def {py_name(mark)}_is_dirty(self)" not in body
				       or f"def {py_name(mark)}_finalize(self)" not in body
				       for mark in marks)):
			continue
		name = py_name(tag)
		lines += [
			f"\tdef test_{py_name(struct.name)}_covered_write_marks_{name}"
			"(self) -> None:",
			f'\t\t"""`{struct.name}.{member}` is covered by `{tag}`."""',
			f"\t\traw = bytearray({size})",
			"\t\tmsg = situ_runtime.Message(raw)",
			f"\t\tview = {acquire}",
			"\t\tmsg.transmittable()",
			f"\t\tview.{setter}(msg, 1)",
			f"\t\tself.assertTrue(view.{name}_is_dirty())",
			"\t\twith self.assertRaises(situ_runtime.TagError):",
			"\t\t\tmsg.transmittable()",
			*(f"\t\tview.{py_name(mark)}_finalize()" for mark in marks),
			f"\t\tself.assertFalse(view.{name}_is_dirty())",
			"\t\tmsg.transmittable()",
			"",
		]
	return lines


def _stride(basename: str, resolved: ResolvedSchema, struct: ResolvedStruct,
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
	cls   = f"{basename}.{py_name(struct.name)}"
	name  = py_name(placement.path[len(struct.name) + 1:])
	test  = f"test_{py_name(struct.name)}_{name}"
	size  = struct.layout.size_bytes
	first = placement.offset_bits // BITS_PER_BYTE
	take  = [f"\t\traw = bytearray({size})",
	         "\t\tmsg = situ_runtime.Message(raw)",
	         f"\t\tview = {cls}.at(msg, 0)"]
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
		order: Literal["big", "little"] = (
			"big" if placement.endian is ast.Endian.BIG else "little")
		value   = int.from_bytes(pattern, order, signed=scalar.signed)
		if at + width > size:
			return []
		return [
			f"\tdef {test}_element_lands_on_its_stride(self) -> None:",
			f'\t\t"""`{placement.path}[{count - 1}]` at the bytes its index'
			' puts it on."""',
			*take,
			f'\t\traw[{at}:{at + width}] = bytes.fromhex("{pattern.hex()}")',
			f"\t\tself.assertEqual(int(view.{name}({count - 1})), {value})",
			"",
		]
	element = resolved.structs.get(placement.type_name or "")
	if element is None or not element.layout.is_fixed_size:
		return []
	return [
		f"\tdef {test}_elements_are_one_stride_apart(self) -> None:",
		f'\t\t"""`{placement.path}`: element 1 one element past element 0."""',
		*take,
		f"\t\tself.assertEqual(view.{name}(1)._at - view.{name}(0)._at,"
		f" {element.layout.size_bytes})",
		"",
	]


def _decodes_bits(basename: str, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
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
	value = _signed_value(raw, scalar.bits) if scalar.signed else raw
	size  = struct.layout.size_bytes
	name  = py_composed(f"{struct.name}_{placement.name}")
	acquire = (f"{basename}.{py_name(struct.name)}.at(msg, 0"
	           + ("" if struct.layout.is_fixed_size else f", {size}") + ")")
	return [
		f"\tdef test_{name}_decodes_a_known_encoding(self) -> None:",
		f'\t\t"""{scalar.bits} bit(s) at bit {placement.offset_bits}."""',
		f"\t\traw = bytearray({size})",
		*(f"\t\traw[{at}] = {placed[at]:#04x}" for at in sorted(placed)),
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {acquire}",
		f"\t\tself.assertEqual(int(view.{py_name(placement.name)}), {value},",
		f'\t\t\t"{placement.path} does not decode its own bits")',
		"",
	]


def _delimited(basename: str, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A delimited member stops at a planted delimiter and says so, and
	says when there is none (26.1301), C's pair of checks."""
	if (not placement.delimiters or placement.delimiter is None
			or placement.offset_bits != 0 or placement.scalar is None):
		return []
	delim = bytes(placement.delimiter)
	# Room for the struct's least extent past the content: edges'
	# `declared_fixed` holds sixteen bytes after its delimiter.
	room  = max(3 + len(delim) + 4, struct.layout.size_bytes + 3)
	cls   = f"{basename}.{py_name(struct.name)}"
	name  = py_name(placement.path[len(struct.name) + 1:])
	test  = f"test_{py_name(struct.name)}_{name}"
	take  = [f"\t\tmsg = situ_runtime.Message(raw)",
	         f"\t\tview = {cls}.at(msg, 0, {room})"]
	return [
		f"\tdef {test}_stops_at_its_delimiter(self) -> None:",
		f'\t\t"""`{placement.path}` runs to its delimiter and stops there."""',
		f'\t\traw = bytearray(b"ABC" + bytes.fromhex("{delim.hex()}")'
		f' + b"." * {room - 3 - len(delim)})',
		*take,
		f"\t\tself.assertEqual(view.{name}_len, 3)",
		f"\t\tself.assertTrue(view.{name}_terminated)",
		"",
		f"\tdef {test}_reports_a_missing_delimiter(self) -> None:",
		f'\t\t"""`{placement.path}` says when its delimiter is not there."""',
		f'\t\traw = bytearray(b"." * {room})',
		*take,
		f"\t\tself.assertFalse(view.{name}_terminated)",
		"",
	]


def _class_text(module: str, struct: ResolvedStruct) -> str:
	"""The emitted class of `struct`, so a check calls only what is there."""
	# To the parenthesis: `sealed_packet` is also how its own interior's
	# class begins, and every check of the first was dropped (26.1533).
	head = f"\nclass {py_name(struct.name)}("
	start = module.find(head)
	if start < 0:
		return ""
	end = module.find("\nclass ", start + len(head))
	return module[start:] if end < 0 else module[start:end]


def _instance_check(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, module: str) -> list[str]:
	"""One instance of a struct with no worst case (26.1300), C's check.

	Every driver is given `INSTANCE_COUNT`, and each member is asked where
	it starts: a run through its `_offset`, a nested struct through its
	view's `_at`. The offsets are
	`instance.plan`'s sum of the chosen sizes; the accessors sum the
	length fields at run time. Two routes to one number."""
	held = instance.plan(resolved, struct)
	if isinstance(held, str):
		return []
	cls  = f"{basename}.{py_name(struct.name)}"
	body = _class_text(module, struct)
	# A driver this backend cannot set leaves no instance to build: TCP's
	# `data_offset` sizes the options by arithmetic and has no setter here.
	if any(f"@{py_name(path)}.setter" not in body for path in held.drivers):
		return []
	asks: list[str] = []
	for placement, offset in held.offsets:
		local = placement.path[len(struct.name) + 1:]
		if placement.kind != "field" or "." in local or local in held.drivers:
			continue
		name = py_name(local)
		if f"def {name}_offset(self)" in body:
			asks.append(f"\t\tself.assertEqual(view.{name}_offset, {offset})")
			continue
		# A nested struct: where the parent puts it, as C asks. Not a plain
		# scalar, which C does not ask either: past a variable nested
		# member the plan takes its least extent, true of the run starts
		# asked here and not of a separator read past whitespace.
		if (placement.scalar is None
				and placement.type_name in resolved.structs
				and placement.array_count is None
				and placement.sized_by is None
				and placement.repeat_while is None
				and not placement.delimiters
				and f"def {name}(self)" in body):
			asks.append(f"\t\tself.assertEqual(view.{name}._at - view._at,"
			            f" {offset})")
	if not asks:
		return []
	return [
		f"\tdef test_{py_name(struct.name)}_places_its_members_in_one_instance"
		"(self) -> None:",
		f'\t\t"""`{struct.name}` has no worst case: one instance, every',
		f"\t\tvariable member given {instance.INSTANCE_COUNT} elements, and each",
		'\t\tmember asked where it starts."""',
		f"\t\traw = bytearray({held.total})",
		*(f"\t\traw[{at}:{at + len(delimiter)}] = bytes.fromhex"
		  f'("{delimiter.hex()}")' for at, delimiter in held.delimiters),
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {cls}.at(msg, 0, {held.total})",
		# Each driver moves what follows it and bumps the generation, so
		# the next is set through a view taken after it.
		*(line for path in held.drivers for line in (
			f"\t\tview.{py_name(path)} = {held.chosen[path]}",
			f"\t\tview = {cls}.at(msg, 0, {held.total})")),
		*asks,
		"",
	]


def _has_a_minimum(struct: ResolvedStruct) -> bool:
	"""Whether a buffer can be one byte short of this struct at all.

	Three exclusions, and two of them cost a failing run before they were
	here -- found by running the generated suites over the corpus, which is
	the whole argument for that gate.

	**A register has no view at all.** It is a bus transaction rather than
	bytes off a wire, so its accessors take a device handle and there is no
	`at` to refuse anything; `example/register` raised
	`AttributeError: type object 'dma_status' has no attribute 'at'`.
	`c/fuzz.py` excludes registers for the same reason and says so, and
	`gen-dissector` has since it was written.

	**A zero-byte minimum has no short buffer.** `at` on an empty message
	is the degenerate case rather than a refusal, so the check would assert
	a refusal that correctly does not happen. `example/protobuf` is a bare
	`tlv` region whose minimum is zero, and `c/fuzz.py` carries a warning
	about this exact filter: there it dropped protobuf out of fuzzing
	entirely and left a harness that exercised nothing. Here the struct
	genuinely has nothing to check, so excluding it is right -- and leaving
	the module with an empty class body is not, which is the other half of
	what protobuf found.
	"""
	return (struct.layout.is_byte_sized
	        and struct.layout.register is None
	        and struct.layout.size_bytes > 0)


#: How the count of kinds reads in prose, so the sentence naming it and the
#: list it counts cannot disagree. They did: the sentence said "Two" while
#: the list below it had grown to three, and nothing compared them -- a
#: value written in two places is the shape this tree keeps finding. It is
#: derived from `DONE` now, and `test_the_preamble_counts_its_own_kinds`
#: holds the two together.
_COUNT_WORD = ("no", "One", "Two", "Three", "Four", "Five",
               "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve",
               "Thirteen", "Fourteen")

#: The kinds this backend emits: the first `DONE` of `C_KINDS`. One number,
#: so adding a kind moves the sentence, the emitted list and the declined
#: list together.
DONE = 14


def _tests_in(lines: list[str]) -> bool:
	return any(line.lstrip().startswith("def test_") for line in lines)


def _messages(basename: str, subjects: list[Subject], fill: int) -> list[str]:
	"""One view per message, the first over bytes of `fill` and the rest
	over zeroes. Every subject is fixed-size, so `at` takes no length."""
	lines: list[str] = []
	for index, (name, struct, extent) in enumerate(subjects):
		byte = fill if index == 0 else 0x00
		raw  = f"bytearray([0x{byte:02X}] * {extent})" if byte \
			else f"bytearray({extent})"
		lines.append(f"\t\t{name} = {basename}.{py_name(struct.name)}.at("
		             f"situ_runtime.Message({raw}), 0)")
	return lines


def _relation_checks(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema) -> list[str]:
	"""A relation's predicate, run on a pair that agrees and one that does
	not (26.1313): two zeroed messages satisfy every equality a key can
	state, and one of 0xff beside a zeroed one satisfies none. Both or
	neither -- a predicate accepting everything passes the first alone.
	C's pair, from the same `relation_subjects`."""
	lines: list[str] = []
	for name, why, subjects, key in relation_subjects(schema, resolved):
		if why is not None:
			lines += [f"\t# Not checked: relation `{name}`, which {why}.", ""]
			continue
		call    = (f"{basename}_relate.rel_{py_name(name)}("
		           + ", ".join(label for label, _, _ in subjects) + ")")
		spelled = ", ".join(f"{left} == {right}" for left, right in key)
		lines += [
			f"\tdef test_relation_{py_name(name)}_holds_when_the_key_matches(",
			"\t\t\tself) -> None:",
			f'\t\t"""`{name}` says {spelled}; two zeroed messages agree on',
			"",
			'\t\tevery one, so the predicate must accept the pair."""',
			*_messages(basename, subjects, 0x00),
			f"\t\t{call}",
			"",
			f"\tdef test_relation_{py_name(name)}_refuses_a_mismatched_key(",
			"\t\t\tself) -> None:",
			'\t\t"""The first message filled with 0xff: every equality now',
			"",
			"\t\tcompares a nonzero value against a zero one, so the predicate",
			'\t\tmust refuse the pair."""',
			*_messages(basename, subjects, 0xFF),
			"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
			f"\t\t\t{call}",
			"",
		]
	return lines


def _conversation_checks(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema) -> list[str]:
	"""A conversation table matches a reply to its request, forgets it once
	matched, and refuses a reply nobody asked for (26.1313) -- C's three,
	which discriminate in different directions."""
	lines: list[str] = []
	for name, why, subjects in conversation_subjects(schema, resolved):
		if why is not None:
			lines += [f"\t# Not checked: conversation `{name}`, which {why}.",
			          ""]
			continue
		asked, answered = (label for label, _, _ in subjects)
		table = f"{basename}_converse.{py_name(name)}_table(2)"
		setup = [*_messages(basename, subjects, 0x00), f"\t\ttable = {table}"]
		test  = f"\tdef test_conv_{py_name(name)}"
		lines += [
			f"{test}_matches_a_reply_to_its_request(self) -> None:",
			'\t\t"""A request recorded under its key, and the reply that',
			"",
			'\t\tanswers it handed back the caller\'s own handle."""',
			*setup,
			f"\t\ttable.record({asked}, 7)",
			f"\t\tself.assertEqual(table.take({answered}), 7)",
			"",
			f"{test}_forgets_once_matched(self) -> None:",
			'\t\t"""A second copy of the same reply is not a second',
			"",
			'\t\texchange: a table that never removed would fill up."""',
			*setup,
			f"\t\ttable.record({asked}, 7)",
			f"\t\ttable.take({answered})",
			"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
			f"\t\t\ttable.take({answered})",
			"",
			f"{test}_refuses_a_reply_nobody_asked_for(self) -> None:",
			'\t\t"""Nothing was recorded, so nothing can match."""',
			*setup,
			"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
			f"\t\t\ttable.take({answered})",
			"",
		]
	return lines


def _preamble(basename: str, structs: int, framed: bool,
		related: bool = False, conversed: bool = False) -> list[str]:
	return [
		f'"""Generated by situc {__version__} from {basename}.situ'
		f' -- do not edit.',
		"",
		"Capability-conformance checks over the Python accessors: the",
		"accessors held to the map they were generated beside.",
		"",
		f"    python3 -m unittest {basename}_checks",
		"",
		f"**{_COUNT_WORD[DONE]} of the {_COUNT_WORD[len(C_KINDS)].lower()} kinds `situc gen-checks --target c` emits**,",
		f"over {structs} struct(s):",
		"",
		"  - a buffer one byte short of a struct's minimum must not yield a",
		"    view. Section 12.3 calls that the single check everything after",
		"    it trusts, which is why it was the one to port first -- a",
		"    backend that got it wrong would have every other guarantee",
		"    resting on nothing.",
		"  - a field occupies exactly the bytes the map claims. Each of them",
		"    must reach the value and nothing else may, which is checked by",
		"    flipping every byte of the buffer in turn.",
		"  - a field the map calls writable in place round-trips through its",
		"    setter and moves no byte outside its own claim. The map's own",
		"    verdict is the gate: where it does not say `InPlaceFixed`, no",
		"    check is emitted, so this asserts the `MUTATE` axis where the",
		"    two above assert `OFFSET` and `SIZE`.",
		"  - a byte-aligned field decodes a known encoding: a distinctive",
		"    pattern written into its claimed bytes must read back as the",
		"    number those bytes mean in the declared order. The expectation",
		"    is computed with `int.from_bytes`, which is the standard",
		"    library and not the backend's own read path -- so the check is",
		"    independent of the thing it checks.",
		"  - a nested struct starts where the map says it does, measured",
		"    from the parent. Its interior is checked under its own",
		"    struct, against a buffer where it begins at zero, which says",
		"    nothing about where the parent puts it: mutation testing of",
		"    `--target c` moved every nested member one byte late and that",
		"    whole suite still passed.",
		"  - a `reserved` field holds what its policy says, and",
		"    `validate` refuses it when it does not. Section 8.8: reserved",
		"    bits are malleability control, so a receiver that ignores them",
		"    lets a sender vary bytes the format calls fixed. The first kind",
		"    here to need a BASELINE -- every other constraint satisfied",
		"    before this one is broken -- without which breaking a field in",
		"    an already-invalid buffer would prove nothing. A field inside",
		"    a variant arm is reached too: the arm is selected first, so",
		"    the refusal is about that field in a message that carries it.",
		"    Each field this declines says which and why below.",
		"  - `must_eq` is enforced: a pinned value, broken by adding one",
		"    inside its own width, must be refused on parse. The scalar",
		"    form only -- 49 of the corpus's 67 pins are a foldable",
		"    scalar and the other 18 are byte RUNS, which a number cannot",
		"    break (`\"BM\"` has nothing to add one to), so those are",
		"    declined by name. Same baseline, and the same reason for it.",
		"  - an enum rejects a value no member names, where the schema",
		"    says it should. `default = pass` is section 8.7's deliberate",
		"    escape hatch -- IANA keeps assigning numbers and a receiver",
		"    refusing tomorrow's would refuse tomorrow's traffic -- so an",
		"    enum carrying it has nothing to reject and gets no check.",
		"    The value written is the lowest the MEMBER's own width can",
		"    hold that names no member, not the lowest byte.",
		"  - a framing reader reassembles across every boundary. Two",
		"    checks per framed struct, and the PAIR is what discriminates:",
		"    a reader announcing a message on every push would satisfy",
		"    \"two whole messages arrive\" and fail the stream a byte",
		"    short, and one announcing nothing would pass the short case",
		"    and fail the whole one. The loop is bounded by the answer",
		"    rather than by the reader, a test that hangs being worse than",
		"    one that fails.",
		"  - a register field composes and decodes, and a clear, set or",
		"    trigger leaves the others as the word holds them (26.1276).",
		"    Over words, since Python drives no bus: the word a caller",
		"    hands an action is the one it carries.",
		"  - a relation's predicate accepts two zeroed messages, which",
		"    agree on every equality its key states, and refuses a pair",
		"    whose first is all 0xff. Both or neither: a predicate",
		"    accepting everything passes the first alone (26.1313).",
		"  - a conversation table matches a reply to the request it",
		"    answers, forgets it once matched, and refuses a reply nobody",
		"    asked for -- three checks that fail in different directions",
		"    (26.1313).",
		"  - a fixed `[chars]` run refuses a byte outside its class: the",
		"    baseline holds the class's lowest byte, `validate` accepts",
		"    it, and the run's first byte made one the class does not",
		"    admit is refused (26.1495).",
		"  - a fixed `[matches]` run refuses one that is no word of its",
		"    grammar: the baseline holds the grammar's smallest word of",
		"    the run's length, and a first byte no such word begins with",
		"    is refused (26.1497).",
		"",
		# **The zero case reads differently, and it is the one that now
		# applies.** "The no `--target c` also emits" is what a count word
		# gives for an empty list, so the sentence changes rather than the
		# number filling in. Each kind still names its own declines, which
		# is the finer-grained claim and the one that still has content:
		# the suite emits all nine KINDS and not every kind reaches every
		# member.
		*([f"The {_COUNT_WORD[len(C_KINDS) - DONE].lower()} `--target c`"
		   " also emits and this does not:",
		   "",
		   *[f"  - {kind}" for kind in C_KINDS[DONE:]],
		   "",
		   "Saying which rather than leaving them out silently: a suite",
		   "that checks one of nine things and does not say so reads as",
		   "the whole map having been checked."]
		  if DONE < len(C_KINDS) else
		  ["All nine, so nothing is left out at the level of KINDS. What",
		   "each kind declines for a particular member it says where that",
		   "member would have been checked, because a suite that checks",
		   "one of nine things and does not say so reads as the whole map",
		   "having been checked -- and so does one that checks a kind for",
		   "some members and not others."]),
		'"""',
		"",
		"from __future__ import annotations",
		"",
		"import unittest",
		"",
		"import situ_runtime",
		"",
		f"import {basename}",
		# **Only where a framing check was emitted.** The frame layer is a
		# separate artifact (`build --layer frame`), so importing it
		# unconditionally would make every generated suite depend on a file
		# the caller may not have asked for. `--target c` appends the
		# header to its include list the same way and for the same reason.
		*([f"import {basename}_frame"] if framed else []),
		# The same rule for the two layers above it (26.1313).
		*([f"import {basename}_relate"] if related else []),
		*([f"import {basename}_converse"] if conversed else []),
		"",
		"",
		"class Checks(unittest.TestCase):",
	]


def _break_to(placement: Placement, wrong: int) -> list[str] | None:
	"""Statements setting this member's bits to `wrong`, leaving the rest.

	Read-modify-write rather than a store, because a member narrower than a
	byte shares one with its neighbours: storing would break theirs too,
	and the refusal that followed would be true of the wrong field.

	`placed_bytes` puts the value where the member's own byte order and bit
	order say it goes, so this is the one place that has to know either.
	`None` where the member's bits cannot be placed at all.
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

	return [f"\t\traw[{at}] = (raw[{at}] & {0xFF ^ mask[at]:#04x})"
	        f" | {placed[at]:#04x}"
	        for at in sorted(mask)]


def _select_arm(struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str] | None:
	"""Statements putting the discriminant where this member exists.

	Empty where the member is in no variant arm, which is most of them.
	`None` where the arm cannot be selected from here, so the caller drops
	the check rather than asserting about bytes nobody selected.
	"""
	found = selected_arm(struct, placement)
	if found is None:
		return []

	variant, arm = found
	if traverse.carried_arm(struct, variant) is not None:
		return []		# the version the baseline reaches has it
	if arm.value is None:
		return None			# the default arm: no value selects it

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

	# **Clear the bits and write, rather than OR the value in.** The
	# baseline has already been here: an enum discriminant with
	# `default = error` gets its lowest member written to make the buffer
	# valid, and OR-ing 0x02 over that 0x01 selects arm three.
	return [f"\t\t# Select the arm this member is in:"
	        f" {variant.discriminant} = {arm.value}.",
	        *(f"\t\traw[{at}] = {placed[at]:#04x}" if mask[at] == 0xFF
	          else f"\t\traw[{at}] = (raw[{at}] & {0xFF ^ mask[at]:#04x})"
	               f" | {placed[at]:#04x}"
	          for at in sorted(mask))]


def _reach_version(struct: ResolvedStruct, extent: int) -> list[str] | None:
	"""Put the version field where every versioned member is present.

	The same job `_select_arm` does for an arm: a member behind
	`[since = 3]` is not in a message whose version byte is zero, so a
	check that poked its bytes and asserted `validate` would refuse them
	would be asserting about a field the message does not carry --
	`validate` accepts it, correctly.

	The HIGHEST version in the struct rather than this member's own, so
	that the baseline, which satisfies every versioned member's
	constraints, describes a message that actually exists.
	"""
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

	return [f"\t\t# Version {max(versioned)}, so every versioned member"
	        " is here.",
	        *(f"\t\traw[{at}] = {placed[at]:#04x}"
	          for at in sorted(placed))]


def _prelude(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement, extent: int) -> list[str] | None:
	"""The buffer as a check on this member needs it before breaking it.

	Three things, asked in one place: every constraint that applies to THIS
	message satisfied, the version put where every versioned member is
	present, and the arm this member lives in selected. A member inside an
	arm needs the last two as well as the first -- the baseline that
	satisfies its siblings, and the discriminant that puts them in the
	message at all.

	`None` where any of the three cannot be arranged, so the caller drops
	the check rather than asserting about bytes nobody selected.
	"""
	select = _select_arm(struct, placement, extent)
	if select is None:
		return None

	found = enclosing_arm(struct, placement)
	inside = found[1].member if found is not None else None
	base = _baseline(resolved, struct, extent, inside)
	if base is None:
		return None

	reach = _reach_version(struct, extent)
	if reach is None:
		return None

	lines: list[str] = []
	if base:
		lines += ["\t\t# Every constraint satisfied, so the refusal below is"
		          " about",
		          "\t\t# the field this check breaks and nothing else.",
		          *base, ""]
	if reach:
		lines += [*reach, ""]
	if select:
		lines += [*select, ""]
	return lines


def _pinned_run(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int, kind: str = "must_eq_is_enforced") -> list[str]:
	"""A pinned byte run, broken by a byte that begins none of its pins.

	18 of the corpus's 67 pins are runs and all four backends declined
	them until this landed, so a reader of 40 checks had 67 pins in mind.
	`None` where the run does not start on a byte, or where the schema has
	taken all 256 first bytes -- a check that cannot break its subject is
	worse than none.
	"""
	runs = required_run(placement, every=True)
	if not runs or placement.offset_bits is None \
			or at_no_one_offset(placement):
		return []
	if placement.offset_bits % BITS_PER_BYTE:
		return []
	if inside_an_unresolved_arm(struct, placement):
		return []

	at = placement.offset_bits // BITS_PER_BYTE
	if at >= extent:
		return []

	taken = {run[0] for run in runs if run}
	wrong = next((one for one in range(256) if one not in taken), None)
	if wrong is None:
		return [f"\t# Not enforced here: `{placement.path}`, because the"
		        " schema admits every first byte, so no", "\t# byte breaks"
		        " the pin.", ""]

	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return [f"\t# Not enforced here: `{placement.path}`, because no"
		        " buffer carrying it with every other constraint",
		        "\t# satisfied can be built, so breaking it would prove"
		        " nothing.", ""]

	shown = ", ".join(run.hex() or "(empty)" for run in runs)
	name  = py_name(placement.path)
	return [
		f"\tdef test_{name}_{kind}(self) -> None:",
		f'\t\t"""`{placement.path}` is pinned to {shown}.',
		"",
		"\t\tMalleability control rather than pedantry (section 8.8): a",
		"\t\tvalue the schema does not admit has to be refused on",
		'\t\tparse."""',
		f"\t\traw = bytearray({extent})",
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {extent}") + ")",
		"",
		*prelude,
		"\t\t# The control: without it a refusal below proves nothing,",
		"\t\t# since a buffer the schema already refuses would refuse",
		"\t\t# whatever this wrote into it.",
		"\t\tview.validate()",
		"",
		f"\t\t# {placement.path} is pinned to {shown}; the byte below",
		"\t\t# begins none of them.",
		f"\t\traw[{at}] = {wrong:#04x}",
		"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
		"\t\t\tview.validate()",
		"",
	]


def _enum_checks(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema, struct: ResolvedStruct) -> list[str]:
	"""An enum field admits its members and, with `default = error`,
	nothing else.

	Section 8.7 says so and every backend emitted it as a comment until
	three of them were compared.
	"""
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	# **The MAXIMUM extent, not the minimum**, which the constraint kinds
	# need rather than prefer: a baseline writes the value every driving
	# member must hold, and a driving text number's smallest admitted
	# value can still declare a length the minimum does not reach.
	# `example/cpio` is thirteen text numbers around one pinned magic, and
	# over its minimum the baseline's own `validate` refused with
	# "`<reserved0>`: declared length does not fit" -- the control arm
	# failing before anything had been broken. `--target c` has used this
	# rule since its checks were written; the other three took
	# `size_bytes` and met the same wall one struct at a time.
	# **And the minimum where there is no maximum**, rather than declining
	# the struct. Written as a bare `buffer_size(...) or return` first, and
	# that LOST checks: a struct with no computable maximum went from some
	# checks over its minimum extent to none at all, taking `must_eq` from
	# 51 to 46 and the enum kind from 39 to 36. A wider buffer is an
	# improvement where one can be had and the narrow one was never wrong,
	# only sometimes too small -- so the fallback keeps what worked.
	extent = checked_extent(resolved, struct)
	lines: list[str] = []
	for entry in struct.entries:
		lines.extend(_one_enum(basename, schema, resolved, struct,
		                       entry.placement, extent))
	return lines


def _one_enum(basename: str, schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
	"""One enum field's rejection check, or a named decline, or nothing."""
	values = resolved.layout.env.enums.get(placement.type_name or "")
	if not values or "[]" in placement.path:
		return []

	# `default = pass` says an unknown value is accepted, which is exactly
	# what section 8.7 offers it for -- IANA keeps assigning numbers, and a
	# receiver refusing tomorrow's would refuse tomorrow's traffic. Not a
	# decline to name: the schema is saying there is nothing to reject.
	if passes_unknown(schema, placement.type_name):
		return []

	reason = None
	unknown = None
	if placement.offset_bits is None \
			or at_no_one_offset(placement):
		reason = ("it sits at an offset the message chooses, so no one"
		          " buffer breaks it")
	elif not placement.size_bits:
		reason = "it owns no bit to break"
	elif inside_an_unresolved_arm(struct, placement):
		reason = ("it is inside a variant arm this backend cannot name, so"
		          " no message can be built that carries it")
	elif (placement.offset_bits + placement.size_bits - 1) \
			// BITS_PER_BYTE >= extent:
		reason = "it lies outside the frame this builds"
	else:
		# **The range is the MEMBER's width, not a byte.** It was 256
		# whatever the field held in `--target c`, beside a gate that
		# skipped anything wider than a byte -- so `ethernet.ethertype`,
		# `mqtt.packet.kind` and twenty-one others declared their members
		# and nobody checked that a value outside them was refused.
		taken = set(values.values())
		unknown = next((v for v in range(1 << placement.size_bits)
		                if v not in taken), None)
		if unknown is None:
			reason = (f"`{placement.type_name}` names every value its"
			          f" {placement.size_bits} bits can hold, so there is"
			          " none to reject")
	if reason is not None:
		return [f"\t# Not enforced here: `{placement.path}`, because"
		        f" {reason}.", ""]

	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return [f"\t# Not enforced here: `{placement.path}`, because no"
		        " buffer carrying it with every other constraint",
		        "\t# satisfied can be built, so breaking it would prove"
		        " nothing.", ""]

	assert unknown is not None
	broken = _break_to(placement, unknown)
	if broken is None:
		return [f"\t# Not enforced here: `{placement.path}`, because its"
		        " bits are not ones a value can be placed into.", ""]

	name = py_name(placement.path)
	return [
		f"\tdef test_{name}_rejects_a_value_no_member_names(self) -> None:",
		f'\t\t"""`{placement.path}` is a `{placement.type_name}`, which',
		"\t\trejects unknown values (section 8.7). A field declared to",
		"\t\tadmit a handful of values that takes all 256 is not the",
		'\t\tfield the schema described."""',
		f"\t\traw = bytearray({extent})",
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {extent}") + ")",
		"",
		*prelude,
		"\t\tview.validate()",
		"",
		f"\t\t# {unknown} names no member of `{placement.type_name}`.",
		*broken,
		"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
		"\t\t\tview.validate()",
		"",
	]


def _class_run(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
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
	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return [f"\t# Not enforced here: `{placement.path}`'s class, because"
		        " no buffer carrying it with every other constraint",
		        "\t# satisfied can be built, so breaking it would prove"
		        " nothing.", ""]
	name = py_name(placement.path)
	return [
		f"\tdef test_{name}_{kind}_is_enforced(self) -> None:",
		*([f'\t\t"""`{placement.path}` holds bytes of its `[chars]` class, and',
		   '\t\ta byte outside it is refused (26.1099, 26.1495)."""']
		  if kind == "class" else
		  [f'\t\t"""`{placement.path}` holds a word of its `[matches]` grammar,',
		   '\t\tand a run that cannot be one is refused (26.1497)."""']),
		f"\t\traw = bytearray({extent})",
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {extent}") + ")",
		"",
		*prelude,
		"\t\tview.validate()",
		"",
		f"\t\t# {placement.path}'s first byte, " + (
			"outside its class." if kind == "class"
			else "which begins no word of its grammar this long."),
		f"\t\traw[{at}] = {wrong:#04x}",
		"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
		"\t\t\tview.validate()",
		"",
	]


def _must_eq_checks(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct) -> list[str]:
	"""Every pinned value in this struct, held to its pin.

	Malleability control again, and section 8.8's argument applies
	unchanged: a value the schema does not admit has to be refused on
	parse, or a sender varies bytes the format calls fixed.

	The scalar form only. 49 of the corpus's 67 pins are a foldable scalar
	`[must_eq = ...]`; the other 18 are byte RUNS, which a number cannot
	break -- `"BM"` has nothing to add one to, and a schema admitting
	several alternatives needs a byte outside every one of them. Those are
	declined by name until `--target c`'s pinned-run body is ported too.
	"""
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	# **The MAXIMUM extent, not the minimum**, which the constraint kinds
	# need rather than prefer: a baseline writes the value every driving
	# member must hold, and a driving text number's smallest admitted
	# value can still declare a length the minimum does not reach.
	# `example/cpio` is thirteen text numbers around one pinned magic, and
	# over its minimum the baseline's own `validate` refused with
	# "`<reserved0>`: declared length does not fit" -- the control arm
	# failing before anything had been broken. `--target c` has used this
	# rule since its checks were written; the other three took
	# `size_bytes` and met the same wall one struct at a time.
	# **And the minimum where there is no maximum**, rather than declining
	# the struct. Written as a bare `buffer_size(...) or return` first, and
	# that LOST checks: a struct with no computable maximum went from some
	# checks over its minimum extent to none at all, taking `must_eq` from
	# 51 to 46 and the enum kind from 39 to 36. A wider buffer is an
	# improvement where one can be had and the narrow one was never wrong,
	# only sometimes too small -- so the fallback keeps what worked.
	extent = checked_extent(resolved, struct)
	lines: list[str] = []
	for entry in struct.entries:
		lines.extend(_one_must_eq(basename, resolved, struct,
		                          entry.placement, extent))
	return lines


def _one_must_eq(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
	"""One pin's check, or a named decline, or nothing."""
	from situc.expr import evaluate

	must = next((attr for attr in placement.attrs
	             if attr.name == "must_eq"), None)
	# A pin reaches here two ways: written on the member, and carried by a
	# byte run whose value the schema states -- an enum over runs, or
	# `[must_eq = "BM"]`, which the solver folds into the same field. A
	# reserved run is the third and belongs to `_reserved_checks`.
	run = bool(required_run(placement, every=True))
	# A fixed run's class, broken as a pin is (26.1495).
	if must is None and not run and (
			class_break(placement) is not None
			or grammar_break(placement, resolved.layout.env.grammars)
			is not None):
		return _class_run(basename, resolved, struct, placement, extent)
	if must is None and not (run and placement.kind != "reserved"):
		return []
	if must is not None and must.value is None:
		return []

	# **A pinned byte RUN is broken by construction**, not by adding one to
	# anything: `"BM"` has no integer to increment, and a schema admitting
	# several alternatives needs a byte outside every one of them. So the
	# first byte of every admitted pin is collected and a byte beginning
	# none of them is written at the run's start -- wrong for every pin the
	# schema admits, and still wrong for one nobody has written yet.
	#
	# `--target c` records why that beats writing all-ones: all-ones is
	# right for `\r\n` by luck and vacuous for a preamble pinned to
	# 0xffff.
	if run and placement.kind != "reserved":
		return _pinned_run(basename, resolved, struct, placement, extent)

	reason = None
	if placement.offset_bits is None \
			or at_no_one_offset(placement):
		reason = ("its pinned value sits at an offset the message chooses,"
		          " so no one buffer breaks it")
	elif inside_an_unresolved_arm(struct, placement):
		reason = ("it is inside a variant arm this backend cannot name, so"
		          " no message can be built that carries it")
	elif not placement.size_bits:
		reason = "it owns no bit to break"
	elif selected_by_a_peek(struct, placement):
		reason = "breaking it selects another arm, which is no refusal"
	elif recursion_is_not_in_the_minimum(resolved.structs, struct):
		reason = "the minimum leaves out a member that closes a cycle"
	elif (placement.offset_bits + placement.size_bits - 1) \
			// BITS_PER_BYTE >= extent:
		reason = "its pinned value lies outside the frame this builds"
	if reason is None:
		assert must is not None and must.value is not None
		try:
			demanded = int(evaluate(must.value, resolved.layout.env))
		except Exception:	# noqa: BLE001 - unfoldable is unbreakable
			reason = "its `must_eq` is not a compile-time value"
	if reason is not None:
		return [f"\t# Not enforced here: `{placement.path}`, because"
		        f" {reason}.", ""]

	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return [f"\t# Not enforced here: `{placement.path}`, because no"
		        " buffer carrying it with every other constraint",
		        "\t# satisfied can be built, so breaking it would prove"
		        " nothing.", ""]

	# **Any width, which is why this goes through `_break_to`.** The C
	# version wrote one byte and silently skipped every member that was not
	# exactly one byte wide, so `bmp.signature`, `sqlite.magic` and
	# `image_header.format_version` were all pinned and none was tested.
	# Adding one wraps inside the member's own width, so the result differs
	# from the demanded value at every width above zero.
	wrong = (demanded + 1) & ((1 << placement.size_bits) - 1)
	broken = _break_to(placement, wrong)
	if broken is None:
		return [f"\t# Not enforced here: `{placement.path}`, because its"
		        " bits are not ones a value can be placed into.", ""]

	name = py_name(placement.path)
	return [
		f"\tdef test_{name}_must_eq_is_enforced(self) -> None:",
		f'\t\t"""`{placement.path}` is pinned to {demanded}.',
		"",
		"\t\tMalleability control rather than pedantry (section 8.8): a",
		"\t\tvalue the schema does not admit has to be refused on",
		'\t\tparse."""',
		f"\t\traw = bytearray({extent})",
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {extent}") + ")",
		"",
		*prelude,
		"\t\t# The control: without it a refusal below proves nothing,",
		"\t\t# since a buffer the schema already refuses would refuse",
		"\t\t# whatever this wrote into it.",
		"\t\tview.validate()",
		"",
		f"\t\t# {placement.path} is pinned to {demanded};"
		f" {wrong} is not it.",
		*broken,
		"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
		"\t\t\tview.validate()",
		"",
	]


def _framing_checks(basename: str,
		resolved: ResolvedSchema) -> list[str]:
	"""A reader reassembles a stream whatever the arrival boundaries are.

	Two checks per framed struct, and **the pair is what discriminates**: a
	reader that announced a message on every push would satisfy "two whole
	messages arrive" and fail the stream a byte short, and one that never
	announced anything would pass the short case and fail the whole one.
	Either alone is half a check.

	The loop is bounded by the ANSWER rather than by the reader. A reader
	announcing a message every time would otherwise spin for ever, and a
	test that hangs is worse than one that fails -- the third message is
	impossible, so seeing it is the failure.
	"""
	lines: list[str] = []
	for struct in framed_structs(resolved):
		if takes_arguments(struct):
			continue
		reason = None
		if arguments(struct):
			# The reader takes the argument on construction, so it exists
			# and this still has nothing to hand it -- and a stream framed
			# under the wrong argument is a wrong cut rather than a failed
			# one, which is the case worth not guessing at.
			reason = "its reader takes an argument this has none to hand it"
		elif not (struct.layout.is_byte_sized and struct.layout.is_fixed_size):
			reason = ("it has no fixed extent, so a stream of whole messages"
			          " cannot be built out of zeroes")
		elif struct.layout.size_bytes < 2:
			reason = ("it is under two bytes, so there is no partial message"
			          " to push")
		if reason is not None:
			lines += [f"\t# Not framed here: `{struct.name}`, because"
			          f" {reason}.", ""]
			continue

		extent = struct.layout.size_bytes
		name = py_name(struct.name)
		lines += [
			f"\tdef test_{name}_reader_reassembles_across_every_boundary(",
			"\t\t\tself) -> None:",
			f'\t\t"""Two whole `{struct.name}` messages pushed one byte at a',
			"",
			"\t\ttime, which cuts the stream at every boundary it has.",
			"\t\tExactly two must come out: where the bytes were split is",
			'\t\tnot allowed to change what the reader reassembles."""',
			f"\t\treader = {basename}_frame.{name}_reader()",
			"\t\tseen = 0",
			"",
			f"\t\tfor i in range({extent * 2}):",
			"\t\t\treader.push(bytes(1))",
			"\t\t\t# Bounded by the answer, not by the reader: one that",
			"\t\t\t# announced a message every time would spin here for",
			"\t\t\t# ever, and a test that hangs is worse than one that",
			"\t\t\t# fails.",
			"\t\t\twhile seen <= 2:",
			"\t\t\t\ttry:",
			"\t\t\t\t\treader.next()",
			"\t\t\t\texcept situ_runtime.TruncatedError:",
			"\t\t\t\t\tbreak",
			"\t\t\t\tseen += 1",
			"\t\t\t\treader.advance()",
			"",
			"\t\tself.assertEqual(seen, 2,",
			f'\t\t\t"{struct.name}: a byte-at-a-time stream of two"',
			'\t\t\t" messages did not yield two")',
			"",
			f"\tdef test_{name}_reader_yields_nothing_from_a_partial_message(",
			"\t\t\tself) -> None:",
			f'\t\t"""One byte short of a whole `{struct.name}`.',
			"",
			"\t\tA reader that handed this out would be handing out a",
			"\t\tmessage that has not arrived -- and without this case a",
			"\t\treader announcing one on every push would still satisfy",
			'\t\tthe check above."""',
			f"\t\treader = {basename}_frame.{name}_reader()",
			f"\t\treader.push(bytes({extent - 1}))",
			"",
			"\t\twith self.assertRaises(situ_runtime.TruncatedError):",
			"\t\t\treader.next()",
			"",
		]
	return lines


def _reserved_checks(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct) -> list[str]:
	"""Every reserved field in this struct, held to its policy.

	**Section 8.8's reason, which is not pedantry**: reserved bits are
	malleability control. A receiver that ignores them lets a sender vary
	bytes the format calls fixed, which is a signature-bypass primitive in
	anything authenticated.

	Over `struct.entries` rather than `own_entries`, which is what reaches
	a field inside a variant arm -- `_prelude` selects the arm before the
	field is broken, so the refusal is about that field in a message that
	carries it. `--target c` has always iterated this way, and the first
	version of this did not: it was called per own-entry, so 9 of the
	corpus's reserved fields were invisible to it and a per-field decline
	naming them could never fire.

	The baseline is what makes any of it mean something. Breaking a field
	in a buffer that was already invalid proves nothing, and for
	`must_be_one` a zeroed buffer breaks the policy before the check
	touches it -- so the check would pass against a validator that did
	nothing. `view.validate()` has to succeed first.
	"""
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	# **The MAXIMUM extent, not the minimum**, which the constraint kinds
	# need rather than prefer: a baseline writes the value every driving
	# member must hold, and a driving text number's smallest admitted
	# value can still declare a length the minimum does not reach.
	# `example/cpio` is thirteen text numbers around one pinned magic, and
	# over its minimum the baseline's own `validate` refused with
	# "`<reserved0>`: declared length does not fit" -- the control arm
	# failing before anything had been broken. `--target c` has used this
	# rule since its checks were written; the other three took
	# `size_bytes` and met the same wall one struct at a time.
	# **And the minimum where there is no maximum**, rather than declining
	# the struct. Written as a bare `buffer_size(...) or return` first, and
	# that LOST checks: a struct with no computable maximum went from some
	# checks over its minimum extent to none at all, taking `must_eq` from
	# 51 to 46 and the enum kind from 39 to 36. A wider buffer is an
	# improvement where one can be had and the narrow one was never wrong,
	# only sometimes too small -- so the fallback keeps what worked.
	extent = checked_extent(resolved, struct)
	lines: list[str] = []
	for entry in struct.entries:
		lines.extend(_one_reserved(basename, resolved, struct,
		                           entry.placement, extent))
	return lines


def _one_reserved(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
	"""One reserved field's check, or a named decline, or nothing."""
	policy = reserved_policy(placement)
	if policy is None or placement.offset_bits is None:
		return []
	if not placement.size_bits:
		# A zero-width reserved field owns no bit to break, so there is no
		# check and nothing a reader could mistake for one. Silent on
		# purpose, unlike the declines below.
		return []

	reason = None
	# **The array branch first**, because after 26.848 every placement the
	# arm predicate still answers for is an array element -- the arm names
	# `recs` and the placement is `recs[]` -- and "an array element" is the
	# more informative of two true reasons. The arm predicate stays as the
	# backstop it now is: zero corpus placements reach it that are not
	# arrays, and a construct that does would otherwise get no reason at
	# all.
	if "[]" in placement.path:
		reason = "it is an array element, which validates its own"
	elif inside_an_unresolved_arm(struct, placement):
		# `enclosing_arm` says "no arm" for a member in an arm it cannot
		# name as well as for one in no arm, and reading the first as the
		# second emits a check about bytes nobody selected (26.839).
		reason = ("it is inside a variant arm this backend cannot name, so"
		          " no message can be built that carries it")
	elif at_no_one_offset(placement):
		reason = ("it is measured from a nested struct at an offset the"
		          " message chooses, not from the message")
	elif behind_the_gate(placement):
		# `validate` does not read a sealed interior (26.564, 26.1452).
		reason = ("it is inside a sealed region, which validate does not"
		          " read before the tag verifies")
	elif placement.pinned_runs:
		# A preamble: a reserved run pinned to its bytes, held by the pin
		# (26.1310). This said the pin checked it, and the pin path skips
		# reserved members, so nothing checked png's signature.
		return _pinned_run(basename, resolved, struct, placement, extent,
		                   "preamble_is_enforced")
	elif placement.offset_bits + placement.size_bits > extent * BITS_PER_BYTE:
		reason = "its bits lie past the struct's own extent"
	if reason is not None:
		return [f"\t# Not enforced here: `{placement.path}`, because"
		        f" {reason}.", ""]

	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return [f"\t# Not enforced here: `{placement.path}`, because no"
		        " buffer carrying it with every other constraint",
		        "\t# satisfied can be built, so breaking it would prove"
		        " nothing.", ""]

	wrong = 0 if policy == "must_be_one" else (1 << placement.size_bits) - 1
	broken = _break_to(placement, wrong)
	if broken is None:
		return [f"\t# Not enforced here: `{placement.path}`, because its"
		        " bits cannot be placed from the map alone", "\t# -- a"
		        " `native` byte order has no one answer here.", ""]

	name = py_name(placement.path)
	return [
		f"\tdef test_{name}_{policy}_is_enforced(self) -> None:",
		f'\t\t"""`{placement.path}` is reserved [{policy}].',
		"",
		"\t\tSection 8.8: reserved bits are malleability control, not",
		"\t\tpedantry. A receiver that ignores them lets a sender vary",
		"\t\tbytes the format calls fixed, which is a bypass primitive",
		'\t\tin anything authenticated."""',
		f"\t\traw = bytearray({extent})",
		"\t\tmsg = situ_runtime.Message(raw)",
		f"\t\tview = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {extent}") + ")",
		"",
		*prelude,
		"\t\tview.validate()",
		"",
		f"\t\t# {placement.path} declares {policy}.",
		*broken,
		"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
		"\t\t\tview.validate()",
		"",
	]


def _baseline(resolved: ResolvedSchema, struct: ResolvedStruct,
		extent: int, inside: str | None = None) -> list[str] | None:
	"""Statements making a zeroed buffer satisfy every constraint.

	**Without this a constraint check is vacuous.** It could only show that
	a wrong value is refused, and for `must_be_one` a zeroed buffer already
	breaks it -- so the check would pass against a validator that did
	nothing. Establishing that the RIGHT value is accepted first is what
	gives the refusal its meaning, and it is why the three constraint kinds
	wait on this rather than being written one at a time.

	Ported from `--target c`, whose own version paid for every branch here.
	The arithmetic -- which value a member must hold, where its bytes land,
	which arm a message carries -- is `situc/codegen`'s now rather than a
	backend's, so what is left is turning `{offset: byte}` into Python.

	`inside` is the arm the check about to be built lives in, and the arms
	are why it takes an argument: a member of an arm is in the message only
	when the discriminant selects that arm, so satisfying every arm at once
	writes several mutually exclusive layouts over each other -- Modbus has
	ten exception arms sharing one byte and the baseline set it ten times.

	`None` where some constraint cannot be satisfied from here, because a
	baseline that is not actually valid would make every check built on it
	assert the wrong thing.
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

		# A TEXT NUMBER's bytes are digits and a zeroed buffer holds none:
		# `hex u32 ino[8]` reads eight NULs, which is not a number in any
		# radix, so `validate` refuses a fixture nothing had broken yet.
		digits = digit_pattern(resolved, struct, placement)
		if digits is not None:
			if placement.offset_bits % BITS_PER_BYTE:
				return None
			at = placement.offset_bits // BITS_PER_BYTE
			if at + len(digits) > extent:
				return None
			writes.extend(f"\t\traw[{at + i}] = {byte:#04x}"
			              for i, byte in enumerate(digits))
			continue

		# A pinned byte RUN, before the array skip below, because all three
		# spellings of one are arrays and the skip takes every one of them.
		# `edges.sig` is `u8 sig[4] [must_eq = "WOZ2"]`, and skipping it
		# left the baseline claiming a validity it did not have.
		run = required_run(placement) or class_run(placement) \
			or grammar_run(placement, resolved.layout.env.grammars)
		if run is not None:
			if placement.offset_bits % BITS_PER_BYTE:
				return None
			at = placement.offset_bits // BITS_PER_BYTE
			if at + len(run) > extent:
				return None
			writes.extend(f"\t\traw[{at + i}] = {byte:#04x}"
			              for i, byte in enumerate(run))
			continue

		each = enum_run_bytes(resolved, struct, placement)
		if each:
			around = enclosing_arm(struct, placement)
			if around is not None and around[1].member not in carried:
				continue
			if max(each) >= extent:
				return None
			writes.extend(f"\t\traw[{at}] |= {each[at]:#04x}"
			              for at in sorted(each) if each[at])
			continue

		if placement.array_count is not None or placement.sized_by is not None:
			continue
		if "[]" in placement.path:
			continue		# an array element, not the array

		# Not this message's arm, so not this message's constraint.
		held = enclosing_arm(struct, placement)
		if held is not None and held[1].member not in carried:
			continue

		value = required_pattern(resolved, struct, placement)
		if value in (None, 0):
			continue		# nothing to write: the buffer starts zeroed
		assert value is not None

		placed = placed_bytes(
			placement.offset_bits, placement.size_bits, value,
			placement.endian, placement.bit_order,
			bool(placement.scalar and placement.scalar.is_bit_packed))
		if placed is None or max(placed) >= extent:
			return None

		writes.extend(f"\t\traw[{at}] |= {placed[at]:#04x}"
		              for at in sorted(placed) if placed[at])

	return writes


def _nested_start(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement) -> list[str]:
	"""Where a nested struct sits inside its parent.

	**The hole this closes is specific and was found by mutation testing in
	`--target c`**: a nested struct's interior is checked thoroughly, but
	under its own struct's section, against a buffer where it begins at
	zero. Moving every nested member one byte late passed that whole suite,
	because each nested field still agreed with every other nested field.
	Only this says where the PARENT puts it.

	`_at` is the view's absolute offset in the message, so the subtraction
	is the parent-relative start -- the same quantity C reads as
	`inner.base - view.base`, and the reason this is one assertion rather
	than a re-derivation: recomputing the offset from the parent would be
	asking the emitter what it thinks twice.
	"""
	if placement.kind != "field" or placement.type_name is None:
		return []
	nested = resolved.structs.get(placement.type_name)
	if nested is None:
		return []		# a scalar member; the two kinds above hold those

	# **Past here the member IS a nested struct, so a decline is named.**
	# 35 of the corpus's 72 nested members can be located and 37 cannot,
	# and a reader of a suite that said nothing would take the 35 for all
	# of them -- which is the argument the preamble already makes about the
	# four kinds this backend does not emit, applied inside a kind. The
	# skip is a comment rather than a failing test because each reason is
	# the map being right.
	offset_bits = placement.offset_bits
	reason: str | None = None
	if offset_bits is None:
		reason = "its offset is one the message decides"
	elif placement.array_count is not None:
		reason = "it is an array, whose elements the two kinds above hold"
	elif placement.repeat_while is not None or placement.delimiters:
		reason = "it is a run, reached through an `at` rather than a property"
	elif placement.sized_by is not None or data_sized(placement):
		reason = "its extent is driven by another member"
	elif placement.sealed_by is not None:
		reason = "it is reached through a gate, which has its own checks"
	elif offset_bits % BITS_PER_BYTE:
		reason = "it does not start on a byte"
	elif not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		reason = f"`{struct.name}` has no byte extent to acquire"
	elif not nested.layout.is_fixed_size \
			and not has_computable_extent(resolved.structs, nested):
		reason = ("its type cannot be measured from its own bytes, so there"
		          " is no sub-view accessor")
	elif instance.zeros_overrun(resolved, nested):
		reason = "zero bytes hold no whole one to view"
	if reason is not None:
		return [f"	# Not located: `{placement.path}`, because {reason}.",
		        ""]
	assert offset_bits is not None, "the None case is named above"

	# Wide enough for a child an argument sizes, which the minimum has not got.
	size   = viewing_extent(resolved, struct)
	offset = offset_bits // BITS_PER_BYTE
	member = py_name(placement.name)
	name   = py_composed(f"{struct.name}_{placement.name}")
	return [
		f'	def test_{name}_starts_where_the_map_says(self) -> None:',
		f'		"""`{placement.path}` starts {offset} byte(s) into'
		f' `{struct.name}`."""',
		f"		raw = bytearray({size})",
		f"		msg = situ_runtime.Message(raw)",
		f"		view = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {size}") + ")",
		"",
		f"		inner = view.{member}",
		"",
		f"		# The map's offset, measured from the parent rather than",
		f"		# recomputed from it. Its own fields are checked under its",
		f"		# own struct, where it begins at zero; only this says where",
		f"		# the parent actually puts it.",
		f"		self.assertEqual(inner._at - view._at, {offset},",
		f'			"{placement.path} does not start where the map says")',
		"",
	]


def _decodes(basename: str, enums: set[str], struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A byte-aligned field reads the number its bytes mean.

	The other three kinds ask WHERE a value comes from and whether writing
	it disturbs anything. This one asks WHAT the bytes mean -- the byte
	order, the width and the signedness -- which is the part of the map a
	reader of the generated code is most likely to take on trust.

	**The expectation is computed with `int.from_bytes`**, the standard
	library, rather than by the rule the backend reads with. That is what
	keeps the check independent of the thing it checks: an emitter that had
	the byte order backwards would produce a getter and an expectation that
	agreed, and this would still fail.

	`0x81` leads the pattern so the top bit is set, which is what makes a
	signed field's sign extension part of the claim rather than an untested
	corner.

	Byte-aligned only. A bit-packed field's value is a shift and a mask
	inside its byte, so the pattern and the expectation both need the bit
	position -- a different computation, and one the next pass should take
	rather than fold in here where it would read as the same check.
	"""
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.radix is not None:
		return []
	if placement.size_max_bits != placement.size_bits:
		return []
	# An enum-typed field is asked too: its getter's `IntEnum` equals
	# the number, and C has checked one's encoding all along (26.1286).
	if placement.array_count is not None:
		return []
	# A bit field, placed the way C's check places one (26.1307): the
	# pattern's bytes from `placed_bytes`, the map's own bit arithmetic,
	# since `int.from_bytes` has nothing to say about bits. 208 corpus
	# fields were asked in C and nowhere else.
	if placement.offset_bits % BITS_PER_BYTE or placement.size_bits % BITS_PER_BYTE:
		return _decodes_bits(basename, struct, placement)
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	# `int.from_bytes` is the independent implementation, so it has to be an
	# implementation OF the thing being checked. It is that for a plain
	# integer and for nothing else, so the test is a whitelist rather than a
	# list of kinds to skip: a scalar kind added later declines until
	# somebody writes the independent decoder for it.
	#
	# `bcd2` is the measured case. The corpus's RTC holds its year as packed
	# decimal, where each nibble is a digit -- so the byte 0x81 means 81 and
	# the getter was right to say so against this check's 129. Fixed point is
	# the other exclusion and a subtler one: the two `*FIXED` fields pass
	# today, because the getter hands back the stored integer and the
	# schema's own comment says the caller applies the scale. But `REPR` says
	# only `ValueConverted` for both those and for BCD, where the getter DOES
	# convert -- so the map does not say whose the scaling is, and a check
	# that passed by relying on the answer would be resting on something
	# unstated. Recorded at 26.832 rather than depended on.
	if placement.scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
		return []
	if placement.scalar.frac_bits:
		return []

	# **`--target c` declines a covered field here and this does not**, which
	# is a difference between the backends rather than a gap in one. C's
	# reason is that a covered field is "reached through the coverage
	# machinery, not a plain read"; in Python it is a plain read --
	# `icmp_message.type` is `repr=MemoryIdentical` over `self._read`, and
	# coverage costs it only its setter, which the round-trip kind above
	# already gates on. 40 of the corpus's byte-aligned scalars are covered,
	# and they are a real part of the 129 the sabotage above fails, so
	# copying C's exclusion would have thrown away checks that work.

	width = placement.size_bits // BITS_PER_BYTE
	if width < 1 or width > 8:
		return []

	first = placement.offset_bits // BITS_PER_BYTE
	size  = struct.layout.size_bytes
	if first + width > size:
		return []

	# **Asked positively, because there are more than two answers.** The
	# first version of this read `"big" if endian is BIG else "little"`,
	# which is true of the two cases that motivated it and quietly wrong
	# about every other -- the defect shape situ keeps finding, a two-branch
	# predicate absorbing a third state into one arm.
	#
	# There are two such states in the corpus and `endian native` was only
	# the one I had thought of. It means the host decides, so no single
	# number is what the bytes mean. The other is `endian_marker`: TIFF's
	# first two bytes say which order the rest of the file uses, so the
	# resolved placement carries `endian=None` and the order is a runtime
	# value. That `None` fell into the `little` arm, and the check failed
	# against an accessor that was reading correctly.
	if placement.endian is ast.Endian.BIG:
		order: Literal["big", "little"] = "big"
	elif placement.endian is ast.Endian.LITTLE:
		order = "little"
	else:
		return []

	pattern  = bytes(PROBE_BYTES[:width])
	expected = int.from_bytes(pattern, order,
			signed=placement.scalar.signed)

	name    = py_composed(f"{struct.name}_{placement.name}")
	acquire = (f"{basename}.{py_name(struct.name)}.at(msg, 0"
	           + ("" if struct.layout.is_fixed_size else f", {size}") + ")")
	return [
		f"	def test_{name}_decodes_a_known_encoding(self) -> None:",
		f'		"""{width} byte(s) at {first}, {order} order,'
		f' signed={placement.scalar.signed}."""',
		f"		raw = bytearray({size})",
		"		msg = situ_runtime.Message(raw)",
		f"		view = {acquire}",
		"",
		f"		raw[{first}:{first + width}] = bytes.fromhex"
		f'("{pattern.hex()}")',
		"",
		f"		# {expected} is what those bytes mean in {order} order,",
		"		# computed by `int.from_bytes` -- the standard library,",
		"		# not the rule the accessor reads with. An emitter with",
		"		# the byte order backwards would agree with itself and",
		"		# still fail here.",
		f"		self.assertEqual(view.{py_name(placement.name)},"
		f' {expected},',
		f'			"{placement.name} does not decode its own bytes")',
		"",
	]


def _round_trip(basename: str, resolved: ResolvedSchema, enums: set[str],
		struct: ResolvedStruct, entry: Resolved) -> list[str]:
	"""A field the map calls writable in place round-trips and moves nothing.

	**The map's own verdict is the gate**, which is the part of this check
	worth getting right. Where `mutate` is not `InPlaceFixed` the field is
	not claimed to be writable without moving anything, so no check is
	emitted -- and a backend that emitted a setter anyway would be caught by
	the absence of a check rather than by one, which is why the generated
	module says how many it emitted.

	This is the first of the kinds here to assert `MUTATE`; the two above
	assert `OFFSET` and `SIZE`.

	Writes `1` into a zeroed buffer, which is in range for any scalar of at
	least one bit and is a change from what is there, so a setter that did
	nothing would be caught -- which writing the value back unchanged would
	not. Enum-typed fields are declined for the same reason the vector
	suites decline them in Rust: `1` need not name a member, and the getter
	is entitled to refuse a value the enum does not have.
	"""
	placement = entry.placement
	if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
		return []

	# **The gate is two axes, not one**, and the second cost five schemas
	# before it was here. `mutate = InPlaceFixed` says writing the field
	# moves no bytes; `auth = Covered` says writing it leaves an
	# authentication tag stale, and the backend withholds the plain setter
	# for that reason (section 14.2). So a field can be writable in place
	# and have no setter at all -- `tcp_header.urgent` and
	# `usb.token.address` are both, and both raised
	# `AttributeError: property 'urgent' of 'tcp_header' object has no
	# setter`. Writing one is a different operation with a finalize after
	# it, which is its own check rather than this one.
	if entry.vector.get(Axis.AUTH).base != "Uncovered":
		return []
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.radix is not None:
		return []
	if placement.size_max_bits != placement.size_bits:
		return []
	if placement.array_count is not None:
		return []
	# An enum field is written with a member whose value is not its
	# position (26.1306); its setter takes the number as well.
	member = enum_round_trip_member(resolved, placement.type_name)
	if placement.type_name in enums and member is None:
		return []
	value = 1 if member is None else member[1]
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	first = placement.offset_bits // BITS_PER_BYTE
	last  = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	size  = struct.layout.size_bytes
	if last >= size:
		return []

	name    = py_composed(f"{struct.name}_{placement.name}")
	acquire = (f"{basename}.{py_name(struct.name)}.at(msg, 0"
	           + ("" if struct.layout.is_fixed_size else f", {size}") + ")")
	return [
		f"	def test_{name}_round_trips_in_place(self) -> None:",
		f'		"""The map calls `{struct.name}.{placement.name}` writable in'
		f' place."""',
		f"		raw = bytearray({size})",
		"		msg = situ_runtime.Message(raw)",
		f"		view = {acquire}",
		"",
		f"		view.{py_name(placement.name)} = {value}",
		"",
		"		# Read back through a FRESH view. `InPlaceFixed` says",
		"		# writing this field moves no bytes; it does not say a",
		"		# view taken before the write survives it.",
		"		# `test/schema/shared`'s `len` drives another member's",
		"		# extent, so writing it bumps the message generation and",
		"		# the old view is correctly refused with",
		"		# `StaleViewError` -- section 12.3's typestate working,",
		"		# not a field that failed to round-trip. Whether bytes",
		"		# MOVED is asked of `raw` below, which no generation",
		"		# affects.",
		f"		view = {acquire}",
		f'		self.assertEqual(int(view.{py_name(placement.name)}), {value},'
		f' "{placement.name} did not take {value}")',
		"",
		f"		for i in range({size}):",
		f"			if {first} <= i <= {last}:",
		"				continue",
		"			self.assertEqual(raw[i], 0,",
		f'				f"writing {placement.name} moved byte {{i}}")',
		"",
	]


def _occupies(basename: str, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A field reads exactly the bytes the map claims for it, and no others.

	The heart of the artifact: the map is a claim about which bytes a value
	comes from, and this is the only check that reads it back. Flipping each
	byte in turn and asking whether the getter noticed tests the claim from
	outside, which is what makes it independent of how the accessor was
	emitted.

	`noticed` rather than "every claimed byte changes the value": a field
	narrower than its byte, or one whose value does not depend on every bit
	of it, legitimately does not notice a flip in a bit it does not use. The
	C version makes the same distinction and for the same reason -- the
	claim is that the value comes from THESE bytes and from no others, not
	that it uses all of them.

	Declined where the claim cannot be read back:

	- a dynamic offset, where the map has no byte to name;
	- a field with no getter -- `reserved`, a marker, a `parameter`;
	- a text number, whose getter RAISES on digits that are not digits, so
	  flipping a byte does not change the value but refuses to produce one,
	  and the check would read a refusal as a change;
	- **a field whose extent is not fixed**, which has no definite claimed
	  range to flip. `udp_header.payload` is `[remaining]`, so at the
	  struct's minimum it is ZERO bytes long and flipping its range changes
	  nothing -- the check asserted that some claimed byte reaches the value
	  and 22 of the corpus's 42 schemas said otherwise, every one of them
	  correctly. The map claims a byte range for a field at a static offset
	  with a fixed extent, and for no other.
	"""
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.radix is not None:
		return []
	if placement.size_max_bits != placement.size_bits:
		return []
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	first = placement.offset_bits // BITS_PER_BYTE
	last  = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	size  = struct.layout.size_bytes
	if last >= size:
		return []

	# A byte run's property is a `memoryview`, which compares equal to
	# bytes; `bytes(...)` is what makes a difference printable and is the
	# same cast the vector suites use.
	read = f"view.{py_name(placement.name)}"
	if placement.array_count is not None and indexed_elements(placement):
		# A run of wider values has an indexed getter and no property.
		read = f"[{read}(at) for at in range({placement.array_count})]"
	elif placement.array_count is not None:
		read = f"bytes({read})"

	name = py_composed(f"{struct.name}_{placement.name}")
	return [
		f"	def test_{name}_occupies_its_claimed_bytes(self) -> None:",
		f'		"""The map claims bytes {first}..{last} of'
		f' `{struct.name}` for `{placement.name}`."""',
		f"		raw = bytearray({size})",
		"		msg = situ_runtime.Message(raw)",
		f"		view = {basename}.{py_name(struct.name)}.at(msg, 0"
		+ ("" if struct.layout.is_fixed_size else f", {size}") + ")",
		"",
		f"		before = {read}",
		"		noticed = False",
		f"		for i in range({first}, {last} + 1):",
		"			raw[i] ^= 0xFF",
		f"			if {read} != before:",
		"				noticed = True",
		"			raw[i] ^= 0xFF",
		f'		self.assertTrue(noticed, "no claimed byte reaches'
		f' {placement.name}")',
		"",
		f"		for i in range({size}):",
		f"			if {first} <= i <= {last}:",
		"				continue",
		"			raw[i] ^= 0xFF",
		f"			self.assertEqual({read}, before,"
		f' f"byte {{i}} must not reach {placement.name}")',
		"			raw[i] ^= 0xFF",
		"",
	]


def _register_checks(basename: str, struct: ResolvedStruct,
		enums: set[str]) -> list[str]:
	"""A register's fields compose and decode, and its actions leave the
	other fields alone, over words (26.1276): Python drives no bus, so the
	action is the word method the caller writes."""
	cls   = f"{basename}.{py_name(struct.name)}"
	lines: list[str] = []
	for check in register_action.register_checks(struct, frozenset(enums)):
		field = py_name(check.field)
		test  = f"test_{py_name(struct.name)}_{field}"
		if check.kind == "validate":
			lines += [
				f"\tdef test_{py_name(struct.name)}_validate_holds_the_reserved_bits"
				"(self) -> None:",
				f'\t\t"""`{struct.name}`: a word with the reserved bits at their',
				"\t\tpolicy validates, and one with a reserved bit flipped",
				'\t\tdoes not."""',
				f"\t\t{cls}.validate({cls}.word({check.expected:#x}))",
				*(line for one in check.refused for line in (
					"\t\twith self.assertRaises(situ_runtime.ConstraintError):",
					f"\t\t\t{cls}.validate({cls}.word({one:#x}))")),
				"",
			]
			continue
		if check.kind == "compose":
			placed = check.mask << check.shift
			lines += [
				f"\tdef {test}_composes_and_decodes(self) -> None:",
				f'\t\t"""`{check.path}` is placed at its bits, read back,',
				'\t\tand cleared without touching another."""',
				f"\t\tword = {cls}.word(0).with_{field}({check.mask:#x})",
				f"\t\tself.assertEqual(word.raw, {placed:#x})",
				f"\t\tself.assertEqual(int(word.{field}), {check.mask:#x})",
				f"\t\tword = {cls}.word({check.full:#x}).with_{field}(0)",
				f"\t\tself.assertEqual(word.raw, {check.cleared:#x})",
				"",
			]
		else:
			lines += [
				f"\tdef {test}_{check.verb}_leaves_the_others(self) -> None:",
				f'\t\t"""`{check.path}`: the {check.verb} acts on its own bit',
				'\t\tand leaves every other field as the word holds it."""',
				(f"\t\tword = {cls}.word({check.full:#x}).unchanged()"
				 f".with_{field}(0)" if check.kind == "update" else
				 f"\t\tword = {cls}.word({check.full:#x}).{check.verb}_{field}()"),
				f"\t\tself.assertEqual(word.raw, {check.supplied:#x})",
				"",
			]
	return lines


def _short_buffer(basename: str, struct: ResolvedStruct) -> list[str]:
	minimum = struct.layout.size_bytes
	short   = minimum - 1
	# A variable struct's `at` takes the message length and a fixed one's
	# does not, which is the Python backend's own branch on
	# `layout.is_fixed_size` -- the thing 26.829's vector emitter got wrong
	# for 13 of 27 schemas before it was run.
	extent = "" if struct.layout.is_fixed_size else f", {short}"

	return [
		f"\tdef test_{py_name(struct.name)}_refuses_a_short_buffer"
		f"(self) -> None:",
		f'\t\t"""`{struct.name}` needs {minimum} bytes; {short} must refuse."""',
		f"\t\traw = bytearray({short})",
		"\t\tmsg = situ_runtime.Message(raw)",
		"",
		"\t\twith self.assertRaises(situ_runtime.BoundsError):",
		f"\t\t\t{basename}.{py_name(struct.name)}.at(msg, 0{extent})",
		"",
	]

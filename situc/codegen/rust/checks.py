"""`gen-checks --target rust`: the capability map held to the Rust accessors.

The fourth backend of the four, and by 26.844's argument the cheapest: the
arithmetic -- which value a member must hold, where its bytes land, which
arm a message carries, what a probe pattern is -- is all in
`situc/codegen`, so what is written here is Rust's vocabulary for
acquiring a view, writing through a setter and asking a getter.

A test crate root with `#[test]` functions, which is what
`rust/vectors.py` emits and for its reason: `rustc --test` compiles it
with no dependency to declare.

**All but one of the kinds.** The one it declines is named in the
generated file and in 26.845: a nested member's START cannot be asked,
the Rust view holding a private slice rather than an offset anything can
read. A framing reader's, deferred with it, is checked since 26.1313,
beside a relation's predicate and a conversation table, as C's are.
"""

from __future__ import annotations

import re

from situc import __version__, ast, interior, traverse
from situc.capability import Axis
from situc.codegen import (checked_extent, class_break, class_run,
                           grammar_break, grammar_run, CHECK_KINDS,
                           INSTANCE_CEILING,
                           enum_round_trip_member, enum_run_bytes,
                           PROBE_BYTES, worst_case, register_action,
                           digit_pattern,
                           passes_unknown, placed_bytes, refuse_only_arguments,
                           arguments, takes_arguments,
                           no_baseline_stands, required_pattern,
                           required_run, reserved_policy, selected_arms)
from situc.codegen.c.checks import (Subject, conversation_subjects,
                                    relation_subjects)
from situc.codegen.c.frame import framed_structs
from situc.codegen.c.names import c_name
from situc.codegen import instance, message_offset
from situc.codegen.rust.emit import (_composed, _ident, _pascal, _pascal_part, clippy_allowed,
                                     schema_module)
from situc.layout import BITS_PER_BYTE, Placement
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (behind_the_gate,
                            data_sized, enclosing_arm, selected_arm,
                            inside_an_unresolved_arm,
                            at_no_one_offset, own_entries,
                            recursion_is_not_in_the_minimum,
                            selected_by_a_peek)
from situc.types import ScalarKind

#: The kind this backend does not emit, and why, so the generated file can
#: say so rather than leaving a reader to take the rest for all of them.
DECLINED = {
	"a nested member starts where the map says":
		"a Rust view holds a private slice, so nothing can read a"
		" sub-view's offset to compare it against the map",
}


def _messages(basename: str, subjects: list[Subject], fill: int,
		label: str) -> list[str]:
	"""One view per message, the first over bytes of `fill` and the rest
	over zeroes."""
	lines: list[str] = []
	for index, (name, struct, extent) in enumerate(subjects):
		byte = fill if index == 0 else 0x00
		lines += [
			f"\t\tlet {name}_raw = [0x{byte:02X}u8; {extent}];",
			f"\t\tlet {name} = crate::{basename}::{_pascal(struct.name)}"
			f"::new(&{name}_raw)",
			f'\t\t\t.expect("{label}: `{name}` must take a view");',
		]
	return lines


def _relations(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema) -> list[str]:
	"""A relation's predicate, run on a pair that agrees and one that does
	not (26.1313) -- C's pair, from the same `relation_subjects`. Both or
	neither: a predicate accepting everything passes the first alone."""
	lines: list[str] = []
	for name, why, subjects, key in relation_subjects(schema, resolved):
		if why is not None:
			lines += [f"\t// Not checked: relation `{name}`, which {why}.", ""]
			continue
		call = (f"crate::{basename}_relate::rel_{c_name(name)}("
		        + ", ".join(f"&{label}" for label, _, _ in subjects) + ")")
		spelled = ", ".join(f"{left} == {right}" for left, right in key)
		lines += [
			f"\t/// `{name}` says {spelled}; two zeroed messages agree on every",
			"\t/// one, so the predicate must accept the pair.",
			"\t#[test]",
			f"\tfn relation_{c_name(name)}_holds_when_the_key_matches() {{",
			*_messages(basename, subjects, 0x00, f"relation {name}"),
			f'\t\tassert_eq!({call}, Ok(()), "relation {name}");',
			"\t}",
			"",
			"\t/// The first message filled with 0xff: every equality now",
			"\t/// compares a nonzero value against a zero one.",
			"\t#[test]",
			f"\tfn relation_{c_name(name)}_refuses_a_mismatched_key() {{",
			*_messages(basename, subjects, 0xFF, f"relation {name}"),
			f"\t\tassert_eq!({call}, Err(crate::situ_rt::Error::Constraint),",
			f'\t\t           "relation {name}");',
			"\t}",
			"",
		]
	return lines


def _conversations(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema) -> list[str]:
	"""A conversation table matches a reply to its request, forgets it once
	matched, and refuses a reply nobody asked for (26.1313) -- C's three."""
	lines: list[str] = []
	for name, why, subjects in conversation_subjects(schema, resolved):
		if why is not None:
			lines += [f"\t// Not checked: conversation `{name}`, which {why}.",
			          ""]
			continue
		label = f"conversation {name}"
		asked, answered = (one for one, _, _ in subjects)
		module = f"crate::{basename}_converse"
		table = [
			f"\t\tlet mut slots = [{module}::{_pascal(name)}Slot::default(); 2];",
			f"\t\tlet mut table = {module}::{_pascal(name)}Table::new(&mut slots);",
		]
		setup = [*_messages(basename, subjects, 0x00, label), *table]
		# The reply alone where nothing is recorded: an unused request is
		# an error under `-D warnings`.
		alone = [*_messages(basename, subjects[1:], 0x00, label), *table]
		record = [f'\t\tassert_eq!(table.record(&{asked}, 7), Ok(()), "{label}");']
		lines += [
			"\t/// A request recorded under its key, and the reply that answers",
			"\t/// it handed back the caller's own handle.",
			"\t#[test]",
			f"\tfn conv_{c_name(name)}_matches_a_reply_to_its_request() {{",
			*setup, *record,
			f'\t\tassert_eq!(table.take(&{answered}), Ok(7), "{label}");',
			"\t}",
			"",
			"\t/// A second copy of the same reply is not a second exchange.",
			"\t#[test]",
			f"\tfn conv_{c_name(name)}_forgets_once_matched() {{",
			*setup, *record,
			f'\t\tassert_eq!(table.take(&{answered}), Ok(7), "{label}");',
			f'\t\tassert!(table.take(&{answered}).is_err(), "{label}");',
			"\t}",
			"",
			"\t/// Nothing was recorded, so nothing can match.",
			"\t#[test]",
			f"\tfn conv_{c_name(name)}_refuses_a_reply_nobody_asked_for() {{",
			*alone,
			f'\t\tassert!(table.take(&{answered}).is_err(), "{label}");',
			"\t}",
			"",
		]
	return lines


def _framing(basename: str, resolved: ResolvedSchema) -> list[str]:
	"""A reader reassembles a stream whatever the arrival boundaries are
	(26.1313; C's and C++'s since 26.843). The pair discriminates: a reader
	announcing a message on every push passes "two arrive" and fails the
	stream a byte short, and one announcing nothing does the reverse. The
	loop is bounded by the ANSWER, a test that hangs being worse than one
	that fails."""
	lines: list[str] = []
	for struct in framed_structs(resolved):
		if takes_arguments(struct) or arguments(struct):
			continue
		if not (struct.layout.is_byte_sized and struct.layout.is_fixed_size):
			continue
		extent = struct.layout.size_bytes
		if extent < 2:
			continue
		name   = c_name(struct.name)
		reader = f"crate::{basename}_frame::{_pascal(struct.name)}Reader"
		lines += [
			f"\t/// Two whole `{struct.name}` messages pushed one byte at a time:",
			"\t/// exactly two must come out.",
			"\t#[test]",
			f"\tfn {name}_reader_reassembles_across_every_boundary() {{",
			f"\t\tlet stream = [0u8; {extent * 2}];",
			f"\t\tlet mut back = [0u8; {extent * 2}];",
			f"\t\tlet mut reader = {reader}::new(&mut back);",
			"\t\tlet mut seen = 0u32;",
			"\t\tfor byte in stream.chunks(1) {",
			f'\t\t\treader.push(byte).expect("{struct.name}: a push was refused");',
			"\t\t\twhile seen <= 2 && reader.next().is_ok() {",
			"\t\t\t\tseen += 1;",
			f'\t\t\t\treader.advance().expect("{struct.name}: advance");',
			"\t\t\t}",
			"\t\t}",
			f'\t\tassert_eq!(seen, 2, "{struct.name}: two messages pushed a byte'
			' at a time");',
			"\t}",
			"",
			f"\t/// One byte short of a whole `{struct.name}`: nothing to hand out.",
			"\t#[test]",
			f"\tfn {name}_reader_yields_nothing_from_a_partial_message() {{",
			f"\t\tlet stream = [0u8; {extent - 1}];",
			f"\t\tlet mut back = [0u8; {extent}];",
			f"\t\tlet mut reader = {reader}::new(&mut back);",
			f'\t\treader.push(&stream).expect("{struct.name}: a push was refused");',
			"\t\tassert!(matches!(reader.next(), "
			"Err(crate::situ_rt::Error::Truncated)),",
			f'\t\t        "{struct.name}: a partial message was handed out");',
			"\t}",
			"",
		]
	return lines


def _acquire(basename: str, struct: ResolvedStruct, extent: int,
		label: str) -> list[str]:
	"""A zeroed buffer and a view over it."""
	return [
		f"\t\tlet raw = [0u8; {extent}];",
		f"\t\tlet view = crate::{basename}::{_pascal(struct.name)}"
		"::new(&raw)",
		f'\t\t\t.expect("{label}: a zeroed buffer must take a view");',
	]


def _register_checks(basename: str, struct: ResolvedStruct) -> list[str]:
	"""A register's fields compose and decode, and its actions leave the
	other fields alone on the bus (26.1276), as `--target c` checks them.

	The action runs over memory reading all ones. A register past the
	check ceiling -- 0x40001004, a microcontroller's -- gets a word of
	its own and a base its address below it, as on the device a caller
	passes 0 and the accessor adds the address (26.1275)."""
	info = struct.layout.register
	assert info is not None
	owner = f"crate::{basename}::{_pascal(struct.name)}"
	wide  = info.access_width // BITS_PER_BYTE
	block = (info.address or 0) + wide
	lines: list[str] = []
	for check in register_action.register_checks(struct):
		base = c_name(check.field)
		# One underscore: an escaped field (`end_`) beside the next word
		# is not snake case, which rustc's lint says.
		test = re.sub("_+", "_", f"{c_name(struct.name)}_{base}_")
		if check.kind == "validate":
			lines += [
				"\t#[test]",
				f"\tfn {re.sub('_+', '_', c_name(struct.name) + '_')}"
				"validate_holds_the_reserved_bits() {",
				f"\t\t// `{struct.name}`: a word with the reserved bits at their",
				"\t\t// policy validates, and one with a reserved bit flipped",
				"\t\t// does not.",
				f"\t\tassert!({owner}::validate({owner}Word::new("
				f"{check.expected:#x})).is_ok());",
				*(f"\t\tassert!({owner}::validate({owner}Word::new("
				  f"{one:#x})).is_err());" for one in check.refused),
				"\t}",
				"",
			]
			continue
		if check.kind == "compose":
			placed = check.mask << check.shift
			lines += [
				"\t#[test]",
				f"\tfn {test}composes_and_decodes() {{",
				f"\t\t// `{check.path}` placed at its bits, read back, and",
				"\t\t// cleared without touching another.",
				f"\t\tlet word = {owner}Word::new(0)"
				f".{_composed('with_' + base)}({check.mask:#x});",
				f"\t\tassert_eq!(word.raw(), {placed:#x});",
				f"\t\tassert_eq!(word.{_ident(base)}(), {check.mask:#x});",
				f"\t\tlet word = {owner}Word::new({check.full:#x})"
				f".{_composed('with_' + base)}(0);",
				f"\t\tassert_eq!(word.raw(), {check.cleared:#x});",
				"\t}",
				"",
			]
			continue
		if block <= INSTANCE_CEILING:
			memory = [f"\t\tlet mut memory = [0u64; {(block + 7) // 8}];",
			          "\t\tlet base = memory.as_mut_ptr().cast::<u8>();"]
		else:
			memory = ["\t\tlet mut memory = [0u64; 1];",
			          "\t\tlet base = memory.as_mut_ptr().cast::<u8>()"
			          f".wrapping_sub({info.address:#x});"]
		lines += [
			"\t#[test]",
			f"\tfn {test}{check.verb}_leaves_the_others() {{",
			f"\t\t// `{check.path}`: the {check.verb} acts on its own bits and",
			"\t\t// leaves every other field at the value that leaves it alone.",
			*memory,
			"\t\t// SAFETY: `memory` lives to the end of the test, and the",
			"\t\t// register's address from `base` lands in it.",
			f"\t\tlet register = unsafe {{ {owner}::new(base) }};",
			f"\t\tregister.write({owner}Word::new({check.full:#x}));",
			(f"\t\tregister.{_composed('update_' + base)}(0);"
			 if check.kind == "update"
			 else f"\t\tregister.{_composed(check.verb + '_' + base)}();"),
			f"\t\tassert_eq!(register.read().raw(), {check.expected:#x});",
			"\t}",
			"",
		]
	return lines


def _gates(basename: str, schema: ast.Schema, struct: ResolvedStruct,
		module: str,
		extent: int) -> list[str]:
	"""A sealed region gives no view of its interior before its tag
	verifies, and gives one after (26.1309), C's check: the half of the
	stage gate (14.3) a running test can reach."""
	kind   = _pascal(struct.name)
	reader = _impl_text(module, kind)
	lines: list[str] = []
	for entry in struct.entries:
		placement = entry.placement
		if (placement.kind != "sealed" or placement.unverified_ok
				or "." in placement.path[len(struct.name) + 1:]):
			continue
		local  = c_name(placement.path[len(struct.name) + 1:])
		opener = _composed(f"open_{local}")
		if f"fn {opener}(&self, verified: bool)" not in reader:
			continue
		label = placement.path
		test  = re.sub("_+", "_", f"{c_name(placement.path)}_")
		lines += [
			"\t#[test]",
			f"\tfn {test}refuses_before_verification() {{",
			f"\t\t// `{label}` opens only once its tag verifies.",
			f"\t\tlet raw = [0u8; {extent}];",
			f"\t\tlet view = crate::{basename}::{kind}::new(&raw)",
			f'\t\t\t.expect("{label}: a zeroed buffer takes a view");',
			# By its own error: an interior zeros break is refused anyway.
			f"\t\tassert!(matches!(view.{opener}(false),",
			"\t\t\tErr(crate::situ_rt::Error::Tag)),",
			f'\t\t\t"{label} opened before its tag verified");',
			# Its interior's own checks may refuse zeros (26.1533).
			*([f"\t\tassert!(!matches!(view.{opener}(true),",
			   "\t\t\tErr(crate::situ_rt::Error::Tag)),"]
			  if interior.asks(schema, struct, placement) else
			  [f"\t\tassert!(view.{opener}(true).is_ok(),"]),
			f'\t\t\t"{label} did not open once verified");',
			"\t}",
			"",
		]
	return lines


def _spans(basename: str, schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, module: str, extent: int) -> list[str]:
	"""Each tag's `_covered` span reaches every byte the map says it
	covers and stays inside the message (26.1308), C's check, on an
	instance that satisfies the schema: a zeroed IPv4 header breaks
	`ihl >= 5` and puts the options' end before their start. A span that
	collapsed or started past the first covered byte fails."""
	from situc.traverse import obligations
	kind   = _pascal(struct.name)
	reader = _impl_text(module, kind)
	lines: list[str] = []
	for one in obligations(schema, struct):
		if one.kind != "tag":
			continue
		base = _baseline(resolved, struct, extent)
		span = instance.covered_span(resolved, struct, one.local,
		                             admitted=base is not None)
		getter = _composed(f"{c_name(one.local)}_covered")
		if span is None or f"fn {getter}(&self)" not in reader:
			continue
		begins, ends = span
		label = f"{struct.name}.{one.local}"
		test  = re.sub("_+", "_", f"{c_name(struct.name)}_{c_name(one.local)}_")
		lines += [
			"\t#[test]",
			f"\tfn {test}covers_what_it_claims() {{",
			f"\t\t// `{label}` covers bytes {begins}..{ends} of named members.",
			f"\t\tlet {'mut ' if base else ''}raw = [0u8; {extent}];",
			*(base or []),
			f"\t\tlet view = crate::{basename}::{kind}::new(&raw)",
			f'\t\t\t.expect("{label}: the instance takes a view");',
			f"\t\tlet (at, n) = view.{getter}()",
			f'\t\t\t.expect("{label}: a covered span");',
			# `at == 0` where the range starts the message: clippy refuses
			# `at <= 0` on a usize as an absurd comparison.
			f"\t\tassert!({'at == 0' if begins == 0 else f'at <= {begins}'}"
			f" && at + n >= {ends} && at + n <= {extent},",
			f'\t\t\t"{label} does not cover what the map says");',
			"\t}",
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
	# On the `Mut` view, which is the one a covered write goes through.
	owner = f"crate::{basename}::{_pascal(struct.name)}Mut"
	bits  = [f"{owner}::DIRTY_{c_name(one.local).upper()}" for one in held]
	test  = re.sub("_+", "_", f"{c_name(struct.name)}_")
	return [
		"\t#[test]",
		f"\tfn {test}dirty_mask_names_every_obligation() {{",
		f"\t\t// `{struct.name}`: {len(held)} obligation(s), each its own bit.",
		f"\t\tlet bits = [{', '.join(bits)}];",
		"\t\tlet mut union = 0u32;",
		"\t\tfor bit in bits {",
		"\t\t\tassert_eq!(bit.count_ones(), 1);",
		"\t\t\tassert_eq!(union & bit, 0, \"two obligations share a bit\");",
		"\t\t\tunion |= bit;",
		"\t\t}",
		f"\t\tassert_eq!({owner}::DIRTY_MASK, union);",
		"\t}",
		"",
	]


def _covered_writes(basename: str, schema: ast.Schema,
		resolved: ResolvedSchema, struct: ResolvedStruct, module: str,
		extent: int) -> list[str]:
	"""A covered write marks its tag stale in the `Dirty` it is handed and
	the message untransmittable, and finalizing clears both (26.1304),
	C's check over the field `instance.covered_writes` picks; tags only."""
	kind   = _pascal(struct.name)
	reader = _impl_text(module, kind)
	writer = _impl_text(module, f"{kind}Mut")
	lines: list[str] = []
	for tag, member, marks in instance.tag_writes(schema, resolved, struct):
		setter = _composed(f"set_{c_name(member)}")
		if (f"fn {setter}(&mut self, dirty: &mut Dirty, value:" not in writer
				or any(f"fn {c_name(mark)}_is_dirty(dirty: &Dirty)" not in reader
				       or f"fn {c_name(mark)}_finalize(dirty: &mut Dirty)"
				       not in reader for mark in marks)):
			continue
		owner = f"crate::{basename}::{kind}"
		test  = re.sub("_+", "_", f"{c_name(struct.name)}_")
		one   = "1.0" if any(
			traverse.float_bits(entry.placement) for entry in struct.entries
			if entry.placement.path == f"{struct.name}.{member}") else "1"
		lines += [
			"\t#[test]",
			f"\tfn {test}covered_write_marks_{c_name(tag)}() {{",
			f"\t\t// `{struct.name}.{member}` is covered by `{tag}`: writing it",
			"\t\t// leaves the tag stale until it is finalized.",
			f"\t\tlet mut raw = [0u8; {extent}];",
			"\t\tlet mut dirty = crate::situ_rt::Dirty::new();",
			"\t\tassert!(dirty.transmittable().is_ok());",
			"\t\t{",
			f"\t\t\tlet mut view = {owner}Mut::new(&mut raw)",
			f'\t\t\t\t.expect("{struct.name}: a zeroed buffer takes a view");',
			f"\t\t\tview.{setter}(&mut dirty, {one});",
			"\t\t}",
			f"\t\tassert!({owner}::{c_name(tag)}_is_dirty(&dirty));",
			"\t\tassert!(dirty.transmittable().is_err());",
			*(f"\t\t{owner}::{c_name(mark)}_finalize(&mut dirty);"
			  for mark in marks),
			f"\t\tassert!(!{owner}::{c_name(tag)}_is_dirty(&dirty));",
			"\t\tassert!(dirty.transmittable().is_ok());",
			"\t}",
			"",
		]
	return lines


def _stride(basename: str, struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A wide scalar array's last element read back from the bytes its
	index puts it on (26.1303), C's check. Not a struct array's spacing,
	which asks where a sub-view starts -- the kind Rust declines."""
	count  = placement.array_count
	scalar = placement.scalar
	if (count is None or count < 2 or scalar is None
			or placement.offset_bits is None
			or placement.offset_bits % BITS_PER_BYTE
			or placement.sized_by is not None or placement.kind != "field"
			or not struct.layout.is_fixed_size
			or scalar.bits == BITS_PER_BYTE or scalar.bits % BITS_PER_BYTE
			or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT)
			or scalar.frac_bits or placement.radix is not None
			or placement.endian not in (ast.Endian.BIG, ast.Endian.LITTLE)):
		return []
	size    = struct.layout.size_bytes
	width   = scalar.bits // BITS_PER_BYTE
	at      = placement.offset_bits // BITS_PER_BYTE + (count - 1) * width
	pattern = bytes(PROBE_BYTES[:width])
	order   = "big" if placement.endian is ast.Endian.BIG else "little"
	value   = int.from_bytes(pattern, order,  # type: ignore[arg-type]
	                         signed=scalar.signed)
	if at + width > size:
		return []
	base = c_name(placement.path[len(struct.name) + 1:])
	test = re.sub("_+", "_", f"{c_name(struct.name)}_{base}_")
	return [
		"\t#[test]",
		f"\tfn {test}element_lands_on_its_stride() {{",
		f"\t\t// `{placement.path}[{count - 1}]` at the bytes its index puts it on.",
		f"\t\tlet mut raw = [0u8; {size}];",
		*(f"\t\traw[{at + i}] = {byte:#04x};" for i, byte in enumerate(pattern)),
		f"\t\tlet view = crate::{basename}::{_pascal(struct.name)}::new(&raw)",
		f'\t\t\t.expect("{placement.path}: the bytes take a view");',
		f"\t\tassert_eq!(i128::from(view.{_ident(base)}({count - 1})"
		f'.expect("{placement.path}: an element")), {value});',
		"\t}",
		"",
	]


def _decodes_bits(basename: str, struct: ResolvedStruct,
		placement: Placement, enum: bool) -> list[str]:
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
	value  = _signed_value(raw, scalar.bits) if scalar.signed else raw
	extent = struct.layout.size_bytes
	label  = placement.path
	getter = (_composed(f"{placement.name}_bits") if enum
	          else _ident(placement.name))
	return [
		"\t#[test]",
		f"\tfn {c_name(placement.path)}_decodes_a_known_encoding() {{",
		f"\t\t// {scalar.bits} bit(s) at bit {placement.offset_bits}.",
		f"\t\tlet mut raw = [0u8; {extent}];",
		*(f"\t\traw[{at}] = {placed[at]:#04x};" for at in sorted(placed)),
		f"\t\tlet view = crate::{basename}::{_pascal(struct.name)}::new(&raw)",
		f'\t\t\t.expect("{label}: the buffer must take a view");',
		f"\t\tassert_eq!(i128::from(view.{getter}()), {value},",
		f'\t\t\t"{label} does not decode its own bits");',
		"\t}",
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
	kind  = _pascal(struct.name)
	base  = c_name(placement.path[len(struct.name) + 1:])
	test  = re.sub("_+", "_", f"{c_name(struct.name)}_{base}_")
	planted = [*(f"\t\traw[{i}] = {0x41 + i:#04x};" for i in range(3)),
	           *(f"\t\traw[{3 + i}] = {byte:#04x};"
	             for i, byte in enumerate(delim))]
	take = [f"\t\tlet view = crate::{basename}::{kind}::new(&raw)",
	        f'\t\t\t.expect("{placement.path}: the bytes take a view");']
	return [
		"\t#[test]",
		f"\tfn {test}stops_at_its_delimiter() {{",
		f"\t\t// `{placement.path}` runs to its delimiter and stops there.",
		f"\t\tlet mut raw = [0x2eu8; {room}];",
		*planted,
		*take,
		f"\t\tassert_eq!(view.{_composed(base + '_len')}(), 3);",
		f"\t\tassert!(view.{_composed(base + '_terminated')}());",
		"\t}",
		"",
		"\t#[test]",
		f"\tfn {test}reports_a_missing_delimiter() {{",
		f"\t\t// `{placement.path}` says when its delimiter is not there.",
		f"\t\tlet raw = [0x2eu8; {room}];",
		*take,
		f"\t\tassert!(!view.{_composed(base + '_terminated')}());",
		"\t}",
		"",
	]


def _impl_text(module: str, kind: str) -> str:
	"""The emitted `impl` of `kind`, so a check calls only what is there."""
	head  = f"\nimpl<'a> {kind}<'a> {{"
	start = module.find(head)
	if start < 0:
		return ""
	end = module.find("\nimpl", start + len(head))
	return module[start:] if end < 0 else module[start:end]


def _instance(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, module: str) -> list[str]:
	"""One instance of a struct with no worst case (26.1300), C's check:
	every driver given `INSTANCE_COUNT` through the `Mut` view, then each
	run asked its `_offset()` against `instance.plan`'s sum of the chosen
	sizes. Not a nested struct's start, which Rust declines (`DECLINED`):
	its view holds a private slice."""
	held = instance.plan(resolved, struct)
	if isinstance(held, str):
		return []
	kind    = _pascal(struct.name)
	reader  = _impl_text(module, kind)
	writer  = _impl_text(module, f"{kind}Mut")
	setters = [_composed(f"set_{c_name(path)}") for path in held.drivers]
	# The plain setter only: one under a checksum takes the `Dirty` its
	# write marks, which this instance has no place for (ogg's
	# `segment_count`).
	if any(f"fn {setter}(&mut self, value:" not in writer
	       for setter in setters):
		return []
	asks: list[str] = []
	for placement, offset in held.offsets:
		local = placement.path[len(struct.name) + 1:]
		if placement.kind != "field" or "." in local or local in held.drivers:
			continue
		getter = _composed(f"{c_name(local)}_offset")
		if f"fn {getter}(&self)" in reader:
			asks.append(f"\t\tassert_eq!(view.{getter}(), {offset},"
			            f' "{placement.path} does not start at {offset}");')
	if not asks:
		return []
	test = re.sub("_+", "_", f"{c_name(struct.name)}_")
	return [
		"\t#[test]",
		f"\tfn {test}places_its_members_in_one_instance() {{",
		f"\t\t// `{struct.name}` has no worst case: one instance, every",
		f"\t\t// variable member given {instance.INSTANCE_COUNT} elements, in layout order,",
		"\t\t// and each run asked where it starts.",
		f"\t\tlet {'mut ' if setters or held.delimiters else ''}raw"
		f" = [0u8; {held.total}];",
		*(f"\t\traw[{at + index}] = {byte:#04x};"
		  for at, delimiter in held.delimiters
		  for index, byte in enumerate(delimiter)),
		*(line for setter, path in zip(setters, held.drivers) for line in (
			"\t\t{",
			f"\t\t\tlet mut view = crate::{basename}::{kind}Mut::new(&mut raw)",
			f'\t\t\t\t.expect("{struct.name}: the instance takes a view");',
			f"\t\t\tview.{setter}({held.chosen[path]});",
			"\t\t}")),
		f"\t\tlet view = crate::{basename}::{kind}::new(&raw)",
		f'\t\t\t.expect("{struct.name}: the instance takes a view");',
		*asks,
		"\t}",
		"",
	]


def _short_buffer(basename: str, struct: ResolvedStruct) -> list[str]:
	"""One byte short of the minimum must yield no view.

	Section 12.3 calls this the single check everything after it trusts.
	"""
	minimum = struct.layout.size_bytes
	short   = minimum - 1
	name    = c_name(struct.name)
	return [
		"\t#[test]",
		f"\tfn {name}_refuses_a_short_buffer() {{",
		f'\t\t// `{struct.name}` needs {minimum} bytes; {short} must refuse.',
		f"\t\tlet raw = [0u8; {max(short, 1)}];",
		f"\t\tassert!(crate::{basename}::{_pascal(struct.name)}"
		f"::new(&raw[..{short}]).is_err(),",
		f'\t\t\t"{struct.name}: {short} bytes yielded a view");',
		"\t}",
		"",
	]


def _decodes(basename: str, enums: set[str], struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A byte-aligned integer reads the number its bytes mean.

	The expectation is computed here with Python's own `int.from_bytes`
	rather than by the rule the accessor reads with (26.832).
	"""
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.radix is not None:
		return []
	if placement.size_max_bits != placement.size_bits:
		return []
	# An enum-typed field is asked through its `_bits` getter, as the
	# occupies check asks it (26.1286): C has checked one's encoding all
	# along.
	enum = placement.type_name in enums
	if placement.array_count is not None:
		return []
	# A bit field, placed the way C's check places one (26.1307): the
	# pattern's bytes from `placed_bytes`, the map's own bit arithmetic,
	# since `int.from_bytes` has nothing to say about bits. 208 corpus
	# fields were asked in C and nowhere else.
	if placement.offset_bits % BITS_PER_BYTE or placement.size_bits % BITS_PER_BYTE:
		return _decodes_bits(basename, struct, placement, enum)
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
	label  = placement.path
	name   = c_name(placement.path)
	getter = (_composed(f"{placement.name}_bits") if enum
	          else _ident(placement.name))
	return [
		"\t#[test]",
		f"\tfn {name}_decodes_a_known_encoding() {{",
		f"\t\t// {width} byte(s) at {first}, {order} order,"
		f" signed={placement.scalar.signed}. {expected} is what those",
		"\t\t// bytes mean, computed by Python's `int.from_bytes` rather",
		"\t\t// than by the rule the accessor reads with.",
		f"\t\tlet mut raw = [0u8; {extent}];",
		*(f"\t\traw[{first + i}] = {byte:#04x};"
		  for i, byte in enumerate(pattern)),
		"",
		f"\t\tlet view = crate::{basename}::{_pascal(struct.name)}"
		"::new(&raw)",
		f'\t\t\t.expect("{label}: the buffer must take a view");',
		f"\t\tassert_eq!(i128::from(view.{getter}()),"
		f" {expected},",
		f'\t\t\t"{label} does not decode its own bytes");',
		"\t}",
		"",
	]


def _occupies(basename: str, enums: set[str], struct: ResolvedStruct,
		placement: Placement) -> list[str]:
	"""A field occupies exactly the bytes the map claims.

	Each byte of the claim must reach the value and no other byte may,
	asked by flipping every byte of the buffer in turn.
	"""
	if placement.offset_bits is None or placement.kind != "field":
		return []
	if placement.scalar is None or placement.size_max_bits != placement.size_bits:
		return []
	if placement.array_count is not None or placement.radix is not None:
		return []
	# An enum-typed field is asked through its `_bits` getter. The
	# typed getter answers `Option<T>`, which is lossy exactly where this
	# check looks: a zeroed `header.type` names no variant and reads
	# `None`, and so does the byte flipped to 0xFF -- two inputs, one
	# observation -- so comparing `Option`s failed the check, and the
	# field was declined (8727edb7). `_bits` returns the backing bytes
	# whatever they spell (c1729937, two months before the decline), and
	# C, C++ and Python read the raw value too: 38 corpus fields went
	# unchecked in Rust alone (26.1286).
	enum   = placement.type_name in enums
	if not struct.layout.is_byte_sized or struct.layout.size_bytes == 0:
		return []

	extent = struct.layout.size_bytes
	first  = placement.offset_bits // BITS_PER_BYTE
	last   = (placement.offset_bits + placement.size_bits - 1) // BITS_PER_BYTE
	if last >= extent:
		return []

	label  = placement.path
	name   = c_name(placement.path)
	getter = (_composed(f"{placement.name}_bits") if enum
	          else _ident(placement.name))
	kind   = _pascal(struct.name)
	# A float by its bits (26.1421).
	bits   = ".to_bits()" if traverse.float_bits(placement) else ""
	return [
		"\t#[test]",
		f"\tfn {name}_occupies_its_claimed_bytes() {{",
		f"\t\t// {label} claims bytes {first}..{last}. Every byte of the",
		"\t\t// claim must reach it and no other byte may.",
		f"\t\tlet mut raw = [0u8; {extent}];",
		"\t\tlet base = {",
		f"\t\t\tlet view = crate::{basename}::{kind}::new(&raw)",
		f'\t\t\t\t.expect("{label}: a zeroed buffer must take a view");',
		f"\t\t\ti128::from(view.{getter}(){bits})",
		"\t\t};",
		"",
		f"\t\tfor i in 0..{extent} {{",
		"\t\t\traw[i] = !raw[i];",
		"\t\t\tlet moved = {",
		f"\t\t\t\tlet view = crate::{basename}::{kind}::new(&raw)",
		f'\t\t\t\t\t.expect("{label}: the buffer must take a view");',
		f"\t\t\t\ti128::from(view.{getter}(){bits}) != base",
		"\t\t\t};",
		"\t\t\traw[i] = !raw[i];",
		"",
		f"\t\t\tif ({first}..={last}).contains(&i) {{",
		"\t\t\t\tassert!(moved,",
		f'\t\t\t\t\t"{label}: byte {{}} is claimed and does not reach it",'
		" i);",
		"\t\t\t} else {",
		"\t\t\t\tassert!(!moved,",
		f'\t\t\t\t\t"{label}: byte {{}} is not claimed and reaches it",'
		" i);",
		"\t\t\t}",
		"\t\t}",
		"\t}",
		"",
	]


def _round_trip(basename: str, resolved: ResolvedSchema, enums: set[str],
		struct: ResolvedStruct,
		entry: Resolved) -> list[str]:
	"""A field the map calls writable in place round-trips and moves nothing.

	**The gate is two axes, not one.** `mutate = InPlaceFixed` says writing
	moves no bytes; `auth = Covered` says writing leaves a tag stale and
	the backend withholds the plain setter for it (section 14.2), so a
	field can be writable in place and have no setter at all.

	The write goes through the `*Mut` view, which is Rust's whole answer to
	the question the other backends settle with a generation counter: a
	`&mut [u8]` cannot coexist with the `&[u8]` the reading view holds, so
	the borrow checker enforces what `StaleViewError` reports.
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
	# position (26.1306): the setter takes the variant, and the value is
	# read back through `_bits`, which sees it whatever it names.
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

	label  = placement.path
	name   = c_name(placement.path)
	getter = _ident(placement.name)
	# **`_ident` applies to the whole identifier, not to a part of it.**
	# `set_{_ident("type")}` is `set_r#type`, which rustc rejects with
	# "prefix `set_r` is unknown" -- the raw-identifier escape belongs in
	# front of the name it escapes, and `set_type` is not a keyword so it
	# needs none. The vectors port made the mirror of this mistake, using
	# `c_name` where `_ident` was wanted (26.829).
	setter = _composed(f"set_{c_name(placement.name)}")
	kind   = _pascal(struct.name)
	value  = 1 if member is None else member[1]
	if member is not None:
		written = (f"crate::{basename}::{_pascal(placement.type_name or '')}"
		           f"::{_pascal_part(member[0])}")
		getter  = _composed(f"{c_name(placement.name)}_bits")
	else:
		written = "1"
	# A float is written as one and read as its bits (26.1421).
	wide = traverse.float_bits(placement)
	bits = ".to_bits()" if wide else ""
	if wide:
		written = "1.0"
		value   = 0x3F800000 if wide == 32 else 0x3FF0000000000000
	return [
		"\t#[test]",
		f"\tfn {name}_round_trips_in_place() {{",
		f"\t\t// The map calls {label} writable in place.",
		f"\t\tlet mut raw = [0u8; {extent}];",
		"\t\t{",
		f"\t\t\tlet mut view = crate::{basename}::{kind}Mut"
		"::new(&mut raw)",
		f'\t\t\t\t.expect("{label}: a zeroed buffer must take a view");',
		f"\t\t\tview.{setter}({written});",
		"\t\t}",
		"",
		"\t\t// Read back through a FRESH view. The borrow checker is what",
		"\t\t// makes the scope above necessary, and it is Rust's answer to",
		"\t\t// the staleness the other backends report at run time: the",
		"\t\t// `&mut [u8]` cannot coexist with the `&[u8]` a reader holds.",
		"\t\t{",
		f"\t\t\tlet view = crate::{basename}::{kind}::new(&raw)",
		f'\t\t\t\t.expect("{label}: the written buffer must take a view");',
		f"\t\t\tassert_eq!(i128::from(view.{getter}(){bits}), {value},",
		f'\t\t\t\t"{label} did not take {value}");',
		"\t\t}",
		"",
		f"\t\tfor i in 0..{extent} {{",
		f"\t\t\tif ({first}..={last}).contains(&i) {{",
		"\t\t\t\tcontinue;",
		"\t\t\t}",
		"\t\t\tassert_eq!(raw[i], 0,",
		f'\t\t\t\t"writing {label} moved byte {{}}", i);',
		"\t\t}",
		"\t}",
		"",
	]


def _baseline(resolved: ResolvedSchema, struct: ResolvedStruct,
		extent: int, inside: str | None = None) -> list[str] | None:
	"""Statements making a zeroed buffer satisfy every constraint.

	Without it a constraint check is vacuous: a zeroed buffer already
	breaks `must_be_one`, so the check would pass against a validator that
	did nothing (26.838).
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
			writes.extend(f"\t\traw[{at + i}] = {byte:#04x};"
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
			writes.extend(f"\t\traw[{at + i}] = {byte:#04x};"
			              for i, byte in enumerate(run))
			continue

		each = enum_run_bytes(resolved, struct, placement)
		if each:
			around = enclosing_arm(struct, placement)
			if around is not None and around[1].member not in carried:
				continue
			if max(each) >= extent:
				return None
			writes.extend(f"\t\traw[{at}] |= {each[at]:#04x};"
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

		writes.extend(f"\t\traw[{at}] |= {placed[at]:#04x};"
		              for at in sorted(placed) if placed[at])

	return writes


def _break_to(placement: Placement, wrong: int) -> list[str] | None:
	"""Statements setting this member's bits to `wrong`, leaving the rest."""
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

	# A whole byte is written, not masked: `x & 0x00` is clippy's
	# `erasing_op`, which is denied by default (26.1251).
	return [f"\t\traw[{at}] = {placed[at]:#04x};" if mask[at] == 0xFF
	        else f"\t\traw[{at}] = (raw[{at}] & {0xFF ^ mask[at]:#04x})"
	             f" | {placed[at]:#04x};"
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

	return [f"\t\t// Select the arm this member is in:"
	        f" {variant.discriminant} = {arm.value}.",
	        *(f"\t\traw[{at}] = {placed[at]:#04x};" if mask[at] == 0xFF
	          else f"\t\traw[{at}] = (raw[{at}] & {0xFF ^ mask[at]:#04x})"
	               f" | {placed[at]:#04x};"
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

	return [f"\t\t// Version {max(versioned)}, so every versioned member is"
	        " here.",
	        *(f"\t\traw[{at}] = {placed[at]:#04x};"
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
		lines += ["\t\t// Every constraint satisfied, so the refusal below",
		          "\t\t// is about the field this breaks and nothing else.",
		          *base]
	if reach:
		lines += reach
	if select:
		lines += select
	return lines


def _constraint(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement, extent: int,
		suffix: str, note: list[str], wrong: int, broke: str,
		broken: list[str] | None = None) -> list[str] | None:
	"""The shape every constraint check here has.

	Acquire, satisfy everything, `validate` must accept, break one field,
	`validate` must refuse. Written once because three copies of "accept
	then refuse" are three chances to leave out the accept, which is the
	half that gives the refusal its meaning.
	"""
	prelude = _prelude(resolved, struct, placement, extent)
	if prelude is None:
		return None
	# `broken` given rather than derived, for a pinned byte RUN: there is
	# no number to place into its bits, so the caller writes a byte that
	# begins none of the admitted pins. Everything else about the shape is
	# what this function exists to keep in one place.
	broken = broken if broken is not None else _break_to(placement, wrong)
	if broken is None:
		return None

	label = placement.path
	name  = c_name(placement.path)
	kind  = _pascal(struct.name)
	return [
		"\t#[test]",
		f"\tfn {name}_{suffix}() {{",
		*note,
		f"\t\tlet mut raw = [0u8; {extent}];",
		*prelude,
		"",
		"\t\t// The control: without it a refusal below proves nothing, a",
		"\t\t// buffer the schema already refuses refusing whatever this",
		"\t\t// wrote into it.",
		"\t\t{",
		f"\t\t\tlet view = crate::{basename}::{kind}::new(&raw)",
		f'\t\t\t\t.expect("{label}: the baseline must take a view");',
		"\t\t\tview.validate()",
		f'\t\t\t\t.expect("{label}: the baseline must validate");',
		"\t\t}",
		"",
		f"\t\t// {broke}",
		*broken,
		"",
		"\t\t{",
		f"\t\t\tlet view = crate::{basename}::{kind}::new(&raw)",
		f'\t\t\t\t.expect("{label}: the broken buffer must take a view");',
		"\t\t\tassert!(view.validate().is_err(),",
		f'\t\t\t\t"{label}: a value the schema forbids was accepted");',
		"\t\t}",
		"\t}",
		"",
	]


def _reserved(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
	"""A reserved field holds what its policy says (section 8.8)."""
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
		# (26.1310); the pin path skips reserved members.
		return _pinned_run(basename, resolved, struct, placement, extent,
		                   "preamble_is_enforced")
	if placement.offset_bits + placement.size_bits > extent * BITS_PER_BYTE:
		return []
	if inside_an_unresolved_arm(struct, placement) \
			or at_no_one_offset(placement):
		return []

	wrong = 0 if policy == "must_be_one" else (1 << placement.size_bits) - 1
	return _constraint(
		basename, resolved, struct, placement, extent,
		f"{policy}_is_enforced",
		[f"\t\t// {placement.path} is reserved [{policy}]. Section 8.8:",
		 "\t\t// reserved bits are malleability control, not pedantry."],
		wrong, f"{placement.path} declares {policy}.") or []


def _pinned_run(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int, kind: str = "must_eq_is_enforced") -> list[str]:
	"""A pinned byte run, broken by a byte that begins none of its pins.

	**A number cannot break one.** `"BM"` has no integer to increment, and
	a schema admitting several alternatives needs a byte outside every one
	of them. `--target c` records why that beats writing all-ones:
	all-ones is right for `\r\n` by luck and vacuous for a preamble
	pinned to 0xffff.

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
		basename, resolved, struct, placement, extent,
		kind,
		[f"\t\t// {placement.path} is pinned, to one of: {shown}.",
		 "\t\t// A value the schema does not admit has to be refused on",
		 "\t\t// parse (section 8.8), and a run is broken by a byte that",
		 "\t\t// begins none of the pins rather than by arithmetic."],
		0, f"{placement.path}: the byte below begins none of its pins.",
		broken=[f"\t\traw[{at}] = {wrong:#04x};"]) or []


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
	return _constraint(
		basename, resolved, struct, placement, extent, f"{kind}_is_enforced",
		[f"\t\t// {placement.path} holds bytes of its `[chars]` class, and a",
		 "\t\t// byte outside it is refused (26.1099, 26.1495)."]
		if kind == "class" else
		[f"\t\t// {placement.path} holds a word of its `[matches]` grammar,",
		 "\t\t// and a run that cannot be one is refused (26.1497)."],
		0, f"{placement.path}: the byte below "
		+ ("is outside its class." if kind == "class"
		   else "begins no word of its grammar this long."),
		broken=[f"\t\traw[{at}] = {wrong:#04x};"]) or []


def _must_eq(basename: str, resolved: ResolvedSchema,
		struct: ResolvedStruct, placement: Placement,
		extent: int) -> list[str]:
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
		return _class_run(basename, resolved, struct, placement, extent)
	if must is None and not (run and placement.kind != "reserved"):
		return []
	if must is not None and must.value is None:
		return []
	if run and placement.kind != "reserved":
		return _pinned_run(basename, resolved, struct, placement, extent)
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
	return _constraint(
		basename, resolved, struct, placement, extent, "must_eq_is_enforced",
		[f"\t\t// {placement.path} is pinned to {demanded}. A value the",
		 "\t\t// schema does not admit has to be refused on parse (8.8)."],
		wrong,
		f"{placement.path} is pinned to {demanded}; {wrong} is not.") or []


def _enum(basename: str, schema: ast.Schema, resolved: ResolvedSchema,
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

	return _constraint(
		basename, resolved, struct, placement, extent,
		"rejects_a_value_no_member_names",
		[f"\t\t// {placement.path} is a `{placement.type_name}`, which",
		 "\t\t// rejects unknown values (8.7). A field declared to admit a",
		 "\t\t// handful that takes all 256 is not the field described."],
		unknown,
		f"{unknown} names no member of `{placement.type_name}`.") or []


def generate(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, prefix: str = "situ") -> str:
	"""The capability map held to the Rust accessors, as a test crate root."""
	refuse_only_arguments(schema, resolved)

	enums  = {decl.name for decl in schema.enums()}
	bodies: list[str] = []
	module: str | None = None

	for struct in resolved.structs.values():
		if takes_arguments(struct):
			continue
		if struct.layout.register is not None:
			# A bus transaction, with no view to acquire: its own kind.
			bodies.extend(_register_checks(basename, struct))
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

		bodies.extend(_short_buffer(basename, struct))
		for entry in own_entries(struct):
			if data_sized(entry.placement):
				continue
			bodies.extend(_occupies(basename, enums, struct,
			                        entry.placement))
			bodies.extend(_round_trip(basename, resolved, enums, struct, entry))
			bodies.extend(_decodes(basename, enums, struct, entry.placement))
		for entry in own_entries(struct):
			bodies.extend(_delimited(basename, struct, entry.placement))
			bodies.extend(_stride(basename, struct, entry.placement))
		for entry in struct.entries:
			bodies.extend(_reserved(basename, resolved, struct,
			                        entry.placement, extent))
			bodies.extend(_must_eq(basename, resolved, struct,
			                       entry.placement, extent))
			bodies.extend(_enum(basename, schema, resolved, struct,
			                    entry.placement, extent))
		if module is None:
			from situc.codegen.rust import generate as generate_rs
			module = generate_rs(schema, resolved, basename).module
		bodies.extend(_covered_writes(basename, schema, resolved, struct,
		                              module, extent))
		bodies.extend(_dirty_mask(basename, schema, struct))
		bodies.extend(_spans(basename, schema, resolved, struct, module, extent))
		bodies.extend(_gates(basename, schema, struct, module, extent))
		if worst_case(resolved, struct) is None:
			bodies.extend(_instance(basename, resolved, struct, module))

	framed    = _framing(basename, resolved)
	related   = _relations(basename, schema, resolved)
	conversed = _conversations(basename, schema, resolved)
	bodies.extend(framed + related + conversed)

	def uses(lines: list[str]) -> bool:
		return any(line.strip() == "#[test]" for line in lines)

	emitted = len(CHECK_KINDS) - len(DECLINED)
	lines = [
		f"// Generated by situ {__version__} from {basename}.situ"
		" -- do not edit.",
		"//",
		"// Capability-conformance checks over the Rust accessors: the",
		"// accessors held to the map they were generated beside.",
		"//",
		"//     rustc --edition 2021 --test " f"{basename}_checks.rs",
		"//",
		"// The arithmetic is shared with the other three backends -- which",
		"// value a member must hold, where its bytes land, which arm a",
		"// message carries -- so none of them can disagree about the",
		"// question, only about how its language spells the answer.",
		"//",
		f"// {emitted} of the {len(CHECK_KINDS)} kinds:",
		"//",
		*(f"//   - {kind}" for kind in CHECK_KINDS
		  if kind not in DECLINED),
		"//",
		f"// The {len(DECLINED)} it does not, and why -- said rather than",
		f"// left out, because a reader of {emitted} would otherwise take",
		f"// them for {len(CHECK_KINDS)}:",
		"//",
		*(f"//   - {kind}: {why}" for kind, why in sorted(DECLINED.items())),
		"//",
		"// What each kind declines for a particular member it says where",
		"// that member would have been checked.",
		"",
		"mod situ_rt;",
		*schema_module(basename),
		# Each layer only where a check reaches it: each is its own
		# `--layer`, and a crate naming one the caller did not build does
		# not compile (26.1313).
		# `dead_code` allowed on each: the suite calls the part of a layer
		# it checks, and a table's `peek` or `key` it does not.
		*(["#[allow(dead_code)]", f"mod {basename}_frame;"]
		  if uses(framed) else []),
		*(["#[allow(dead_code)]", f"mod {basename}_relate;"]
		  if uses(related) else []),
		*(["#[allow(dead_code)]", f"mod {basename}_converse;"]
		  if uses(conversed) else []),
		"",
		"#[cfg(test)]",
		"mod checks {",
		*(bodies if bodies else [
			"\t#[test]",
			"\tfn nothing_here_takes_a_view() {",
			"\t\t// Every struct in this schema is a register, or none has",
			"\t\t// a minimum extent, so there is nothing to acquire a view",
			"\t\t// over and no check applies.",
			"\t\t//",
			"\t\t// Said as a test rather than left as an empty module: a",
			"\t\t// crate of no tests passes as loudly as one that checked",
			"\t\t// everything, and `example/register` and",
			"\t\t// `example/protobuf` are both.",
			"\t}",
			"",
		]),
		"}",
	]
	return clippy_allowed("\n".join(lines) + "\n")

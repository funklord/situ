"""Generate a fuzz harness per parseable struct.

Parse safety is the top risk in a protocol parser (project.md section 20.3), and
a harness the schema author has to write themselves is a harness that does not
get written. This one is derived from the layout, so it exercises every accessor
the schema has without anybody maintaining a list.

The entry point is libFuzzer's, because that is what the CI in section 22 runs.
A standalone `main` reading stdin is emitted alongside it under
`SITU_FUZZ_STANDALONE`, so the harness can be compiled and smoke-tested with a
plain compiler -- a harness nobody can build is the other way this rots.
"""

from __future__ import annotations

from situc.codegen import argued_sides, arguments, refuse_parameters
from situc import __version__

from collections.abc import Mapping

from situc import ast, relation, traverse
from situc.codegen.c.names import c_name, ident, macro
from situc.layout import BITS_PER_BYTE, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import (
	arm_members, data_sized, has_computable_extent,
	indexed_elements, own_entries,
	is_varint_run,
	offset_unresolvable,
)
from situc.types import ScalarKind


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> str:
	# A register is a bus transaction, not bytes off a wire: it has no view,
	# no `validate`, and its accessors take a device handle rather than one.
	# `gen-dissector` has excluded them since it was written and this did not,
	# which cost nothing while no register schema was fuzzed.
	# `size_bytes > 0` was here too, and it dropped the one schema whose
	# whole point is a construct nothing else in the tree has:
	# `example/protobuf` is a bare `tlv` region, so its minimum size is zero
	# and it was filtered out of fuzzing entirely. The harness still compiled,
	# still ran under the smoke test, and exercised nothing -- 16 million
	# executions at coverage 1, which is what an empty `LLVMFuzzerTestOneInput`
	# looks like from the outside. A struct with nothing to read is skipped
	# below, where that is decided by what it reads rather than by a bound.
	fuzzable = [struct for struct in resolved.structs.values()
	            if struct.layout.is_byte_sized
	            and struct.layout.register is None
	            and not (struct.layout.is_fixed_size
	                     and struct.layout.size_bytes == 0)]

	# A `parameter` is an argument the caller supplies rather than bytes in
	# the message (0050), and this harness has nothing but the fuzzer's
	# bytes. Every accessor whose arithmetic reaches the argument takes it
	# as a trailing parameter and the argument itself gets no accessor at
	# all (26.397), so a harness over such a struct calls functions with the
	# wrong arity and one that does not exist -- which is a compile error
	# rather than a wrong byte, and still a harness nobody can build.
	#
	# Skipped per struct rather than declining the file, which is what this
	# generator did until now: the corpus is meant to carry every construct
	# so that gates can fail on it, and a whole-file refusal turns a
	# `parameter` in `edges.situ` into four red sweeps rather than a gap
	# being filled (26.402).
	declined = [struct for struct in fuzzable if arguments(struct)]
	structs  = [struct for struct in fuzzable if not arguments(struct)]

	relation_lines, relation_names = _relation_harnesses(schema, resolved, prefix)
	held_lines, held_names = _reassembly_harnesses(schema, resolved, prefix)
	relation_lines += held_lines

	if declined and not structs and not relation_names and not held_names:
		# The skip above emptied the harness, and an empty harness is the
		# one failure this file already knows by heart: `example/protobuf`
		# was filtered out entirely and the result compiled, ran under the
		# smoke test and exercised nothing -- 16 million executions at
		# coverage 1. So the whole-schema refusal stays, fired only where
		# there is nothing left to fuzz. One message rather than a second
		# spelling of it, for `refuse_parameters`' own reason.
		refuse_parameters(schema)

	# The harnesses first: whether the sink is needed is a question about what
	# they read, and a `static` function nobody calls is `-Werror` under
	# `-Wunused-function`. A schema of nothing but `tlv` regions reads no
	# scalar at all, and the harness did not compile -- which nobody saw,
	# because that schema was not one of the two built here.
	# What the headers this harness compiles against actually declare
	# (26.575). Asked once per schema rather than per member, and asked of
	# the headers rather than inferred from the placements: the emitter now
	# declines accessors this file's branches would still have named.
	from situc.codegen.c.declared import declared as _declared
	named = _declared(schema, resolved, basename)

	# Which varint types are signed, because a run of them hands its
	# element out through an `int64_t *` and an unsigned one through a
	# `uint64_t *`. Asked of the declarations here rather than guessed at
	# the member, since a `Placement` carries the varint's NAME and not its
	# transform, and a harness that declares the wrong out-parameter is a
	# call the header does not match (26.683).
	signed = frozenset(
		decl.name for decl in schema.varints()
		if decl.transform is ast.VarintTransform.ZIGZAG)

	bodies: list[str] = []
	for struct in structs:
		bodies.extend(_harness(struct, prefix, resolved, named, signed))

	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * A fuzz harness over every parseable struct in the schema. Build it",
		" * with a sanitizer and a fuzzing engine:",
		" *",
		f" *   clang -g -O1 -fsanitize=fuzzer,address -I. {basename}_fuzz.c \\",
		f" *       {basename}.c situ.c -o {basename}_fuzz",
		" *",
		" * or standalone, to check it still builds:",
		" *",
		f" *   cc -DSITU_FUZZ_STANDALONE -I. {basename}_fuzz.c {basename}.c \\",
		f" *       situ.c -o {basename}_fuzz",
		" */",
		"",
		"#include <stddef.h>",
		"#include <stdint.h>",
		"#include <stdlib.h>",
		"#include <string.h>",
		"",
		f'#include "{basename}.h"',
		"",
	]

	if any("situ_fuzz_sink(" in line
	       for line in bodies + relation_lines):
		lines.extend([
			"/* Keeps the reads below from being optimised away. Declared before",
			" * the harnesses that call it, since C is a one-pass language. */",
			"static volatile uint64_t situ_fuzz_black_hole;",
			"",
			"static void situ_fuzz_sink(uint64_t value)",
			"{",
			"\tsitu_fuzz_black_hole = value;",
			"}",
			"",
		])

	if relation_names:
		# Stated here rather than discovered at the first build: the predicate
		# is rung 3's output, so this file needs what `--layer relate` emits.
		lines.insert(lines.index(f'#include "{basename}.h"') + 1,
		             f'#include "{basename}_relate.h"\t/* situc build --layer relate */')
	if held_names:
		# The table is rung 5's output, so this needs `--layer converse`.
		lines.insert(lines.index(f'#include "{basename}.h"') + 1,
		             f'#include "{basename}_reassemble.h"\t/* situc build --layer converse */')

	lines.extend(_declined_notes(declined))
	lines.extend(bodies)
	lines.extend(relation_lines)
	lines.extend(_entry_point(structs, basename, prefix, relation_names,
	                          held_names))
	lines.extend(_standalone(basename))
	return "\n".join(lines) + "\n"


def _declined_notes(declined: list[ResolvedStruct]) -> list[str]:
	"""Say in the file which structs got no harness, and why.

	A silent absence is what the `example/protobuf` comment above is about:
	the harness that fuzzed air looked exactly like one that had nothing to
	fuzz. A reader wondering why their struct is not in the switch gets the
	answer from the artifact rather than from the generator's source.

	Worded as `No harness for ...`, which is what a relation with no
	constant key offset already says a few hundred lines down.
	"""
	lines: list[str] = []
	for struct in declined:
		named = ", ".join(f"`{held.name}`" for held in arguments(struct))
		lines += [
			"",
			f"/* No harness for {struct.name}: it takes {named}, an argument the",
			" * caller supplies rather than bytes in the message, and this harness",
			" * has only the fuzzer's bytes (decision 0050). */",
		]
	return lines


def _harness(struct: ResolvedStruct, prefix: str,
		resolved: ResolvedSchema,
		declared: frozenset[str] = frozenset(),
		signed: frozenset[str] = frozenset()) -> list[str]:
	"""Read every field of one struct and discard the results.

	The reads are what matter: an out-of-bounds accessor, a bit extraction that
	runs off the end of the buffer, or a validate that reads before it checks
	will trip the sanitizer here. The values are deliberately unused, funnelled
	through a volatile sink so the optimiser cannot delete the loads.
	"""
	if struct.layout.is_fixed_size:
		lines = _fixed_preamble(struct, prefix)
	else:
		lines = _variable_preamble(struct, prefix)

	lines += [
		"",
		"\t/* Validation must be safe on arbitrary bytes: it is the first thing",
		"\t * a parser runs and the last thing an attacker controls. */",
		f"\t(void){ident(prefix, struct.name, 'validate')}(view);",
		"",
	]

	reads = _reads(struct, prefix, resolved, declared, signed)
	if reads:
		lines.extend(reads)
	else:
		lines.append("\t(void)view;")

	# After every read, because these WRITE. The erasers were the one family
	# of accessor this harness never called, and its docstring says it
	# "exercises every accessor the schema has without anybody maintaining a
	# list" -- which was a claim about how the walk is derived rather than a
	# fact about what it reaches. They are also the only accessors that write
	# a span the DATA chose, which makes them the ones a fuzzer most wants:
	# C's erased what the wire asked for without clamping it (26.316).
	lines.extend(_erases(struct, prefix))

	if not struct.layout.is_fixed_size:
		lines.append("\tfree(buf);")
	lines.extend(["}", ""])
	return lines


def _fixed_preamble(struct: ResolvedStruct, prefix: str) -> list[str]:
	size = macro(prefix, struct.name, "SIZE_FIXED")
	return [
		f"static void fuzz_{c_name(struct.name)}(const uint8_t *data, size_t size)",
		"{",
		"\tsitu_msg_t  msg;",
		"\tsitu_view_t view;",
		f"\tuint8_t     buf[{size}];",
		"",
		f"\tif (size < {size}) {{",
		"\t\treturn;",
		"\t}",
		"",
		f"\tmemcpy(buf, data, {size});",
		f"\tsitu_msg_init(&msg, buf, {size});",
		"",
		f"\tif ({ident(prefix, struct.name, 'view')}(&msg, 0, &view) != SITU_OK) {{",
		"\t\treturn;",
		"\t}",
	]


#: How much of the fuzzer's input an unbounded struct is given, and the ceiling
#: on what a bounded one may ask for.
#:
#: There is no `SIZE_MAX` for an unbounded struct, and the harness has to
#: declare a buffer.
#: Large enough that a scan or a length field has somewhere to run, small
#: enough that a corpus entry stays a size a fuzzer will actually generate.
UNBOUNDED_EXTENT = 4096


def _variable_preamble(struct: ResolvedStruct, prefix: str) -> list[str]:
	"""A struct with no single size, which is most of the interesting ones.

	This is what the harness could not do at all: it declared
	`buf[SITU_X_SIZE_FIXED]` for every struct, and that macro is emitted only
	where a struct has one size. So `gen-fuzz` produced C that did not compile
	for exactly the structs most likely to have a parsing bug -- anything with
	a length field, a `[remaining]` tail, or a delimiter -- and nothing
	noticed, because the only harness the build compiles is over a
	fixed-size schema.

	The extent is the fuzzer's own input length rather than a constant, which
	is also better fuzzing: the length that reaches the bounds check is one
	the fuzzer chose and can shrink.
	"""
	# A bounded struct gets its own bound, unless the bound is one no stack
	# will hold: a member sized by a 64-bit varint has a worst case of 2^64-1
	# bytes, and `uint8_t buf[SITU_X_SIZE_MAX]` for that is a constant too
	# large for its type before it is an allocation nobody can make. The
	# fuzzer's own input length is what reaches the bounds check either way.
	most = struct.layout.size_max_bytes
	cap  = (macro(prefix, struct.name, "SIZE_MAX")
	        if most is not None and most <= UNBOUNDED_EXTENT
	        else str(UNBOUNDED_EXTENT))
	least = macro(prefix, struct.name, "SIZE_MIN")

	# Skipped where the minimum is zero, for the reason the accessors skip it:
	# `size < 0u` is always false and `-Wtype-limits` says so under `-Werror`.
	# A bare `tlv` region is exactly that struct, and it reached here the day
	# the zero-minimum ones stopped being filtered out of fuzzing.
	floor = [] if struct.layout.size_bytes == 0 else [
		f"\tif (size < {least}) {{",
		"\t\treturn;",
		"\t}",
		"",
	]

	return [
		f"static void fuzz_{c_name(struct.name)}(const uint8_t *data, size_t size)",
		"{",
		"\tsitu_msg_t  msg;",
		"\tsitu_view_t view;",
		"\tuint8_t    *buf;",
		"\tuint32_t    extent;",
		"",
		*floor,
		"\t/* As much of the input as fits. The extent that reaches the bounds",
		"\t * check is then one the fuzzer chose, and one it can shrink. */",
		f"\textent = size < {cap} ? (uint32_t)size : (uint32_t){cap};",
		"\tif (extent == 0u) {",
		"\t\treturn;",
		"\t}",
		"",
		"\t/* Allocated to the EXTENT, not to the struct's maximum. A",
		"\t * `buf[SIZE_MAX]` holds the frame and a tail of slack, so an",
		"\t * accessor running past the frame lands in that slack and no",
		"\t * sanitizer says anything: measured, an unclamped eraser wrote",
		"\t * 194 bytes past a six-byte frame into a 258-byte buffer and",
		"\t * ASan stayed silent, while the same code over a six-byte",
		"\t * allocation tripped it at once. Past the frame has to be past",
		"\t * the allocation or this harness can only see the overruns that",
		"\t * are bigger than the struct. */",
		"\tbuf = (uint8_t *)malloc(extent);",
		"\tif (buf == NULL) {",
		"\t\treturn;",
		"\t}",
		"\tmemcpy(buf, data, extent);",
		"\tsitu_msg_init(&msg, buf, extent);",
		"",
		f"\tif ({ident(prefix, struct.name, 'view')}(&msg, 0, extent, &view)"
		" != SITU_OK) {",
		"\t\tfree(buf);",
		"\t\treturn;",
		"\t}",
	]


#: Emitted where a sealed region holds a member in a shape this does not
#: know how to reach. Nothing in the corpus produces it, and a test asserts
#: that -- so a new shape appearing inside a region is a failing test rather
#: than a member that quietly stops being fuzzed, which is how the erasers
#: came to be missing for as long as they were.
UNREACHED = "UNREACHED interior shape"


def _declares_any(struct: ResolvedStruct, placement: Placement,
		prefix: str, declared: frozenset[str]) -> bool:
	"""Whether the headers declare ANY accessor for this member.

	Any rather than a particular one, because which accessor a member gets
	is the emitter's business and the branches below already know that. The
	only question here is whether the emitter wrote anything at all: one it
	declined has no accessor under any affix, and one it emitted has at
	least one.

	Over the prefix rather than a guessed name, so a shape whose accessor
	is spelled in a way this file has not met still answers yes and reaches
	the branches -- the direction that fails safely, since a false yes is
	caught by the branch naming something the header lacks and reported by
	the test that compares calls against declarations.
	"""
	local = c_name(placement.path[len(struct.name) + 1 :])
	return any(name.startswith(ident(prefix, struct.name, local, ""))
	           for name in declared)


def _interior_member(struct: ResolvedStruct, placement: Placement,
		prefix: str, on: str, tab: str) -> list[str]:
	"""One member inside a region, read through `on`.

	`on` is the gate where the region has one and the view where it does not,
	which is the only difference between the two cases: a gate is a struct
	holding the same view, so every accessor below is the same accessor with
	a different first argument.

	The four shapes are the corpus's, enumerated by reading the emitted
	header for all ten interior members rather than inferred from the
	placement -- a `u16` run has `_count` and `_get(gate, i)` where a `u8`
	run has `_len` and `_ptr`, and guessing that wrong is a call to a
	function the header does not declare.
	"""
	local  = c_name(placement.path[len(struct.name) + 1 :])
	scalar = placement.scalar

	# A varint, which is the fifth shape and the one worth fuzzing most of
	# the four above it (26.575): its width is in its own continuation bits,
	# so the bytes decide how far the decode reads, and `_get` is the only
	# accessor on this type that can fail. A varint has no `scalar` -- its
	# width is in the data -- so it fell to the UNREACHED note below, and
	# `test_no_schema_has_an_interior_shape_the_harness_cannot_reach` is
	# what refuses that rather than letting the member quietly stop being
	# fuzzed.
	if placement.varint is not None:
		get   = ident(prefix, struct.name, local, "get")
		width = ident(prefix, struct.name, local, "len")
		return [
			f"{tab}{{",
			f"{tab}\tuint64_t decoded = 0;",
			"",
			f"{tab}\tsitu_fuzz_sink((uint64_t){width}({on}));",
			f"{tab}\tif ({get}({on}, &decoded) == SITU_OK) {{",
			f"{tab}\t\tsitu_fuzz_sink(decoded);",
			f"{tab}\t}}",
			f"{tab}}}",
		]

	if scalar is None:
		return [f"{tab}/* {UNREACHED}: {placement.path} (no scalar) */"]

	# A constant-count byte array: one pointer, and it is NULL when the
	# offset the message chose puts it outside the frame. Dereferencing it
	# anyway is what `_reads` records costing it a crash at -O1.
	if placement.array_count is not None and scalar.bits == BITS_PER_BYTE:
		ptr = ident(prefix, struct.name, local, "ptr")
		return [
			f"{tab}{{",
			f"{tab}\tconst uint8_t *reached = {ptr}({on});",
			"",
			f"{tab}\tif (reached != NULL) {{",
			f"{tab}\t\tsitu_fuzz_sink((uint64_t)*reached);",
			f"{tab}\t}}",
			f"{tab}}}",
		]

	if data_sized(placement) and scalar.bits == BITS_PER_BYTE:
		length = ident(prefix, struct.name, local, "len")
		ptr    = ident(prefix, struct.name, local, "ptr")
		return [
			f"{tab}{{",
			f"{tab}\tconst uint32_t n = {length}({on});",
			"",
			f"{tab}\tsitu_fuzz_sink((uint64_t)n);",
			f"{tab}\tif (n > 0u) {{",
			f"{tab}\t\tsitu_fuzz_sink((uint64_t){ptr}({on})[n - 1u]);",
			f"{tab}\t}}",
			f"{tab}}}",
		]

	# A run of wider scalars: no pointer, because the elements are not
	# bytes. `_count` is how many, `_get` is one of them.
	if data_sized(placement):
		count = ident(prefix, struct.name, local, "count")
		get   = ident(prefix, struct.name, local, "get")
		return [
			f"{tab}{{",
			f"{tab}\tconst uint32_t n = {count}({on});",
			f"{tab}\tuint32_t i;",
			"",
			f"{tab}\tsitu_fuzz_sink((uint64_t)n);",
			f"{tab}\tfor (i = 0u; i < n; i++) {{",
			f"{tab}\t\tsitu_fuzz_sink({_word(placement, f'{get}({on}, i)')});",
			f"{tab}\t}}",
			f"{tab}}}",
		]

	if placement.array_count is not None:
		count = macro(prefix, struct.name, local, "COUNT")
		get   = ident(prefix, struct.name, local, "get")
		return [
			f"{tab}{{",
			f"{tab}\tuint32_t i;",
			"",
			f"{tab}\tfor (i = 0u; i < {count}; i++) {{",
			f"{tab}\t\tsitu_fuzz_sink({_word(placement, f'{get}({on}, i)')});",
			f"{tab}\t}}",
			f"{tab}}}",
		]

	read = f"{ident(prefix, struct.name, local, 'get')}({on})"
	return [f"{tab}situ_fuzz_sink({_word(placement, read)});"]


def _word(placement: Placement, read: str) -> str:
	"""What a getter handed back, as the integer the sink takes.

	A float is compared rather than converted: out of a `uint64_t`'s range
	the conversion is undefined, and UBSan stopped the harness at the first
	negative one (26.1892).
	"""
	scalar = placement.scalar
	if scalar is not None and scalar.kind is ScalarKind.FLOAT:
		return f"({read} > 0) ? 1u : 0u"
	return f"(uint64_t){read}"


def _sealed_read(struct: ResolvedStruct, region: Placement,
		prefix: str,
		declared: frozenset[str] = frozenset()) -> list[str]:
	"""Open a sealed region and read what it protects.

	Nothing reached these before. The interior members are not in
	`own_entries` -- they belong to the region, not to the struct -- so the
	walk never saw them, and the region itself fell through to "no sub-view
	to reach through". Measured across the corpus: 13 members behind a
	verified gate, and `keystore`'s `secret_key` appeared nowhere in its own
	harness.

	**`verified` is 1, and that is the decision this makes.** The gate exists
	to refuse an unverified interior, and the generated `_open` does exactly
	that and nothing else -- the tag is never computed here, so passing 0
	only exercises a two-line refusal that `test_packet.c` already covers by
	hand. What is worth fuzzing is the parsing on the far side, which is
	reachable no other way and which runs on bytes an attacker chose whenever
	they hold a key or a forgery succeeds. Passing 1 is not a claim that the
	tag verified; it is the harness declining to test the gate in order to
	test what the gate protects.
	"""
	interiors = [entry.placement for entry in struct.entries
	             if entry.placement.sealed_by == region.sealed_by
	             and entry.placement.path != region.path
	             and entry.placement.kind != "element"]
	if not interiors:
		return []

	local   = c_name(region.path[len(struct.name) + 1 :])
	secrets = [p for p in interiors
	           if any(attr.name == "secret" for attr in p.attrs)]

	if region.unverified_ok:
		# `[unverified_ok]`: the interior is readable without a gate, so its
		# accessors take the view like any other member's.
		lines = [f"\t/* {region.path}: readable unverified, so no gate. */"]
		for placement in interiors:
			if declared and not _declares_any(struct, placement,
			                                  prefix, declared):
				lines.append(f"\t/* No read for {placement.path}: this"
				             " build declares no accessor for it. */")
				continue
			lines.extend(_interior_member(struct, placement, prefix,
			                              "view", "\t"))
		for placement in secrets:
			lines.append(f"\t{ident(prefix, struct.name, c_name(placement.path[len(struct.name) + 1 :]), 'zeroize')}(view);")
		return lines

	gate_type = ident(prefix, struct.name, local, "t")
	opener    = ident(prefix, struct.name, local, "open")
	lines = [
		"\t{",
		f"\t\t{gate_type} gate;",
		"",
		"\t\t/* Verified, because the gate is not the subject: `_open`",
		"\t\t * checks the flag and copies the view, and refusing is two",
		"\t\t * lines the hand-written tests already cover. The parsing on",
		"\t\t * the far side is reachable no other way, and it runs on",
		"\t\t * bytes somebody chose. */",
		f"\t\tif ({opener}(view, 1, &gate) == SITU_OK) {{",
	]
	for placement in interiors:
		if declared and not _declares_any(struct, placement, prefix,
		                                  declared):
			lines.append(f"\t\t\t/* No read for {placement.path}: this"
			             " build declares no accessor for it. */")
			continue
		lines.extend(_interior_member(struct, placement, prefix,
		                              "gate", "\t\t\t"))
	if secrets:
		lines.append("")
		lines.append("\t\t\t/* Last, because these write. */")
		for placement in secrets:
			member = c_name(placement.path[len(struct.name) + 1 :])
			lines.append(
				f"\t\t\t{ident(prefix, struct.name, member, 'zeroize')}(gate);")
	lines.extend(["\t\t}", "\t}"])
	return lines


def _erases(struct: ResolvedStruct, prefix: str) -> list[str]:
	"""Call every `[secret]` member's eraser, last.

	Gated members are skipped: an interior sealed behind a verified tag takes
	a gate this harness never opens, so its accessors are not callable from
	here at all -- which is why `keystore`'s `secret_key` appears nowhere in
	its harness. That is a wider gap than the erasers and belongs to whoever
	teaches this to open a gate.
	"""
	lines: list[str] = []
	for entry in own_entries(struct):
		placement = entry.placement
		if not any(attr.name == "secret" for attr in placement.attrs):
			continue
		if placement.sealed_by is not None and not placement.unverified_ok:
			continue

		local = c_name(placement.path[len(struct.name) + 1 :])
		if not lines:
			lines.append("")
			lines.append("\t/* Last, because these write. The span an eraser")
			lines.append("\t * clears is the one the data declares, so a")
			lines.append("\t * missing clamp is an out-of-frame write here. */")
		lines.append(f"\t{ident(prefix, struct.name, local, 'zeroize')}(view);")
	return lines


def _arm_reads(struct: ResolvedStruct, placement: Placement, prefix: str,
		resolved: ResolvedSchema, declared: frozenset[str]) -> list[str]:
	"""Every arm of a variant, through the accessor its shape gets.

	`own_entries` drops a dotted path, so an arm member never reached the
	walk on its own and this harness had asked about none of them -- the
	same gap the sealed interiors had, one family over (26.318). It is why
	`dnsname`'s `label.body.pointer_low` read a byte past a one-byte frame
	for as long as it did: the C harness could not call it, and the defect
	surfaced only when the C++ backend got a harness built from the
	differential's driver, which does probe arms (26.325).

	The shapes are those `_arm_member` emits, in its order, so this
	names an accessor exactly when that one wrote it. Anything else gets no
	call rather than a guess -- a harness naming a function the backend
	declined to emit is a build failure across every schema, which is a
	loud way to learn the dispatch has a fifth branch.
	"""
	# An arm behind a member nobody can measure has no accessor (26.1415).
	if offset_unresolvable(resolved.structs, struct, placement):
		return []

	lines: list[str] = []
	for _arm, member in arm_members(struct, placement):
		if member is None:
			continue
		scalar = member.scalar
		if traverse.keeps_its_accessors(resolved.structs, member):
			lines.extend(_carried_read(struct, member, prefix, resolved))
			continue
		local  = c_name(member.path[len(struct.name) + 1 :])

		# 0. A DELIMITED arm, ahead of the scalar branch it otherwise
		# satisfies. `u8 line[] until "\n"` has a `scalar` and no
		# `array_count`, so it took that branch and this harness named a
		# one-byte getter the backend emits no such thing for -- three
		# arms in `edges.situ` and a build failure in all three, which
		# nothing reported because `make test` builds the harness and the
		# unit suite does not. `_arm_member` tests `delimiters` first for
		# the reason 26.423 gives, and this is that test in the consumer
		# that has to ask the same question.
		#
		# More than one delimiter and the backend emits NO accessor at
		# all, only a note saying it does not scan for several inside an
		# arm yet. So this emits nothing either: a harness that names a
		# function the backend declined to write is the failure being
		# fixed, not a second way to have it.
		if member.delimiters and scalar is not None:
			if len(member.delimiters) == 1:
				lines.extend(_span_read(struct, local, prefix))
			continue

		# 0b. A PAD arm, for which `_arm_member` emits no accessor at all
		# (26.853): the one it used to emit read ONE byte of the span
		# while bounds-checking all of it, and a pad is a reserved run
		# nothing is meant to read. This is the FIFTH consumer of that
		# decline, after the four backends' own validate and `situc
		# diff`, and it is the one the corpus found: adding `padded_arm`
		# to `edges.situ` broke the C fuzz build across the whole suite
		# with "implicit declaration of `situ_padded_arm_body_pad_get`",
		# which is this docstring's own promise about a fifth branch
		# being kept by the build rather than by anybody's memory.
		if member.pad_to is not None:
			continue

		# 1. A plain scalar arm. The ACCESSOR's type, not the backing
		# width: an enum arm's out-parameter is `situ_arm_kind_t *` and
		# `uint8_t *` is not that. `_versioned_read` learned this one
		# member family over and this branch did not, which is why the
		# type now comes from one helper rather than two readings.
		if scalar is not None and member.array_count is None \
				and member.sized_by is None and not data_sized(member):
			lines.extend([
				"\t{",
				f"\t\t{_held_type(member, resolved, prefix)} held = 0;",
				"",
				f"\t\tif ({ident(prefix, struct.name, local, 'get')}"
				"(view, &held) == SITU_OK) {",
				f"\t\t\tsitu_fuzz_sink({_word(member, 'held')});",
				"\t\t}",
				"\t}",
			])
			continue

		# 2. A byte run. The LAST byte it claims, for the reason `_reads`
		# gives: the length is the attacker's and an off-by-one in the
		# extent shows up at the end rather than the start.
		if scalar is not None and scalar.bits == BITS_PER_BYTE \
				and not indexed_elements(member):
			lines.extend(_span_read(struct, local, prefix))
			continue

		# 3. A run of values wider than a byte: a count and an indexed
		# getter, the bytes not being the values.
		if scalar is not None and indexed_elements(member):
			lines.extend([
				"\t{",
				"\t\tuint32_t n = 0u;",
				"",
				f"\t\tif ({ident(prefix, struct.name, local, 'count')}"
				"(view, &n) == SITU_OK) {",
				"\t\t\tuint32_t i;",
				"",
				"\t\t\tfor (i = 0u; i < n && i < 64u; i++) {",
				f"\t\t\t\t{_held_type(member, resolved, prefix)} held = 0;",
				"",
				f"\t\t\t\tif ({ident(prefix, struct.name, local, 'get')}"
				"(view, i, &held) == SITU_OK) {",
				f"\t\t\t\t\tsitu_fuzz_sink({_word(member, 'held')});",
				"\t\t\t\t}",
				"\t\t\t}",
				"\t\t}",
				"\t}",
			])
			continue

		# 4. A run of records: each, as the cursor hands them out (26.2064).
		# One that ends at a delimiter or while a condition holds has no
		# count, and was asked for the view of a single struct (26.2081).
		if traverse.is_struct_run(resolved.structs, member):
			after = ident(prefix, struct.name, local, "next")
			if after in declared:
				lines.extend([
					"\t{",
					"\t\tsitu_cursor_t cursor = { 0u, 0u, 0u };",
					"\t\tsitu_view_t element;",
					"",
					f"\t\twhile (cursor.n < 64u && {after}(view, &cursor,"
					" &element) == SITU_OK) {",
					"\t\t\tsitu_fuzz_sink((uint64_t)element.limit);",
					"\t\t}",
					"\t}",
				])
			continue

		# 5. A struct-typed arm: the sub-view, which is itself the bounds
		# check. Its own members belong to its type and are fuzzed under
		# that struct's own harness.
		nested = resolved.structs.get(member.type_name or "")
		if nested is not None and member.array_count is None \
				and member.sized_by is None \
				and (nested.layout.is_fixed_size
				     or has_computable_extent(resolved.structs, nested)):
			lines.extend([
				"\t{",
				"\t\tsitu_view_t arm;",
				"",
				f"\t\tif ({ident(prefix, struct.name, local, 'view')}"
				# An arm `at` places is reached from the message, as a
				# located member is (`_located_read`); this called it
				# without one and did not compile (26.1254).
				+ ("(&msg, view, &arm)" if member.located is not None
				   else "(view, &arm)") + " == SITU_OK) {",
				"\t\t\tsitu_fuzz_sink((uint64_t)arm.limit);",
				"\t\t}",
				"\t}",
			])
	return lines


def _carried_read(struct: ResolvedStruct, member: Placement, prefix: str,
		resolved: ResolvedSchema) -> list[str]:
	"""A `[since]` run of structs, varint or number in text, whose accessors
	are the member's own and each refuse an older message (26.1792)."""
	own   = traverse.as_a_member(struct, member)
	local = c_name(own.path[len(struct.name) + 1 :])

	def named(what: str) -> str:
		return ident(prefix, struct.name, local, what)

	if own.radix is not None or own.varint is not None \
			and not is_varint_run(own):
		held  = "uint64_t" if own.varint is not None else _ctype_of(own)
		power = own.radix is not None and own.scaled
		return ["\t{", f"\t\t{held} held = 0;",
		        *(["\t\tint32_t power = 0;"] if power else []), "",
		        f"\t\tif ({named('get')}(view, &held"
		        f"{', &power' if power else ''}) == SITU_OK) {{",
		        "\t\t\tsitu_fuzz_sink((uint64_t)held);",
		        *(["\t\t\tsitu_fuzz_sink((uint64_t)power);"] if power else []),
		        "\t\t}", "\t}"]
	element, sink = ("uint64_t", "held") if own.varint is not None \
		else ("situ_view_t", "held.limit")
	count = (macro(prefix, struct.name, local, "COUNT")
	         if own.array_count is not None and own.varint is None else None)
	return ["\t{", f"\t\tuint32_t n = {f'(uint32_t){count}' if count else '0u'};",
	        "",
	        *([] if count else [f"\t\tif ({named('count')}(view, &n)"
	                            " != SITU_OK) {", "\t\t\tn = 1u;", "\t\t}"]),
	        "\t\tfor (uint32_t i = 0u; i <= n && i < 64u; i++) {",
	        f"\t\t\t{element} held;", "",
	        f"\t\t\tif ({named('at')}(view, i, &held) == SITU_OK) {{",
	        f"\t\t\t\tsitu_fuzz_sink((uint64_t){sink});",
	        "\t\t\t}", "\t\t}", "\t}"]


def _reads(struct: ResolvedStruct, prefix: str,
		resolved: ResolvedSchema,
		declared: frozenset[str] = frozenset(),
		signed: frozenset[str] = frozenset()) -> list[str]:
	lines = []
	# `own_entries` rather than `struct.entries`: an array's `[]` entry
	# describes every element at once and owns no bytes, so reading it here
	# emitted an accessor for a member that does not exist. The shared walk
	# knows that (invariant 20); this loop had its own copy that did not.
	for entry in own_entries(struct):
		placement = entry.placement
		if placement.kind == "reserved":
			continue

		local = c_name(placement.path[len(struct.name) + 1 :])

		# A member the emitter declined, named rather than read (26.575).
		# This harness works out which accessor each shape has by
		# enumerating the emitter's branches, and such an enumeration
		# cannot know about a branch that emits NOTHING: 26.570 and 26.571
		# taught the emitter to decline, and this went on calling
		# `situ_<struct>_<member>_get` for a member whose offset it no
		# longer resolves. The headers are asked now.
		if declared and not _declares_any(struct, placement, prefix,
		                                  declared):
			lines.append(f"\t/* No read for {placement.path}: this build"
			             " declares no accessor for it. */")
			continue

		# Before the scalar case, and before the counted-array one. A member
		# whose extent the data decides has no `_get`: it has a pointer and a
		# length, and those are the two the fuzzer most wants exercised --
		# the length is attacker-controlled and the pointer is what it aims.
		if placement.since is not None:
			lines.extend(_versioned_read(struct, placement, local, prefix,
			                             resolved.layout.env.enums))
			continue

		if placement.repeat_while is not None:
			# Walking the run is the read that can run off the end, and this
			# is the harness whose whole job is to try. Falling through to the
			# nested-struct branch named a `_view` accessor a run does not
			# have.
			lines.extend(_walk_read(struct, local, prefix))
			continue

		# Before the data-sized branch, and for the same reason: a located
		# member is sized by a field and reached through a `_view` that takes
		# the message as well as the frame (9.8), so `_len` and `_ptr` are not
		# what it has. Its accessor is the one a fuzzer most wants pointed at
		# it -- an offset the *data* chooses, bounds-checked on every call.
		if placement.located is not None:
			lines.extend(_located_read(struct, local, prefix))
			continue

		# Before the data-sized branch, which this looks like from the
		# outside: an `indexed` region is `sized_by` its count field and is
		# not an array. It reached for `_len` and `_ptr`, which an offset
		# table does not have, and the harness stopped compiling the day the
		# first indexed example landed. What it does have is the pair a
		# fuzzer most wants: a count the data chooses and an offset it aims.
		if placement.kind == "indexed":
			lines.extend(_indexed_read(struct, local, prefix))
			continue

		# A `tlv` region: the tag, the length and the wire type all come off
		# the wire, which makes the walk the most attacker-facing loop the
		# language generates. It reached the `else` below and got a comment
		# saying there was no sub-view to take.
		if placement.kind == "tlv":
			lines.extend(_tlv_read(struct, local, prefix))
			continue

		# A member the *data* sizes. `sized_by` alone is not that test: it
		# also names a compile-time constant, and where the count is known the
		# accessors are the fixed-array ones -- a `[CHANNEL_COUNT]` array got
		# `_len` and `_count`, which are emitted only for a runtime length.
		# `array_count` is the honest question, now that it is never a guess.
		# `data_sized` rather than `sized_by`, which is the same question with
		# one spelling missing: a length written as arithmetic reached the
		# scalar branch below and asked for a `_get` that takes no index.
		# A run of varints is walked whoever states its count: two of them
		# are no array of structs with a `_COUNT` (26.1416).
		if is_varint_run(placement) or placement.array_count is None \
				and (placement.delimiters
				     or data_sized(placement)):
			lines.extend(_variable_read(frozenset(resolved.structs), struct,
			                            placement, local, prefix, signed))
			continue

		if placement.kind == "sealed":
			lines.extend(_sealed_read(struct, placement, prefix,
			                          declared))
			continue

		if placement.kind == "variant":
			lines.extend(_arm_reads(struct, placement, prefix, resolved,
			                        declared))
			continue

		if placement.kind == "marker":
			lines.append(f"\tsitu_fuzz_sink(("
			             f"uint64_t){ident(prefix, struct.name, local, 'is_little')}(view));")
		elif placement.radix is not None:
			# A text number, fixed-width: `decimal u16 code[3]` is one number
			# in three digits, not three numbers. Its accessor parses and
			# returns an error, and the array branch below called it with an
			# index and a `_COUNT` macro that is not emitted for one.
			#
			# A scaled one reports two numbers, so its getter takes a second
			# out-parameter and both go to the sink: fuzzing the significand
			# and dropping the exponent would leave half the parse unreached
			# (0056).
			lines.extend([
				"\t{",
				f"\t\t{_ctype_of(placement)} parsed = 0;",
				*(["\t\tint32_t power = 0;"] if placement.scaled else []),
				f"\t\tif ({ident(prefix, struct.name, local, 'get')}"
				+ ("(view, &parsed, &power)" if placement.scaled
				   else "(view, &parsed)")
				+ " == SITU_OK) {",
				"\t\t\tsitu_fuzz_sink((uint64_t)parsed);",
				*(["\t\t\tsitu_fuzz_sink((uint64_t)power);"]
				  if placement.scaled else []),
				"\t\t}",
				"\t}",
			])
		elif placement.array_count is not None and placement.scalar is None:
			# A constant-length array of structs: an indexed accessor over a
			# count the header carries as a macro.
			count = macro(prefix, struct.name, local, "COUNT")
			at    = ident(prefix, struct.name, local, "at")
			lines.extend([
				"\t{",
				"\t\tsitu_view_t element;",
				"",
				f"\t\tfor (uint32_t i = 0u; i < {count}; i++) {{",
				f"\t\t\tif ({at}(view, i, &element) == SITU_OK) {{",
				"\t\t\t\tsitu_fuzz_sink((uint64_t)element.limit);",
				"\t\t\t}",
				"\t\t}",
				"\t}",
			])
		elif placement.array_count is not None and placement.scalar is not None:
			if placement.scalar.bits == 8:
				# Through a NULL check, because the pointer is one now: a
				# counted array at an offset the message chose may not be in
				# the view at all, and the accessor says so by handing back
				# NULL. Dereferencing it anyway is not merely a trap -- at
				# `-O1` the compiler takes the deref as proof the branch it
				# guards cannot be taken, folds the check away, and the read
				# lands past the buffer. Which is how this was found: the
				# harness kept crashing after the accessor was fixed.
				pointer = ident(prefix, struct.name, local, "ptr")
				lines.extend([
					"\t{",
					f"\t\tconst uint8_t *held = {pointer}(view);",
					"",
					"\t\tif (held != NULL) {",
					"\t\t\tsitu_fuzz_sink((uint64_t)*held);",
					"\t\t}",
					"\t}",
				])
			else:
				count = macro(prefix, struct.name, local, "COUNT")
				read  = (f"{ident(prefix, struct.name, local, 'get')}"
				         "(view, (uint32_t)i)")
				lines.extend([
					f"\tfor (size_t i = 0; i < {count}; i++) {{",
					f"\t\tsitu_fuzz_sink({_word(placement, read)});",
					"\t}",
				])
		elif placement.scalar is not None:
			read = f"{ident(prefix, struct.name, local, 'get')}(view)"
			lines.append(f"\tsitu_fuzz_sink({_word(placement, read)});")
		elif _has_sub_view(resolved, struct, placement):
			# A nested struct: take the sub-view, which is itself a bounds check.
			lines.extend([
				"\t{",
				"\t\tsitu_view_t sub;",
				f"\t\tif ({ident(prefix, struct.name, local, 'view')}"
				"(view, &sub) == SITU_OK) {",
				"\t\t\tsitu_fuzz_sink((uint64_t)sub.limit);",
				"\t\t}",
				"\t}",
			])
		else:
			lines.append(f"\t/* {placement.path}: no sub-view to reach"
			             " through; `validate` above covers it. */")

	return lines


def _has_sub_view(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> bool:
	"""Whether the header offers a `_view` for this member.

	The fifth consumer to need this and the fourth to get it wrong on its own.
	A `variant` is not a scalar and not a nested struct: exactly one arm is
	present, so there is no single sub-view and none is emitted -- and the
	`else` here assumed anything without a scalar had one. A nested struct
	nothing can measure has none either, for the reason in `emit`.
	"""
	nested = resolved.structs.get(placement.type_name or "")
	if nested is None:
		return False
	return nested.layout.is_fixed_size \
		or has_computable_extent(resolved.structs, nested)


def _located_read(struct: ResolvedStruct, local: str, prefix: str) -> list[str]:
	"""A member the data positions: take its view and read what it reached."""
	view = ident(prefix, struct.name, local, "view")
	return [
		f"\t/* {struct.name}.{local}: placed where the data says. */",
		"\t{",
		"\t\tsitu_view_t placed;",
		"",
		f"\t\tif ({view}(&msg, view, &placed) == SITU_OK) {{",
		"\t\t\tsitu_fuzz_sink((uint64_t)placed.limit);",
		"\t\t\tif (placed.limit > 0u) {",
		"\t\t\t\tsitu_fuzz_sink((uint64_t)placed.base[0]);",
		"\t\t\t\tsitu_fuzz_sink((uint64_t)placed.base[placed.limit - 1u]);",
		"\t\t\t}",
		"\t\t}",
		"\t}",
	]


def _indexed_read(struct: ResolvedStruct, local: str,
		prefix: str) -> list[str]:
	"""Read every entry of an offset table, and one past it.

	The count comes from the data, so a hostile page can claim more entries
	than the table holds; reading them all is what proves the bound is checked
	rather than trusted.
	"""
	count  = ident(prefix, struct.name, local, "count")
	offset = ident(prefix, struct.name, local, "offset")

	return [
		"\t{",
		f"\t\tconst uint32_t n = {count}(view);",
		"\t\tuint32_t i;",
		"",
		"\t\tsitu_fuzz_sink((uint64_t)n);",
		"\t\tfor (i = 0; i < n; i++) {",
		"\t\t\tuint32_t found = 0;",
		"",
		f"\t\t\tif ({offset}(view, i, &found) == SITU_OK) {{",
		"\t\t\t\tsitu_fuzz_sink((uint64_t)found);",
		"\t\t\t}",
		"\t\t}",
		"\t\t{",
		"\t\t\tuint32_t past = 0;",
		"",
		f"\t\t\tsitu_fuzz_sink((uint64_t){offset}(view, n, &past));",
		"\t\t}",
		"\t}",
	]


def _tlv_read(struct: ResolvedStruct, local: str, prefix: str) -> list[str]:
	"""Walk a `tlv` region item by item, and count it.

	Every number in the loop is the message's: the tag is a varint the input
	chooses, the length is another, and the value extent is where those two
	put it. Walking to the end is what proves an item claiming more than the
	region holds is refused rather than followed -- and `_count`, which walks
	it again, is the same question asked by a second loop that has to agree.
	"""
	item  = ident(prefix, struct.name, local, "item_t")
	first = ident(prefix, struct.name, local, "first")
	nxt   = ident(prefix, struct.name, local, "next")
	count = ident(prefix, struct.name, local, "count")

	return [
		"\t{",
		f"\t\t{item} item;",
		f"\t\tsitu_err_t walked = {first}(view, &item);",
		"",
		"\t\twhile (walked == SITU_OK) {",
		"\t\t\tsitu_fuzz_sink((uint64_t)item.tag);",
		"\t\t\tsitu_fuzz_sink((uint64_t)item.value_at);",
		"\t\t\tsitu_fuzz_sink((uint64_t)item.value_len);",
		f"\t\t\twalked = {nxt}(&item);",
		"\t\t}",
		f"\t\tsitu_fuzz_sink((uint64_t){count}(view));",
		"\t}",
	]


def _walk_read(struct: ResolvedStruct, local: str, prefix: str) -> list[str]:
	"""Count a run and reach every element of it."""
	count = ident(prefix, struct.name, local, "count")
	at    = ident(prefix, struct.name, local, "at")

	return [
		"\t{",
		f"\t\tconst uint32_t n = {count}(view);",
		"\t\tsitu_view_t element;",
		"",
		"\t\tsitu_fuzz_sink((uint64_t)n);",
		"\t\tfor (uint32_t i = 0u; i < n; i++) {",
		f"\t\t\tif ({at}(view, i, &element) == SITU_OK) {{",
		"\t\t\t\tsitu_fuzz_sink((uint64_t)element.limit);",
		"\t\t\t} else {",
		# The count is what the bytes CLAIM -- up to 2^32 on random
		# input -- and `_at` walks from the start each call, failing
		# only where the walk cannot reach `i`, so every later index
		# fails too. Asking them all re-walked the run up to 2^32
		# times: a CBOR map hung the smoke test for 30 minutes.
		"\t\t\t\tbreak;",
		"\t\t\t}",
		"\t\t}",
		"\t}",
	]


def _span_read(struct: ResolvedStruct, local: str, prefix: str) -> list[str]:
	"""A run of bytes through `_ptr`, reading the last byte it claims.

	One helper because two branches of `_arm_reads` want it: a run whose
	count the schema states, and a run a delimiter ends. The backend
	emits the same `_ptr` for both -- pointer and length out through
	parameters, because the gate needs an error return -- so a second
	copy here would be a second thing to be wrong.
	"""
	return [
		"\t{",
		"\t\tconst uint8_t *held = NULL;",
		"\t\tuint32_t       n    = 0u;",
		"",
		f"\t\tif ({ident(prefix, struct.name, local, 'ptr')}"
		"(view, &held, &n) == SITU_OK",
		"\t\t\t\t&& held != NULL && n != 0u) {",
		"\t\t\tsitu_fuzz_sink((uint64_t)held[n - 1u]);",
		"\t\t}",
		"\t}",
	]


def _held_type(placement: Placement, resolved: ResolvedSchema,
		prefix: str) -> str:
	"""The type the ACCESSOR hands back, which is not always the width.

	An enum member's out-parameter is `situ_<enum>_t *`, and `uint8_t *`
	is not that -- the harness declared the width, the header declared
	the type, and the two disagreed for as long as no arm had been an
	enum. `_versioned_read` had the same fault and the same fix; this is
	the reading both now share.
	"""
	if placement.type_name in resolved.layout.env.enums:
		return ident(prefix, placement.type_name or "") + "_t"
	return _ctype_of(placement)


def _versioned_read(struct: ResolvedStruct, placement: Placement, local: str,
		prefix: str, enums: Mapping[str, object]) -> list[str]:
	"""A member the version decides is there (section 19.4).

	Its getter returns an error rather than a value, so the plain sink call
	did not compile -- and the read worth fuzzing is the refusal: a version
	byte the fuzzer chose deciding whether four bytes at a fixed offset are
	this message's.
	"""
	# The accessor's own type, not the backing scalar. An enum member's
	# out-parameter is `situ_dialect_t *`, and `uint8_t *` is not that -- the
	# harness declared the width and the header declared the type, which
	# nothing noticed while no versioned member had ever been an enum.
	held = (ident(prefix, placement.type_name or "") + "_t"
	        if placement.type_name in enums else _ctype_of(placement))

	return [
		"\t{",
		f"\t\t{held} held = 0;",
		f"\t\tif ({ident(prefix, struct.name, local, 'get')}(view, &held)"
		" == SITU_OK) {",
		f"\t\t\tsitu_fuzz_sink({_word(placement, 'held')});",
		"\t\t}",
		"\t}",
	]


def _variable_read(structs: frozenset[str], struct: ResolvedStruct,
		placement: Placement, local: str, prefix: str,
		signed: frozenset[str] = frozenset()) -> list[str]:
	"""Exercise a member the data sizes, without assuming it has a value.

	A run of records has neither a pointer nor a length -- it has a count and
	an indexed accessor -- so it is walked instead, which is the read that can
	run off the end and therefore the one worth fuzzing.
	"""
	# A RUN OF VARINTS, before the record-run test below: its `type_name` is
	# the varint TYPE rather than a struct, so it failed that test and fell
	# through to the byte-run default, asking for `_len` and `_ptr` -- two
	# functions a run of varints does not have. The ninth consumer of this
	# classification, and the one the gate found after six were wired
	# (26.683).
	if is_varint_run(placement):
		count = ident(prefix, struct.name, local, "count")
		span  = ident(prefix, struct.name, local, "span")
		at    = ident(prefix, struct.name, local, "at")
		kind  = "int64_t" if placement.varint in signed else "uint64_t"
		return [
			"\t{",
			f"\t\tconst uint32_t n = {count}(view);",
			f"\t\t{kind} one = 0;",
			"",
			"\t\tsitu_fuzz_sink((uint64_t)n);",
			f"\t\tsitu_fuzz_sink((uint64_t){span}(view));",
			"\t\tfor (uint32_t i = 0u; i < n; i++) {",
			f"\t\t\tif ({at}(view, i, &one) == SITU_OK) {{",
			"\t\t\t\tsitu_fuzz_sink((uint64_t)one);",
			"\t\t\t} else {",
			# The count is what the bytes CLAIM -- up to 2^32 on random
			# input -- and `_at` walks from the start each call, failing
			# only where the walk cannot reach `i`, so every later index
			# fails too. Asking them all re-walked the run up to 2^32
			# times: a CBOR map hung the smoke test for 30 minutes.
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	if placement.type_name in structs:
		# A run of records has a count and an indexed accessor rather than a
		# pointer and a length. Walking it is the read that can run off the
		# end, so it is the one worth fuzzing.
		#
		# What bounds the run -- a delimiter, a length field, a condition --
		# does not change that, and this asked for a delimiter as well. So a
		# `recs[n]` of structs reached for `_len` and `_ptr` and the harness
		# did not compile, in a schema that had been in the tree since phase
		# 5 and was never fuzzed.
		count = ident(prefix, struct.name, local, "count")
		at    = ident(prefix, struct.name, local, "at")
		return [
			"\t{",
			f"\t\tconst uint32_t n = {count}(view);",
			"\t\tsitu_view_t element;",
			"",
			"\t\tsitu_fuzz_sink((uint64_t)n);",
			"\t\tfor (uint32_t i = 0u; i < n; i++) {",
			f"\t\t\tif ({at}(view, i, &element) == SITU_OK) {{",
			"\t\t\t\tsitu_fuzz_sink((uint64_t)element.limit);",
			"\t\t\t} else {",
			# The count is what the bytes CLAIM -- up to 2^32 on random
			# input -- and `_at` walks from the start each call, failing
			# only where the walk cannot reach `i`, so every later index
			# fails too. Asking them all re-walked the run up to 2^32
			# times: a CBOR map hung the smoke test for 30 minutes.
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	if placement.delimiters and placement.radix is not None:
		# A text number: the parse is the interesting part, and it returns an
		# error rather than a value.
		#
		# A scaled one reports two numbers, so its getter takes a second
		# out-parameter and both go to the sink: fuzzing the significand and
		# dropping the exponent would leave half the parse unreached (0056).
		return [
			"\t{",
			f"\t\t{_ctype_of(placement)} parsed = 0;",
			*(["\t\tint32_t power = 0;"] if placement.scaled else []),
			f"\t\tif ({ident(prefix, struct.name, local, 'get')}(view,"
			+ (" &parsed, &power)" if placement.scaled else " &parsed)")
			+ " == SITU_OK) {",
			"\t\t\tsitu_fuzz_sink((uint64_t)parsed);",
			*(["\t\t\tsitu_fuzz_sink((uint64_t)power);"]
			  if placement.scaled else []),
			"\t\t}",
			"\t}",
		]

	if indexed_elements(placement):
		# An element wider than a byte has no pointer -- it is ValueConverted,
		# so the bytes are not the values -- and this asked for one anyway, so
		# the harness for any schema with a `u16 x[n]` did not compile. Nothing
		# noticed because no schema here had one until somebody wrote it to see
		# what would happen.
		count  = ident(prefix, struct.name, local, "count")
		getter = ident(prefix, struct.name, local, "get")
		return [
			"\t{",
			f"\t\tconst uint32_t n = {count}(view);",
			"",
			"\t\t/* The count is the attacker's. Read the last element it",
			"\t\t * claims rather than the first: an off-by-one in the",
			"\t\t * extent shows up there. */",
			"\t\tsitu_fuzz_sink((uint64_t)n);",
			"\t\tif (n > 0u) {",
			f"\t\t\tsitu_fuzz_sink((uint64_t){getter}(view, n - 1u));",
			"\t\t}",
			"\t}",
		]

	length = ident(prefix, struct.name, local, "len")
	ptr    = ident(prefix, struct.name, local, "ptr")

	return [
		"\t{",
		f"\t\tconst uint32_t n = {length}(view);",
		"",
		"\t\t/* The length is the attacker's and the pointer is where it",
		"\t\t * aims, so read the last byte it claims rather than the",
		"\t\t * first: an off-by-one in the extent shows up there. */",
		"\t\tsitu_fuzz_sink((uint64_t)n);",
		"\t\tif (n > 0u) {",
		f"\t\t\tsitu_fuzz_sink((uint64_t){ptr}(view)[n - 1u]);",
		"\t\t}",
		"\t}",
	]


def _ctype_of(placement: Placement) -> str:
	"""The holder for a value this harness reads back.

	Signed where the member is, which nothing here asked until a text
	number could be: the getter takes `int16_t *` for `decimal i16`, and a
	`uint16_t` handed to it is `-Werror=pointer-sign` rather than a wrong
	number -- so the harness for any schema carrying one did not compile.

	And the type C has for it: `i24` is read into an `int32_t`, an `f32` into
	a `float`, and the harness named an `int24_t` (26.1416).
	"""
	scalar = placement.scalar
	assert scalar is not None
	if scalar.kind is ScalarKind.FLOAT:
		return {16: "uint16_t", 32: "float", 64: "double"}[scalar.bits]
	width = next(one for one in (8, 16, 32, 64) if scalar.bits <= one)
	return f"{'int' if scalar.signed else 'uint'}{width}_t"


def _key_bytes(resolved: ResolvedSchema, struct_name: str,
		path: str) -> tuple[int, int] | None:
	"""(offset, width) of one key field, or None where it is not a constant."""
	struct = resolved.structs.get(struct_name)
	if struct is None:
		return None
	member = path.partition(".")[2]
	for entry in struct.entries:
		placement = entry.placement
		if placement.path != f"{struct_name}.{member}":
			continue
		if (placement.offset_bits is None or placement.size_bits is None
				or placement.offset_bits % 8 or placement.size_bits % 8):
			return None
		return (placement.offset_bits // 8, placement.size_bits // 8)
	return None


def _relation_harnesses(schema: ast.Schema, resolved: ResolvedSchema,
		prefix: str) -> tuple[list[str], list[str]]:
	"""A harness per relation, and the names of the ones emitted.

	**The copy is the whole point.** A relation says a reply echoes an
	identifier, and a fuzzer that has to rediscover that by luck never gets
	past the first check -- a `u16` match is one draw in 65536, and a varint
	is worse. So the harness splits its input in two and *copies* the key
	bytes from the first message into the second before calling the
	predicate, which is the same equality constraint the dissector reads as a
	conversation key. Without it the target reaches nothing, and a target
	that reaches nothing looks exactly like a clean run.

	It needs the `--layer relate` header, which is stated in the file rather
	than discovered at the first build.
	"""
	lines: list[str] = []
	names: list[str] = []

	for decl in schema.relations():
		# `runs`: the predicate this calls is rung 3's, which walks a rule
		# over a run's elements (26.1511), so the harness asks it too.
		try:
			relation.plan(decl, resolved, runs=True)
		except relation.Refused:
			continue

		# A relation acquires a view of each message, so a participant that
		# takes an argument reaches this harness by the same route a struct
		# does and is declined for the same reason (0050). Asked here rather
		# than left to the struct filter above: a relation harness calls the
		# view and the predicate directly and never looks at that list.
		#
		# `argued_sides` rather than a fourth spelling of the question --
		# rungs 3, 5 and 6 refuse on the same answer, and the predicate this
		# harness calls is rung 3's, so the two cannot disagree about which
		# relations exist.
		taking = sorted({struct for _, struct in argued_sides(decl, resolved)})
		if taking:
			verb = "takes" if len(taking) == 1 else "take"
			lines += ["", f"/* No harness for relation {decl.name}: "
			              f"{', '.join(taking)} {verb} an",
			          " * argument the caller supplies, and this harness has only",
			          " * the fuzzer's bytes (decision 0050). */"]
			continue

		pairs  = relation.conversation_key(decl)
		first, second = (param.type_name for param in decl.params)
		copies = [(_key_bytes(resolved, first, a), _key_bytes(resolved, second, b))
		          for a, b in pairs]
		usable = [(x, y) for x, y in copies if x is not None and y is not None]
		if not pairs or len(usable) != len(copies):
			lines += ["", f"/* No harness for relation {decl.name}: a key field "
			              "has no",
			          " * constant offset, so there is no byte range to copy. */"]
			continue

		name = c_name(decl.name)
		names.append(name)
		half = f"situ_rel_{name}_half"
		lines += [
			"",
			f"static void fuzz_rel_{name}(const uint8_t *data, size_t size)",
			"{",
			f"\tconst size_t {half} = size / 2u;",
			f"\tif ({half} == 0u) {{",
			"\t\treturn;",
			"\t}",
			"",
			"\tuint8_t a[512], b[512];",
			f"\tconst size_t n = {half} < sizeof(a) ? {half} : sizeof(a);",
			"",
			"\tmemset(a, 0, sizeof(a));",
			"\tmemset(b, 0, sizeof(b));",
			"\tmemcpy(a, data, n);",
			f"\tmemcpy(b, data + {half}, n);",
			"",
			"\t/* The copy the relation asks for, so the predicate can get",
			"\t * past its own equality and exercise what follows. */",
		]
		for (src, _w1), (dst, width) in usable:
			lines.append(f"\tif ({dst}u + {width}u <= n) {{")
			lines.append(f"\t\tmemcpy(b + {dst}u, a + {src}u, {width}u);")
			lines.append("\t}")

		lines += [
			"",
			"\tsitu_msg_t ma, mb;",
			"\tsitu_view_t va, vb;",
			"\tsitu_msg_init(&ma, a, (uint32_t)n);",
			"\tsitu_msg_init(&mb, b, (uint32_t)n);",
			# A variable struct's view takes the length it may span and a
			# fixed one's does not, as the builder keys it. Only fixed
			# participants had met this harness, so a relation over a frame
			# with a body emitted a call that did not compile (26.1123).
			f"\tif ({ident(prefix, first, 'view')}(&ma, 0u, "
			+ ("" if resolved.structs[first].layout.is_fixed_size
			   else "(uint32_t)n, ") + "&va) != SITU_OK) {",
			"\t\treturn;",
			"\t}",
			f"\tif ({ident(prefix, second, 'view')}(&mb, 0u, "
			+ ("" if resolved.structs[second].layout.is_fixed_size
			   else "(uint32_t)n, ") + "&vb) != SITU_OK) {",
			"\t\treturn;",
			"\t}",
			"",
			f"\tsitu_fuzz_sink((uint64_t){ident(prefix, 'rel', name)}(va, vb));",
			"}",
		]

	return lines, names


def _reassembly_harnesses(schema: ast.Schema, resolved: ResolvedSchema,
		prefix: str) -> tuple[list[str], list[str]]:
	"""A harness per reassembly table (26.1123), and the names emitted.

	The table is where a peer's datagrams meet index arithmetic over a
	fixed buffer -- a stride, a parked last piece moved into place, a bit
	per piece -- so it is parse safety in the sense section 20.3 means,
	and it had no harness. The input is a run of frames, each a two-byte
	length, a byte the clock advances by, and the piece; every frame that
	views and validates goes to `_add`, then `_missing` for each message
	held and `_expire`. What comes out is held to the table's own bounds,
	and `abort` says where it is not.

	**The key is copied, for the relation harness's reason.** Pieces end
	in a message only when they share its key, a draw a fuzzer does not
	make by luck over fourteen bytes, so the first frame's key bytes are
	copied into each later one where the key has a constant offset.
	"""
	from situc.codegen.c import reassemble

	lines: list[str] = []
	names: list[str] = []
	refused = dict(reassemble.refusals(schema, resolved))
	for held in schema.reassemblies():
		if held.name in refused:
			continue
		struct = resolved.structs[held.param.type_name]
		piece  = reassemble._path(held, "piece").split(".")
		sealed = any(entry.placement.path == f"{struct.name}.{piece[1]}"
		             and entry.placement.kind == "sealed"
		             for entry in struct.entries)
		if sealed or arguments(struct):
			why = ("its piece is behind a sealed region, and this harness has\n"
			       " * no key to open it" if sealed else
			       f"{struct.name} takes an argument the caller supplies\n"
			       " * (decision 0050)")
			lines += ["", f"/* No harness for reassembly {held.name}: {why}. */"]
			continue
		decl   = reassemble._relation(schema, held)
		copies = [(_key_bytes(resolved, struct.name, a),
		           _key_bytes(resolved, struct.name, b))
		          for a, b in relation.conversation_key(decl)]
		usable = [(x, y) for x, y in copies if x is not None and y is not None]
		name   = c_name(held.name)
		table  = ident(prefix, held.name)
		view   = (f"{ident(prefix, struct.name, 'view')}(&m, 0u, "
		          + ("" if struct.layout.is_fixed_size else "len, ")
		          + "&v)")
		names.append(name)
		lines += [
			"",
			f"static void fuzz_ra_{name}(const uint8_t *data, size_t size)",
			"{",
			"	/* Static: the store is its slots' whole buffers. */",
			f"	static {table}_t t;",
			f"	static {table}_store_t store;",
			"	static uint8_t piece[65536u], first[65536u];",
			"	uint32_t first_len = 0u, now = 0u, first_at[8], count[8];",
			"	size_t at = 0u;",
			"",
			# An odd first byte runs the table at half the schema's
			# bounds, so `_init_in`'s smaller table is fuzzed too.
			f"	if (size > 0u && (data[0] & 1u) != 0u) {{",
			f"		(void){table}_init_in(&t, ({table.upper()}_MESSAGES + 1u) / 2u,",
			f"		        {' ' * len(table)}({table.upper()}_CAPACITY + 1u) / 2u,"
			f" {table.upper()}_TIMEOUT,",
			f"		        {' ' * len(table)}store.slot, store.bytes, store.marks"
			+ (f",\n		        {' ' * len(table)}({table.upper()}_PER_MAX + 1u) / 2u);"
			   if reassemble.per_cap(schema, held, resolved) is not None else ");"),
			"	} else {",
			f"		{table}_init(&t, &store);",
			"	}",
			"	while (size - at >= 3u) {",
			"		const uint32_t len = ((uint32_t)data[at] << 8) | data[at + 1u];",
			"		now += data[at + 2u];",
			"		at += 3u;",
			"		if (len > size - at) {",
			"			break;",
			"		}",
			"		memcpy(piece, data + at, len);",
			"		at += len;",
			"		if (first_len == 0u) {",
			"			memcpy(first, piece, len);",
			"			first_len = len;",
			"		}",
			"		/* The key the relation asks for, so pieces can meet. */",
			*(line for (src, _), (dst, width) in usable for line in (
				f"		if ({dst}u + {width}u <= len && {src}u + {width}u <= first_len) {{",
				f"			memcpy(piece + {dst}u, first + {src}u, {width}u);",
				"		}")),
			"",
			"		situ_msg_t m;",
			"		situ_view_t v;",
			"		situ_msg_init(&m, piece, len);",
			f"		if ({view} != SITU_OK",
			f"		    || {ident(prefix, struct.name, 'validate')}(v) != SITU_OK) {{",
			"			continue;",
			"		}",
			"		const uint8_t *message = NULL;",
			"		uint32_t length = 0u;",
			f"		if ({table}_add(&t, v, now, &message, &length) == SITU_OK) {{",
			f"			if (message == NULL || length > {macro(prefix, held.name, 'capacity')}) {{",
			"				abort();",
			"			}",
			"			situ_fuzz_sink(length == 0u ? 0u : message[length - 1u]);",
			"		}",
			f"		for (uint32_t s = 0u; s < {macro(prefix, held.name, 'messages')}; s++) {{",
			"			if (t.slot[s].live == 0u) {",
			"				continue;",
			"			}",
			f"			const uint32_t n = {table}_missing(&t, t.slot[s].key, first_at,",
			"				count, 8u, 1u + (now & 7u));",
			"			if (n == 0u || n > 8u) {",
			"				abort();	/* a live message wants something */",
			"			}",
			"			for (uint32_t k = 0u; k < n; k++) {",
			"				if (count[k] == 0u || first_at[k] + count[k] > t.slot[s].count) {",
			"					abort();",
			"				}",
			"			}",
			"		}",
			f"		situ_fuzz_sink({table}_expire(&t, now));",
			"	}",
			"}",
		]
	return lines, names


def _entry_point(structs: list[ResolvedStruct], basename: str,
		prefix: str, relations: list[str] | None = None,
		reassemblies: list[str] | None = None) -> list[str]:
	lines = [
		"int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);",
		"",
		"int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
		"{",
	]

	targets = list(relations or [])

	if not structs and not targets and not reassemblies:
		lines.extend(["\t(void)data;", "\t(void)size;"])
	else:
		# The first byte selects a struct, so one corpus drives every parser in
		# the schema rather than needing a binary each.
		calls = [f"fuzz_{c_name(struct.name)}(data + 1, size - 1u)"
		         for struct in structs]
		calls += [f"fuzz_rel_{name}(data + 1, size - 1u)" for name in targets]
		calls += [f"fuzz_ra_{name}(data + 1, size - 1u)"
		          for name in reassemblies or []]

		lines.extend([
			"\tif (size < 1u) {",
			"\t\treturn 0;",
			"\t}",
			"",
			f"\tswitch (data[0] % {len(calls)}u) {{",
		])
		for index, call in enumerate(calls):
			lines.append(f"\tcase {index}u:")
			lines.append(f"\t\t{call};")
			lines.append("\t\tbreak;")
		lines.extend(["\tdefault:", "\t\tbreak;", "\t}"])

	lines.extend(["", "\treturn 0;", "}", ""])
	return lines


def _standalone(basename: str) -> list[str]:
	return [
		"#ifdef SITU_FUZZ_STANDALONE",
		"",
		"#include <stdio.h>",
		"",
		"/* One input from stdin, so the harness can be built and run without a",
		" * fuzzing engine. This is what keeps it from rotting between runs. */",
		"int main(void)",
		"{",
		"\tuint8_t buf[4096];",
		"\tsize_t  n = fread(buf, 1, sizeof(buf), stdin);",
		"",
		"\treturn LLVMFuzzerTestOneInput(buf, n);",
		"}",
		"",
		"#endif /* SITU_FUZZ_STANDALONE */",
	]

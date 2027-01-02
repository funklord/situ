"""Check that real bytes conform to a schema, generating nothing.

Situ's usual bargain is that the schema becomes the code. A project that
cannot take that bargain -- because its callers hold owned structs rather
than views, or because its build may not gain a code generator -- can still
take a smaller one: **the schema as a specification**, checked in CI against
bytes the existing hand-written implementation produced.

That is what this is for. `situc wire --check` and `situc map --check`
already hold a schema to its own committed contracts, which catches an edit
that moves a field. Neither of them looks at a single real byte, so neither
notices the case that matters more: the schema and the implementation
disagreeing from the day the schema was written.

The corpus is the arbiter. Bytes the other implementation emitted are the
only thing in the arrangement that is not somebody's opinion about the
format -- which is the same argument `test/unit/oracles.py` makes, one layer
out and available to a project that generates nothing.

Nothing is written to disk and nothing is compiled. The Python accessors are
built in memory and executed there, so an adopter's build gains a check and
no artifacts.

WHAT A VECTOR IS HELD TO. Five things, and they were not always five. The
view has to be acquirable over the vector's bytes and no more of them; the
generated `validate` has to accept it; and every expectation the vector
states -- `sender_hardware = 00:1A:2B:3C:4D:5E`, the lines the corpus writes
under each case -- has to be what the schema reads out of those bytes.

The last was the gap that mattered. `parse_vectors` has always filled in
`Case.expectations` and this module had never once looked at them, so the
fourteen lines under ARP's two vectors stated what the packet says and were
checked by nothing: swapping `sender_*` with `target_*` in the schema left
`situc verify` reporting "2 vectors conform" while `situc wire --check`
called the same edit BREAKING. The expectations are read here the way
`situc gen-tests` reads them into a C suite -- the same `_nested_of`,
`_byte_run` and `_hex`, imported rather than restated, because two commands
that decide the shape of an expectation separately are two commands that
will eventually disagree about a corpus.

The fourth is every checksum a codec computes, which `validate` leaves to
"the caller with the whole message" (26.622) -- and this is that caller. A
PNG chunk with a wrong CRC conformed until 26.1023. A tag nothing can
compute here -- a MAC with no key, a sum over a pseudo-header the vector
does not carry, one inside a nested member -- is named in the report as
unchecked rather than counted as a pass.

The fifth is that every member placed by `at` lies inside the vector
(26.1034), read through its own accessor. That is stricter than `validate`,
on purpose, and the line between them is 26.1038's: `validate` answers for
a reader that may hold part of a message -- a BMP's headers before its
pixels, which 26.446 reads rather than refuses -- while a vector is by
definition ONE WHOLE message, which is why surplus bytes are refused here
too and nowhere in `validate`. An adopter's gate over vectors their own
writer produced is a check that the schema is right about where things
are, and a member placed outside the bytes is the schema or the writer
being wrong about exactly that.
"""

from __future__ import annotations

import inspect
import lzma
import sys
import types
import zlib
from collections.abc import Callable
from typing import cast
from dataclasses import dataclass, field, replace
from pathlib import Path

from situc import ast
from situc.codegen import python as generate_py
from situc.codegen.c.names import macro
from situc.codegen.c.vectors import (
	Case, parse_vectors,
	_byte_run, _hex, _nested_of, element_step, getter_of_element, written,   # noqa: PLC2701 -- see the module docstring
)
from situc.codegen.python.emit import py_name
from situc.codegen.python.vectors import reader_of
from situc.diagnostics import Source
from situc.layout import Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc import traverse
from situc.traverse import Check, arguments, classify_check, data_sized


@dataclass
class Outcome:
	"""One vector, and what the schema made of it."""

	case: Case
	#: None where the bytes conformed; otherwise what refused them.
	refusal: str | None = None
	#: One line per expectation that did not hold, where that is the refusal.
	mismatches: list[str] = field(default_factory=list)
	#: Arrays in this vector's struct whose elements `validate` does not walk
	#: -- see `_unwalked`. Recorded whether or not the vector conformed,
	#: because it qualifies what conforming means rather than the vector.
	unwalked: tuple[str, ...] = ()

	#: What the schema SAYS about this vector beyond its layout (0051), as
	#: `(severity, name, text)` per `when` whose predicate holds. Collected
	#: whether or not the vector conforms, and independently of `validate`:
	#: a `refuse` is why a vector was refused and a `note` is worth showing
	#: about one that was not, so a report that only spoke on failure would
	#: drop half of what the schema has to say.
	messages: tuple[tuple[str, str, str], ...] = ()

	#: True where situc itself failed rather than the vector being refused.
	#: Rendered as a compiler fault, because a reader told that their bytes
	#: do not conform goes and looks at their bytes.
	#:
	#: **Last, and that is not cosmetic.** Added between `refusal` and
	#: `mismatches` it silently reassigned every positional `Outcome(case,
	#: text, mismatches)` in this file -- the mismatch list landed in a bool
	#: and the count string in `refusal` -- and four verify tests went red
	#: for a reason that had nothing to do with what was being changed.
	broke: bool = False

	#: Tags this vector's struct holds that were NOT checked, each with why:
	#: no codec computes it (a MAC, a signature), its sum covers a
	#: pseudo-header the vector does not carry, or it sits inside a nested
	#: member. Like `unwalked`, it qualifies what conforming means (26.1023).
	unchecked: tuple[str, ...] = ()

	#: Which of `REFUSALS` the readers refused it by, where they did.
	reason: str | None = None

	@property
	def ok(self) -> bool:
		return self.refusal is None


def runtime_source() -> str:
	"""The Python runtime the generated module imports.

	Beside the package when situ is installed, and up two directories in the
	source tree. Both are checked rather than one being assumed, because the
	whole point of this command is that it runs where a build system does not.
	"""
	here = Path(__file__).resolve().parent
	for candidate in (here / "_runtime" / "situ_runtime.py",
	                  here.parent / "runtime" / "python" / "situ_runtime.py"):
		if candidate.is_file():
			return candidate.read_text(encoding="ascii")

	raise SystemExit(
		"situc: cannot find situ_runtime.py, which `verify` needs to read "
		"bytes without generating code")


def _module(schema: ast.Schema, resolved: ResolvedSchema, name: str,
		one_pass: bool = True) -> object:
	"""The accessors, built and executed in memory. `one_pass` is the faster
	check of a large message, which costs more to write than a few small
	values take to read.

	`exec` rather than a temporary file and an import: this command exists so
	that a project can check a corpus without its build acquiring a code
	generator, and writing generated Python into somebody's tree -- even a
	temporary directory -- is the thing it is avoiding.
	"""
	runtime = types.ModuleType("situ_runtime")
	exec(runtime_source(), runtime.__dict__)           # noqa: S102
	sys.modules["situ_runtime"] = runtime

	try:
		built = types.ModuleType(name)
		exec(generate_py.generate(schema, resolved, name,           # noqa: S102
		                          one_pass = one_pass).module,
		     built.__dict__)
		# The base of every refusal the generated module can raise, taken
		# from the runtime just built rather than from an import here. A
		# fresh `situ_runtime` is made per call, so a class imported at the
		# top of this file is a different object and `isinstance` against it
		# is always false -- which silently turned every honest refusal into
		# "situc failed". Caught by the control beside the test for that
		# rendering, which is the only reason it is not shipped.
		built.__situ_refusal__ = runtime.SituError    # type: ignore[attr-defined]
		return built
	finally:
		del sys.modules["situ_runtime"]


def check(schema: ast.Schema, resolved: ResolvedSchema, name: str,
		vectors: Source,
		arguments: dict[str, int] | None = None) -> list[Outcome]:
	"""Every vector in `vectors`, against the schema.

	A vector conforms when the schema can acquire a view over its bytes, no
	byte is left over, `validate` accepts them, and every expectation the
	case states is what the accessors read. Those fail differently and are
	reported differently: a view that cannot be acquired means the bytes are
	the wrong length for the layout, a validator that refuses means they are
	the right length and say something the schema forbids, and an expectation
	that does not hold means the schema reads the right number of bytes out
	of the wrong place.

	"No byte is left over" is not the same as "the frame's length is the
	vector's". A struct with a `located` member has a fixed frame and a
	message that reaches past it to wherever the data puts that member (9.8)
	-- `example/bmp`'s `bitmap_file` is 54 bytes of headers and a 78-byte
	vector -- so surplus is only surplus where the schema says where the
	bytes end. `_surplus` is where that decision is written down.
	"""
	module = _module(schema, resolved, name)
	macros = _enum_macros(schema, resolved)
	found: list[Outcome] = []
	_EXTERNS.clear()
	_EXTERNS.update({decl.codec: decl.symbol for decl in schema.decls
	                 if isinstance(decl, ast.ImplDecl)
	                 and decl.kind is ast.ImplKind.EXTERN
	                 and decl.symbol is not None})

	for case in parse_vectors(vectors):
		# The class as the module spells it: `tls::record` is `tls_record`
		# in a namespace (26.1558).
		held   = getattr(module, py_name(case.struct), None)
		struct = resolved.find_struct(case.struct)
		if held is None or struct is None:
			found.append(Outcome(case, f"no struct `{case.struct}` in this schema"))
			continue

		outcome = _outcome(schema, module, resolved, macros,
		                   held, struct, case, arguments or {})
		found.append(outcome if case.refused is None or outcome.broke
		             else _as_refused(outcome, case.refused))

	return found


def _outcome(schema: ast.Schema, module: object, resolved: ResolvedSchema,
		macros: dict[str, int], held: object, struct: ResolvedStruct,
		case: Case, arguments: dict[str, int]) -> Outcome:
	"""One vector: acquire, validate, measure, and read what it claims."""
	unwalked = _unwalked(resolved, struct)
	message  = getattr(module, "Message")
	said: tuple[tuple[str, str, str], ...] = ()
	validated = False

	try:
		# A fixed-size struct's `at` takes no length: its extent is the
		# constant, and offering one is a TypeError rather than a check.
		# Asked of `at` itself: SIZE_BYTES is 0 for an empty struct, read
		# as "variable", and `situc verify` failed on one as a fault in
		# situc (26.1319); a variable struct's class has the name too.
		fixed = "length" not in inspect.signature(
			held.at).parameters  # type: ignore[attr-defined]
		# The arguments this struct declares, which its layout follows and
		# its bytes do not carry (0050). Missing ones are a refusal rather
		# than a default: situ does not know the caller's block size, and a
		# view built on a guessed one reads the wrong bytes confidently.
		wants = [one.name for one in traverse.own_members(struct)
		         if one.parameter]
		absent = [one for one in wants if one not in arguments]
		if absent:
			return Outcome(
				case,
				f"{struct.name} takes {', '.join(f'`{one}`' for one in absent)}"
				f", which no `--arg` supplied",
				unwalked=unwalked)
		# Keyed by the GENERATED spelling, which is NOT the schema's.
		# Every backend prefixes an argument `arg_<name>` (26.706) because
		# `at` already takes `cls`, `msg`, `offset` and `length`, and a
		# keyword named for one of those is a `SyntaxError`. `--arg` keeps
		# the schema's name, that being what the author wrote and what the
		# refusal above quotes back, so the two spellings are deliberately
		# different and this is the one place they have to meet.
		#
		# Missed when the prefix landed, and the suite caught it where no
		# sweep had: this command needs a vectors file, so a loop over the
		# subcommands against a bare schema never reaches it. What it said
		# was `TypeError: frame.at() got an unexpected keyword argument
		# 'n'` -- reported as a fault in situc rather than a verdict on the
		# bytes, which is the one thing that went right.
		gave = {traverse.argument_spelling(one, py_name): arguments[one]
		        for one in wants}

		view  = (held.at(message(bytearray(case.data)), 0, **gave)   # type: ignore[attr-defined]
		         if fixed else
		         held.at(message(bytearray(case.data)), 0,   # type: ignore[attr-defined]
		                 len(case.data), **gave))
		# Before `validate`, and not inside its `try`: the messages are what
		# the schema SAYS about these bytes, and a vector that `validate`
		# refuses is exactly the one whose `refuse` message names why. A
		# report that collected them only on success would drop the half a
		# reader most wants (0051).
		said = _said(schema, struct, view)
		view.validate()
		validated = True
		# `validate` deliberately leaves a checksum alone -- its coverage
		# can run to the end of the message, which is not the flat walk
		# 0051 settled on -- and says to check it "where the caller has the
		# whole message" (26.622). This is that caller: every vector is in
		# memory whole. A wrong CRC was reported as conforming (26.1023).
		unchecked = _checked_tags(resolved, struct, view)
		# And every member placed by `at`, read where the message puts
		# it: `validate` reads one only for a constraint it carries, so a
		# bare run placed past the vector's end conformed while its own
		# accessor refused the bytes (openmlx4, 26.1034).
		unchecked += _located_reached(struct, view)
	except Exception as refused:                        # noqa: BLE001
		# A refusal by the generated module is a verdict about the vector,
		# which is what this function exists to report. Anything else is
		# situc failing, and reporting THAT as "does not conform ... from an
		# implementation that is not this schema" tells a reader their bytes
		# are wrong when the compiler is.
		#
		# openmlx4 met it on a recursive located member -- an AttributeError
		# for an extent the Python backend does not emit -- and spent two
		# probes doubting their own vector first. That is the cost of a red
		# result that is not about the thing it names, and the crash was the
		# smaller half of the bug.
		if isinstance(refused, getattr(module, "__situ_refusal__", ())):
			# A generated suite asks no more than `validate`, so what only
			# a member placed by `at` refuses is no reason to state.
			by = type(refused).__name__.removesuffix("Error").lower()
			return Outcome(case, f"{type(refused).__name__}: {refused}",
			               unwalked=unwalked, messages=said,
			               reason=None if validated and by != "checksum"
			               else by)
		return Outcome(case, f"{type(refused).__name__}: {refused}",
		               unwalked=unwalked, messages=said, broke=True)

	surplus = _surplus(held, struct, case.data)
	if surplus is not None:
		return Outcome(case, surplus, unwalked=unwalked, messages=said,
		               unchecked=unchecked)

	mismatches = _expectations(resolved, macros, view, struct.name, case)
	if mismatches:
		return Outcome(case,
		               f"{len(mismatches)} of {len(case.expectations)} "
		               f"expectations do not hold",
		               mismatches, unwalked, messages=said,
		               unchecked=unchecked)

	return Outcome(case, None, unwalked=unwalked, messages=said,
	               unchecked=unchecked)


def _as_refused(outcome: Outcome, wanted: str) -> Outcome:
	"""What `outcome` is for a vector that says its bytes are refused: good
	where a reader did, and for the reason the vector gives (26.2090)."""
	if outcome.reason is None:
		said = "the vector is `refused`, and "
		said += "every reader takes its bytes" if outcome.refusal is None \
			else f"no reader's `validate` does so: {outcome.refusal}"
	elif outcome.reason == "checksum" and not wanted:
		said = ("only a checksum refuses it, which `validate` leaves to its "
		        "caller: say `refused checksum`")
	elif wanted and outcome.reason != wanted:
		said = f"the vector is `refused {wanted}`, and {outcome.refusal}"
	else:
		return replace(outcome, refusal=None)
	return replace(outcome, refusal=said)


def _located_reached(struct: ResolvedStruct, view: object
		) -> tuple[str, ...]:
	"""Read each located member through its accessor; name the unreadable.

	The accessor is the reader's own answer to "is it there", and it raises
	`BoundsError` for an offset past the message -- a refusal of the vector,
	which propagates as one. A located member with no accessor (its length
	is not something the backend can work out) is named, as an unchecked
	tag is, rather than counted a pass.
	"""
	named: list[str] = []
	for placement in traverse.own_members(struct):
		if not placement.located:
			continue
		local = traverse.local_name(struct, placement)
		if not hasattr(type(view), py_name(local)):
			named.append(f"{struct.name}.{local}: placed by `at` and no "
			             "accessor reads it, so where it lands is unchecked")
			continue
		getattr(view, py_name(local))
	return tuple(named)


def _is_tag(placement: Placement) -> bool:
	return placement.kind in ("tag", "checksum") or bool(placement.tag_covers)


#: How far `_checked_tags` follows nested structs and arms. A message has
#: finitely many bytes, so a recursive struct ends on its own; this is the
#: guard for one whose views a reader could keep opening at one offset.
#: Past the `[limit]` of every schema met so far -- 64 stopped one link
#: short of openmlx4's own `sixty_five` chain, which its `[limit = 64]`
#: accepts -- and two frames a level keeps it inside Python's default
#: recursion limit.
_TAG_DEPTH = 256

#: The `extern` symbols whose decoders Python's standard library has, so a
#: coded region naming one is decoded and its contents read (26.1160).
#: `lzma.decompress` reads the .xz container and raw LZMA alike.
_DECODERS: dict[str, Callable[[bytes], bytes]] = {
	"lzma": lzma.decompress, "zlib": zlib.decompress}

#: Each codec's `extern` symbol in the schema being checked, set by `check`:
#: the resolved schema carries no `impl`, the parsed one does.
_EXTERNS: dict[str, str] = {}


def _checkable_inside(resolved: ResolvedSchema, struct: ResolvedStruct,
		region: Placement) -> bool:
	"""Whether a coded region holds something that could be refused -- a
	struct, or a field with a constraint. `u8 data[remaining]` holds
	nothing to read, and is neither decoded nor named (26.1158)."""
	return any(entry.placement.path.startswith(region.path + ".")
	           and (entry.placement.type_name in resolved.structs
	                or any(attr.name in ("must_eq", "min", "max")
	                       for attr in entry.placement.attrs))
	           for entry in struct.entries)


def _decodable(placement: Placement) -> bool:
	"""Whether `verify` decodes this coded region: an `extern` codec whose
	decoder Python has, at an offset its struct fixes."""
	return placement.kind == "coded" and placement.offset_bits is not None \
		and _EXTERNS.get(placement.codec or "") in _DECODERS


def _checked_tags(resolved: ResolvedSchema, struct: ResolvedStruct,
		view: object, depth: int = 0) -> tuple[str, ...]:
	"""Check every tag a codec computes, here and in what this nests.

	A tag's `_check` raises `ChecksumError` (or `TagError`) where the stored
	value disagrees with the bytes it covers, which is a verdict on the
	vector and propagates as one. Where there is no `_check` -- no codec, so
	nothing to compute it from -- or it takes the pseudo-header its sum
	covers, which a vector does not carry, the tag is returned unchecked
	with the reason.

	**A nested struct, and the arm a variant selects, are descended into**
	through their own accessors, and their tags checked over the same
	message. This stopped at the first level and named what it skipped --
	except behind a variant, whose arms `own_members` leaves out, so a
	checksum one arm down was neither checked nor named, and a VPD
	keyword's RV byte flipped conformed in silence (openmlx4, 2026-11-19).
	An arm the discriminant does not select is not there to check; a
	member this cannot open -- a run of structs, one placed by `at`, one
	with no accessor -- is named, as before, with what it holds.
	"""
	unchecked: list[str] = []
	members: list[Placement] = []
	for placement in traverse.own_members(struct):
		members.append(placement)
		if placement.kind == "variant":
			members.extend(held for _, held in traverse.arm_members(
				struct, placement) if held is not None)
	for placement in members:
		local = traverse.local_name(struct, placement)
		if _decodable(placement) \
				and _checkable_inside(resolved, struct, placement):
			unchecked.extend(_decoded(resolved, struct, view, placement,
			                          depth))
			continue
		if _is_tag(placement):
			checker = getattr(view, f"{py_name(local)}_check", None)
			if checker is None:
				unchecked.append(f"{struct.name}.{local}: no codec computes "
				                 "it, so there is nothing to check it against")
			elif inspect.signature(checker).parameters:
				unchecked.append(f"{struct.name}.{local}: it covers a "
				                 "prefix the vector does not carry")
			else:
				try:
					checker()
				except Exception as why:		# noqa: BLE001
					if type(why).__name__ != "VersionError":
						raise
			continue
		inner = resolved.structs.get(placement.type_name or "")
		if inner is None:
			continue
		elements = _elements(view, local, depth)
		if elements is not None:
			# A run of structs, element by element: PNG's chunks each carry
			# a CRC, which is where a PNG file's integrity lives, and this
			# named all of them unchecked (26.1124's example found it). A
			# reason an element's tag is unchecked is the same for every
			# element, so it is said once.
			for element in elements:
				for one in _checked_tags(resolved, inner, element, depth + 1):
					if one not in unchecked:
						unchecked.append(one)
			continue
		opened = _open(view, placement, local, depth)
		if opened is None:
			unchecked.extend(f"{one} (inside `{struct.name}.{local}`, "
			                 "which this does not descend into)"
			                 for one in _tags_within(resolved, inner, set()))
		elif opened is not _ABSENT:
			unchecked.extend(_checked_tags(resolved, inner, opened,
			                               depth + 1))
	return tuple(unchecked)


def _decoded(resolved: ResolvedSchema, struct: ResolvedStruct, view: object,
		region: Placement, depth: int) -> tuple[str, ...]:
	"""A coded region's contents, decoded and read (26.1160).

	The generated reader leaves decoding to the caller and reads a coded
	region's members where the caller puts the decoded bytes: at the
	region's own offset, in a message holding them there. So the region's
	bytes -- to the end of the view, a stream codec's extent -- are decoded
	and a view of the same struct is opened over the struct's bytes before
	the region followed by the decoded ones. Each run of structs inside is
	then walked: every element validated and its tags checked, as anywhere
	else. Bytes the decoder refuses are the vector's refusal.
	"""
	held   = view
	buffer = getattr(held, "_msg").buffer
	at     = getattr(held, "_at")
	length = getattr(held, "_len")
	start  = region.offset_bits // 8 if region.offset_bits is not None else 0
	# The generated module is built in memory and never registered, so its
	# names are reached through one of its own functions.
	module = types.SimpleNamespace(
		**getattr(type(held), "validate").__globals__)
	try:
		plain = _DECODERS[_EXTERNS[region.codec or ""]](
			bytes(buffer[at + start:at + length]))
	except Exception as why:                            # noqa: BLE001
		raise getattr(module, "ConstraintError")(
			f"{region.path}: its bytes do not decode as "
			f"`{_EXTERNS[region.codec or '']}` ({why})") from None
	message = getattr(module, "Message")(
		bytearray(bytes(buffer[at:at + start]) + plain))
	opened = cast(Callable[..., object], type(held))(message, 0,
	                                               start + len(plain))
	for key, value in vars(held).items():
		if key.startswith("arg_"):
			setattr(opened, key, value)

	unchecked: list[str] = []
	for entry in struct.entries:
		inner_placement = entry.placement
		if not inner_placement.path.startswith(region.path + ".") \
				or "[]" in inner_placement.path:
			continue
		inner = resolved.structs.get(inner_placement.type_name or "")
		if inner is None:
			continue
		local = traverse.local_name(struct, inner_placement)
		# The run ends where the decoded stream does. Counting stops at
		# an element the stream cuts short, so the elements alone pass a
		# record that overruns it: NVIDIA's MAP with one count raised ran
		# its records to byte 79547 of 52552 and conformed, where the
		# same bytes stored plain are refused (openmlx4, inbox
		# 20261122T1530Z). The reader's own `_fits` is that question.
		fits = getattr(opened, f"{py_name(local)}_fits", None)
		if callable(fits) and not fits():
			raise getattr(module, "BoundsError")(
				f"{inner_placement.path}: the decoded stream does not hold "
				"every declared element")
		for element in _elements(opened, local, depth) or ():
			getattr(element, "validate")()
			for one in _checked_tags(resolved, inner, element, depth + 1):
				if one not in unchecked:
					unchecked.append(one)
	return tuple(unchecked)


def _elements(view: object, local: str, depth: int) -> list[object] | None:
	"""Each element of a run of structs, through the reader's own
	`<run>_count` (a property) and `<run>(index)`, or None where the reader has no
	such pair or an element is not a struct's view. A count past what the
	message holds is the reader's refusal, and propagates as one."""
	name = py_name(local)
	if not hasattr(type(view), f"{name}_count") or depth >= _TAG_DEPTH:
		return None
	# A run in an arm the discriminant does not select is not there, and
	# has no elements to check: its count says so with `VersionError`, as
	# an absent arm's checker does (26.1155).
	try:
		count = getattr(view, f"{name}_count")
	except Exception as why:		# noqa: BLE001
		if type(why).__name__ != "VersionError":
			raise
		return []
	element = getattr(view, name, None)
	if callable(count):
		count = count()
	if not isinstance(count, int) or not callable(element):
		return None
	found = []
	for index in range(count):
		one = element(index)
		if not hasattr(one, "validate"):
			return None
		found.append(one)
	return found


#: `_open`'s answer for an arm the discriminant does not select.
_ABSENT = object()


def _open(view: object, placement: Placement, local: str,
		depth: int) -> object | None:
	"""The view a nested struct or a selected arm is read through.

	`_ABSENT` where the arm is not the one present -- the accessor's
	`VersionError`, which is the generated code saying so. None where this
	cannot open it: a run (whose accessor hands back one element, or none),
	a depth past `_TAG_DEPTH`, or an accessor that does not return a
	struct's view.

	A member placed by `at` is opened through its `_view`, which places it
	over the same message: a chain's next link is one, and each link's CRC
	is FS2's section list (openmlx4, 2026-11-19). The bytes accessor beside
	it hands back a copy, over which a tag covering `before` would sum the
	wrong bytes.
	"""
	if placement.array_count is not None \
			or placement.sized_by is not None or placement.delimiters \
			or placement.repeat_while is not None or depth >= _TAG_DEPTH:
		return None
	name = py_name(local) + ("_view" if placement.located else "")
	try:
		opened = getattr(view, name)
	except AttributeError:
		return None
	except Exception as why:				# noqa: BLE001
		if type(why).__name__ == "VersionError":
			return _ABSENT
		raise
	if callable(opened) or not hasattr(opened, "validate"):
		return None
	view_of: object = opened
	return view_of


def _tags_within(resolved: ResolvedSchema, struct: ResolvedStruct,
		seen: set[str]) -> list[str]:
	"""Every tag in `struct` and what it nests, by path."""
	if struct.name in seen:
		return []
	seen.add(struct.name)
	found: list[str] = []
	members: list[Placement] = []
	for placement in traverse.own_members(struct):
		members.append(placement)
		if placement.kind == "variant":
			members.extend(held for _, held in traverse.arm_members(
				struct, placement) if held is not None)
	for placement in members:
		if _is_tag(placement):
			found.append(f"{struct.name}.{traverse.local_name(struct, placement)}")
			continue
		inner = resolved.structs.get(placement.type_name or "")
		if inner is not None:
			found.extend(_tags_within(resolved, inner, seen))
	return found


def _said(schema: ast.Schema, struct: ResolvedStruct,
		view: object) -> tuple[tuple[str, str, str], ...]:
	"""What the schema says about these bytes, as `(severity, name, text)`.

	The generated module answers WHICH messages hold, as ids; the severity
	and the words come from the schema, which this command has in hand. That
	is the split 0051 makes -- the id is the contract and the text is a
	default rendering -- and it is why nothing here asks the module to have
	been built with `--messages`: a consumer holding the schema needs only
	the ids.

	The id is the message's position in `traverse.messages`, which is the
	one list all six descriptions number from. Read back by index rather
	than by name for that reason: a name lookup would agree today and stop
	agreeing the moment two structs state a `when` of the same name.
	"""
	held = traverse.messages(schema, struct.name)
	if not held:
		return ()

	try:
		ids = view.messages()                   # type: ignore[attr-defined]
	except AttributeError:
		return ()                               # a build without the sibling

	said = []
	for one in ids:
		if 0 <= one < len(held):
			when = held[one]
			said.append((when.severity.value, when.name, when.text))
	return tuple(said)


def _surplus(held: object, struct: ResolvedStruct, data: bytes) -> str | None:
	"""Bytes the layout does not reach, where the schema says where it ends.

	The docstring on `check` has always said "a view over exactly its bytes"
	and only the lower half of that was true: `at` refuses a frame shorter
	than the layout and nothing refused a longer one, so 228 bytes conformed
	to a 28-byte fixed struct. This is the upper half.

	Two cases have no upper bound to enforce and are not made to have one:

	  * A struct with a `located` member is placed where the *data* says,
	    measured from the start of the message (9.8), so the message
	    legitimately runs past the frame. `example/bmp`'s `bitmap_file` is
	    exactly this -- 54 bytes of headers, a 78-byte file -- and the same
	    case is spelled out in `codegen/c/vectors._check`, which refused that
	    vector until it learned the difference.
	  * A variable struct whose extent the bytes do not settle. `required`
	    is the accessors' own answer to "how far does this reach", and for a
	    run walked to the end of the message it cannot answer: netlink's
	    `attrs` walk consumes every attribute and then asks for one more, so
	    `nl_message.required` raises on a vector that is complete. A raise
	    here means unknown, not short -- short is `at`'s to refuse -- so
	    nothing is claimed.
	"""
	if any(entry.placement.located is not None for entry in struct.entries):
		return None

	extent = getattr(held, "SIZE_BYTES", 0)
	if not extent:
		required = getattr(held, "required", None)
		if required is None:
			return None
		try:
			extent = int(required(bytes(data)))
		except Exception:                               # noqa: BLE001
			return None

	if len(data) <= extent:
		return None

	return (f"the layout covers {extent} of the vector's {len(data)} bytes; "
	        f"{len(data) - extent} are surplus")


def _expectations(resolved: ResolvedSchema, macros: dict[str, int], view: object,
		struct: str, case: Case) -> list[str]:
	"""Every expectation the case states, against what the schema reads."""
	found: list[str] = []

	for path, value in case.expectations:
		try:
			problem = _expectation(resolved, macros, view, struct, path, value,
			                       path)
		except Exception as refused:                    # noqa: BLE001
			problem = (f"`{path}` could not be read: "
			           f"{type(refused).__name__}: {refused}")
		if problem is not None:
			found.append(problem)

	return found


def _expectation(resolved: ResolvedSchema, macros: dict[str, int], view: object,
		struct: str, path: str, value: str, label: str) -> str | None:
	"""One expectation, in the form the field it names admits.

	The same three questions `codegen/c/vectors` asks of the same line, in
	the same order and with the same helpers: is this a member of a nested
	struct, reached through its own view; is it a run of bytes, compared as
	bytes; or is it a value, compared as a number.
	"""
	if written(resolved, f"{struct}.{path}") is None:
		return f"`{label}` is not a field of `{struct}`"

	nested = _nested_of(resolved, struct, path)
	if nested is not None:
		member, inner, rest = nested
		name, index = element_step(member)
		held = getattr(view, reader_of(resolved, struct, name))
		if index is not None:
			held = held(index)
		return _expectation(resolved, macros, held, inner, rest, value, label)

	count = _byte_run(resolved, struct, path)
	index = element_step(path)[1]
	read  = getattr(view, py_name(getter_of_element(resolved, struct, path)))
	if index is not None:
		read = read(index)
	# A scalar placed by `at` is its bytes by its name and its number by
	# `<name>_value` (26.959). A vector states the number as it does of any
	# other, and may state the bytes, spaced (26.1850).
	placed = written(resolved, f"{struct}.{path}")
	if placed is not None and traverse.located_value(placed.placement) \
			and _number(macros, value) is not None:
		read = getattr(view, py_name(f"{path}_value"))

	if count is not None or isinstance(read, (bytes, bytearray, memoryview)):
		return _byte_expectation(bytes(read), count, value, label)

	want = _number(macros, value)
	if want is None:
		return (f"`{label}`: `{value}` is neither an integer nor an enum "
		        f"constant of this schema")
	if int(read) != want:
		return (f"`{label}` is {int(read)}, and the vector expects "
		        f"{_spelled(want, value)}")

	return None


def _byte_expectation(read: bytes, count: int | None, value: str,
		label: str) -> str | None:
	"""A run of bytes, compared as bytes.

	A value that is not bytes, or is the wrong number of them, is a defect in
	the vector file rather than in the schema, and says so -- which is the
	same judgement `codegen/c/vectors._check` makes before it emits C that
	would compare a prefix.
	"""
	try:
		want = _hex(value)
	except ValueError as exc:
		return (f"`{label}` is a run of bytes, so its expectation is bytes "
		        f"and `{value}` is not ({exc})")

	if len(want) != len(read):
		return (f"`{label}` is {len(read)} bytes and its expectation is "
		        f"{len(want)}")

	if want != read:
		return f"`{label}` is {_hexed(read)}, and the vector expects {value}"

	return None


def _spelled(want: int, value: str) -> str:
	"""The expected number, and how the vector wrote it if that differs."""
	return str(want) if value.strip() == str(want) else f"{want} ({value})"


def _hexed(data: bytes) -> str:
	return " ".join(f"{byte:02X}" for byte in data) or "(nothing)"


def _number(macros: dict[str, int], value: str) -> int | None:
	"""An expectation's value, as the number the C suite would compare.

	A vector states an enum member the way the generated header spells it --
	`SITU_OPERATION_REPLY` -- because that is what `gen-tests` drops into
	its C suite, so the macro table is how one is read here. Everything else is a
	C integer constant, octal and all: `010` is eight to the compiler that
	reads the generated suite, and reading it as ten here would make the two
	commands disagree about a corpus rather than about a schema.
	"""
	text = value.strip()
	if text in macros:
		return macros[text]
	return _c_integer(text)


def _c_integer(text: str) -> int | None:
	sign = -1 if text.startswith("-") else 1
	body = text[1:] if text[:1] in "+-" else text
	body = body.rstrip("uUlL")

	try:
		if body[:2].lower() == "0x":
			return sign * int(body[2:], 16)
		if body[:2].lower() == "0b":
			return sign * int(body[2:], 2)
		if len(body) > 1 and body[0] == "0":
			return sign * int(body[1:], 8)
		return sign * int(body, 10)
	except ValueError:
		return None


def _enum_macros(schema: ast.Schema, resolved: ResolvedSchema) -> dict[str, int]:
	"""Every enum member, under the name the generated C header gives it.

	`situ` rather than a `--prefix`, because that is `gen-tests`' default and
	this command takes no such option: a vector file states one spelling and
	both commands have to read it.
	"""
	values = resolved.layout.env.enums
	found: dict[str, int] = {}

	for decl in schema.enums():
		for member in decl.members:
			held = values.get(decl.name, {})
			if member.name in held:
				found[macro("situ", decl.name, member.name)] = held[member.name]

	return found


def _unwalked(resolved: ResolvedSchema, struct: ResolvedStruct) -> tuple[str, ...]:
	"""Arrays whose elements carry constraints that `validate` does not read.

	Shared by all four backends. A run of structs is validated element by
	element since 26.789 -- in a variant arm since 26.790, of a recursive
	struct since 26.791, and handed its arguments since 0068 -- so what this
	still names is an element taking arguments its run does not hand. An
	enum array's elements are read since 26.1013.

	Nothing here changes that. What it changes is the report: a command whose
	whole purpose is telling CI that bytes conform must not print an
	unqualified "N vectors conform" while inheriting a gap it knows the name
	of. This finds the gaps that are actually in this schema, so a corpus
	with no arrays is still told plainly that it passed.
	"""
	found: list[str] = []
	_gather(resolved, struct, found, set())
	return tuple(found)


def _gather(resolved: ResolvedSchema, struct: ResolvedStruct, found: list[str],
		seen: set[str]) -> None:
	if struct.name in seen:
		return
	seen.add(struct.name)

	for entry in struct.entries:
		placement = entry.placement
		# An element entry describes every element of an array at once; the
		# array member itself is the one that is or is not walked.
		if placement.kind == "element" or "[]" in placement.path:
			continue

		# A CODED region's members are in its DECODED bytes, which nothing
		# here produces: the generated reader leaves decoding to the
		# caller, and `validate` reads none of it. So a record changed
		# inside openmlx4's xz-compressed MFA map conformed, and the report
		# said nothing at all (inbox 20261122T1445Z, 26.1158).
		# Only where something inside could be refused -- a struct, or a
		# field carrying a constraint: `u8 data[remaining]` has nothing
		# to read, and naming it would be noise.
		if placement.kind == "coded" and not _decodable(placement) \
				and _checkable_inside(resolved, struct, placement):
			found.append(f"`{placement.path}`: coded by "
			             f"`{placement.codec}`, which `verify` does not "
			             f"decode, so nothing inside it was read")
			continue

		inner    = resolved.structs.get(placement.type_name or "")
		# A RUN ENDED BY A DELIMITER IS REPEATED TOO, and it was the one
		# shape missing here -- this docstring has claimed "and so is a run
		# walked to a terminator" since it was written, while the predicate
		# named a count, a data-derived size and a `while` and stopped.
		# `example/sexpr`'s `items[] until ")"` is none of those three, so
		# `situc verify` printed an unqualified "5 vectors conform" over
		# four vectors that are unterminated or mis-framed -- reported by
		# hull 2026-10-09, adopting situ for exactly this schema (26.606).
		repeated = (placement.array_count is not None
		            or data_sized(placement)
		            or placement.repeat_while is not None
		            or bool(placement.delimiters))

		if repeated:
			# Validated now, element by element, where the four backends
			# walk it (26.789): a top-level run of a struct that neither
			# names itself nor takes arguments. What is inside one is
			# asked of the element, as of a nested member.
			# In an arm (26.790), of a struct naming itself (26.791), and
			# of one handed its arguments (0068) as well: all four
			# backends walk those, and this kept naming them "not read"
			# after they were -- which hull took at its word for
			# `machines.items` (26.1011). What stays unread is an element
			# taking arguments its run does not hand it.
			if inner is not None and (not arguments(inner)
			                          or bool(placement.arguments)):
				_gather(resolved, inner, found, seen)
				continue
			# An enum array is read too, element by element, since 26.1013.
			if inner is not None and _has_checks(resolved, inner, set()):
				found.append(f"`{placement.path}`: every `{placement.type_name}` "
				             f"in it carries constraints, and none was read")
			continue

		if inner is not None and placement.scalar is None:
			# `validate` calls through to a nested struct's own validator, so
			# an array inside one is just as unwalked and just as worth saying.
			_gather(resolved, inner, found, seen)


def _has_checks(resolved: ResolvedSchema, struct: ResolvedStruct,
		seen: set[str]) -> bool:
	"""Whether this struct's `validate` would have anything to say."""
	if struct.name in seen:
		return False
	seen.add(struct.name)

	for entry in struct.entries:
		placement = entry.placement
		if classify_check(struct, placement, resolved.structs) is not Check.NOTHING:
			return True
		inner = resolved.structs.get(placement.type_name or "")
		if inner is not None and _has_checks(resolved, inner, seen):
			return True

	return False


def render(found: list[Outcome], schema_path: str, vectors_path: str) -> str:
	"""The report, in the shape section 17 asks diagnostics to take."""
	failed = [one for one in found if not one.ok]

	lines = []
	for one in failed:
		if one.broke:
			# situc failed. Saying "does not conform" here would send a
			# reader to their own bytes, and openmlx4 went there first for
			# two probes before doubting the compiler.
			lines.append(f"error: situc failed while checking "
			             f"{one.case.struct} `{one.case.name}`")
			lines.append(f"   --> {vectors_path}:{one.case.line}")
			lines.append(f"    = {one.refusal}")
			lines.append("    = this is a fault in situc, not a verdict on "
			             "the bytes -- the vector may be perfectly good")
			lines.append("    = a construct no backend generates for reaches "
			             "here as an ordinary error; the known case is a "
			             "recursive type (0054), which `situc build` refuses "
			             "by name")
			lines.append("")
			continue
		lines.append(f"error: {one.case.struct} `{one.case.name}` does not "
		             f"conform")
		lines.append(f"   --> {vectors_path}:{one.case.line}")
		lines.append(f"    = {one.refusal}")
		for mismatch in one.mismatches:
			lines.append(f"    = {mismatch}")
		lines.append(f"    = {len(one.case.data)} bytes, from an implementation "
		             f"that is not this schema")
		lines.append("")

	# What the schema SAYS about each vector, after the refusals and before
	# the summary (0051). Per vector rather than deduplicated, unlike the
	# arrays below: a message is about THESE bytes, and two vectors holding
	# the same `note` for different reasons is two facts.
	#
	# Every severity, including on vectors that conform. A `warn` or a
	# `note` is by definition about a message that is well formed, so a
	# report that spoke only about failures would never print one.
	for one in found:
		for severity, name, text in one.messages:
			lines.append(f"{severity}: {one.case.struct} "
			             f"`{one.case.name}`: {name}")
			lines.append(f"   --> {vectors_path}:{one.case.line}")
			lines.append(f"    = {text}")
			lines.append("")

	# Deduplicated across the corpus and in the order the schema declares
	# them: two vectors for one struct have the same arrays in them, and
	# saying so twice is noise.
	arrays = list(dict.fromkeys(one for outcome in found
	                            for one in outcome.unwalked))
	tags   = list(dict.fromkeys(one for outcome in found
	                            for one in outcome.unchecked))

	broke = [one for one in failed if one.broke]

	refused_ones = sum(one.case.refused is not None for one in found)
	conform = f"{len(found)} vectors conform to {schema_path}"
	if refused_ones:
		conform += f", {refused_ones} of them by being refused"

	if not found:
		lines.append(f"situc: {vectors_path} holds no vectors")
	elif broke:
		# The summary is the line a CI log keeps, so it must not say
		# "do not conform" about vectors situc never managed to check. A
		# reader who greps for that phrase and finds it goes to the bytes.
		refused = len(failed) - len(broke)
		said    = (f"situc: failed on {len(broke)} of {len(found)} vectors "
		           f"against {schema_path}")
		if refused:
			said += f"; {refused} more do not conform"
		lines.append(said)
	elif failed:
		lines.append(f"situc: {len(failed)} of {len(found)} vectors do not "
		             f"conform to {schema_path}")
	elif arrays or tags:
		# Not "N vectors conform to X", which is what this printed while
		# an out-of-range enum sat unread inside an array -- and while a
		# tag nothing could check sat beside the ones that were.
		lines.append(f"situc: {conform}, except " + " and ".join(
				             what for what, held in (("inside arrays or coded "
				                                      "regions", arrays),
				                                     ("unchecked tags", tags))
				             if held))
	else:
		lines.append(f"situc: {conform}")

	if found and arrays:
		lines.append("note: `validate` does not read these elements -- an "
		             "enum array's, and a run's that is in a variant arm, "
		             "names its own type or takes arguments, and what a "
		             "coded region holds -- so these were not read:")
		lines.extend(f"    = {one}" for one in arrays)
	if found and tags:
		lines.append("note: these tags were not checked:")
		lines.extend(f"    = {one}" for one in tags)

	return "\n".join(lines) + "\n"

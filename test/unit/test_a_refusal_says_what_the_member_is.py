"""Every refusal the builder emits, checked against the member it names.

Five of this builder's increments produced a message that was right in
VERDICT and wrong in REASON, and four of those had one cause: a branch
ordered by what a member lacks rather than by what it is. A `before` run
was told its delimiter count, a nested field was called a run, a varint
was called a nested struct, and seventeen refusals hedged between two
reasons the code could tell apart. Twice a test of mine had pinned the
wrong message in place, so correcting it would have gone red.

A refusal is the builder's only interface for everything it cannot do,
and it was the least-checked thing in it. So this is the gate: each
message carries a CLAIM about the member, and the claim is asserted
against the member the message names. A message that says one thing
while the member is another fails here rather than being believed.

It also holds two shapes that are not about any one message. Every
member-level refusal names its member first, so a reader knows which
one -- and the only refusals that name none are the three that are about
the struct. And every claim in the table has a corpus instance or is
listed as constructed, so the table cannot accumulate rows for messages
nothing emits.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest					# noqa: E402
from collections.abc import Callable		# noqa: E402
from every_schema import SCHEMAS, load_schema	# noqa: E402
from situc import ast, traverse		# noqa: E402
from situc.codegen.c import build		# noqa: E402
from situc.codegen.c import generate as generate_c	# noqa: E402
from situc.layout import Placement, solve		# noqa: E402
from situc.resolve import ResolvedSchema, ResolvedStruct, resolve  # noqa: E402
from situc.versions import described			# noqa: E402

#: What each message asserts about the member it names. The fragment has
#: to be unique across the table -- two rows matching one message would
#: mean the gate could not say which claim was being made.
Claim = Callable[[Placement, ResolvedSchema], bool]

CLAIMS: tuple[tuple[str, Claim], ...] = (
	("repeats while a condition holds and this schema emits no count",
	 lambda pl, res: pl.repeat_while is not None),
	# A fixed count, or one a value states (26.1189): wider than bytes
	# either way, which is what an arm cannot place.
	("holds a run of",
	 lambda pl, res: pl.scalar is not None and (pl.array_count is not None
	                                            or pl.element_bits != 8)),
	# Structs of several lengths, side by side in an arm (26.2025).
	("and no one length is theirs to hold the bytes to",
	 lambda pl, res: pl.array_count is not None
	 and pl.type_name in res.structs),
	("is a run of",
	 lambda pl, res: pl.element_bits != 8),
	# DEX's `adler`, which the struct beside it does not write (26.2076).
	("covers what stands behind the struct",
	 lambda pl, res: pl.tag_after),
	# A number whose width its value would have to say (26.1983).
	# `skipped streams[remaining / 4]`, SCTP's (26.2062).
	("takes what the frame leaves, which only the reader can say",
	 lambda pl, res: "remaining" in (pl.size_expr or "")),
	("is as many bytes as the message says",
	 lambda pl, res: pl.is_bytes),
	("is a run whose element",
	 lambda pl, res: pl.scalar is not None and pl.element_bits != 8),
	("states its size, which is the arm's length and computed only",
	 lambda pl, res: pl.kind == "variant" and pl.size_expr is not None),
	# An arm the whole message measures, where the struct states no
	# extent to hold the message to (26.1189).
	("is measured only by the whole message",
	 lambda pl, res: pl.array_count is None),
	("is a sealed region", lambda pl, res: pl.kind == "sealed"),
	("is a coded region", lambda pl, res: pl.kind == "coded"),
	("is a TLV region", lambda pl, res: pl.kind == "tlv"),
	("is a marker", lambda pl, res: pl.kind == "marker"),
	("is sized by the expression",
	 lambda pl, res: pl.size_expr is not None),
	# Handed down, so it is no byte a builder writes (26.1793).
	("is a version this writer cannot hold to its",
	 lambda pl, res: pl.parameter),
	("is a tag whose schema names no codec",
	 lambda pl, res: pl.kind in ("tag", "checksum") or bool(pl.tag_covers)),
	("-bit tag, and the runtime stores",
	 lambda pl, res: pl.kind in ("tag", "checksum") or bool(pl.tag_covers)),
	("is reserved and has no stated length",
	 lambda pl, res: pl.kind in ("reserved", "preamble")),
	("names the varint type", lambda pl, res: pl.varint is not None),
	("is quoted", lambda pl, res: bool(pl.delimiter_quote)),
	("delimiters and escapes, so which of them an escape protects",
	 lambda pl, res: len(pl.delimiters) > 1
	 and pl.delimiter_escape is not None),
	("run, so nothing it writes ends it",
	 lambda pl, res: bool(pl.delimiters) and not pl.delimiter_consumed),
	("is written in digits with neither a width",
	 lambda pl, res: pl.radix is not None),
	# The guard that arrived with signed digits: `_radix_refusal` returns
	# before `_scalar_refusal`'s own `scaled` check, so without this the
	# writer would format 1.5 as 1.
	("is scaled, so its digits carry a point",
	 lambda pl, res: bool(pl.scaled) and pl.radix is not None),
	("is fixed point", lambda pl, res: pl.scalar is not None),
	("ends where a sum of its elements does",
	 lambda pl, res: pl.tally_each is not None),
	("is floating point", lambda pl, res: pl.kind == "variant" or (
		pl.scalar is not None and pl.scalar.kind.name == "FLOAT")),
	("bits wide, so it shares a byte",
	 lambda pl, res: (pl.scalar is not None
	                  and pl.scalar.bits % 8 != 0)),
	("is written a byte at a time -- 8, 16, 32 and 64 bits are words",
	 lambda pl, res: (pl.scalar is not None and pl.scalar.bits % 8 == 0
	                  and pl.scalar.bits not in (8, 16, 32, 64)
	                  and (pl.scalar.signed
	                       or pl.endian is ast.Endian.NATIVE))),
	("is located by an expression", lambda pl, res: bool(pl.located)),
	# Placed from a struct that holds this one, whose start is outside the
	# bytes a builder of this one writes (26.1606).
	("is counted from `", lambda pl, res: pl.located_handed is not None),
	("is an arm placed by `at`, beside other variants",
	 lambda pl, res: pl.located is not None and pl.located_handed is None),
	("is an index table", lambda pl, res: pl.index_table is not None),
	# A capped run of BYTES is built as a span since 26.1119; the refusal
	# is left to runs of wider elements.
	("takes whatever is left",
	 lambda pl, res: bool(pl.remaining_cap) and pl.element_bits != 8),
	("is the stated size of both", lambda pl, res: True),
	("has no stated length, so nothing says when",
	 lambda pl, res: not pl.delimiters and pl.array_count is None),
	("whose own bytes do not state its extent",
	 lambda pl, res: pl.type_name in res.structs),
	("which ends `before` a byte it does not own",
	 lambda pl, res: pl.type_name in res.structs),
	("is neither a scalar nor a struct of this schema",
	 lambda pl, res: pl.type_name not in res.structs and pl.scalar is None),
	("is a variant", lambda pl, res: pl.kind == "variant"),
	("is the discriminant of a variant", lambda pl, res: True),
	("packs into a group", lambda pl, res: build.packed(pl)),
	("is a packed", lambda pl, res: build.packed(pl)),
	("does not consume its delimiter",
	 lambda pl, res: pl.radix is not None),
	("which is a digit at radix", lambda pl, res: pl.radix is not None),
	("has no byte order for its codec's output",
	 lambda pl, res: pl.kind in ("tag", "checksum") or bool(pl.tag_covers)),
	("sizes `", lambda pl, res: True),
	("is not a member of this struct", lambda pl, res: True),
	("holds something this writer cannot place",
	 lambda pl, res: pl.scalar is None and pl.type_name not in res.structs),
)

#: The refusals that are about the STRUCT and so name no member. Anything
#: else without a leading member name is a message a reader cannot act on.
ABOUT_THE_STRUCT = (
	"is a register, which is a bus transaction",
	"is entirely literal, so there is nothing to build",
	"has no members to write",
	"bits, not a whole number of bytes",
)


def _shape(parsed, resolved):			# type: ignore[no-untyped-def]
	header = generate_c(parsed, resolved, "x").files().get("x.h", "")
	return build.Shape(header, "situ", resolved.structs,
	                   {decl.name: decl for decl in parsed.varints()})


def _member(struct: ResolvedStruct, quoted: str) -> Placement | None:
	"""The placement a message names, by its local name or its own.

	The struct's own member first: `ustar_entry` has a `<reserved0>` and so
	does the header nested in it, and the flattened entries reach the
	header's first, so a message about the entry's padding was checked
	against the header's twelve zeros (26.948).
	"""
	for entry in struct.entries:
		if entry.placement.path == f"{struct.name}.{quoted}":
			return entry.placement
	for entry in struct.entries:
		if traverse.local_name(struct, entry.placement) == quoted:
			return entry.placement
		if entry.placement.name == quoted:
			return entry.placement
	return None


def _refusals(path: Path):			# type: ignore[no-untyped-def]
	parsed   = load_schema(path)
	resolved = resolve(parsed, solve(parsed))
	shape    = _shape(parsed, resolved)	# type: ignore[no-untyped-call]
	# As the layer reads it: a member a version brings, not an arm (26.1792).
	resolved = described(parsed, resolved)[1]
	return resolved, build.refusals(resolved, shape)


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.stem)
def test_every_refusal_names_a_member_and_a_claim_that_holds(
		path: Path) -> None:
	resolved, refused = _refusals(path)

	for name, why in refused:
		struct = resolved.structs[name.split(".")[0]]

		if not why.startswith("`"):
			assert any(part in why for part in ABOUT_THE_STRUCT), (
				f"{name}: a refusal that names no member has to be about "
				f"the struct, and this is not: {why}")
			continue

		quoted = why.split("`")[1]
		held   = _member(struct, quoted)
		assert held is not None, (
			f"{name}: the message names `{quoted}`, which is not a member "
			f"of `{struct.name}`: {why}")

		matched = [(fragment, claim) for fragment, claim in CLAIMS
		           if fragment in why]
		assert len(matched) == 1, (
			f"{name}: {len(matched)} claims match this message, and the "
			f"gate needs exactly one to know what is being claimed: "
			f"{why}\n  matched: {[f for f, _ in matched]}")

		fragment, claim = matched[0]
		assert claim(held, resolved), (
			f"{name}: the message claims `{fragment}` and the member is "
			f"not that. kind={held.kind} type={held.type_name!r} "
			f"scalar={held.scalar is not None} varint={held.varint!r} "
			f"delimiters={held.delimiters!r} arr={held.array_count}\n"
			f"  {why}")


def test_every_claim_in_the_table_is_one_the_builder_emits() -> None:
	"""A table of claims nothing emits is a table that rots.

	Each row is either seen over the corpus or named below as constructed
	-- a shape no corpus schema has, which the builder's own tests reach
	with an inline one. The alternative is rows accumulating for messages
	that were reworded or deleted, which is the stale-claim class
	`evidence.md` names.
	"""
	seen: set[str] = set()
	for path in SCHEMAS:
		_, refused = _refusals(path)
		for _, why in refused:
			seen.update(fragment for fragment, _ in CLAIMS
			            if fragment in why)

	# And the composed sample, which is evidence of the same kind: a
	# claim the corpus cannot produce but the composition space can is
	# EXERCISED rather than exempt, and the row below it is shorter for
	# it. The extra seconds buy the difference between "no schema here
	# reaches this" and "nothing reaches this".
	for case in _composed():
		for _, _name, why in _composed_refusals(case)[1]:
			seen.update(fragment for fragment, _ in CLAIMS
			            if why and fragment in why)

	#: Reached by the builder's own inline fixtures rather than by any
	#: corpus schema, or by a guard whose population is empty here.
	CONSTRUCTED = {
		"is minimal and ends at any of", "is minimal and does not consume",
		"is minimal with no `max`", "which is a digit at radix",
		"is written in digits with neither a width",
		"is the stated size of both", "is not a member of this struct",
		"packs into a group", "is a packed",
		"has no byte order for its codec's output",
		"holds something this writer cannot place",
		"is the discriminant of a variant", "is quoted", "is a variant",
		# A TLV region at the end of the message is taken encoded
		# (26.1189); one with members after it is the population, and
		# no schema here has one.
		"is a TLV region",
		# A sized variant whose size is not one field's to state: the
		# corpus has some, and 26.1952's test reaches it inline.
		"states its size, which is the arm's length and computed only",
		# 26.1021's test reaches it inline: several delimiters and an
		# escape, which no corpus schema has.
		"delimiters and escapes, so which of them an escape protects",
		# USB's five-bit CRC was its population until 26.1027 wrote a tag
		# packed into bits; a whole-byte tag the runtime has no word for --
		# BLE's CRC-24 -- still reaches it, in 26.1027's test.
		"-bit tag, and the runtime stores",
		# A capped run of bytes is built since 26.1119, and the corpus's one
		# capped run is bytes; a capped run of wider elements still reaches
		# it, in `test_a_capped_run_to_the_end_is_built`.
		"takes whatever is left",
		"is minimal and ends at any of",
		"is minimal and does not consume its delimiter",
		"repeats while a condition holds and this schema emits no count",
		# Both have constructible populations and tests of their own in
		# the builder's suite: a `u24` run, which the parser accepts and
		# the runtime cannot store, and a run of floats, where the store
		# would convert the value rather than write its bits.
		"is a run of", "is a run whose element",
		# Floats are written in an arm and in a run of any kind since 26.2033,
		# which took its last ones. A net for a length or a case that is a
		# float, which the language refuses.
		"is floating point",
		# This one HAD a corpus population and lost it, which is the more
		# interesting way a row goes quiet: every sub-byte member in the
		# corpus is now written as part of a packed group, so the only
		# routes left are an arm holding a sub-byte scalar and a sub-byte
		# size field, and the corpus has neither.
		"bits wide, so it shares a byte",
		# Its three corpus instances were all MISDIAGNOSES, which is the
		# most interesting way yet for a row to go quiet: `flags flags;`
		# and two like it are nested structs one byte wide, and the
		# branch that asked how wide an element is sent them down the
		# byte-run path to this fall-through. They build now, and what
		# would still reach the message is `u8 x[]` with nothing stating
		# its length -- which the parser refuses outright, *an array
		# needs a size here*. So it is a net for a shape nobody has
		# found, kept for the reason the one below it is.
		"has no stated length, so nothing says when",
		# And this one lost its population to the increment that read the
		# reserved shapes properly. It was the answer for every unsized
		# reserved member, which is why it was a misdiagnosis four times
		# over: a `pad_to` is written from the cursor now, a `pad_random`
		# and a field-sized reserved run take their length from the
		# caller, and an expression-sized one is refused by the
		# expression. What is left is a reserved member whose length
		# nothing this writer asks about answers -- which nothing in the
		# corpus is, and which no inline schema here has managed to be.
		"is reserved and has no stated length",
		# The corpus's were `[minimal]` numbers, which end at their first
		# delimiter like any other now (26.1402); one `before` its next
		# member is refused still.
		"does not consume its delimiter",
		"sizes `",
		"names the varint type", "is fixed point",
		"is neither a scalar nor a struct of this schema",
	}
	unseen = {fragment for fragment, _ in CLAIMS} - seen - CONSTRUCTED
	assert not unseen, (
		"these claims are in the table, are not emitted over the corpus, "
		f"and are not listed as constructed: {sorted(unseen)}")


def test_no_claim_outlives_its_message() -> None:
	"""Every fragment in the table is still a thing the writer says.

	`CONSTRUCTED` above exempts a claim from needing a corpus instance,
	and it therefore exempts a claim whose message has been DELETED --
	which is the row-accumulation this file's docstring says it prevents
	and, as written, could not. Two rows proved it: the writer stopped
	refusing `pad_to` and `pad_random` when it learned to write them, and
	both rows stayed green because both were listed as constructed.

	So the fragments are checked against the generator's own source,
	which is where a message that no longer exists cannot hide. Every
	string literal in `build.py`, joined in order and with whitespace
	flattened, because a message is assembled from adjacent literals and
	a fragment can straddle the join.
	"""
	import ast as python_ast
	import re

	# Both files, because two of these messages are `traverse`'s: a
	# located member and a size field with two consumers are refused by
	# the decision layer, which answers them once for every backend. A
	# check that read only `build.py` would report those two as deleted,
	# which is how a gate teaches people to widen its exemptions.
	spoken = ""
	for module in (("situc", "codegen", "c", "build.py"),
	               ("situc", "traverse.py")):
		source = ROOT.joinpath(*module).read_text()
		literals = [node.value for node in python_ast.walk(
			python_ast.parse(source))
			if isinstance(node, python_ast.Constant)
			and isinstance(node.value, str)]
		spoken += " " + re.sub(r"\s+", " ", " ".join(literals))

	missing = [fragment for fragment, _ in CLAIMS
	           if re.sub(r"\s+", " ", fragment) not in spoken]
	assert not missing, (
		"these claims are in the table and the writer no longer says "
		f"them: {missing}")


#: How many composed cells the sampled gate below reads, and which
#: sample. Fixed so a failure has the same name tomorrow, which is
#: `test_composed_schemas.py`'s reason for its own seed.
COMPOSED_SEED  = 20261013
COMPOSED_COUNT = 400


def _composed() -> list[object]:			# pragma: no cover - data
	import random

	from compose import cases

	return random.Random(COMPOSED_SEED).sample(cases(), COMPOSED_COUNT)


def _composed_refusals(case: object):			# type: ignore[no-untyped-def]
	"""One composed cell: the resolved schema, and what it refused.

	Both tests below read it, so the walk is written once -- the
	alternative is two derivations of "plan every struct and every arm",
	which is how they come to ask different questions.

	`None` where the front end refused the schema itself, which is a
	pass: most of this space is illegal and a diagnostic is the right
	answer to all of it.
	"""
	from situc.diagnostics import Source, SituError
	from situc.parser import parse

	try:
		parsed   = parse(Source(case.name, case.schema()))	# type: ignore[attr-defined]
		resolved = resolve(parsed, solve(parsed))
		header   = generate_c(parsed, resolved, "cell").files().get(
			"cell.h", "")
	except SituError:
		return None, []

	shape = build.Shape(header, "situ", resolved.structs,
	                    {decl.name: decl for decl in parsed.varints()})
	found = []
	for name, struct in resolved.structs.items():
		arms  = build.arms(struct)
		plans = ([build.plan(struct, shape, arm) for arm in arms]
		         if arms else [build.plan(struct, shape)])
		for parts, why in plans:
			if not parts:
				found.append((struct, name, why))
	return resolved, found


@pytest.mark.parametrize("case", _composed(),
                         ids=lambda case: case.name)
def test_a_composed_schema_gets_a_plan_or_a_claim(case: object) -> None:
	"""The gate above, over schemas nobody wrote.

	Every fault these increments found was in a shape the corpus does
	not have -- a wide run sized by an expression, a nested struct one
	byte wide, a packed member that counts a run -- so the lens worth
	having is the composition space `tool/sweep.py` already enumerates:
	9000 cells of one construct after another, in six places.

	What it asks is this file's own question. A struct is planned or
	refused and never neither, the planner does not raise, and each
	refusal carries exactly one claim that holds of the member it names.
	Measured over the whole space before this was written: 13356 plans,
	5508 claimed refusals, no crash, no silent cell, no false claim --
	and 36 refusals with no claim at all, for a message the corpus
	cannot produce. That row is in the table now.

	A sample here and the whole space in the tool, which is
	`test_composed_schemas.py`'s split and for its reason: what belongs
	in a suite is a fixed sample, and the long run is a tool somebody
	chooses to start.
	"""
	resolved, refused = _composed_refusals(case)
	if resolved is None:
		return			# the front end refused it: a pass

	for struct, name, why in refused:
		assert why, f"`{name}` is neither built nor named"
		if not why.startswith("`"):
			assert any(part in why for part in ABOUT_THE_STRUCT), \
				f"{name}: names no member and is not about the " \
				f"struct: {why}"
			continue
		quoted = why.split("`")[1]
		held   = _member(struct, quoted)
		assert held is not None, \
			f"{name}: the message names `{quoted}`, not a member: {why}"
		matched = [(fragment, claim) for fragment, claim in CLAIMS
		           if fragment in why]
		assert len(matched) == 1, \
			f"{name}: {len(matched)} claims match: {why}\n" \
			f"  {[f for f, _ in matched]}"
		fragment, claim = matched[0]
		assert claim(held, resolved), \
			f"{name}: claims `{fragment}` and the member is not " \
			f"that: {why}"


def test_arms_a_builder_leaves_to_its_caller_are_named(tmp_path: Path) -> None:
	"""Several variants placed by `at` had a builder that wrote the offsets
	and never said it wrote nothing at them (26.1933)."""
	schema = tmp_path / "unit.situ"
	schema.write_text("""target buffer;
endian big;
struct sub  { u16 q; }
struct none { }
struct two  {
	u8 k; u8 o; u8 p;
	variant a switch (k) { case 1: sub s at o; default: none n; }
	variant b switch (k) { case 1: sub t at p; default: none m; }
}
struct one { u8 k; u8 o; variant a switch (k) { case 1: sub s at o; default: none n; } }
""")
	assert [name for name, _ in _refusals(schema)[1] if "." in name] \
		== ["two.s", "two.t"]

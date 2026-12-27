"""The differ's write pass asks for setters the backends actually emit.

`differ.writes` decides which members the four-way drivers write, and each
backend's emitter decides which setters it defines. **Two places answering
one question**, which is the shape five of this week's faults had, and it
went wrong here in the direction that is hardest to see: the differ asked
C for `situ_au_e_block_set`, a setter for `entry`'s `parameter` reached
through a transparent block, and C obliged by storing at the nested
member's base. A parameter occupies no bytes, so that write landed on the
first byte of the member after it.

Both halves carried the same omission, so the drivers agreed and the
differential was green. 26.818 stopped the emitter writing it and 26.820
stopped the differ asking; what makes the pair stay closed is this, which
compares the two sets rather than trusting either.

It reads the C header because C is the backend whose setters are named
functions a compiler must find. The other three carry the member on a
view, so a missing setter there is an attribute error at the call rather
than a link failure -- the asymmetry 26.423 records, and the reason this
asks C.

**What it does NOT cover, measured rather than assumed.** Reverting
26.820's carve-out leaves this green, because the construct that produced
the fault -- an argued child inside a transparent block -- is declared in
`test_a_block_s_member_takes_its_arguments.py` and not in the corpus. That
file's `test_six_readers_agree` is what caught it and is where it stays
caught; this is the cheaper, earlier check for the CLASS over the 46
schemas that do exist. Stated because a gate that implies coverage it
lacks is worth less than one whose edge is written down: the sweep below
is only ever as wide as the corpus.
"""

from __future__ import annotations

import re

import pytest

from every_schema import SCHEMAS, ids, load_schema
from situc.codegen import differ
from situc.codegen.c import generate as generate_c
from situc.codegen.c.names import c_name, ident
from situc.diagnostics import Source
from situc.layout import solve
from situc.parser import parse
from situc.resolve import resolve
from situc.traverse import local_name

#: `static inline void situ_<struct>_<local>_set(` and the error-returning
#: form beside it. The name is what a driver writes, so the name is what
#: this compares.
DEFINED = re.compile(r"static inline \w+[\s*]+(situ_\w+_set)\(")

#: And the dirty bit's query, which a covered write is asked beside.
DIRTY = re.compile(r"static inline int (situ_\w+_is_dirty)\(")

#: A tag nothing can place: `case 5` is a run of structs in an arm, which no
#: backend walks, so the variant has no length and `crc` after it has no
#: accessor in any of the four -- `_is_dirty` included. The setters of the
#: members it covers are there and mark the bit all the same (26.1715).
UNPLACED_TAG = """target buffer;
endian big;
codec crc8_smbus {
	kernel = polynomial(width = 8, poly = 0x07);
}
impl crc8_smbus derived;
struct inner {
	u8 m;
	u8 d[m];
}
struct s {
	authenticated body {
		u8 k;
		u8 n;
		u8 p;
		variant v switch (k) {
			case 3: u32 four;
			case 5: inner items[n];
			default: u8 b[n];
		}
	}
	checksum u8 crc[1] covers(body) is crc8_smbus;
}
"""


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_write_the_differ_asks_has_a_setter(path) -> None:  # type: ignore[no-untyped-def]
	"""A driver that calls a function nothing defines does not compile, so
	this is a build failure caught before the build."""
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	defined  = set(DEFINED.findall(generate_c(schema, resolved, "situ").header))

	# `structs_of` and `ident`, which are what the driver itself uses: the
	# driver covers fewer structs than the schema declares -- an MMIO
	# register's accessors take a `volatile uint8_t *` and are not in the
	# write pass at all -- and it builds the name with `ident`. Written
	# with `resolved.structs.values()` and an f-string first, which
	# reported every register in `example/register` as missing a setter
	# that was never meant to exist. A test that asks a different question
	# from the thing it is checking is the fault it is checking for.
	missing = []
	for struct in differ.structs_of(resolved):
		for ask in differ.writes(struct, resolved.structs):
			if ask.probe not in (differ.Probe.WRITE, differ.Probe.COVERED):
				continue
			name = ident("situ", struct.name, ask.local, "set")
			if name not in defined:
				missing.append(f"{struct.name}.{ask.local} -> {name}")
	assert not missing, (
		f"{path.name}: the differ asks the drivers to write these and C "
		f"defines no setter for them, so the C driver will not compile: "
		f"{missing}. Either the emitter should emit one or the differ "
		f"should not ask -- and which it is depends on whether the member "
		f"has a byte to write (26.818, 26.820)")


def _dirty_missing(schema, resolved) -> list[str]:  # type: ignore[no-untyped-def]
	"""Each `_is_dirty` the differ asks a covered write beside that the C
	header does not define, by the name the C driver calls."""
	defined = set(DIRTY.findall(generate_c(schema, resolved, "situ").header))
	return [f"{struct.name}.{ask.local} -> {tag}"
	        for struct in differ.structs_of(resolved)
	        for ask in differ.writes(struct, resolved.structs)
	        if ask.probe is differ.Probe.COVERED
	        for tag in ask.inside
	        if ident("situ", struct.name, tag, "is_dirty") not in defined]


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_dirty_bit_the_differ_asks_has_a_query(path) -> None:  # type: ignore[no-untyped-def]
	"""The same question of the claim a covered write makes: the tag's
	`_is_dirty` is part of its accessor family, and a driver that asks one
	nothing defines does not compile (26.1715)."""
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	missing  = _dirty_missing(schema, resolved)
	assert not missing, (
		f"{path.name}: the differ asks whether these tags are dirty and C "
		f"defines no query for them: {missing}")


def test_a_tag_nothing_places_is_not_asked_dirty() -> None:
	"""The shape the corpus lacks: a covered write before a tag nothing can
	place. The setters are asked, and the bit is not (26.1715)."""
	schema   = parse(Source("unplaced.situ", UNPLACED_TAG))
	resolved = resolve(schema, solve(schema))
	struct   = resolved.structs["s"]
	asked    = {ask.local: ask for ask in differ.writes(struct, resolved.structs)}

	assert not _dirty_missing(schema, resolved)
	# Not by asking nothing: the covered setters are still written. `n` is
	# not asked, since its write moves what follows (26.1747).
	assert "n" not in asked
	assert asked["p"].probe is differ.Probe.COVERED
	assert asked["p"].inside == ()
	assert "situ_s_n_set" in DEFINED.findall(
		generate_c(schema, resolved, "situ").header)


def test_the_comparison_is_not_vacuous() -> None:
	"""Two empty sets are equal, which the test above cannot tell.

	It needs the differ to be asking for writes at all, and the header to
	be defining setters at all, over a schema that has both.
	"""
	schema   = load_schema(next(p for p in SCHEMAS if p.name == "edges.situ"))
	resolved = resolve(schema, solve(schema))
	defined  = DEFINED.findall(generate_c(schema, resolved, "situ").header)
	asked    = [ask for struct in differ.structs_of(resolved)
	            for ask in differ.writes(struct, resolved.structs)
	            if ask.probe in (differ.Probe.WRITE, differ.Probe.COVERED)]
	assert len(defined) > 50, f"only {len(defined)} setters in the header"
	assert len(asked) > 20, f"the differ asks only {len(asked)} writes"


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_differ_asks_no_write_for_a_parameter(path) -> None:  # type: ignore[no-untyped-def]
	"""A `parameter` occupies no bytes, so no write of one can be right.

	All four backends emitted a setter for a `parameter` reached through a
	transparent block, and all four stored at the nested member's base --
	the first byte of the member after it. C's was caught because a driver
	called a function the compiler could not find; the other three are
	methods on a view, so they were silent (26.818, 26.821).

	**The differ is where this is asked rather than the four emitted
	texts, and that was a correction.** The first version searched each
	backend's output for the setter's name, and the other three name a
	method by the member alone -- so `set_block(`, emitted legitimately
	for `hands_on_arms.block`, a real `u8` field, matched for every struct
	whose PARAMETER is also called `block`. It reported fourteen faults in
	`edges.situ` and every one was its own search. Scoping the search to
	each struct's class or impl needs Rust's PascalCase and its `Mut` type
	reconstructed from the schema's name, which is a second guess on top
	of the first.

	So this asks the thing all four obey. The drivers write what the
	differ asks, so a write the differ does not ask for is one no driver
	makes -- and the four backends were measured to agree on every covered
	write the differ asks over the whole corpus, which is what makes this
	one question rather than four.
	"""
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))

	wrong = []
	for struct in differ.structs_of(resolved):
		local_of = {c_name(local_name(struct, entry.placement))
		            for entry in struct.entries if entry.placement.parameter}
		for ask in differ.writes(struct, resolved.structs):
			if ask.local in local_of:
				wrong.append(f"{struct.name}.{ask.local}")
	assert not wrong, (
		f"{path.name}: the differ asks the drivers to write a `parameter`, "
		f"which occupies no bytes -- the write lands on whatever byte its "
		f"offset of zero points at, which is the first byte of the member "
		f"after it: {wrong}")

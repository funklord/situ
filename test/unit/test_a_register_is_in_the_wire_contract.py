"""A register's contract with a driver is in the wire signature (26.1287).

The signature stated a register's fields as bits and nothing else: moving the
register, turning a `w1c` flag `rw` or changing its reset value passed
`wire --check`, though a deployed driver reaches or relies on each.
"""

from __future__ import annotations

from situc import wire
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

SCHEMA = """target mmio;
endian little;
bit_order lsb_first;

register st @ 0x10 {
	width = 32; access_width = 32;
	reset = 0x4;
	bit en  [rw];
	bit err [w1c];
	bit go  [wo, on_write = trigger];
	reserved u29 [preserve];
}
"""

#: What the v4 renderer wrote for SCHEMA, before this change.
V4 = """# situ wire signature v4
# schema: r.situ
#
# What the bytes mean, and nothing about what they cost. Committed and
# checked so that a change here is a change somebody reviews.
#
# One line per member: where it starts, how wide it is, and every
# constraint a sender has to satisfy or a receiver may rely on.
# Positions are byte offsets, or byte:bit off a boundary; `~` marks one
# the data decides rather than the schema.
#
# A construct whose contract is a list rather than an extent -- a
# variant's arms, a tlv region's grammar, an indexed region's offset
# table, the bytes a tag covers -- states it on `name what: value`
# lines below the members, one line per entry so that a diff names the
# entry that moved.

bit_order lsb_first
endian little
target mmio

struct st size=4
  @0x0000   1bit      bit        en  lsb_first
  @0x0000:1 1bit      bit        err  lsb_first
  @0x0000:2 1bit      bit        go  lsb_first
  @0x0000:3 29bit     u29        <reserved0>  little lsb_first preserve
"""


def signature(text: str) -> str:
	schema = parse_text(text)
	return wire.render(schema, resolve(schema, solve(schema)), "r.situ")


def test_the_signature_states_the_register() -> None:
	lines = signature(SCHEMA).splitlines()
	assert "struct st size=4 register @0x10 width=32 access_width=32 " \
		"reset=0x4" in lines
	assert "  @0x0000:1 1bit      bit        err  access=w1c lsb_first" in lines
	assert "  @0x0000:2 1bit      bit        go  access=wo on_write=trigger " \
		"lsb_first" in lines


def test_a_signature_from_before_regenerates_without_a_finding() -> None:
	"""The old side promised nothing about the register, so the new facts
	break nothing; and the format did not move, so a schema with no
	register renders as it did."""
	verdict = wire.compare(V4, signature(SCHEMA))
	assert verdict.findings == []
	plain = "endian big;\nstruct s {\n\tu16 a;\n\tu8 b;\n}\n"
	assert "# situ wire signature v4" in signature(plain)
	assert "register" not in signature(plain)


def test_a_driver_facing_change_is_breaking() -> None:
	before = signature(SCHEMA)
	for old, new, said in (
			("@ 0x10", "@ 0x14", "@0x10 -> @0x14"),
			("reset = 0x4;", "reset = 0x0;", "reset=0x4 -> reset=0x0"),
			("reset = 0x4;", "", "reset=0x4 -> no reset"),
			("access_width = 32;", "access_width = 32; no_rmw;",
			 "no no_rmw -> no_rmw"),
			("bit err [w1c];", "bit err [rw];",
			 "access=w1c -> access=rw"),
			("[wo, on_write = trigger]", "[wo]", "on_write=trigger")):
		assert old in SCHEMA, old
		verdict = wire.compare(before, signature(SCHEMA.replace(old, new)))
		assert verdict.breaking, (old, verdict.findings)
		assert any(said in finding.detail for finding in verdict.findings), \
			(said, [finding.detail for finding in verdict.findings])

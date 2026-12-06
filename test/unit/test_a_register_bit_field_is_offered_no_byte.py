"""A bit field in a word-wide register is not told a byte would help (26.1288).

`bit-field`'s remedy is to widen the field to a whole byte and regain
atomic access. Where the bus reaches the register 32 bits at a time it
offers no byte write, so the promise is false; 26.1267 took it out of
`advise`, and `explain` still printed it on every bit field of every
such register. `register-bit-field` gives the same effects with the
register's remedy, and the capability values do not move.
"""

from __future__ import annotations

from situc.capability import Axis, Value
from situc.layout import solve
from situc.parser import parse_text
from situc.propagate import Resolved
from situc.resolve import resolve


def _entry(access: int) -> Resolved:
	schema = parse_text(f"""target mmio;
endian little;
bit_order lsb_first;
register r @ 0x0 {{
	width = {access}; access_width = {access};
	bit en [rw];
	reserved u{access - 1} [preserve];
}}
""")
	resolved = resolve(schema, solve(schema))
	return next(entry for entry in resolved.structs["r"].entries
	            if entry.placement.path == "r.en")


def test_a_word_wide_register_is_given_the_registers_remedy() -> None:
	entry = _entry(32)
	for axis in (Axis.REPR, Axis.ATOMIC, Axis.ALIGN):
		rules = [held.rule for held in entry.blame(axis)]
		assert "bit-field" not in [rule.name for rule in rules], axis
		assert any(rule.name == "register-bit-field" for rule in rules), axis
		assert not any("whole number of bytes" in rule.remedy
		               for rule in rules), axis
	assert entry.vector.get(Axis.ALIGN) == Value("Unaligned")
	assert entry.vector.get(Axis.ATOMIC) == Value("NonAtomic")


def test_a_byte_wide_register_keeps_the_byte_remedy() -> None:
	"""A bus that reaches a byte at a time does write a whole byte alone."""
	rules = [held.rule.name for held in _entry(8).blame(Axis.ATOMIC)]
	assert "bit-field" in rules
	assert "register-bit-field" not in rules


def test_byte_rows_do_not_reach_a_word_wide_register() -> None:
	"""A straddling bit field, a `u24` off its natural boundary and an
	odd-width scalar are a byte memory's costs, with remedies about bytes
	(26.1289): reorder into a byte, land on a boundary, widen to 16 bits.
	On a 32-bit bus none of them buys anything, and the register's own
	row says what isolating the field costs; `atomic` is as it was."""
	schema = parse_text("""target mmio;
endian little;
bit_order lsb_first;
register r @ 0x0 {
	width = 32; access_width = 32;
	u4  low [rw];
	u6  cross [rw];
	u22 rest [rw];
}
register s @ 0x4 {
	width = 32; access_width = 32;
	u8  tag [rw];
	u24 count [rw];
}
""")
	resolved = resolve(schema, solve(schema))
	byte_rows = {"straddling-bit-field", "unaligned-multi-byte-scalar",
	             "odd-width-scalar", "bit-field"}
	seen = set()
	for name in ("r", "s"):
		for entry in resolved.structs[name].entries:
			names = {held.rule.name for axis in Axis
			         for held in entry.blame(axis)}
			assert not names & byte_rows, (entry.placement.path, names)
			assert entry.vector.get(Axis.ATOMIC) == Value("NonAtomic")
			seen |= names
	assert "register-partial-word" in seen

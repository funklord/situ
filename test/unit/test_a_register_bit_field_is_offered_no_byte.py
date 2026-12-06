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

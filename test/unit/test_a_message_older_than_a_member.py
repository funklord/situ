"""What a `[since]` member is to a message older than it: not there.

A member with an accessor has said so since 26.768. Three places had none to
say it: reserved bytes, which only `validate` reads (26.1756), a `when` over
such a member (26.1757), and the Python walker's `default` arm (26.1758).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from walker.image import load				# noqa: E402
from walker.report import CLEAN, failed_check		# noqa: E402
from walker.walk import acquire				# noqa: E402

PREAMBLE = "target buffer;\nendian big;\nbit_order msb_first;\n"

#: Each body, and messages with the verdict a reader gives: 0 whole, 1 cut
#: short, 2 holding what the schema refuses.
RESERVED = {
	"one byte": (
		"u8 ver; u8 a; reserved u8 [since = 2, must_be_zero];",
		{"010507": 0, "0105": 0, "0205": 1, "020507": 2, "020500": 0}),
	"all ones, wide": (
		"u8 ver; u8 a; reserved u16 [since = 2, must_be_one];",
		{"01050000": 0, "0205ff": 1, "0205ff00": 2, "0205ffff": 0}),
	"a run": (
		"u8 ver; u8 a; reserved u8 [2] [since = 2, must_be_zero];",
		{"010507": 0, "020500": 1, "02050007": 2, "02050000": 0}),
	"bits": (
		"u8 ver; u8 a; reserved u4 [since = 2, must_be_zero];"
		" u4 b [since = 2];",
		{"0105f0": 0, "0205": 1, "0205f0": 2, "02050f": 0}),
	"placed by the data": (
		"u8 ver; u8 n; u8 d[n]; reserved u8 [since = 2, must_be_zero];",
		{"01010707": 0, "020107": 1, "02010707": 2, "02010700": 0}),
}


def _walked(text: str, message: str) -> object:
	schema = parse_text(text)
	image  = load(pack(schema, resolve(schema, solve(schema)),
	                   metadata=True)[0])
	return failed_check(image, acquire(image, bytes.fromhex(message), 0), 0)


@pytest.mark.parametrize("label", RESERVED)
def test_reserved_bytes_are_asked_of_a_message_that_has_them(
		label: str, tmp_path: Path) -> None:
	"""The four held an older message to the pattern in whatever followed it,
	and C read a cut one past its end."""
	body, messages = RESERVED[label]
	text   = f"{PREAMBLE}struct s [version = ver] {{ {body} }}\n"
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for message, verdict in messages.items():
		walked = _walked(text, message)
		assert (walked == CLEAN) == (verdict == 0), (message, walked)
		for name, argv in command.items():
			said = [line for line in fourway.answers(
				argv, bytes.fromhex(message), tmp_path).splitlines()
			        if line.startswith("validate")]
			assert said == [f"validate {verdict}"], (message, name, said)


@pytest.mark.parametrize("rule", [
	"v.n > v.a",
	"s.h.n > 5",
	"any(e in s.r: e.n > 2)",
	"all(a, b in s.r: a.n < b.n)",
	"s.r[0].n == 3",
	"sum(e in s.r: e.n) > 4",
	"any(e in s.r: e.a == s.h.n)",
])
def test_a_rule_reads_what_every_version_has(rule: str) -> None:
	with pytest.raises(SituError) as caught:
		_ruled(rule)
	assert "`big` reads `v.n`, which a message before version 2 does not" \
		in caught.value.diagnostic.render()


@pytest.mark.parametrize("rule", [
	"count(s.r) > 3 && s.h.a == 1", "any(n in s.r: n.a > 2)"])
def test_a_rule_beside_a_later_member_is_taken(rule: str) -> None:
	_ruled(rule)


def _ruled(rule: str) -> None:
	schema = parse_text(
		PREAMBLE + "struct v [version = ver] { u8 ver; u8 a; u8 n [since = 2]; }"
		f" struct s {{ v h; u8 c; v r[c]; }} when {rule} refuse big \"b\";")
	resolve(schema, solve(schema))


def test_a_default_arm_that_has_not_arrived_is_not_asked() -> None:
	"""The C walker and the four asked the version of either; the Python
	walker of a `case` alone."""
	text = (PREAMBLE + "struct s [version = ver] { u8 ver; u8 k; variant v "
	        "switch (k) { case 1: u16 p [since = 2, min = 5]; "
	        "default: u8 q [since = 4, max = 9]; } }\n")
	assert _walked(text, "020320") == CLEAN
	assert _walked(text, "010100") == CLEAN
	assert _walked(text, "040309") == CLEAN
	assert _walked(text, "040320") != CLEAN
	assert _walked(text, "0403") != CLEAN

"""A run condition reads a field of a struct the element holds (26.1397).

`chunk { header h; ... } chunk c[] while (h.kind != 0)` is how a chunked
format with a shared header stops. It was refused, a path in a condition
having crashed the backends; each reads one now, so it is followed through
structs the element holds whole and through nothing else.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from situc.wellformed import check				# noqa: E402
from test_walker_c import c_verdict				# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

HEAD = """target buffer;
endian little;
struct header { u8 n; u8 name[n]; u8 kind; }
struct chunk { header h; u8 size; u8 body[size]; }
struct own { u8 kind; header h; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("run, message, count", [
	# Two chunks, `a` of kind five and one body byte, `bc` of kind none.
	("chunk c[] while (h.kind != 0)", "01610501ee" "0262630000", 2),
	# The first ends it, and the second is the byte after the run.
	("chunk c[] while (h.kind == 0)", "01610501ee", 1),
	# An element's own `kind` beside a header's: C++ read the header's.
	("own c[] while (kind != 0)", "010000" "000005", 2),
])
def test_six_readers_stop_at_one(run: str, message: str, count: int,
		tmp_path: Path) -> None:
	text   = HEAD + "struct file { " + run + "; u8 last; }\n"
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	raw      = bytes.fromhex(message + "77")
	parsed   = parse_text(text)
	resolved = resolve(parsed, solve(parsed))
	blob     = packer.pack(parsed, resolved, metadata=True)[0]
	said = {name: fourway.answers(command, raw, tmp_path)
	        for name, command in fourway.build(tmp_path, schema).items()}
	said["walker"] = report.listing(load(blob), raw)
	for reader, answer in said.items():
		lines = answer.split("-- write")[0].split("-- file\n")[1].splitlines()
		assert f"c count={count}" in lines, (reader, lines)
		assert "last 119" in lines, (reader, lines)
		assert "validate 0" in lines, (reader, lines)
	assert c_verdict(tmp_path, blob, raw,
	                 list(resolved.structs).index("file")) == "0"


@pytest.mark.parametrize("element, condition, why", [
	("struct e { header h[2]; }", "h.kind != 0", "`h.kind` is a qualified name"),
	("struct e { u8 h; }", "h.kind != 0", "`h.kind` is a qualified name"),
	("struct e { header h; }", "h.colour != 0", "`header` has no field `colour`"),
	("struct e { header h; }", "h.name != 0", "is a run of bytes"),
])
def test_what_it_may_not_follow(element: str, condition: str,
		why: str) -> None:
	with pytest.raises(SituError) as raised:
		check(parse_text(HEAD + element + "\nstruct s { e x[] while ("
		                 + condition + "); }\n"))
	assert why in str(raised.value)

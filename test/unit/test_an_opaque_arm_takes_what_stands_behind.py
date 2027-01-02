"""An `opaque` arm that leaves what stands behind its struct no bytes is
warned about (26.2089), by the command and in the editor."""

from __future__ import annotations

from pathlib import Path

import pytest

from situc import lsp
from situc.cli import main
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.traverse import taken_to_the_end

HEAD = """target buffer;
endian big;
struct none   { }
struct takes  { u8 k; variant v switch (k) { case 1 .. 3, 9: opaque; default: u8 x; } }
struct leaves { u8 k; variant v switch (k) { case 1: none n; default: u8 x; } }
struct sized  { u8 k; variant v[k & 3] switch (k) { case 1: opaque; default: none n; } }
struct ends   { u8 a; takes t; }
struct armed  { u8 k; variant v switch (k) { case 1: takes t; default: u8 x; } }
struct placed { u8 a; takes t at 4; }
"""


@pytest.mark.parametrize("members, said", [
	("takes m; u8 after;", ("m", "after")),
	("u8 n; takes m[n]; u8 w; u8 after;", ("m", "w")),
	("takes m[] until sum(1) == 3; u16 after;", ("m", "after")),
	("ends m; u8 after;", ("m", "after")),
	("armed m; u8 after;", ("m", "after")),
	# Nothing is behind it, or nothing that has to be there.
	("u8 before; takes m;", None),
	("takes m[remaining];", None),
	("u8 n; takes m; u8 after at 1;", None),
	# No arm takes more than it is, or the variant says where it ends.
	("leaves m; u8 after;", None),
	("sized m; u8 after;", None),
	("placed m; u8 after;", None),
])
def test_what_is_left_without_bytes_is_named(members: str,
		said: tuple[str, str] | None) -> None:
	schema = parse_text(f"{HEAD}struct s {{ {members} }}\n", "t.situ")
	found  = [one for one in taken_to_the_end(
		resolve(schema, solve(schema)).structs) if one[2].startswith("s.")]
	assert [one[2:] for one in found] == (
		[] if said is None else [tuple(f"s.{name}" for name in said)])
	assert all(one[:2] == ("takes.v", "1 .. 3, 9") for one in found)


def test_it_is_said(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
	schema = tmp_path / "t.situ"
	text   = HEAD + "struct s { takes m; u8 after; }\n"
	schema.write_text(text, encoding="ascii")
	assert main(["map", str(schema)]) == 0
	err = capsys.readouterr().err
	assert "`takes.v` takes everything to the end" in err
	assert "`s.after` stands behind `s.m`" in err
	assert any("takes everything" in one.message for one in
	           lsp.analyse_text(schema.as_uri(), text).diagnostics)

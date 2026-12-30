"""A nested struct's field names change nothing outside it (26.1884).

The same schema twice, its nested struct's names those of the outer fields and
then others. What is written for each differs in those names alone: a reader
that looks a member up by its last name takes the nested one, being first.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from situc.ast import Schema
from situc.cli import analyse
from situc.codegen.c.checks import generate as c_checks
from situc.codegen.c.emit import generate as c
from situc.codegen.cpp.emit import generate as cpp
from situc.codegen.python.emit import generate as python
from situc.codegen.rust.emit import generate as rust
from situc.dissector import generate as lua
from situc.parser import parse
from situc.resolve import ResolvedSchema

NAMES  = ("kind", "nnnn", "offs", "vers", "last")
NESTED = "struct hh { u16 kind; u16 nnnn; u16 offs; u16 vers; u16 last; }\n"
OUTER  = """struct ss [version = vers] {
	hh a;
	u8 vers;
	u8 kind;
	u8 nnnn;
	u8 offs;
	variant v switch (kind) { case 1: u8 q; default: error; }
	u8 b[nnnn];
	u8 c[nnnn * 2];
	u8 x at offs;
	u8 late [since = 2];
}
"""

WRITERS: dict[str, Callable[[Schema, ResolvedSchema], str]] = {
	"c":        lambda schema, held: c(schema, held, "unit").header,
	"c checks": lambda schema, held: c_checks(schema, held, "unit"),
	"cpp":      lambda schema, held: cpp(schema, held, "unit").header,
	"rust":     lambda schema, held: rust(schema, held, "unit").module,
	"python":   lambda schema, held: python(schema, held, "unit").module,
	"lua":      lambda schema, held: lua(schema, held, "unit"),
}


def _spellings(text: str) -> tuple[str, str, str]:
	return text, text.upper(), text.capitalize()


@pytest.mark.parametrize("writer", WRITERS)
def test_a_nested_name_changes_nothing(writer: str, tmp_path: Path) -> None:
	other = {name: name[:-1] + "z" for name in NAMES}
	apart = NESTED
	for name, spelled in other.items():
		apart = apart.replace(name, spelled)
	written = []
	for nested in (NESTED, apart):
		path = tmp_path / "unit.situ"
		path.write_text(f"target buffer;\nendian big;\n{nested}{OUTER}",
		                encoding="ascii")
		source, resolved, _ = analyse(path)
		text = WRITERS[writer](parse(source), resolved)
		for name, spelled in other.items():
			for here, there in zip(_spellings(name), _spellings(spelled)):
				text = text.replace(there, here)
		written.append(sorted(text.splitlines()))
	assert written[0] == written[1]

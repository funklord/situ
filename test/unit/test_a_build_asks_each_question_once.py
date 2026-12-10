"""What made `situc build` slow, held by counting and not by a clock (26.1406).

Each was work done over again: CBOR's eighteen structs had their extents
rendered 38520 times to write one header, an emitter's whole output was split
into lines for every question about it, and a C++, Rust or Python build
generated all of C twice to read its header.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from every_schema import SCHEMAS, ids
from situc.cli import analyse
from situc.codegen.c import emit as c_emit
from situc.codegen.c import generate as generate_c
from situc.codegen.c.emit import generate_header
from situc.parser import parse
from situc.resolve import ResolvedStruct
from situc import cli

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_header_alone_is_the_header_with_its_source(path: Path) -> None:
	"""What the three other builders read in place of the whole."""
	source, resolved, _ = analyse(path)
	schema = parse(source)
	assert generate_header(schema, resolved, "plain") \
		== generate_c(schema, resolved, "plain").header


def test_a_cycle_renders_each_extent_a_few_times(
		monkeypatch: pytest.MonkeyPatch) -> None:
	source, resolved, _ = analyse(ROOT / "example/cbor/cbor.situ")
	rendered = 0
	plain = c_emit.Emitter._struct_extent

	def counted(self: c_emit.Emitter,
			struct: ResolvedStruct) -> list[str]:
		nonlocal rendered
		rendered += 1
		return plain(self, struct)

	monkeypatch.setattr(c_emit.Emitter, "_struct_extent", counted)
	generate_c(parse(source), resolved, "cbor")
	assert len(resolved.structs) <= rendered < 100 * len(resolved.structs)


@pytest.mark.parametrize("target", ["cpp", "rust", "python"])
def test_a_build_in_another_language_writes_no_c_source(target: str,
		tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	headers = 0
	plain = c_emit.Emitter.header

	def counted(self: c_emit.Emitter) -> str:
		nonlocal headers
		headers += 1
		return plain(self)

	def refused(self: c_emit.Emitter) -> str:
		raise AssertionError("a C source was written to be thrown away")

	monkeypatch.setattr(c_emit.Emitter, "header", counted)
	monkeypatch.setattr(c_emit.Emitter, "source", refused)
	assert cli.main(["build", str(ROOT / "example/dns/dns.situ"), "--target",
	                 target, "--layer", "edit", "--out", str(tmp_path)]) == 0
	assert headers == 1

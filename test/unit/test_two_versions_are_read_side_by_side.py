"""Two versions of one protocol, each imported into a namespace (26.1558).

TLS and DTLS both declare a `record` and a `content_type`, MQTT and MQTT 5 a
`control_kind` and the rule `no_subscription`: imported flat they clash,
which 26.1543 left open. `namespace dtls { import "dtls.situ"; }` makes them
`dtls::record` and the rest. Each version, read beside the other, must say
of every message what it says alone, in every backend: its own vectors,
whole and cut, and bytes drawn at random.
"""
from __future__ import annotations

import random
import re
from pathlib import Path

import pytest

import fourway
from every_schema import ROOT
from situc import ast
from situc.parser import parse_text

#: And two formats whose byte order the data states: an `endian_marker`
#: field names its marker, which in a block is the block's (26.1558).
PAIRS = [("tls", "dtls"), ("mqtt", "mqtt5"), ("pcap", "tiff")]


def _beside(tmp_path: Path, pair: tuple[str, str]) -> Path:
	path = tmp_path / "beside.situ"
	path.write_text("".join(
		f'namespace {one} {{ import "{ROOT / "example" / one / one}.situ"; }}\n'
		for one in pair) + "target buffer;\nendian big;\n", encoding="utf-8")
	return path


def _sections(said: str, space: str = "") -> dict[str, str]:
	"""Each struct's lines, keyed by its name with `space::` taken off."""
	found: dict[str, str] = {}
	for part in re.split(r"(?m)^-- ", said)[1:]:
		head, _, body = part.partition("\n")
		if head.startswith("skipped "):
			continue
		# `write s` and `argued s` carry the name after their word. A write
		# is left out: the driver writes every struct of the schema into one
		# buffer in turn, so beside the other version it starts from bytes
		# that version's writes left there.
		word, _, name = head.rpartition(" ")
		if word == "write":
			continue
		if space:
			if not name.startswith(f"{space}::"):
				continue
			name = name[len(space) + 2:]
		found[f"{word} {name}".strip()] = body
	return found


def _messages(example: str) -> list[bytes]:
	drawn = random.Random(f"beside {example}")
	return [*fourway.cut_vectors(ROOT / "example" / example / f"{example}.situ",
	                             most = 6),
	        *(bytes(drawn.randrange(256) for _ in range(drawn.randrange(1, 40)))
	          for _ in range(25))]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("pair", PAIRS, ids="-".join)
def test_each_version_says_beside_the_other_what_it_says_alone(
		pair: tuple[str, str], tmp_path: Path) -> None:
	for place in ("both", *pair):
		(tmp_path / place).mkdir()
	both = fourway.build(tmp_path / "both", _beside(tmp_path, pair))
	for one in pair:
		alone = fourway.build(tmp_path / one,
		                      ROOT / "example" / one / f"{one}.situ")
		compared = 0
		for data in _messages(one):
			for backend, argv in alone.items():
				want = _sections(fourway.answers(argv, data, tmp_path / one))
				got = _sections(fourway.answers(both[backend], data,
				                                tmp_path / "both"), one)
				assert got.keys() == want.keys(), (one, backend)
				for name, lines in want.items():
					assert got[name] == lines, (one, backend, name, data.hex())
					compared += 1
		assert compared > 100, compared


def test_a_rule_inside_a_namespace_names_its_struct() -> None:
	"""A `when` written in a block fell through flattening and named a struct
	that had been renamed: "unknown struct `s`", in 1.06 as before."""
	schema = parse_text("target buffer;\nendian big;\nnamespace n {\n"
	                    "struct s { u8 a; u8 b; }\n"
	                    'when s.a > s.b refuse wide "a over b";\n}\n')
	assert [decl.name for decl in schema.decls
	        if isinstance(decl, ast.When)] == ["n::wide"]


def test_an_at_inside_a_namespace_counts_from_its_struct() -> None:
	"""`at off from h` written in a block named a struct that had been
	renamed: "`at ... from h` names no struct", in 1.13 (26.1604)."""
	schema = parse_text("target buffer;\nendian big;\nnamespace n {\n"
	                    "struct v { u8 x; }\n"
	                    "struct e { u8 off; v far at off from h; }\n"
	                    "struct h { u8 m; e one; }\n}\n")
	held = next(decl for decl in schema.decls
	            if isinstance(decl, ast.StructDecl) and decl.name == "n::e")
	far = next(member for member in held.members
	           if getattr(member, "name", None) == "far")
	assert getattr(far, "located_handed", None) == "n::h"


def test_an_argument_inside_a_namespace_names_its_constant() -> None:
	"""`p(k = WIDE) q` written in a block: the length beside it found the
	block's `WIDE`, the argument did not -- "`WIDE` is not in scope here",
	in 1.13 as before (26.1604)."""
	schema = parse_text("target buffer;\nendian big;\nnamespace n {\n"
	                    "const WIDE = 3;\n"
	                    "struct p { parameter u8 k [stream]; u8 d[k]; }\n"
	                    "struct s { u8 a; p(k = WIDE) q; u8 e[WIDE]; }\n}\n")
	held = next(decl for decl in schema.decls
	            if isinstance(decl, ast.StructDecl) and decl.name == "n::s")
	q = next(member for member in held.members
	         if getattr(member, "name", None) == "q")
	assert "n::WIDE" in str(getattr(q, "arguments"))


@pytest.mark.parametrize("body", [
	"u8 k; variant v [W] switch (k) { case 1: u16 a; default: u8 b; } u8 z;",
	"u8 a; peek u8 c at end - W; u8 rest[remaining];",
], ids=["sized-variant", "peek-at-end"])
def test_every_expression_inside_a_namespace_names_its_constant(
		body: str) -> None:
	"""A variant's size and a peek's distance from the end were the last
	two expressions flattening did not visit: "`W` is not in scope here",
	"is not a compile-time constant", in 1.13 as before (26.1604)."""
	from situc.layout import solve
	from situc.resolve import resolve
	schema = parse_text("target buffer;\nendian big;\nnamespace n {\n"
	                    f"const W = 4;\nstruct s {{ {body} }}\n}}\n")
	assert "n::s" in resolve(schema, solve(schema)).structs


def test_a_namespace_beside_an_import(tmp_path: Path) -> None:
	"""A file holding an import and a namespace block crashed comparing the
	block's text (`cannot unparse NamespaceDecl`), in 1.06 as before."""
	(tmp_path / "t.situ").write_text("target buffer;\nendian big;\n"
	                                 "struct t { u8 z; }\n", encoding="ascii")
	path = tmp_path / "m.situ"
	path.write_text('import "t.situ";\ntarget buffer;\nendian big;\n'
	                "namespace n { struct s { u8 a; } }\n"
	                "struct u { t x; n::s y; }\n", encoding="ascii")
	from situc.diagnostics import Source
	from situc.parser import parse
	names = {decl.name for decl in parse(Source(str(path), path.read_text()))
	         .decls if isinstance(decl, ast.StructDecl)}
	assert {"t", "n::s", "u"} <= names


def test_a_block_cannot_take_in_a_namespace(tmp_path: Path) -> None:
	(tmp_path / "inner.situ").write_text("target buffer;\nendian big;\n"
	                                     "namespace m { struct s { u8 a; } }\n",
	                                     encoding="ascii")
	path = tmp_path / "outer.situ"
	path.write_text('namespace n { import "inner.situ"; }\n'
	                "target buffer;\nendian big;\n", encoding="ascii")
	from situc.diagnostics import Source, SituError
	from situc.parser import parse
	with pytest.raises(SituError, match="would nest|is imported inside `n`"):
		parse(Source(str(path), path.read_text()))


def test_one_file_in_two_blocks_and_at_the_top(tmp_path: Path) -> None:
	"""Once per namespace: a file taken into two blocks is two copies, and
	beside a third at the top, as 26.1558 says; none is a redefinition."""
	tls = ROOT / "example" / "tls" / "tls.situ"
	path = tmp_path / "thrice.situ"
	path.write_text(f'namespace a {{ import "{tls}"; }}\n'
	                f'namespace b {{ import "{tls}"; }}\n'
	                f'import "{tls}";\ntarget buffer;\nendian big;\n'
	                "struct all { a::record x; b::record y; record z; }\n",
	                encoding="utf-8")
	from situc.diagnostics import Source
	from situc.parser import parse
	names = {decl.name for decl in parse(Source(str(path), path.read_text()))
	         .decls if isinstance(decl, ast.StructDecl)}
	assert {"a::record", "b::record", "record", "all"} <= names

"""A constraint on a member of a sealed region is checked (26.1465).

`sealed body [allow_unverified_read] { u8 k [must_eq = 7]; }` puts `k` on
the plain view, and `validate` checked it in no backend: a dotted member
was taken for a nested struct's, which its own type checks, and a region's
member has no type of its own. C alone checked the region's `utf8` and
`nul_terminated` members, by another route, so the four already disagreed
about a message nothing in the corpus carried.

Now each backend's `validate` asks a waived region's scalar members what
it asks the struct's own: `[must_eq]`, `[max]`, a closed enum, a sized run's
bound, an encoding, a terminator. The walkers' image has no rows for them,
so the packer marks such a struct not validatable and both walkers decline
rather than answer OK.

A gated region's members were asked by nobody either: `validate` must not
read behind the gate (26.564) and the open checked the verdict alone. Now
each backend's open asks them once the tag has verified -- C's
`<region>_check`, C++'s and Rust's private `check_`, Python's gate
`_check` -- and refuses as `validate` would. The walkers' gate probe
printed `opened=1` as a constant; a region whose interior declares checks
is flagged in the image and both decline it. A struct, a delimited member
or a variant inside one is checked by the struct declared for the region's
interior, which the gate hands out (26.1524).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

import fourway

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.cli import analyse		# noqa: E402
from situc.pack import pack			# noqa: E402
from situc.parser import parse		# noqa: E402
from walker.image import load		# noqa: E402

from test_a_tag_after_a_run_sized_inside_its_region import HEAD	# noqa: E402

MAC = bytes(16)

#: name -> (interior, a conforming interior, one that breaks the check)
SHAPES = {
	"must_eq": ("u8 k [must_eq = 7];", "07", "08"),
	"max":     ("u8 k [max = 3];", "03", "09"),
	"enum":    ("u8 pad; e8 c;", "0002", "0005"),
	"run":     ("u8 n [max = 4]; u8 data[n];", "0441424344",
	            "09" + "00" * 9),
	"utf8":    ("u8 name[4] [encoding = utf8];", "41424344", "ffffffff"),
	"nul":     ("u8 name[4] [nul_terminated];", "41420000", "41414141"),
}

#: What a struct of its own is declared for (26.1524): the gate's open asks
#: that struct's `validate`. `item` is `x [max = 9]` and a counted run, so
#: one element's bytes are `x n bytes`.
STRUCTURED = {
	"struct":    ("u8 first; item one;", "01050141", "010a0141"),
	"fixed":     ("u8 pad; pair one;", "000107", "000108"),
	"run":       ("u8 n; item items[n];", "020100050141", "0201000a00"),
	"fixed_run": ("u8 n; pair items[n];", "0200070007", "0200070008"),
	"while":     ("item items[] while (x != 0);", "01000501410000",
	              "01000a0000"),
	"variant":   ("u8 s; variant v switch (s) { case 1: pair a; case 2: item b;"
	              " default: error; }", "010007", "010008"),
	"no_arm":    ("u8 s; variant v switch (s) { case 1: pair a;"
	              " default: error; }", "010007", "030007"),
	# Chosen by the clear header's `kind`, which is 0: no struct of the
	# interior alone can read it, and the opened message can.
	"outer":     ("variant v switch (kind) { case 0: pair a; default: item b; }",
	              "0007", "0008"),
	"outer_var": ("variant v switch (kind) { case 1: pair a; default: item b; }",
	              "010141", "0a0141"),
	"delimited": ('decimal u8 n until ";" max 4 [max = 50];', "34313b",
	              "39393b"),
}


def _schema(body: str, waived: bool = True) -> str:
	waiver = " [allow_unverified_read]" if waived else ""
	return (HEAD + "enum e8 : u8 { a = 1, b = 2 }\n"
	        "struct pair { u8 y; u8 z [must_eq = 7]; }\n"
	        "struct item { u8 x [max = 9]; u8 n; u8 text[n]; }\n"
	        "struct inside {\n\tu8 kind;\n"
	        f"\tsealed body(sealing_aead){waiver} {{ {body} }}\n"
	        "\ttag u8 mac[16] covers(body);\n}\n")


def _verdict(output: str) -> str:
	"""`inside`'s validate line: the driver prints every struct in turn."""
	section = output.split("-- inside\n", 1)[1].split("\n-- ", 1)[0]
	return next(line for line in section.splitlines()
	            if line.startswith("validate "))


EVERY = SHAPES | {f"structured-{one}": held for one, held
                  in STRUCTURED.items()}


@pytest.mark.parametrize("name", sorted(EVERY))
def test_all_four_check_the_member(name: str, tmp_path: Path) -> None:
	body, good, bad = EVERY[name]
	schema = tmp_path / "unit.situ"
	schema.write_text(_schema(body), encoding="ascii")
	command = fourway.build(tmp_path, schema)
	# No arm for the discriminant is VERSION, which is `default: error`.
	refused = "validate 3" if name.endswith("no_arm") else "validate 2"
	for interior, expected in ((good, "validate 0"), (bad, refused)):
		packet = bytes([0]) + bytes.fromhex(interior) + MAC
		given = {lang: _verdict(fourway.answers(argv, packet, tmp_path))
		         for lang, argv in command.items()}
		assert set(given.values()) == {expected}, (name, interior, given)


def _gate(output: str) -> str:
	"""`inside`'s gate line: refused unverified, and opened once verified."""
	section = output.split("-- inside\n", 1)[1].split("\n-- ", 1)[0]
	return next(line for line in section.splitlines()
	            if line.startswith("body refused="))


@pytest.mark.parametrize("name", sorted(EVERY))
def test_all_four_refuse_at_the_open(name: str, tmp_path: Path) -> None:
	body, good, bad = EVERY[name]
	schema = tmp_path / "unit.situ"
	schema.write_text(_schema(body, waived=False), encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for interior, expected in ((good, "body refused=1 opened=1"),
	                           (bad, "body refused=1 opened=0")):
		packet = bytes([0]) + bytes.fromhex(interior) + MAC
		said  = {lang: fourway.answers(argv, packet, tmp_path)
		         for lang, argv in command.items()}
		given = {lang: _gate(answer) for lang, answer in said.items()}
		assert set(given.values()) == {expected}, (name, interior, given)
		# And `validate` passes it: it holds the plain view and may not
		# read behind the gate (26.564), whatever the interior holds.
		plain = {lang: _verdict(answer) for lang, answer in said.items()}
		assert set(plain.values()) == {"validate 0"}, (name, interior, plain)


def _image(tmp_path: Path, text: str) -> object:
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	source, resolved, _ = analyse(schema)
	return load(pack(parse(source), resolved)[0])


def test_the_walkers_decline_the_gate(tmp_path: Path) -> None:
	"""Bit 2 of the region's flags: its interior declares checks the image
	does not carry, so the open's verdict is not the walker's to give."""
	from walker import report
	checked = _image(tmp_path, _schema("u8 k [must_eq = 7];", waived=False))
	plain   = _image(tmp_path, _schema("u8 k;", waived=False))
	index = len(plain.structs) - 1		# type: ignore[attr-defined]
	assert report._gates(checked, index) == []	# type: ignore[arg-type]
	assert report._gates(plain, index) != []	# type: ignore[arg-type]


def _validatable(tmp_path: Path, text: str) -> bool:
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	source, resolved, _ = analyse(schema)
	loaded = load(pack(parse(source), resolved)[0])
	# `inside` is the schema's one struct.
	return bool(loaded.structs[-1].validatable)


def test_the_walkers_decline_rather_than_pass(tmp_path: Path) -> None:
	"""The image cannot carry the region's checks, so it says so -- and
	only for a struct that has such a check."""
	assert not _validatable(tmp_path, _schema("u8 k [must_eq = 7];"))
	assert _validatable(tmp_path, _schema("u8 k;"))


def test_c_counts_a_run_sized_inside_a_region(tmp_path: Path) -> None:
	"""`u8 n; item items[n];` inside a region counts by `body.n`, which a
	lookup from the struct's root did not find: C's `items_count` was the
	constant 0, the run always empty, where C++ read the byte (26.1467)."""
	import shutil
	import subprocess
	cc = shutil.which("gcc") or shutil.which("cc")
	if cc is None:
		pytest.skip("no C compiler")
	schema = tmp_path / "unit.situ"
	schema.write_text(_schema("u8 n [max = 4]; pair items[n];")
	                  .replace("enum e8", "enum e8"),
	                  encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "build", "--target", "c",
	                "--prefix", "unit", "--out", str(tmp_path), str(schema)],
	               cwd=ROOT, check=True, capture_output=True)
	(tmp_path / "probe.c").write_text("""
#include "unit.h"
#include <stdio.h>

int main(void)
{
	uint8_t     raw[1 + 3 + 16] = { 0, 2, 7, 7 };
	situ_msg_t  msg;
	situ_view_t view;

	situ_msg_init(&msg, raw, sizeof raw);
	if (situ_inside_view(&msg, 0, sizeof raw, &view) != SITU_OK) return 1;
	printf("%u\\n", unit_inside_body_items_count(view));
	return 0;
}
""".replace("situ_inside_view", "unit_inside_view"), encoding="ascii")
	subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
	                f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
	                str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
	                str(ROOT / "runtime" / "c" / "situ.c"),
	                "-o", str(tmp_path / "probe")], check=True)
	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, check=True)
	assert ran.stdout.split() == ["2"]


def test_python_does_not_read_a_run_element_at_the_frame_start(
		tmp_path: Path) -> None:
	"""Python flattened `item items[n]` inside a region into `body_items_x`,
	read at the struct's offset 0 -- the message's first byte, not the first
	element's. It declines the run now, as Rust does (26.1467)."""
	import subprocess
	schema = tmp_path / "unit.situ"
	schema.write_text(_schema("u8 n [max = 4]; pair items[n];")
	                  .replace("enum e8", "enum e8"),
	                  encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "build", "--target",
	                "python", "--out", str(tmp_path), str(schema)], cwd=ROOT,
	               check=True, capture_output=True)
	text = (tmp_path / "unit.py").read_text(encoding="ascii")
	assert "def body_items_x" not in text
	assert "inside.body.items: this backend cannot resolve" in text


#: Every shape a region may hold, for what may be read before the open.
HELD = {
	**{name: body for name, (body, _, _) in (SHAPES | STRUCTURED).items()},
	"opaque": "opaque q[4];", "text": "decimal u16 q[4] [max = 50];",
	"records": 'item q[] until "\\xff" max 9;', "run_of_values":
	"u8 n; u16 q[n];", "behind_a_run": "u8 n; item q[n]; u16 last;",
}
#: What of a region the plain view may say: where it is, and how far a run
#: in it reaches, which is where the members after the region begin.
MEASURES = re.compile(r"_(range|gate|offset|count|span|span_from|fits|ended|extent"
                      r"|open|inside_\w+)$")


@pytest.mark.parametrize("name", sorted(HELD))
def test_nothing_inside_is_read_before_the_open(name: str) -> None:
	"""Section 14.3's gate, over what each backend writes for the plain
	view. C++, Rust and Python handed a run's elements out of it, C a
	`while` run's and an opaque member's bytes, three a text number's
	value -- each before any tag had verified."""
	from situc.codegen.c import generate as c
	from situc.codegen.cpp import generate as cpp
	from situc.codegen.python import generate as python
	from situc.codegen.rust import generate as rust
	from situc.layout import solve
	from situc.parser import parse_text
	from situc.resolve import resolve

	schema   = parse_text(_schema(HELD[name], waived=False).replace(
		"struct inside", "struct outer"))
	resolved = resolve(schema, solve(schema))
	found    = {
		"c": re.findall(r"\bsitu_(outer_body\w*)\(situ_view_t",
		                c(schema, resolved, "unit").header)}
	text = cpp(schema, resolved, "unit").header
	text = text[text.index("class outer "):]
	text = text[:text.index("\n};")]
	text = re.sub(r"^private:$.*?^public:$", "", text, flags=re.M | re.S)
	found["cpp"] = re.findall(r"^\t\[\[nodiscard\]\].*?\b(body\w*)\(", text, re.M)
	text = rust(schema, resolved, "unit").module
	held = re.search(r"^impl<'a> Outer<'a> \{.*?^\}", text, re.M | re.S)
	assert held is not None
	found["rust"] = re.findall(r"pub fn (body\w*)", held[0])
	text = python(schema, resolved, "unit").module
	found["python"] = re.findall(r"^\tdef (body\w*)",
	                             text[text.index("class outer("):], re.M)
	leaks = {lang: sorted({one for one in names if not MEASURES.search(one)
	                       and not one.startswith("outer_body_inside_")})
	         for lang, names in found.items()}
	assert not any(leaks.values()), leaks

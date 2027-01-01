"""A rule's truths as numbers, and what a rule may not read (26.1552-26.1555).

C, C++ and Python read `(a > 9) + 1` and `any(...) == 1` as C does, a truth
being 1 or 0; Rust's generated code did not compile them. And a float or a
varint read where no reader had one meaning for it is refused by name.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import fourway
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text

HEAD = "target buffer;\nendian big;\n"
RUN = "struct c { u8 x; }\nstruct s { u8 n [max = 9]; u8 k; c all[n]; }\n"

#: name -> (the rule's condition, (message, verdict)...): `s` is n, k, and n
#: elements of one byte.
RULES: dict[str, tuple[Any, ...]] = {
	"sum_of_truths": ("(s.n > 1) + (s.k > 1) == 2",
	                  ("0102 05", "0"), ("0202 0000", "2"),
	                  ("0002", "0")),
	"truth_times": ("(s.k > 1) * s.n > 3", ("0405 01020304", "2"),
	                ("0401 01020304", "0")),
	"all_is_one": ("all(i in s.all: i.x > 9) == 1", ("020a 0b0c", "2"),
	               ("020a 0b01", "0"), ("000a", "2")),
	"count_and_truth": ("count(i in s.all: i.x > 9) + (s.n > 1) == 3",
	                    ("0200 0b0c", "2"), ("0200 0b01", "0")),
	"unique_is_zero": ("unique(i in s.all: i.x) == 0", ("0200 0b0b", "2"),
	                   ("0200 0b0c", "0")),
	"minus_a_truth": ("-(s.k > 1) == -1", ("0005", "2"), ("0001", "0")),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(RULES))
def test_four_backends_count_a_truth_alike(name: str, tmp_path: Path) -> None:
	rule, *cases = RULES[name]
	path = tmp_path / "unit.situ"
	path.write_text(f'{HEAD}{RUN}when {rule}\n\trefuse r "no";\n',
	                encoding="ascii")
	command = fourway.build(tmp_path, path)
	for text, want in cases:
		for one, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(text), tmp_path) \
				.split("-- s\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text, said)


@pytest.mark.parametrize("schema,why", [
	("struct s { f32 x; }\nwhen s.x > 9 refuse r \"no\";", "floating-point"),
	("struct c { f64 x; }\nstruct s { u8 n; c all[n]; }\n"
	 "when any(i in s.all: i.x >= 1) refuse r \"no\";", "floating-point"),
	("struct f { f32 x; }\nstruct s { u8 k; variant v switch (k) {"
	 " case 1: f a; default: u8 r[remaining]; } }\n"
	 "when s.v.a.x > 9 refuse r \"no\";", "floating-point"),
	("struct s { f32 x; u8 d[x]; }", "floating-point"),
	("struct s { f32 x; variant v switch (x) { case 1: u8 a;"
	 " default: u8 b; } }", "floating-point"),
], ids=["when", "rule", "arm", "size", "discriminant"])
def test_what_no_reader_means_one_way_is_refused(schema: str,
		why: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + schema + "\n"))
	assert why in caught.value.diagnostic.render()


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_a_varint_is_read_by_its_elements_place(tmp_path: Path) -> None:
	"""`s.all[0].x` of a varint was refused until a rule over a run read all
	an element names (26.2027)."""
	path = tmp_path / "unit.situ"
	path.write_text(HEAD + "varint_type uv { encoding = leb128; max_bits = 32; }\n"
	                "struct c { uv x; }\nstruct s { u8 k; c all[remaining]; }\n"
	                "when any(i in s.all: i.x > s.all[0].x) refuse r \"no\";\n",
	                encoding="ascii")
	command = fourway.build(tmp_path, path)
	for text, want in (("01", 0), ("010504", 0), ("010506", 2),
	                   ("01850106", 0), ("01058501", 2), ("010585", 1)):
		for one, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(text), tmp_path) \
				.split("-- s\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text, said)

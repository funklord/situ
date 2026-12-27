"""What may be read of a member placed by `at`, and what takes `remaining`.

Three schemas `situc map` took and no language compiled, found by importing
Kaitai's formats (26.1800, 26.1801).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.codegen.c import generate as generate_c	# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import ResolvedSchema, resolve	# noqa: E402
from situc.traverse import frameable			# noqa: E402

PREAMBLE = ("target buffer;\nendian little;\nstruct absent { }\n"
            'struct held { u8 s[] until "\\x00"; }\n')


def _resolved(body: str) -> ResolvedSchema:
	schema = parse_text(PREAMBLE + body)
	return resolve(schema, solve(schema))


def _refused(body: str) -> str:
	with pytest.raises(SituError) as caught:
		_resolved(body)
	return caught.value.diagnostic.render()


@pytest.mark.parametrize("tail", ["", " u8 e;"])
def test_a_variant_does_not_choose_by_a_located_member(tail: str) -> None:
	said = _refused("struct r { u8 k; u8 n at 2; variant v switch (n) "
	                "{ case 0: absent no; default: u8 x; }" + tail + " }")
	assert "`n` is read here, and `n` is placed by `at`" in said
	assert "a variant's choice" in said


def test_a_located_run_does_not_end_at_a_delimiter() -> None:
	said = _refused('struct r { u8 k; u8 s[] until "\\x00" at k; }')
	assert "`s` is placed by `at` and ends at a delimiter" in said
	assert "then `held s at ...;`" in said


def test_what_the_refusal_says_to_write_is_read_by_all(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + "struct r { u8 k; held s at k; }\n",
	                  encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for message, verdict in ((b"\x02\xffab\x00", 0), (b"\x02\xffab", 2)):
		for name, argv in command.items():
			said = fourway.answers(argv, message, tmp_path).splitlines()
			got  = [line for line in said if line.startswith("validate")]
			assert f"validate {verdict}" in got[-1:], (name, message, said)


def test_a_struct_handed_what_is_left_has_no_frame(tmp_path: Path) -> None:
	"""`required` asks a prefix, and a prefix does not know what is left. C
	answered from what had arrived, so one byte of two was a whole message;
	Rust and Python raised `UnknownName` for `remaining`."""
	body = ("struct opt { parameter u64 p [stream]; variant v switch (p) "
	        "{ case 0: absent no; default: u8 x; } }\n"
	        "struct r { u8 k; opt(p = remaining > 0) z; }\n")
	held = _resolved(body)
	assert not frameable(held.structs, held.structs["r"])
	assert "situ_r_required(" not in generate_c(
		parse_text(PREAMBLE + body), held, "unit").header
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + body, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	said = {name: fourway.answers(argv, b"\x01\x07", tmp_path)
	        for name, argv in command.items()}
	assert len(set(said.values())) == 1, said


def test_what_is_left_of_a_stated_size_is_known(tmp_path: Path) -> None:
	"""Inside a variant that states its bytes, `remaining` is of those."""
	body = ("struct opt { parameter u64 p [stream]; variant v switch (p) "
	        "{ case 0: absent no; default: u8 x; } }\n"
	        "struct r { u8 k; u8 n; variant w[n] switch (k) "
	        "{ case 1: opt(p = remaining > 0) z; default: opaque; } u8 e; }\n")
	held = _resolved(body)
	assert frameable(held.structs, held.structs["r"])
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + body, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for message in (b"\x01\x01\x07\x09", b"\x01\x00\x09", b"\x01\x01\x07",
	                b"\x02\x02\x07\x08\x09"):
		said = {name: fourway.answers(argv, message, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, said


def test_a_wide_bound_is_told_the_rule_that_says_it() -> None:
	body = "struct r { u64 k; u64 v [max = k]; }\n"
	with pytest.raises(SituError) as caught:
		generate_c(parse_text(PREAMBLE + body), _resolved(body), "unit")
	assert "`when r.v > r.k refuse NAME" in caught.value.diagnostic.render()
	rule = 'struct r { u64 k; u64 v; }\nwhen r.v > r.k refuse over "over";\n'
	generate_c(parse_text(PREAMBLE + rule), _resolved(rule), "unit")

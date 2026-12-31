"""`segment(n = lacing[index]) segments[count];`: what a run hands each of its
elements, by the element's own index (26.1897).

What the four languages and both walkers make of whole and cut messages is
held by `test_small_shapes_read_alike.py` and by the drawn schemas; here is
what is taken and what is refused, and the readers those two do not ask.
Every message has elements of different sizes, three or more of them: with one,
or with equal ones, an index read as 0 throughout says the same.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "runtime/python"), str(Path(__file__).parent)]

import situ_runtime	# type: ignore[import-not-found]  # noqa: E402
import test_dissector					# noqa: E402
import test_the_picolisp_reader_agrees_with_python as picolisp	# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.cli import main				# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import ResolvedSchema, resolve		# noqa: E402
from situc.traverse import EMPTIES, invalidating_members	# noqa: E402
from situc.unparse import unparse		# noqa: E402
from situc.wire import render				# noqa: E402
from walker.image import load				# noqa: E402

HEAD = ("target buffer;\nendian big;\nbit_order msb_first;\n"
        "struct seg { parameter u8 n [stream]; u8 body[n]; }\n"
        "struct hs { parameter u8 n [stream]; u8 h; u8 body[n]; }\n"
        "struct fx { parameter u8 n [stream]; u8 h; }\n"
        "struct vr { u8 l; u8 x[l]; }\n")

PAGE = ("struct s { u8 count; u8 beside; u8 lacing[count];"
        " seg(n = lacing[index]) segments[count]; u8 z; }")

#: Four elements of 2, 0, 3 and 1 bytes, and one byte after them.
TOLD = bytes.fromhex("04" "ff" "02000301" "a1a2" "b1b2b3" "c1" "07")


def _resolved(body: str) -> ResolvedSchema:
	schema = parse_text(HEAD + body)
	return resolve(schema, solve(schema))


def _refusal(body: str) -> str:
	with pytest.raises(SituError) as caught:
		_resolved(body)
	return caught.value.diagnostic.render()


RUN = "u8 c; u8 t[c]; "


@pytest.mark.parametrize(("body", "why"), [
	(RUN + "hs(n = t[index]) x;", "a value in what a run hands its elements"),
	(RUN + "variant v switch (c) { case 1: hs(n = t[index]) x;"
	 " default: opaque; }", "a value in what a run hands its elements"),
	(RUN + "u8 d[index];", "nothing here is called `index`"),
	(RUN + "hs(n = 1) x[index];", "nothing here is called `index`"),
	(RUN + "hs(n = t[index]) x[c]; let u8 q = index;",
	 "`let q` reads `index`, which is not a field"),
	("u8 c; hs(n = x[index - 1].h) x[c];",
	 "`x` is handed what an element of itself says"),
	("u8 c; vr p[c]; hs(n = p[index].l) x[c];",
	 "one `vr` is not of the same size as the next"),
	("u8 c; fx(n = 1) p[c]; hs(n = p[index].h) x[c];",
	 "`p`, which is handed arguments"),
	("u8 c; hs(n = index) x[remaining];", "`n` may not hold this argument"),
	("u8 t[3] [secret]; hs(n = t[index]) x[3];", "the secret field `t`"),
	(RUN + "seg(n = t[index]) x[remaining];",
	 "`s.x` ends where the bytes say, and an element of it may have none"),
	(RUN + 'seg(n = t[index]) x[] until "\\0";',
	 "`s.x` ends where the bytes say, and an element of it may have none"),
])
def test_what_an_index_does_not_say_is_refused_by_name(
		body: str, why: str) -> None:
	assert why in _refusal(f"struct s {{ {body} }}")


@pytest.mark.parametrize("body", [
	"struct s { u8 index; hs(n = index) x[3]; }",
	"struct s { parameter u8 index [stream]; hs(n = index) x[3]; }",
	"struct s { u8 c; let u8 index = c; hs(n = index) x[3]; }",
	"const index = 2; struct s { u8 c; hs(n = index) x[3]; }",
	"struct s { u8 t[4]; u8 index; hs(n = t[index]) x[3]; }",
])
def test_a_name_the_schema_has_means_what_it_did(body: str) -> None:
	"""One value for every element, and an image no walker need be new for."""
	schema   = parse_text(HEAD + body)
	resolved = resolve(schema, solve(schema))
	held     = next(one for one in resolved.structs["s"].layout.placements
	                if one.name == "x")
	assert held.arguments and "index()" not in held.arguments[0][1]
	image, _ = packer.pack(schema, resolved)
	assert not _by_index(image)


def _by_index(image: bytes) -> bool:
	"""Whether the image says so of any run, which is where it runs INDEX."""
	return bool(load(image).by_index)


def test_it_is_written_as_it_was_read() -> None:
	schema = parse_text(HEAD + PAGE)
	source = unparse(schema)
	assert "seg(n = lacing[index])" in source and "index()" not in source
	assert unparse(parse_text(source)) == source
	said = render(schema, resolve(schema, solve(schema)), "unit")
	assert "n=lacing[index]" in said and "index()" not in said


def test_writing_what_sizes_an_element_moves_it() -> None:
	moves = invalidating_members(_resolved(PAGE).structs)
	assert "count" in moves["s"] and "beside" not in moves["s"]


def test_an_image_carries_it_whole() -> None:
	schema = parse_text(HEAD + PAGE)
	image, coverage = packer.pack(schema, resolve(schema, solve(schema)),
	                              metadata=True)
	assert not coverage.unencodable
	assert _by_index(image) and packer.Op.INDEX == 0x2A


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python", "picolisp"])
def test_no_reader_shows_how_it_is_held(target: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + PAGE, encoding="ascii")
	assert main(["build", "--target", target, str(schema),
	             "--out", str(tmp_path)]) == 0
	made = "".join(one.read_text() for one in tmp_path.iterdir()
	               if one.name.startswith("unit.") and one != schema)
	assert made and "index()" not in made and "situ_each_index" not in made


def test_c_asks_for_the_index_only_where_it_is_read(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + PAGE.replace(
		"u8 z;", "hs(n = beside) rest[count];"), encoding="ascii")
	assert main(["build", "--target", "c", str(schema),
	             "--out", str(tmp_path)]) == 0
	made = (tmp_path / "unit.h").read_text()
	each = re.search(r"situ_s_segments_arg_n\(([^)]*)\)", made)
	same = re.search(r"situ_s_rest_arg_n\(([^)]*)\)", made)
	assert each and "uint32_t index" in each[1]
	assert same and "index" not in same[1]


def _module(body: str, tmp_path: Path) -> ModuleType:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + body, encoding="ascii")
	assert main(["build", "--target", "python", str(schema),
	             "--out", str(tmp_path)]) == 0
	spec = importlib.util.spec_from_file_location(
		f"index_{tmp_path.name}", tmp_path / "unit.py")
	assert spec is not None and spec.loader is not None
	made = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = made
	spec.loader.exec_module(made)
	return made


@pytest.mark.parametrize(("count", "taken"), [
	(EMPTIES + 48, True), (EMPTIES + 49, False), (0xFFFF_FFFF, False)])
def test_a_count_of_nothing_is_bounded_by_the_frame(
		count: int, taken: bool, tmp_path: Path) -> None:
	"""Eight for each of the six bytes beside `EMPTIES`: a count alone would
	otherwise be a walk of four thousand million elements."""
	made = _module("struct w { u32 c; u8 l;"
	               " seg(n = min(l, index)) segments[c]; u8 z; }", tmp_path)
	frame = count.to_bytes(4, "big") + b"\x00\x07"
	view  = made.w(situ_runtime.Message(frame), 0, len(frame))
	if taken:
		view.validate()
		assert view.z == 7
	else:
		with pytest.raises(situ_runtime.BoundsError):
			view.validate()


@pytest.mark.skipif(picolisp.PIL is None, reason="no PicoLisp")
def test_picolisp_gives_each_element_its_own(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + PAGE, encoding="ascii")
	assert main(["build", "--target", "picolisp", str(schema),
	             "--out", str(tmp_path)]) == 0
	asked = [f'(load "{tmp_path / "unit.l"}")']
	for cut in (len(TOLD), len(TOLD) - 1, len(TOLD) - 2):
		told = " ".join(map(str, TOLD[:cut]))
		asked.append(f"(let M '({told}) (println (and (situ_s_validate M) T)"
		             " (situ_s_segments:count M 0)"
		             " (mapcar '((I) (situ_s_segments:at M 0 I)) (range 0 4))"
		             " (situ_s_z M)))")
	(tmp_path / "ask.l").write_text("\n".join([*asked, "(bye)"]))
	said = subprocess.run([str(picolisp.PIL), str(tmp_path / "ask.l")],
	                      capture_output=True, text=True, timeout=120,
	                      stdin=subprocess.DEVNULL).stdout.splitlines()
	assert said[0] == "T 4 (6 8 8 11 NIL) 7", said
	# Without the last byte `z` is gone, and without two the last element.
	assert said[1].startswith("NIL 4 (6 8 8 11 NIL)"), said
	assert said[2].startswith("NIL 4 (6 8 8 NIL NIL)"), said


@pytest.mark.skipif(test_dissector.LUA is None, reason="no Lua interpreter")
def test_the_dissector_gives_each_element_its_own(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + PAGE, encoding="ascii")
	said = test_dissector.compare(schema)
	assert said.compared and not said.differ, said
	_, rows = test_dissector.dissect(tmp_path, schema, "s", TOLD)
	# The element of no bytes is passed, and has nothing to show.
	assert [(name, at, size) for name, at, size, _ in rows][-4:] == [
		("seg.body", 6, 2), ("seg.body", 8, 3),
		("seg.body", 11, 1), ("s.z", 12, 1)]
	lua = tmp_path / "unit.lua"
	assert not test_dissector.read_back_experts(lua, "s", TOLD)
	assert test_dissector.read_back_experts(lua, "s", TOLD[:-2])


@pytest.mark.skipif(test_dissector.LUA is None, reason="no Lua interpreter")
@pytest.mark.parametrize("handed", ["lacing[index]", "count - 1"])
def test_the_dissector_asks_a_rule_with_what_is_handed(
		handed: str, tmp_path: Path) -> None:
	"""The rule walks the run again, and measured each element by the
	preference, which is 0."""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		HEAD + "struct s { u8 count [min = 1, max = 5]; u8 lacing[count];"
		f" hs(n = {handed}) segments[count]; }} "
		'when sum(e in s.segments: e.h) != 9 refuse no "no";',
		encoding="ascii")
	told = bytes.fromhex("03" "020001" "02a1a2" "03" "04c1"
	                     if "index" in handed else
	                     "03" "020202" "02a1a2" "03b1b2" "04c1c2")
	test_dissector.dissect(tmp_path, schema, "s", told)
	lua = tmp_path / "unit.lua"
	assert not test_dissector.read_back_experts(lua, "s", told)
	assert test_dissector.read_back_experts(
		lua, "s", told[:4] + b"\x01" + told[5:])

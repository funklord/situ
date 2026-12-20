"""`after(x in s.run: later, earlier)`: an order among a run's elements.

26.1569. Formats state these in words -- PNG's palette before its image data,
its image data in one stretch, a TLS key last in its list -- and no rule asked
of elements one at a time can say them. One walk does, keeping how many of the
predicates have been met, each by an element behind the one before. Every case
is held to what its bytes mean by hand, in the four backends, both walkers and
the dissector.
"""
from __future__ import annotations

import itertools
import zlib
from pathlib import Path
from typing import Any

import pytest

import fourway
from every_schema import ROOT, load_schema
from situc.layout import solve
from situc.parser import parse
from situc.diagnostics import SituError, Source
from situc.resolve import resolve
from situc.unparse import expr_to_source
from test_a_generated_inflate import _module, _situc
from test_a_rule_body_reads_an_element_by_position import _tshark
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

HEAD = """target buffer;
endian big;
struct pair { u8 x; u8 y; }
struct chunk {
	u8 kind;
	u8 size;
	variant body[size] switch (kind) {
		case 9:  pair pair;
		default: u8   rest[remaining];
	}
}
struct file { u8 mark; chunk chunks[remaining]; }
when """


def _kinds(kinds: str, mark: int = 0) -> str:
	return f"{mark:02x}" + "".join(f"{int(one):02x}00" for one in kinds)


#: name -> (the rule, (a message, what `file` says)...).
RULES: dict[str, tuple[Any, ...]] = {
	"two": ("after(c in file.chunks: c.kind == 1, c.kind == 2)",
		(_kinds(""), "0"), (_kinds("1"), "0"), (_kinds("2"), "0"),
		(_kinds("12"), "0"), (_kinds("21"), "2"), (_kinds("2331"), "2"),
		(_kinds("1132"), "0"), (_kinds("121"), "2")),
	# One element is never behind itself.
	"itself": ("after(c in file.chunks: c.kind > 0, c.kind == 2)",
		(_kinds("2"), "0"), (_kinds("12"), "0"), (_kinds("23"), "2"),
		(_kinds("22"), "2"), (_kinds("20"), "0")),
	# A stretch broken: PNG's IDATs.
	"three": ("after(c in file.chunks: c.kind == 2, c.kind != 2, c.kind == 2)",
		(_kinds("1222"), "0"), (_kinds("12221"), "0"), (_kinds("212"), "2"),
		(_kinds("1223321"), "2"), (_kinds("22"), "0")),
	"four": ("""after(c in file.chunks: c.kind == 4, c.kind == 3, c.kind == 2,
	c.kind == 1)""",
		(_kinds("1234"), "2"), (_kinds("4321"), "0"),
		(_kinds("1324"), "0"), (_kinds("11221344"), "2")),
	"required": ("!after(c in file.chunks: c.kind == 1, c.kind == 2)",
		(_kinds(""), "2"), (_kinds("12"), "2"), (_kinds("21"), "0")),
	"either": ("""after(c in file.chunks: c.kind == 1 || c.kind == 3,
	c.kind == 2 && c.size == 0)""",
		(_kinds("23"), "2"), (_kinds("32"), "0"), ("00 0201ff 0100", "0")),
	"of_the_file": ("after(c in file.chunks: c.kind == file.mark, c.kind == 2)",
		(_kinds("25", 5), "2"), (_kinds("25", 4), "0")),
	"of_the_first": ("""after(c in file.chunks: c.kind == 1,
	c.kind == file.chunks[0].kind)""",
		(_kinds("31"), "2"), (_kinds("13"), "0"), (_kinds("11"), "2"),
		(_kinds(""), "0")),
	"of_an_arm": ("""after(c in file.chunks: c.body.pair.x == 1,
	c.body.pair.y == 2)""",
		("00 0902 0002 0902 0100", "2"), ("00 0902 0100 0902 0002", "0"),
		("00 0202 0002 0902 0100", "0")),
	"with_another": ("""after(c in file.chunks: c.kind == 1, c.kind == 2)
	&& count(c in file.chunks: c.kind == 2) == 1""",
		(_kinds("21"), "2"), (_kinds("221"), "0")),
}

#: Runs of other shapes: the run's declaration and the rule's name of it.
FIXED = """target buffer;
endian big;
struct item { u8 kind; }
struct file { u8 n; item items[n]; u8 tail; }
when after(i in file.items: i.kind == 1, i.kind == 2)
	refuse rule "no";
"""


def _schema(tmp_path: Path, name: str) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(f'{HEAD}{RULES[name][0]}\n\trefuse rule "no";\n',
	                encoding="ascii")
	return path


def _hold(tmp_path: Path, path: Path,
		cases: "tuple[tuple[str, str], ...]") -> None:
	command = fourway.build(tmp_path, path)
	for text, want in cases:
		for one, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(text), tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(RULES))
def test_four_backends_ask_it(name: str, tmp_path: Path) -> None:
	_hold(tmp_path, _schema(tmp_path, name), RULES[name][1:])


FIXED_CASES = (("02 02 01 00", "2"), ("02 01 02 00", "0"),
               ("01 02 01", "0"), ("00 00", "0"))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_ask_it_of_a_counted_run(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(FIXED, encoding="ascii")
	_hold(tmp_path, path, FIXED_CASES)


def _index(path: Path, struct: str) -> int:
	parsed = load_schema(path)
	return list(resolve(parsed, solve(parsed)).structs).index(struct)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name", [*sorted(RULES), "counted"])
def test_both_walkers_ask_it(name: str, tmp_path: Path) -> None:
	if name == "counted":
		path, cases = tmp_path / "unit.situ", FIXED_CASES
		path.write_text(FIXED, encoding="ascii")
	else:
		path, cases = _schema(tmp_path, name), RULES[name][1:]
	shape = _index(path, "file")
	blob  = image_for(path)
	drive = _build_driver(tmp_path, blob, VERDICT)
	for text, want in cases:
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, shape) == want, text
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, text


def _parsed(rule: str) -> Any:
	return parse(Source("t", f'{HEAD}{rule}\n\trefuse rule "no";\n'))


@pytest.mark.parametrize("name", sorted(RULES))
def test_it_is_written_as_it_is_read(name: str) -> None:
	rule = next(iter(_parsed(RULES[name][0]).whens())).expr
	text = expr_to_source(rule)
	again = next(iter(_parsed(text).whens())).expr
	assert expr_to_source(again) == text
	assert text.count("after(") == 1


@pytest.mark.parametrize("rule, why", [
	("after(c in file.chunks: c.kind == 1)", "what the earlier element is"),
	("after(c in file.chunks: " + ", ".join(["c.kind == 1"] * 9) + ")",
	 "at most 8"),
	("any(c in file.chunks: c.kind == 1, c.kind == 2)", "to close `any`"),
])
def test_what_it_does_not_take(rule: str, why: str) -> None:
	with pytest.raises(SituError) as refused:
		_parsed(rule)
	assert why in str(refused.value) + repr(refused.value.diagnostic)


def _chunk(kind: str, data: bytes = b"") -> bytes:
	held = kind.encode("ascii") + data
	return len(data).to_bytes(4, "big") + held + zlib.crc32(held).to_bytes(4, "big")


#: The chunks a made image is put together from, by name.
PARTS = {
	"IHDR": _chunk("IHDR", (4).to_bytes(4, "big") + (3).to_bytes(4, "big")
	               + bytes([8, 2, 0, 0, 0])),
	"PLTE": _chunk("PLTE", bytes(6)),
	"IDAT": _chunk("IDAT", zlib.compress(bytes(39))[:9]),
	"gAMA": _chunk("gAMA", (45455).to_bytes(4, "big")),
	"sRGB": _chunk("sRGB", b"\0"),
	"tRNS": _chunk("tRNS", bytes(6)),
	"tIME": _chunk("tIME", bytes([7, 208, 1, 1, 0, 0, 0])),
	"IEND": _chunk("IEND"),
}


#: A warning of `example/png`, and the pairs it is about: the first after the
#: second.
WARNED = {
	"late_colour": (("gAMA", "PLTE"), ("gAMA", "IDAT")),
	"early_index": (("PLTE", "tRNS"),),
	"late_property": (("tRNS", "IDAT"),),
}


def _orders() -> "list[tuple[str, str, set[str]]]":
	"""Every order of a few chunks, and what PNG's table 7 says of it."""
	found = []
	for size in range(5):
		for middle in itertools.product(("PLTE", "IDAT", "gAMA", "tRNS",
		                                 "tIME"), repeat=size):
			if max((middle.count(one) for one in ("gAMA", "tRNS", "tIME")),
			       default=0) > 1:
				continue
			at = [k for k, one in enumerate(middle) if one == "IDAT"]
			first = at[0] if at else len(middle)
			good = (at == list(range(first, first + len(at)))
			        and middle.count("PLTE") <= 1
			        and "PLTE" not in middle[first:])
			warned = {name for name, pairs in WARNED.items()
			          if any(later in middle[k + 1:]
			                 for later, earlier in pairs
			                 for k, one in enumerate(middle) if one == earlier)}
			found.append((" ".join(("IHDR", *middle, "IEND")),
			              "0" if good else "2", warned))
	return found


def _image(names: str) -> bytes:
	return b"\x89PNG\r\n\x1a\n" + b"".join(
		PARTS[one] for one in names.split())


def test_png_holds_its_chunks_in_order(tmp_path: Path) -> None:
	path   = ROOT / "example" / "png" / "png.situ"
	blob   = image_for(path)
	shape  = _index(path, "png_file")
	_situc(tmp_path, "build", "--target", "python", str(path))
	module = _module(tmp_path / "png.py")
	orders = _orders()
	assert {want for _, want, _ in orders} == {"0", "2"}
	for names, want, warned in orders:
		data = _image(names)
		view = module.png_file.at(module.Message(bytearray(data)), 0, len(data))
		assert python_verdict(blob, data, shape) == want, names
		try:
			view.validate()
			said = "0"
		except module.ConstraintError:
			said = "2"
		assert said == want, names
		ids = set(view.messages())
		assert {name for name in WARNED
		        if getattr(view, f"MSG_{name.upper()}") in ids} \
			== warned, names
	for names in ("IHDR tIME IDAT IEND gAMA", "IHDR IDAT IEND IEND"):
		assert python_verdict(blob, _image(names), shape) == "2", names


def test_the_dissector_asks_it(tmp_path: Path) -> None:
	cases = RULES["three"][1:]
	said = _tshark(tmp_path, _schema(tmp_path, "three"), "file",
	               [bytes.fromhex(text) for text, _ in cases])
	assert ["Expert Info" in frame for frame in said] \
		== [want == "2" for _, want in cases]


def test_the_dissector_holds_pngs_order(tmp_path: Path) -> None:
	orders = _orders()[::23]
	said = _tshark(tmp_path, ROOT / "example" / "png" / "png.situ",
	               "png_file", [_image(names) for names, _, _ in orders])
	texts = ("comes before the image data", "at most one PLTE",
	         "follow one another")
	assert [any(text in frame for text in texts) for frame in said] \
		== [want == "2" for _, want, _ in orders]


@pytest.mark.parametrize("kinds, want", [
	((), "0"), ((41,), "0"), ((10, 41), "0"), ((41, 10), "2"),
	((43, 41, 41), "2"), ((10, 43), "0"),
])
def test_a_tls_hello_ends_with_its_key(kinds: tuple[int, ...],
		want: str) -> None:
	path = ROOT / "example" / "tls" / "tls.situ"
	data = b"".join(one.to_bytes(2, "big") + b"\0\4\0\2\0\4" for one in kinds)
	assert python_verdict(image_for(path), data,
	                      _index(path, "extension_list")) == want


#: The order of a module's sections, custom ones aside.
SECTIONS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11)


def test_wasm_sections_come_in_order() -> None:
	path  = ROOT / "example" / "wasm" / "wasm.situ"
	blob  = image_for(path)
	shape = _index(path, "module")

	def verdict(*ids: int) -> str:
		data = b"\0asm\1\0\0\0" + b"".join(
			bytes([one, 2, 1, 120]) if one == 0 else
			bytes([one, 1, 0]) if one in (1, 3, 10, 11) else bytes([one, 0])
			for one in ids)
		return python_verdict(blob, data, shape)
	assert verdict(*SECTIONS) == "0"
	assert verdict(0, 1, 0, 2, 0, 11, 0) == "0"
	for first, second in itertools.product(SECTIONS, repeat=2):
		want = "0" if SECTIONS.index(first) < SECTIONS.index(second) else "2"
		assert verdict(first, second) == want, (first, second)
		assert verdict(first, 0, second) == want, (first, second)

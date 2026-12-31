"""`situc import-ksy` turns a Kaitai Struct description into a schema
(26.1320).

A `.ksy` is YAML, read by situ's own reader of the block subset Kaitai's
files are written in, since situ takes no dependency. Each construct the
importer maps appears once in DEMO, laid out by hand in VECTOR, and the
imported schema must hold the vector; what situ cannot say is named,
the run refuses to write without `--accept-lossy`, and a member that
needs something left out is left out with it rather than written over
a name that is not there.

Measured over Kaitai's gallery of 194 formats when written: every file
read as PyYAML reads it, and the schemas compile or say why not.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from situc.ksy import load_yaml, translate

ROOT = Path(__file__).resolve().parents[2]

DEMO = """meta:
  id: demo
  title: Every construct import-ksy maps, once
  endian: le
  bit-endian: be
doc: |
  A file of records behind a magic and a header that counts itself.
seq:
  - id: magic
    contents: [0x44, 0x4d, "O"]
  - id: hdr
    type: header
  - id: pad
    size: hdr.len_header - hdr._sizeof
  - id: name
    type: strz
    encoding: ASCII
  - id: flags
    type: b3
  - id: wide
    type: b5
  - id: kind
    type: u1
    enum: kind
  - id: big
    type: u2be
  - id: extra
    type: u4
    if: kind == kind::with_extra
  - id: body
    type:
      switch-on: kind
      cases:
        'kind::plain': plain_body
        'kind::with_extra': u2
  - id: framed
    type: plain_body
    size: 3
  - id: counted
    type: u1
    repeat: expr
    repeat-expr: hdr.num_items
  - id: until_zero
    type: item
    repeat: until
    repeat-until: _.value == 0
  - id: rest
    size-eos: true
instances:
  doubled:
    value: big * 2 + 1
  at_four:
    pos: 4
    type: u1
types:
  header:
    seq:
      - id: len_header
        type: u1
      - id: num_items
        type: u1
  plain_body:
    seq:
      - id: a
        type: u1
  item:
    seq:
      - id: value
        type: u1
enums:
  kind:
    1: plain
    2: with_extra
"""

#: DEMO's members in order, each value computed by hand: a three-byte
#: header counted by `len_header` (one byte past the two it declares),
#: "ab", flags 5 and wide 9 in one byte MSB first, kind 2, a big-endian
#: 0x1234, the extra word kind 2 brings, a u2 body, a three-byte frame
#: holding one byte, two counted bytes, items to a zero, the rest.
VECTOR = """demo  sample  44 4D 4F 03 02 EE 61 62 00 A9 02 12 34 44 33 22 11 EF BE \
07 00 00 01 02 05 00 FF FF
	hdr.len_header       = 3
	hdr.num_items        = 2
	bits_1.flags         = 5
	bits_1.wide          = 9
	big                  = 0x1234
	extra_if.extra       = 0x11223344
	body.body_with_extra = 0xBEEF
	at_four              = 02
"""


def _situc(*argv: str) -> subprocess.CompletedProcess[str]:
	return subprocess.run([sys.executable, "-m", "situc", *argv],
	                      capture_output=True, text=True, cwd=ROOT)


YAML_CASES: list[tuple[str, Any]] = [
	("a: 1\nb: 0x10\nc: 010\nd: text here\n",
	 {"a": 1, "b": 16, "c": 8, "d": "text here"}),
	("- id: x\n  type: u1\n- id: y\n", [{"id": "x", "type": "u1"},
	                                   {"id": "y"}]),
	("k: [0x89, 'P', \"N\\x47\"]\n", {"k": [0x89, "P", "NG"]}),
	("k: { a: 1, b: [2, 3] }\n", {"k": {"a": 1, "b": [2, 3]}}),
	("doc: |\n  one\n  two\nnext: 1\n", {"doc": "one\ntwo\n", "next": 1}),
	("doc: >-\n  one\n  two\n", {"doc": "one two"}),
	("k: v # a comment\n# a line\nm: 'a # not one'\n",
	 {"k": "v", "m": "a # not one"}),
	("doc:\n  a plain scalar\n  over two lines\n",
	 {"doc": "a plain scalar over two lines"}),
	("cases:\n  '\"ab\"': x\n  _: y\n  0x10: z\n",
	 {"cases": {'"ab"': "x", "_": "y", 16: "z"}}),
]


@pytest.mark.parametrize(("text", "want"), YAML_CASES)
def test_the_yaml_subset_reads_as_yaml_does(text: str, want: Any) -> None:
	assert load_yaml(text) == want


def test_a_lossy_import_is_refused_and_named(tmp_path: Path) -> None:
	source = tmp_path / "demo.ksy"
	source.write_text(DEMO, encoding="utf-8")
	out = tmp_path / "demo.situ"
	done = _situc("import-ksy", str(source), "-o", str(out))
	assert done.returncode == 1
	assert "demo.pad: the size `hdr.len_header - hdr._sizeof` may be " \
	       "negative" in done.stderr, done.stderr
	assert not out.exists()


def test_the_imported_schema_holds_the_vector(tmp_path: Path) -> None:
	source = tmp_path / "demo.ksy"
	source.write_text(DEMO, encoding="utf-8")
	out = tmp_path / "demo.situ"
	done = _situc("import-ksy", str(source), "-o", str(out), "--accept-lossy")
	assert done.returncode == 0, done.stderr
	vectors = tmp_path / "demo.vectors"
	vectors.write_text(VECTOR, encoding="ascii")
	checked = _situc("verify", str(out), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


def test_a_loss_keeps_the_bytes_or_cuts_the_struct() -> None:
	"""`process` is a transform situ would have to be told the codec of:
	its size is known, so its bytes stay, and what follows stays where it
	is. A count read from it is gone, and how far that run reaches with
	it -- so the struct is cut there, and says what it did not read,
	rather than placing what follows at a guess."""
	text = DEMO.replace("  - id: pad\n", "  - id: packed\n    size: 4\n"
	                    "    process: zlib\n  - id: pad\n")
	schema, lossy = translate(text, "demo.ksy")
	assert "demo.packed: `process: zlib`; read as bytes" in lossy, lossy
	assert "\tu8 packed[4];" in schema, schema
	schema, lossy = translate(text.replace("repeat-expr: hdr.num_items",
	                                       "repeat-expr: packed"), "demo.ksy")
	assert ("demo.counted: needs `packed`, which is left out; the struct is "
	        "cut short here") in lossy, lossy
	assert "demo: 2 member(s) after `counted` not read" in lossy, lossy
	assert "until_zero" not in schema.split("struct demo ")[1].split("}")[0]


#: What a struct reads up the tree, and what it is handed: `_root.path`
#: carried down to where it is read, a `params` entry handed its value by
#: the member, and `_parent.n` read from that parameter (0068).
UP = """meta:
  id: up
  endian: le
seq:
  - id: hdr
    type: hdr
  - id: recs
    type: rec
    repeat: expr
    repeat-expr: hdr.count
  - id: tail
    type: tail(hdr.width)
types:
  hdr:
    seq:
      - {id: count, type: u1}
      - {id: width, type: u1}
  rec:
    seq:
      - id: body
        size: _root.hdr.width
  tail:
    params:
      - {id: n, type: u1}
    seq:
      - id: inner
        type: inner
      - id: data
        size: n
  inner:
    seq:
      - id: k
        size: _parent.n
"""

#: Two records of `width` bytes, then a tail whose parameter is `width`
#: (`width_` and `count_` in situ, both words it keeps).
UP_VECTOR = """up  sample  02 03 AA BB CC DD EE FF 11 22 33 44 55 66
	hdr.count_   = 2
	tail.inner.k = 112233
	tail.data    = 445566
"""


def test_what_kaitai_reads_up_the_tree_is_handed_down(tmp_path: Path) -> None:
	schema, lossy = translate(UP, "up.ksy")
	assert lossy == [], lossy
	assert "rec(root_hdr_width = hdr.width_) recs[hdr.count_];" in schema
	assert "tail(n = hdr.width_) tail;" in schema
	assert "inner(parent_n = n) inner;" in schema
	source = tmp_path / "up.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "up.vectors"
	vectors.write_text(UP_VECTOR, encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


#: gzip's shapes in small: a condition on a flag inside a member struct,
#: one comparing a number with zero, and a body that is the rest of the
#: file less the trailer after it, which is situ's `[remaining]` before
#: fixed members -- named after the run, as gzip's is (26.1322).
TAILED = """meta:
  id: tailed
  endian: le
seq:
  - {id: flags, type: flag_bits}
  - id: name
    type: strz
    if: flags.has_name
  - {id: version, type: u1}
  - id: extra
    type: u2
    if: version > 0
  - id: body
    size: _io.size - _io.pos - 8
  - {id: body_crc32, type: u4}
  - {id: isize, type: u4}
types:
  flag_bits:
    seq:
      - {id: unused, type: b7}
      - {id: has_name, type: b1}
"""

TAILED_VECTOR = """tailed  sample  01 41 00 01 02 03 AA BB 01 00 00 00 02 00 00 00
	flags.has_name  = 1
	name_if.name    = 41
	version         = 1
	extra_if.extra  = 0x0302
	body            = AABB
	body_crc32      = 1
	isize           = 2
"""


def test_gzip_s_shapes_import_whole(tmp_path: Path) -> None:
	schema, lossy = translate(TAILED, "tailed.ksy")
	assert lossy == [], lossy
	assert "\tu8 body[remaining];" in schema, schema
	source = tmp_path / "tailed.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "tailed.vectors"
	vectors.write_text(TAILED_VECTOR, encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


def test_a_rest_that_is_not_the_trailer_is_said() -> None:
	"""Kaitai's count must be exactly what the members after take."""
	lossy = translate(TAILED.replace("_io.pos - 8", "_io.pos - 4"),
	                  "tailed.ksy")[1]
	assert any(line.startswith("tailed.body: `size: _io.size - _io.pos - "
	                           "4`, not the bytes the members after it take")
	           for line in lossy), lossy


#: A spec importing one type by an absolute path and one beside it, each
#: under its own `meta.id`, and the second in its own byte order.
STAMPED = """meta:
  id: stamped
  endian: le
  imports:
    - /common/stamp
    - word
seq:
  - {id: when, type: stamp}
  - {id: count, type: word}
"""

IMPORTS = {
	"/common/stamp": "meta:\n  id: stamp\n  endian: le\nseq:\n"
	                 "  - {id: time, type: u2}\n  - {id: date, type: u2}\n",
	"word": "meta:\n  id: word\n  endian: be\nseq:\n"
	        "  - {id: value, type: u2}\n",
}


def test_an_import_is_read_by_its_id() -> None:
	def resolve(name: str, base: Any) -> tuple[str, Any] | None:
		return (IMPORTS[name], base) if name in IMPORTS else None
	schema, lossy = translate(STAMPED, "stamped.ksy", resolve)
	assert lossy == [], lossy
	assert "\tstamp when_;" in schema and "\tword count_;" in schema
	assert "u16 value [endian = big];" in schema, schema
	_, lossy = translate(STAMPED, "stamped.ksy")
	assert "meta: the import `word` is not found; its types are not read" \
		in lossy, lossy


def test_the_command_finds_an_import_above_the_file(tmp_path: Path) -> None:
	"""As in a checkout of Kaitai's gallery: `/common/stamp` from a format
	two directories down, with no `--import-path`."""
	(tmp_path / "common").mkdir()
	(tmp_path / "common" / "stamp.ksy").write_text(IMPORTS["/common/stamp"],
	                                               encoding="utf-8")
	home = tmp_path / "formats" / "here"
	home.mkdir(parents=True)
	(home / "word.ksy").write_text(IMPORTS["word"], encoding="utf-8")
	(home / "stamped.ksy").write_text(STAMPED, encoding="utf-8")
	out = tmp_path / "stamped.situ"
	done = _situc("import-ksy", str(home / "stamped.ksy"), "-o", str(out))
	assert done.returncode == 0, done.stderr


#: Runs of byte strings: sized by a field, and to a terminator.
STRINGS = """meta: {id: strings, endian: le}
seq:
  - {id: n, type: u1}
  - {id: w, type: u1}
  - {id: names, type: str, size: w, repeat: expr, repeat-expr: n}
  - {id: tags, type: strz, repeat: expr, repeat-expr: 2}
  - {id: last, type: u1}
"""


def test_a_run_of_strings_is_a_run_of_structs(tmp_path: Path) -> None:
	"""situ has no run of byte runs, and a run of structs each holding
	one says the same bytes; the length is handed down where it varies."""
	schema, lossy = translate(STRINGS, "strings.ksy")
	assert lossy == [], lossy
	assert "strings_names_item(n_bytes = w) names[n];" in schema, schema
	source = tmp_path / "strings.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "strings.vectors"
	vectors.write_text("strings  x  02 03 41 42 43 44 45 46 58 00 59 5A 00 07\n"
	                   "\tn = 2\n\tlast = 7\n", encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


#: A run under a condition, which an arm would hold.
GUARDED = """meta: {id: guarded, endian: le}
seq:
  - {id: n, type: u1}
  - {id: recs, type: rec, repeat: expr, repeat-expr: n, if: n != 0}
  - {id: last, type: u1}
types:
  rec:
    seq:
      - {id: a, type: u1}
"""


def test_a_run_under_a_condition_is_a_struct_in_the_arm(tmp_path: Path) -> None:
	"""No backend gives a run of records in an arm accessors of its own, and
	situ refuses one whose elements recurse (26.1326); in a struct of its
	own, the count handed in, all four do."""
	schema, lossy = translate(GUARDED, "guarded.ksy")
	assert lossy == [], lossy
	assert "default: guarded_recs_run(n_items = n) recs;" in schema, schema
	source = tmp_path / "guarded.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "guarded.vectors"
	vectors.write_text("guarded  two  02 05 06 07\n\tlast = 7\n"
	                   "guarded  none  00 09\n\tlast = 9\n", encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


PRECEDENCE = [
	("val_1 & mask == 1", "(val_1 & mask) == 1"),
	("not a == b", "!(a == b)"),
	("a == 1 and b != 2 or c", "((a == 1) && (b != 2)) || c"),
	("x >> 4 & 15", "(x >> 4) & 15"),
	("(a + b) * c", "(a + b) * c"),
]


@pytest.mark.parametrize(("kaitai", "situ"), PRECEDENCE)
def test_an_expression_keeps_kaitai_s_grouping(kaitai: str, situ: str) -> None:
	"""Kaitai binds as Python does, comparisons looser than `&`, and situ
	as C does, the other way round: `val_1 & mask == 1` was read as
	`val_1 & (mask == 1)`. Each operation is written in its own
	parentheses, so the grouping is Kaitai's whichever way situ binds."""
	from situc.ksy import _Expr, _Importer, _Scope

	class Names(_Scope):
		def __init__(self) -> None:
			self.importer = _Importer({"meta": {"id": "names"}}, "names.ksy")
			self.elements = False

		def head(self, raw: str) -> str:
			return raw

		def type_of(self, raw: str) -> None:
			return None

		def width_of(self, raw: str) -> int:
			return 0

		def is_number(self, raw: str) -> bool:
			return True

	assert _Expr(kaitai, Names()).text() == situ


def test_two_labels_rust_would_merge_are_told_apart() -> None:
	"""WAV's `gsm610` and `gsm_610` are both Rust's `Gsm610`, which rustc
	called "defined multiple times" (26.1340). The second is spelled
	apart, and a case naming it finds the same spelling."""
	text = """meta: {id: codec, endian: le}
seq:
  - {id: tag, type: u2, enum: format}
  - id: body
    type:
      switch-on: tag
      cases:
        'format::gsm_610': u1
enums:
  format:
    0x31: gsm610
    0xa10d: gsm_610
"""
	schema, lossy = translate(text, "codec.ksy")
	assert lossy == [], lossy
	assert "\tgsm610 = 0x31," in schema and "\tgsm_610_2 = 0xa10d," in schema
	assert "case format.gsm_610_2:" in schema, schema


def test_a_padding_modulo_has_no_negative_dividend() -> None:
	"""Kaitai's `-n % 4` pads `n` to four, its `%` never negative for a
	positive divisor; situ refuses a negative dividend, so it is written
	`(4 - (n % 4)) % 4`, the same for every unsigned `n` (26.1342)."""
	text = """meta: {id: padded, endian: le}
seq:
  - {id: n, type: u1}
  - {id: name, size: n}
  - {id: pad, size: -n % 4}
  - {id: last, type: u1}
"""
	schema, _ = translate(text, "padded.ksy")
	assert "(4 - (n % 4)) % 4" in schema, schema


#: ELF's shape: types under the root's `header` read `_root.header.x`,
#: which is the header's own `x`, not something the root can hand to the
#: member it has not read yet.
SELF_ROOTED = """meta: {id: rooted, endian: le}
seq:
  - {id: header, type: hdr}
types:
  hdr:
    seq:
      - {id: width, type: u1}
      - {id: body, type: part}
  part:
    seq:
      - {id: data, size: _root.header.width}
"""


def test_a_root_path_into_a_member_is_answered_there(tmp_path: Path) -> None:
	schema, lossy = translate(SELF_ROOTED, "rooted.ksy")
	assert lossy == [], lossy
	assert "part(root_header_width = width_) body;" in schema, schema
	source = tmp_path / "rooted.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "rooted.vectors"
	vectors.write_text("rooted  x  02 AA BB\n\theader.body.data = AABB\n",
	                   encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


#: ELF's shape: a root field chooses the byte order of what follows, as
#: Kaitai's `endian: switch-on`, which is situ's `endian_marker`.
MARKED = """meta: {id: marked}
seq:
  - {id: order, type: u1, enum: byte_order}
  - {id: body, type: body}
types:
  body:
    meta:
      endian:
        switch-on: _root.order
        cases:
          'byte_order::little': le
          'byte_order::big': be
    seq:
      - {id: value, type: u2}
      - {id: stamp, type: u4}
enums:
  byte_order:
    1: little
    2: big
"""

#: One value laid out in each order.
MARKED_VECTOR = """marked  little  01 34 12 78 56 34 12
	body.value = 0x1234
	body.stamp = 0x12345678
marked  big  02 12 34 12 34 56 78
	body.value = 0x1234
	body.stamp = 0x12345678
"""


def test_a_byte_order_chosen_at_run_time_is_a_marker(tmp_path: Path) -> None:
	schema, lossy = translate(MARKED, "marked.ksy")
	assert lossy == [], lossy
	assert "endian_marker order_order : u8 {" in schema, schema
	assert "struct body [endian = from(root_order)] {" in schema, schema
	source = tmp_path / "marked.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "marked.vectors"
	vectors.write_text(MARKED_VECTOR, encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


#: A table placed by `pos`, counted by a field: a directory of entries
#: somewhere after the header, as WAD's and PE's are.
PLACED = """meta: {id: placed, endian: le}
seq:
  - {id: count, type: u1}
  - {id: offset, type: u1}
instances:
  entries:
    pos: offset
    type: entry
    repeat: expr
    repeat-expr: count
types:
  entry:
    seq:
      - {id: tag, type: u1}
      - {id: size, type: u2}
"""


def test_a_run_placed_by_pos_is_a_placed_struct(tmp_path: Path) -> None:
	"""No backend builds a run placed by `at`; a struct holding the run,
	placed, is what `example/elf` writes for its tables (26.1344)."""
	schema, lossy = translate(PLACED, "placed.ksy")
	assert lossy == [], lossy
	assert "placed_entries_run(n_items = count_) entries at offset;" in schema
	source = tmp_path / "placed.situ"
	source.write_text(schema, encoding="utf-8")
	built = _situc("build", str(source), "--target", "c", "--out",
	               str(tmp_path))
	assert built.returncode == 0, built.stderr


#: A parameter Kaitai types by an enum no member uses, handed a label, and
#: a zero-byte member holding a check -- android_super and java_class.
UNUSED_ENUM = """meta: {id: unused_enum, endian: le}
seq:
  - {id: major, type: u2}
  - {id: first, type: table(kind::second)}
  - {id: guard, type: guard(major)}
types:
  table:
    params:
      - {id: which, type: u1, enum: kind}
    seq:
      - {id: n, type: u1}
  guard:
    params:
      - {id: major, type: u2}
    seq:
      - size: 0
        valid:
          expr: major >= 45
enums:
  kind:
    0: first
    1: second
"""


def test_an_unused_enum_label_and_a_zero_byte_check(
		tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	"""A label of an enum nothing declares is its number (26.1353), and a
	zero-byte member goes while its check stays, as a rule."""
	schema, lossy = translate(UNUSED_ENUM, "unused_enum.ksy")
	assert "table(which = 1) first;" in schema, schema
	assert "[0]" not in schema, schema
	assert "when !(guard.major >= 45)" in schema and lossy == [], lossy
	source = tmp_path / "unused_enum.situ"
	source.write_text(schema, encoding="utf-8")
	built = _situc("build", str(source), "--target", "python", "--out",
	               str(tmp_path))
	assert built.returncode == 0, built.stderr
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	monkeypatch.syspath_prepend(tmp_path)
	spec = importlib.util.spec_from_file_location(
		"unused_enum", tmp_path / "unused_enum.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	module.unused_enum.at(
			module.Message(bytearray(b"\x2d\0\1"))).validate()
	with pytest.raises(module.ConstraintError):
		module.unused_enum.at(
			module.Message(bytearray(b"\x2c\0\1"))).validate()


#: Kaitai's count beside its run, named as a backend names the run's count.
COUNTED = """meta: {id: counted, endian: be}
seq:
  - {id: items_count, type: u2}
  - {id: items, type: u2, repeat: expr, repeat-expr: items_count}
"""


def test_a_member_named_like_an_accessor_is_escaped(tmp_path: Path) -> None:
	"""`items_count` beside `items` is what C++, Rust and Python call the
	run's count; the member takes a trailing `_` and every reference with
	it (26.1357)."""
	schema, lossy = translate(COUNTED, "counted.ksy")
	assert lossy == [], lossy
	assert "u16 items_count_;" in schema, schema
	assert "u16 items[items_count_];" in schema, schema
	source = tmp_path / "counted.situ"
	source.write_text(schema, encoding="utf-8")
	built = _situc("build", str(source), "--target", "python", "--out",
	               str(tmp_path))
	assert built.returncode == 0, built.stderr


#: JPEG's segment: two members under one condition against two constants,
#: the second sized by the first, and the entropy-coded data to the end
#: under another (26.1359).
SEGMENTS = """meta: {id: segments, endian: be}
seq:
  - {id: segments, type: segment, repeat: eos}
types:
  segment:
    seq:
      - {id: magic, contents: [0xff]}
      - {id: marker, type: u1}
      - {id: length, type: u2, if: marker != 0xd8 and marker != 0xd9}
      - {id: data, size: length - 2, if: marker != 0xd8 and marker != 0xd9}
      - {id: image_data, size-eos: true, if: marker == 0xda}
"""

#: SOI; a segment of two data bytes; SOS with one, then three bytes of
#: image data to the end.
SEGMENTS_VECTOR = """segments  three  ff d8 ff e0 00 04 aa bb ff da 00 03 cc 11 22 33
"""


def test_members_under_one_condition_are_grouped(tmp_path: Path) -> None:
	schema, lossy = translate(SEGMENTS, "segments.ksy")
	assert not [one for one in lossy if "cut short" in one], lossy
	assert "struct length_group {" in schema, schema
	assert "u8 image_data[remaining];" in schema, schema
	source = tmp_path / "segments.situ"
	source.write_text(schema, encoding="utf-8")
	vectors = tmp_path / "segments.vectors"
	vectors.write_text(SEGMENTS_VECTOR, encoding="ascii")
	checked = _situc("verify", str(source), str(vectors))
	assert checked.returncode == 0, checked.stdout + checked.stderr


#: `?:` in a value, on a comparison and on a number, and in a size.
TERNARY = """meta: {id: ternary, endian: le}
seq:
  - {id: a, type: u1}
  - {id: b, type: u1}
  - {id: rest, size: 'a > 3 ? b : 0'}
instances:
  big: {value: 'a > 3 ? b : 7'}
  flag: {value: 'a & 4 ? 2 : 3'}
"""


def test_a_conditional_value_is_arithmetic(tmp_path: Path) -> None:
	"""A value's `c ? x : y` is `c * x + (1 - c) * y` where `c` is a
	comparison (26.1366), and a size's too since a comparison is a number
	there in Rust (26.1367, 26.1783)."""
	schema, lossy = translate(TERNARY, "ternary.ksy")
	assert lossy == [], lossy
	assert " big = (a > 3) * (b) + (1 - (a > 3)) * (7);" in schema, schema
	assert " flag = ((a & 4) != 0) * (2)" in schema, schema
	source = tmp_path / "ternary.situ"
	source.write_text(schema, encoding="utf-8")
	built = _situc("build", str(source), "--target", "python", "--out",
	               str(tmp_path))
	assert built.returncode == 0, built.stderr
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	probe = ("import ternary\n"
	         "for data in (b'\\x05\\x09', b'\\x02\\x09'):\n"
	         "    data = bytearray(data + bytes(9))\n"
	         "    v = ternary.ternary.at(ternary.Message(data), 0, len(data))\n"
	         "    print(v.big, v.flag, len(v.rest))\n")
	done = subprocess.run([sys.executable, "-c", probe], capture_output=True,
	                      text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-1500:]
	assert done.stdout.split() == ["9", "2", "9", "7", "3", "0"], done.stdout


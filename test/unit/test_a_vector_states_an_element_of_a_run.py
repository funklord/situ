"""A vector states what an element of a run holds, `records[1].y = 6` (26.1993).

A vector named the members of its message and of the structs in it, and
nothing of a run: a format that is mostly records -- an archive, a table, an
xz file's blocks -- could state how many there are and not what one says.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_every_vector_target_builds_and_runs as suites	# noqa: E402
from test_a_vector_states_a_named_value import LANGUAGES	# noqa: E402

#: Runs of each length there is, of structs and of numbers.
LENGTHS = """target buffer;
endian big;
enum kind : u8 { a = 1, b = 2, default = pass, }
varint_type v { encoding = leb128; max_bits = 32; }
struct pt { u8 x; u16 y; }
struct named { u8 n; u8 name[n]; pt at; }
struct handed { parameter u8 w [stream]; u8 b[w]; }
struct s {
	u8 n;
	pt    three[3];
	pt    counted[n];
	named many[n];
	named ended[] until "\0";
	u16   nums[n];
	kind  kinds[2];
	v     vs[n];
	handed(w = 2) hs[n];
	variant arms switch (n) { case 2: pt ps[2]; default: named single; }
	pt    rest[remaining];
}
"""

LENGTHS_SAID = """s two 02 01 0002 03 0004 05 0006 07 0008 09 000A 01 41 0B 000C 02 42 43 0D 000E 01 61 0F 0010 01 62 11 0012 00 0100 0203 01 02 81 01 05 AA BB CC DD 21 0022 23 0024 31 0032
	three[2].y = 6
	counted[1].x = 9
	many[1].n = 2
	many[1].name = 42 43
	many[1].at.y = 14
	ended[1].at.x = 17
	nums[1] = 0x203
	vs[0] = 129
	vs[1] = 5
	hs[1].b = CC DD
	rest[0].y = 0x32
"""

#: Runs in an element, in a region, placed, and of a later version.
PLACES = """target file;
endian little;
struct pt { u8 x; u16 y; }
struct deep { u8 n; pt ps[n]; i16 ns[n]; }
struct cond { u8 more; u8 v; }
struct s [version = ver] {
	u8 ver;
	u8 off;
	u8 n;
	deep  placed at off;
	u24   wide[2];
	i32   four[2];
	deep  ds[] until sum(n) >= n;
	cond  cs[] while (more != 0);
	authenticated body { pt in_body[2]; u8 type[2]; pt type_[1]; }
	tag u8 t[2] covers(body);
	variant one[4] switch (n) { default: deep held; }
	u16   some[2]  [since = 2];
	pt    late[2]  [since = 3];
}
"""

PLACES_SAID = """s all 03 3C 02 010000 020000 FFFFFFFF FEFFFFFF 01 05 0600 FFFF 01 07 0800 FEFF 01 09 00 0A 0B 0C00 0D 0E00 AA BB 0F 1000 EE EE 00 AA BB CC  0100 0200 11 1200 13 1400 01 17 1800 0000
	wide[1] = 2
	four[1] = -2
	ds[1].ps[0].y = 8
	ds[1].ns[0] = -2
	cs[1].v = 10
	in_body[1].x = 0x0D
	type_[0].y = 16
	some[1] = 2
	late[1].y = 0x14
	placed.ps[0].y = 0x18
"""

#: A value holding values, whose members are under its own name however deep.
NESTS = """target file append;
endian big;
struct list [depth = 9] { u8 n; value of[n]; }
struct value [depth = 9] {
	u8 lead;
	variant v switch (lead) {
		case 0 .. 0x7f:    list items;
		case 0x80 .. 0x8f: u16 wide;
		default:           error;
	}
}
"""

NESTS_SAID = """value one 02 02 01 01 80 0102 00 00
	lead = 2
	v.items.of[1].lead = 0
	v.items.of[0].v.items.of[0].lead = 0x80
	v.items.of[0].v.items.of[0].v.wide = 0x0102
"""

BOTH = {"lengths": (LENGTHS, LENGTHS_SAID), "places": (PLACES, PLACES_SAID),
        "nests": (NESTS, NESTS_SAID)}


def _written(tmp_path: Path, which: str, said: str) -> Path:
	place = tmp_path / "from"
	place.mkdir()
	schema = place / "later.situ"
	schema.write_text(BOTH[which][0], encoding="ascii")
	schema.with_suffix(".vectors").write_text(said, encoding="ascii")
	return schema


def _suite(schema: Path, target: str, out: Path) -> str:
	from test_a_vector_states_a_later_versions_members import _c_suite

	if LANGUAGES[target] is None:
		pytest.skip(f"no compiler or interpreter for {target}")
	if target == "c":
		assert _c_suite(schema, out).returncode == 0
	else:
		out.mkdir()
		{"python": suites.test_the_python_vector_suite_runs,
		 "cpp": suites.test_the_cpp_vector_suite_builds_and_runs,
		 "rust": suites.test_the_rust_vector_suite_builds_and_runs,
		 "picolisp": suites.test_the_picolisp_vector_suite_runs}[target](
			schema, out)
	return "".join(one.read_text() for one in out.glob("later_vectors.*"))


def _verify(schema: Path) -> tuple[int, str]:
	done = subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, text=True, cwd=suites.ROOT)
	return done.returncode, done.stdout + done.stderr


@pytest.mark.parametrize("which", BOTH)
@pytest.mark.parametrize("target", LANGUAGES)
def test_a_suite_compares_every_one(tmp_path: Path, target: str,
		which: str) -> None:
	schema = _written(tmp_path, which, BOTH[which][1])
	text   = _suite(schema, target, tmp_path / "out")
	stated = BOTH[which][1].count("=")
	# PicoLisp's getters of a struct taking an argument, and of a later
	# version's run, are not the message's alone.
	if target == "picolisp":
		assert f"{dict(lengths=10, places=8, nests=4)[which]} field expectation(s)" \
			" compared" in text
	elif target != "c":
		assert f"{stated} field expectation(s) are compared" in text
	assert _verify(schema)[0] == 0


@pytest.mark.parametrize("which, right, wrong", [
	("lengths", "ended[1].at.x = 17", "ended[1].at.x = 15"),
	("lengths", "nums[1] = 0x203", "nums[1] = 0x100"),
	("lengths", "vs[0] = 129", "vs[0] = 128"),
	("lengths", "many[1].name = 42 43", "many[1].name = 42 42"),
	("nests", "v.items.of[0].v.items.of[0].v.wide = 0x0102",
	 "v.items.of[0].v.items.of[0].v.wide = 0x0201"),
	("places", "ds[1].ns[0] = -2", "ds[1].ns[0] = -1"),
	("places", "placed.ps[0].y = 0x18", "placed.ps[0].y = 0x17")])
@pytest.mark.parametrize("target", LANGUAGES)
def test_a_wrong_one_fails(tmp_path: Path, target: str, which: str,
		right: str, wrong: str) -> None:
	said = BOTH[which][1]
	assert said.count(right) == 1
	schema = _written(tmp_path, which, said.replace(right, wrong))
	with pytest.raises(AssertionError):
		_suite(schema, target, tmp_path / "out")
	rc, told = _verify(schema)
	assert rc != 0 and "expectations do not hold" in told


@pytest.mark.parametrize("path", [
	"arms.ps[0].x",			# no reader numbers the elements of an arm's run
	"kinds[1]", "n[0]", "three[0].z", "three[0].x[1]"])
def test_one_nobody_can_read_is_refused(tmp_path: Path, path: str) -> None:
	schema = _written(tmp_path, "lengths", LENGTHS_SAID + f"\t{path} = 1\n")
	rc, told = _verify(schema)
	assert rc != 0 and f"`{path}` is not a field of" in told
	with pytest.raises(AssertionError, match="names unknown field"):
		_suite(schema, "python", tmp_path / "out")


def test_one_past_the_last_is_told(tmp_path: Path) -> None:
	schema = _written(tmp_path, "lengths",
	                  LENGTHS_SAID + "\tcounted[2].x = 1\n")
	rc, told = _verify(schema)
	assert rc != 0 and "`counted[2].x` could not be read" in told

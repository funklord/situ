"""Three things generated code got wrong of what a member is handed, all met
by importing Kaitai's format library (26.1785, 26.1786).

A length in a nested struct whose byte order a marker decides was read by
the holder through an accessor named for the holder, which nobody writes:
no compiled target built, and Python raised at the read. A comparison handed
to a parameter stayed a Rust `bool`. And Python built an element of a
fixed-count run of fixed-size structs without its arguments, so reading a
member the argument sizes raised.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402

MARKER = """target buffer;
endian little;
endian_marker order : u16 { little = 0x4949, big = 0x4d4d, }
"""

#: The marker handed to the header, by one struct or two; and the header's
#: own marker.
HANDED = MARKER + """struct head [endian = from(o)] {
	parameter order o [stream];
	u16 len;
}
struct held { parameter u16 n [stream]; u8 z[n]; }
struct s {
	endian_marker order;
	head(o = order) h;
	held(n = h.len) body;
	u8 last;
}
"""
TWICE = HANDED.replace("""struct s {
	endian_marker order;
	head(o = order) h;
""", """struct outer { parameter order p [stream]; u8 k; head(o = p) h; }
struct s {
	endian_marker order;
	outer(p = order) o;
""").replace("n = h.len", "n = o.h.len")
OWN = MARKER + """struct head [endian = from(order)] {
	endian_marker order;
	u16 len;
}
struct s { head h; u8 z[h.len]; u8 last; }
"""

COMPARED = """target buffer;
endian little;
struct none { }
struct opt {
	parameter u64 present [stream];
	variant v switch (present) { case 0: none no; default: u8 yes; }
}
struct s {
	i32 a;
	u8 b;
	opt(present = a != -1) one;
	opt(present = (a > 3 && b != 0) || b == 9) two;
	opt(present = ((b & 4) != 0) != 0) three;
	opt(present = b && !(a == 7)) four;
	opt(present = (a > 3) + (b > 3)) five;
	u8 last;
}
"""

SCHEMAS = {"handed": HANDED, "twice": TWICE, "own": OWN, "compared": COMPARED}

MESSAGES = {
	"handed": ("4949 0200 aabb 07", "4d4d 0002 aabb 07", "4949 0002 aabb 07"),
	"twice": ("4949 01 0200 aabb 07", "4d4d 01 0002 aabb 07"),
	"own": ("4949 0200 aabb 07", "4d4d 0002 aabb 07", "4949 0002 aabb 07"),
	"compared": ("ffffffff 00 010203040506", "05000000 09 010203040506",
	             "07000000 04 010203040506", "02000000 00 010203040506"),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_four_backends_agree(name: str, tmp_path: Path) -> None:
	schema = tmp_path / "handed.situ"
	schema.write_text(SCHEMAS[name], encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for text in MESSAGES[name]:
		raw  = bytes.fromhex(text)
		said = {one: fourway.answers(argv, raw, tmp_path)
		        for one, argv in command.items()}
		assert len(set(said.values())) == 1, (text, said)


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_rust_compiles_under_deny_warnings(name: str, tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMAS[name], encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "rust", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT, timeout=120)
	assert built.returncode == 0, built.stderr[-1500:]
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text(
		"mod situ_rt;\n#[allow(dead_code)]\nmod unit;\nfn main() {}\n",
		encoding="ascii")
	done = subprocess.run(
		[str(shutil.which("rustc")), "--edition", "2021", "-D", "warnings",
		 "main.rs", "-o", "main"], capture_output=True, text=True,
		cwd=tmp_path, timeout=120)
	assert done.returncode == 0, done.stderr[-2000:]


def _python(schema: str, tmp_path: Path, message: str, asked: str) -> str:
	(tmp_path / "one.situ").write_text(schema, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", "--target", "python",
		 "--single-file", "--out", str(tmp_path), str(tmp_path / "one.situ")],
		capture_output=True, text=True, cwd=ROOT, timeout=120)
	assert built.returncode == 0, built.stderr[-1500:]
	probe = tmp_path / "probe.py"
	probe.write_text(
		"import one\n"
		f"message = one.Message(bytearray.fromhex('{message}'))\n"
		"try: view = one.s.at(message, 0, len(message.buffer))\n"
		"except TypeError: view = one.s.at(message, 0)\n"
		f"print({asked})\n", encoding="ascii")
	done = subprocess.run([sys.executable, str(probe)], capture_output=True,
	                      text=True, timeout=60)
	assert done.returncode == 0, done.stderr[-1500:]
	return done.stdout.strip()


@pytest.mark.parametrize("message", MESSAGES["own"][:2])
@pytest.mark.parametrize("name", ("handed", "own"))
def test_the_length_is_read_in_the_order_the_marker_says(
		name: str, message: str, tmp_path: Path) -> None:
	assert _python(SCHEMAS[name], tmp_path, message, "view.last") == "7"


def test_an_element_of_a_fixed_run_has_its_arguments(tmp_path: Path) -> None:
	schema = """target buffer;
endian little;
struct slot { parameter u8 n [stream]; u8 ofs; u8 at_it[n * 2] at ofs; }
struct s { u8 k; slot(n = k) run[2]; u8 last; }
"""
	assert _python(schema, tmp_path, "01 04 05 09 aa bb cc",
	               "[bytes(view.run(i).at_it).hex() for i in (0, 1)]") \
		== "['aabb', 'bbcc']"

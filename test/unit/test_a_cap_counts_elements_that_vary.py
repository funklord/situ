"""`[remaining] max N` holds a run to N elements whatever they measure, and
in an arm as anywhere (26.1802, 26.1803).

26.1469 has the bytes left compared with what N elements of one size take.
Elements that say their own length have no such number, and nobody counted:
`struct rec { u8 n; u8 d[n]; }` with `max 2` over five zero bytes was five
elements to every reader, and clean. An arm was asked no cap at all, of
elements of any kind. The refusal is the one a run of fixed elements gets:
BOUNDS, naming the run, or the variant where it is an arm.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.codegen.picolisp import generate			# noqa: E402
from situc.diagnostics import SituError, Source			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack					# noqa: E402
from situc.parser import parse, parse_text			# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_a_dissector_holds_a_value_to_its_check import (	# noqa: E402
	shown_by_tshark, walker_says)
from test_walker_c import (VERDICT, _build_driver, c_verdict,	# noqa: E402
                           packed_text, python_verdict, shape_named_text)
from walker.image import load				# noqa: E402

PIL       = shutil.which("pil")
TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
const TWO = 2;
varint_type leb { encoding = leb128; max_bits = 32; }
struct rec { u8 n; u8 d[n]; }
struct nib { u4 n; u4 m; u8 d[n]; }
struct line { u8 text[] until ";"; }
struct times { parameter u8 k [stream]; u8 n; u8 d[n * k]; }
struct bare { parameter u8 k [stream]; u8 d[k]; }
struct pair { u8 a; u8 b; }
struct plain { rec all[remaining] max 2; }
struct behind { u8 k; u8 x[k]; rec all[remaining] max TWO * 2 - 2; }
struct nibbles { nib all[remaining] max 2; }
struct lines { line all[remaining] max 2; }
struct handed { u8 k; times(k = k) all[remaining] max 2; }
struct empties { u8 k; bare(k = k) all[remaining] max 2; }
struct numbers { u8 k; u8 x[k]; leb all[remaining] max 2; }
struct none { u8 k; u8 x[k]; rec all[remaining] max 0; }
struct outer { u8 h; plain in; }
struct held { u8 n; u8 b[n] [holds = plain]; }
struct covered {
	checksum u8 c[1] covers(a);
	authenticated a { rec all[remaining] max 2; }
}
struct node [depth = 8] {
	u8 k;
	variant b[k] switch (k) {
		case 0:  u8 none[remaining];
		default: twigs all;
	}
}
struct twigs [depth = 8] { node all[remaining] max 2; }
struct open {
	u8 t;
	variant b switch (t) { case 1: rec all[remaining] max 2; default: u8 raw; }
}
struct sized {
	u8 t;
	u8 n;
	variant b[n] switch (t) {
		case 1:  rec all[remaining] max 2;
		default: u8 raw[remaining];
	}
	u8 last;
}
struct wide {
	u8 t;
	variant b switch (t) {
		case 1:  u16 all[remaining] max 2;
		case 2:  u8 byte[remaining] max 3;
		case 3:  pair two[remaining] max 1;
		case 4:  rec zero[remaining] max 0;
		default: decimal u32 digits[remaining] max 3;
	}
}
struct window {
	u8 t;
	u8 n;
	variant b[n] switch (t) {
		case 1:  pair all[remaining] max 2;
		default: u8 raw[remaining] max 3;
	}
	u8 last;
}
"""

#: (struct, frame, verdict, the run past its `max` as tshark names it).
CASES: list[tuple[str, str, str, str | None]] = [
	("plain",   "00 00", "0", None),
	("plain",   "00 00 00", "1", "plain.all"),
	("plain",   "00 00 00 00 00", "1", "plain.all"),
	("plain",   "01 41 01 42", "0", None),
	("plain",   "01 41 01 42 00", "1", "plain.all"),
	("behind",  "01 aa 00 00", "0", None),
	("behind",  "01 aa 00 00 00", "1", "behind.all"),
	("nibbles", "10 aa 10 bb", "0", None),
	("nibbles", "10 aa 10 bb 00", "1", "nibbles.all"),
	("lines",   "3b 41 3b", "0", None),
	("lines",   "3b 41 3b 3b", "1", "lines.all"),
	("handed",  "02 01 aa aa 01 bb bb", "0", None),
	("handed",  "02 01 aa aa 01 bb bb 00", "1", "handed.all"),
	# Elements of no bytes at all: none of them, nor two, is what is there.
	("empties", "00", "0", None),
	("empties", "00 00", "1", "empties.all"),
	("numbers", "00 80 01 80 01", "0", None),
	("numbers", "00 80 01 80 01 01", "1", "numbers.all"),
	("numbers", "01 aa 01 01", "0", None),
	("numbers", "01 aa 01 01 01", "1", "numbers.all"),
	("none",    "01 aa", "0", None),
	("none",    "01 aa 00", "1", "none.all"),
	("outer",   "00 00 00", "0", None),
	("outer",   "00 00 00 00", "1", "plain.all"),
	("held",    "02 00 00", "0", None),
	("held",    "03 00 00 00", "1", "plain.all"),
	("covered", "00 00 00", "0", None),
	("covered", "00 00 00 00", "1", "covered.all"),
	("twigs",   "00 00", "0", None),
	("twigs",   "00 00 00", "1", "twigs.all"),
	("open",    "01 00 00", "0", None),
	("open",    "01 00 00 00", "1", "open.b.all"),
	("open",    "01 01 41 01 42", "0", None),
	("open",    "01 01 41 01 42 00", "1", "open.b.all"),
	("sized",   "01 02 00 00 ff", "0", None),
	("sized",   "01 03 00 00 00 ff", "1", "sized.b.all"),
	("sized",   "02 03 00 00 00 ff", "0", None),
	("wide",    "01 0001 0002", "0", None),
	("wide",    "01 0001 0002 0003", "1", "wide.b.all"),
	("wide",    "02 aa bb cc", "0", None),
	("wide",    "02 aa bb cc dd", "1", "wide.b.byte"),
	("wide",    "03 aa bb", "0", None),
	("wide",    "03 aa bb aa bb", "1", "wide.b.two"),
	("wide",    "04", "0", None),
	("wide",    "04 00", "1", "wide.b.zero"),
	("wide",    "05 31 32 33", "0", None),
	("wide",    "05 31 32 33 34", "1", "wide.b.digits"),
	("window",  "01 04 aa bb aa bb ff", "0", None),
	("window",  "01 06 aa bb aa bb aa bb ff", "1", "window.b.all"),
	("window",  "02 03 aa bb cc ff", "0", None),
	("window",  "02 04 aa bb cc dd ff", "1", "window.b.raw"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


def _count(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line for line in lines[at + 1:] if line.startswith("all "))


def _refused(schema: str) -> str:
	with pytest.raises(SituError) as caught:
		packed_text(schema)
	said = caught.value.diagnostic
	label = said.primary.message if said.primary else ""
	return " ".join([said.message, label, *said.notes])


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_count_elements_that_vary(tmp_path: Path) -> None:
	schema = tmp_path / "vary.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	wrong = []
	for struct, frame, want, _ in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, bytes.fromhex(frame),
			                                tmp_path), struct)
			if got != want:
				wrong.append((name, struct, frame, got))
	assert not wrong, wrong


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_a_count_past_the_cap_is_what_is_there(tmp_path: Path) -> None:
	"""The cap is `validate`'s: a count says what the frame holds past it, of
	elements that vary as of fixed ones (0059)."""
	schema = tmp_path / "past.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct rec { u8 n; u8 d[n]; }\n"
	                  "struct vary { rec all[remaining] max 2; }\n"
	                  "struct same { u16 all[remaining] max 2; }\n",
	                  encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert len(command) == 4
	for name, argv in command.items():
		said = fourway.answers(argv, b"\1\0\1\0\1\0", tmp_path)
		assert _count(said, "vary").startswith("all count=3"), (name, said)
		assert _count(said, "same").startswith("all count=3"), (name, said)


def test_both_walkers_count_elements_that_vary(tmp_path: Path) -> None:
	blob   = packed_text(SCHEMA)
	driver = _build_driver(tmp_path, blob, VERDICT)
	wrong  = []
	for struct, frame, want, _ in CASES:
		shape = shape_named_text(SCHEMA, struct)
		raw   = bytes.fromhex(frame)
		got = (python_verdict(blob, raw, shape),
		       c_verdict(tmp_path, blob, raw, shape, drive=driver))
		if got != (want, want):
			wrong.append((struct, frame, got))
	assert not wrong, wrong


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_picolisp_counts_elements_that_vary(tmp_path: Path) -> None:
	source = tmp_path / "vary.situ"
	source.write_text(SCHEMA, encoding="ascii")
	_, resolved, _ = analyse(source)
	text = generate(parse_text(SCHEMA), resolved, "situ").text
	(tmp_path / "vary.l").write_text(text, encoding="utf-8")
	asked = [(struct, frame, want) for struct, frame, want, _ in CASES
	         if f"(de situ_{struct}_validate " in text]
	# A sized scalar arm wider than a byte is one it has no `validate` for.
	assert {one[0] for one in CASES} - {one[0] for one in asked} \
		== {"open", "wide"}
	(tmp_path / "ask.l").write_text("".join(
		f"(prinl (if (situ_{struct}_validate"
		f" '({' '.join(map(str, bytes.fromhex(frame)))})) 0 1))\n"
		for struct, frame, _ in asked) + "(bye)\n", encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "vary.l"),
	                      str(tmp_path / "ask.l")], capture_output=True,
	                     text=True, timeout=120)
	got = ran.stdout.split()
	assert len(got) == len(asked), ran.stdout + ran.stderr
	assert not [(one, said) for one, said in zip(asked, got)
	            if one[2] != said]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_run_of_too_many_that_vary_is_malformed_to_tshark(
		tmp_path: Path) -> None:
	said, _ = shown_by_tshark(tmp_path, SCHEMA,
	                          [(one[0], one[1], one[3]) for one in CASES])
	wrong = []
	for (struct, frame, _, over), experts in zip(CASES, said):
		want = {f"situ.{over}_past_max"} if over else set()
		if experts != want:
			wrong.append((struct, frame, sorted(experts)))
	assert not wrong, wrong


def test_the_refusal_names_what_a_fixed_run_names() -> None:
	"""The same member and the same class as `max` over fixed elements,
	where the struct's own largest size does not refuse first."""
	schema = ("target buffer;\nendian big;\nstruct rec { u8 n; u8 d[n]; }\n"
	          "struct vary { u8 x[] until \";\"; rec all[remaining] max 2; }\n"
	          "struct same { u8 x[] until \";\"; u16 all[remaining] max 2; }\n")
	parsed = parse(Source("named.situ", schema))
	image  = load(pack(parsed, resolve(parsed, solve(parsed)),
	                   metadata=True)[0])
	frame = b";" + bytes(6)
	assert walker_says(image, "vary", frame) \
		== walker_says(image, "same", frame) == ("all", "bounds")


@pytest.mark.parametrize("run", [
	"struct s { rec all[remaining] max 2; }",
	"struct s { u8 t; variant b switch (t) {"
	" case 1: rec all[remaining] max 2; default: u8 raw; } }"])
def test_a_max_over_what_nothing_measures_is_refused(run: str) -> None:
	"""An element whose codec states no length cannot be stepped over, so a
	third could not be told from a long second (26.1382)."""
	said = _refused("target buffer;\nendian big;\n"
	                "codec apart { expansion = ratio_bounded(2, 1); }\n"
	                "struct rec { u8 rest; coded body(apart)"
	                " { u8 text[rest]; } }\n" + run + "\n")
	assert re.search(r"all` may hold 2 of `rec` at most, and nothing can"
	                 r" count them", said), said


#: `unique` over a run bounded by its `max` alone: (frame, verdict).
KEYED = """target buffer;
endian big;
struct item { u8 key; u8 text[] until ";"; }
struct bag { item all[remaining] max 3; }
when !unique(r in bag.all: r.key) refuse twice "a key twice";
"""
KEYS = [("41 3b 42 3b", "0"), ("41 3b 42 3b 41 3b", "2"),
        ("41 3b 42 3b 43 3b", "0"), ("41 3b 42 3b 43 3b 44 3b", "1")]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_unique_takes_a_max_for_its_bound(tmp_path: Path) -> None:
	"""It was refused for want of a largest size, which `max 3` of elements
	that end at a delimiter does not give (26.1805)."""
	schema = tmp_path / "keyed.situ"
	schema.write_text(KEYED, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert len(command) == 4
	blob   = packed_text(KEYED)
	driver = _build_driver(tmp_path, blob, VERDICT)
	shape  = shape_named_text(KEYED, "bag")
	for frame, want in KEYS:
		raw = bytes.fromhex(frame)
		got = {name: _validate(fourway.answers(argv, raw, tmp_path), "bag")
		       for name, argv in command.items()}
		got["walk.py"] = python_verdict(blob, raw, shape)
		got["walk.c"]  = c_verdict(tmp_path, blob, raw, shape, drive=driver)
		assert set(got.values()) == {want}, (frame, got)


def test_unique_is_held_to_a_max_it_can_compare() -> None:
	assert "5000 elements" in _refused(KEYED.replace("max 3", "max 5000"))
	assert "no largest size" in _refused(KEYED.replace(" max 3", ""))


#: What the generated suites break one byte of, in a message built of zeros:
#: one of the largest size holds more elements than the `max`.
CHECKED = SCHEMA + """
struct pinned { u8 magic [must_eq = 7]; rec all[remaining] max 2; }
struct narrow {
	u8 magic [must_eq = 7];
	u8 t;
	variant b switch (t) { case 0: u16 all[remaining] max 1; default: u8 x[9]; }
}
"""


def _situc(tmp_path: Path, *said: str) -> None:
	(tmp_path / "unit.situ").write_text(CHECKED, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *said,
	                "--out", str(tmp_path), str(tmp_path / "unit.situ")],
	               check=True, capture_output=True, timeout=300)


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_the_generated_c_checks_hold(tmp_path: Path) -> None:
	_situc(tmp_path, "build", "--layer", "frame")
	_situc(tmp_path, "gen-checks")
	assert "pinned_magic" in (tmp_path / "unit_checks.c").read_text(
		encoding="utf-8")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{tmp_path}", str(tmp_path / "unit_checks.c"),
		 str(tmp_path / "unit.c"), str(runtime / "situ.c"),
		 "-o", str(tmp_path / "run")], capture_output=True, text=True,
		timeout=300)
	assert built.returncode == 0, built.stderr
	done = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                      text=True, timeout=60)
	assert done.returncode == 0 and "FAILED" not in done.stdout, \
		done.stdout[-900:]


def test_the_generated_python_checks_hold(tmp_path: Path) -> None:
	_situc(tmp_path, "build", "--target", "python", "--layer", "frame")
	_situc(tmp_path, "gen-checks", "--target", "python")
	done = subprocess.run(
		[sys.executable, "-m", "unittest", "unit_checks"], cwd=tmp_path,
		env={"PYTHONPATH": f"{ROOT / 'runtime' / 'python'}:{tmp_path}",
		     "PATH": "/usr/bin:/bin"},
		capture_output=True, text=True, timeout=120)
	assert done.returncode == 0, done.stderr[-900:]


@pytest.mark.skipif(shutil.which("c++") is None, reason="no C++ compiler")
def test_the_generated_cpp_checks_hold(tmp_path: Path) -> None:
	_situc(tmp_path, "build", "--target", "cpp", "--layer", "frame")
	_situc(tmp_path, "gen-checks", "--target", "cpp")
	runtime = ROOT / "runtime"
	_ran(tmp_path, ["cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
	                str(runtime / "c" / "situ.c"), "-o", "situ.o"])
	_ran(tmp_path, ["c++", "-std=c++17", f"-I{runtime / 'c'}",
	                f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
	                "unit_checks.cpp", "situ.o", "-o", "run"])
	_ran(tmp_path, [str(tmp_path / "run")])


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_the_generated_rust_checks_hold(tmp_path: Path) -> None:
	_situc(tmp_path, "build", "--target", "rust", "--layer", "frame")
	_situc(tmp_path, "gen-checks", "--target", "rust")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	_ran(tmp_path, ["rustc", "--edition", "2021", "--test", "-A", "warnings",
	                "unit_checks.rs", "-o", "run"])
	_ran(tmp_path, [str(tmp_path / "run")])


def _ran(tmp_path: Path, command: list[str]) -> None:
	done = subprocess.run(command, cwd=tmp_path, capture_output=True,
	                      text=True, timeout=600)
	assert done.returncode == 0, (done.stdout + done.stderr)[-1500:]

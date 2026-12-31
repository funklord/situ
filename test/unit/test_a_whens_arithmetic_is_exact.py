"""A `when` computes over whole numbers, in every language (26.1490).

C and C++ were handed the rule's text and computed it in whatever type C's
conversions made of its fields: `t.offset + t.size <= p.size` over `u32`s
wrapped, so `example/png` took an ICC tag at 0xFFFFFFF0 for one inside its
profile. Rust computed in `usize`. Python and the walkers were exact.

The oracle is `_exact` below, Python's own integers over the schema's
fields, and asks nothing of situc. Two hundred random rules over fields of
every width and sign are built into one struct, and `messages` says which
hold of a message: the values are the ends of each type, where wrapping is.
"""
from __future__ import annotations

import json
import operator
import random
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))
sys.path.insert(0, str(ROOT / "test" / "unit"))

from situc.diagnostics import SituError				# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.resolve import resolve				# noqa: E402

GCC, GXX, RUSTC = shutil.which("gcc"), shutil.which("g++"), shutil.which("rustc")

#: Each field: its type, its `struct` letter and what it may hold.
FIELDS = {
	"a": ("u8",  "B", 0, 255),         "b": ("i8",  "b", -128, 127),
	"c": ("u16", "H", 0, 65535),       "d": ("i16", "h", -32768, 32767),
	"e": ("u32", "I", 0, 2**32 - 1),   "f": ("i32", "i", -2**31, 2**31 - 1),
	"g": ("u64", "Q", 0, 2**64 - 1),   "h": ("i64", "q", -2**63, 2**63 - 1),
	"k": ("u64", "Q", 0, 2**64 - 1),   "m": ("u32", "I", 0, 2**32 - 1),
	"s": ("u8",  "B", 0, 40),
}
HEAD = "target buffer;\nendian big;\n"
BODY = "struct s {\n" + "".join(
	f"\t{kind} {name}{' [max = 40]' if name == 's' else ''};\n"
	for name, (kind, _, _, _) in FIELDS.items()) + "}\n"

OPS = {"+": operator.add, "-": operator.sub, "*": operator.mul,
       "&": operator.and_, "|": operator.or_, "^": operator.xor,
       "/": operator.floordiv, "%": operator.mod,
       "<<": operator.lshift, ">>": operator.rshift}
TESTS = {"==": operator.eq, "!=": operator.ne, "<": operator.lt,
         "<=": operator.le, ">": operator.gt, ">=": operator.ge}

#: And a number asked as a truth, which gcc took for a mistyped `&&`
#: where it is a product or a shift (26.1907).
JOINS = {"&&": lambda left, right: bool(left) and bool(right),
         "||": lambda left, right: bool(left) or bool(right)}

# A term is a field's name, a number, or (operator, term, term).
Term = object


def _drawn(rng: random.Random, depth: int) -> Term:
	if depth == 0 or rng.random() < 0.25:
		return (rng.choice([0, 1, 3, 255, 65535, 2**31, 2**32 - 1, 2**63,
		                    2**64 - 1])
		        if rng.random() < 0.3 else rng.choice([*FIELDS]))
	op = rng.choice([*OPS, "+", "-", "*", "min", "max", "align_up", "popcount"])
	left = _drawn(rng, depth - 1)
	if op in ("<<", ">>"):
		return (op, left, rng.choice(["s", 1, 31, 32, 40]))
	if op in ("/", "%", "align_up"):
		return (op, left, rng.choice([1, 2, 7, 4096, 2**32]))
	if op in ("&", "+") and rng.random() < 0.3:
		# Not compared itself, nor through `^`: gcc says, rightly, that the complement of
		# an unsigned value is below every unsigned one.
		return (op, left, ("~", rng.choice([*FIELDS, 3, 4095]), 0))
	if op == "popcount":			# of an unsigned value (section 10)
		return (op, rng.choice("aceg"), 0)
	if op == "-" and left == 2**64 - 1:	# which gcc reads as a complement
		left = 2**63
	return (op, left, _drawn(rng, depth - 1))


def _text(term: Term) -> str:
	if not isinstance(term, tuple):
		return f"s.{term}" if isinstance(term, str) else str(term)
	op, left, right = term
	if op == "~":
		return f"(~{_text(left)})"
	if op == "popcount":
		return f"popcount({_text(left)})"
	if op in ("min", "max", "align_up"):
		return f"{op}({_text(left)}, {_text(right)})"
	return f"({_text(left)} {op} {_text(right)})"


def _exact(term: Term, held: dict[str, int]) -> int:
	if isinstance(term, str):
		return held[term]
	if isinstance(term, int):
		return term
	assert isinstance(term, tuple)
	op, one, two = term
	left, right = _exact(one, held), _exact(two, held)
	if op == "~":
		return ~left
	if op == "popcount":
		return left.bit_count()
	if op in ("min", "max"):
		return min(left, right) if op == "min" else max(left, right)
	if op == "align_up":
		return (left + right - 1) // right * right
	answer = OPS[op](left, right)
	assert isinstance(answer, int)
	return answer


def _accepted(rule: str) -> bool:
	"""Whether situc takes it: it refuses a division or a right shift of
	what may be negative, and what may pass 127 bits."""
	try:
		schema = parse_text(f'{HEAD}{BODY}when {rule} warn one "x";\n')
		resolve(schema, solve(schema))
	except SituError:
		return False
	return True


def _rules(count: int) -> list[tuple[str, Term, Term]]:
	rng = random.Random(261490)
	found: list[tuple[str, Term, Term]] = []
	while len(found) < count:
		one = _drawn(rng, rng.choice([1, 1, 2, 3]))
		two = _drawn(rng, rng.choice([0, 0, 1]))
		op  = rng.choice([*TESTS])
		if "s." in _text(one) + _text(two) \
				and _accepted(f"{_text(one)} {op} {_text(two)}"):
			found.append((op, one, two))
	while len(found) < count + 40:
		one, two = _drawn(rng, 1), _drawn(rng, rng.choice([1, 2]))
		op = rng.choice([*JOINS])
		if isinstance(one, tuple) and isinstance(two, tuple) \
				and "s." in _text(one) and "s." in _text(two) \
				and _accepted(f"{_text(one)} {op} {_text(two)}"):
			found.append((op, one, two))
	return found


def _values() -> list[dict[str, int]]:
	rng = random.Random(7)
	def one(name: str) -> int:
		_, _, least, most = FIELDS[name]
		return rng.choice([least, most, most - 1, least + 1, 0, 1, 2,
		                   most // 2, rng.randint(least, most)])
	return [{name: one(name) for name in FIELDS} for _ in range(150)]


def _bytes(held: dict[str, int]) -> bytes:
	return b"".join(struct.pack(">" + letter, held[name])
	                for name, (_, letter, _, _) in FIELDS.items())


C_MAIN = """#include <stdio.h>
#include "rules.h"
int main(void) {
	uint8_t raw[SIZE]; uint32_t ids[COUNT]; size_t n, i;
	while (fread(raw, 1, sizeof raw, stdin) == sizeof raw) {
		situ_msg_t msg; situ_view_t view;
		situ_msg_init(&msg, raw, sizeof raw);
		if (situ_s_view(&msg, 0u, &view) != SITU_OK) { return 1; }
		situ_s_messages(view, ids, COUNT, &n);
		for (i = 0; i < n; i++) { printf("%u ", ids[i]); }
		printf("\\n");
	}
	return 0;
}
"""
CPP_MAIN = """#include <cstdio>
#include "rules.hpp"
int main() {
	std::uint8_t raw[SIZE]; std::uint32_t ids[COUNT];
	while (std::fread(raw, 1, sizeof raw, stdin) == sizeof raw) {
		::situ::rt::message msg(raw, sizeof raw);
		::situ::s view;
		if (::situ::s::at(msg, 0, view) != ::situ::rt::err::ok) { return 1; }
		const std::size_t n = view.messages(ids, COUNT);
		for (std::size_t i = 0; i < n; i++) { std::printf("%u ", ids[i]); }
		std::printf("\\n");
	}
	return 0;
}
"""
RUST_MAIN = """mod situ_rt; mod rules;
use std::io::Read;
fn main() {
	let mut all = Vec::new();
	std::io::stdin().read_to_end(&mut all).unwrap();
	for raw in all.chunks(SIZE) {
		let view = rules::S::new(raw).unwrap();
		let mut ids = [0u32; COUNT];
		let n = view.messages(&mut ids);
		for id in &ids[..n] { print!("{} ", id); }
		println!();
	}
}
"""


def _built(target: str, where: Path, count: int, size: int) -> list[str]:
	"""The command answering, per message of its input, the rules that hold."""
	def made(text: str) -> str:
		return text.replace("SIZE", str(size)).replace("COUNT", str(count))
	runtime = ROOT / "runtime"
	# A drawn rule may be one no value meets, and saying so is right.
	strict = ["-Wall", "-Wextra", "-Werror", "-Wno-type-limits",
	          "-Wno-tautological-compare", "-Wconversion",
	          "-Wsign-conversion", "-fsanitize=undefined",
	          "-fno-sanitize-recover=all", f"-I{runtime / 'c'}", f"-I{where}"]
	if target == "c":
		(where / "main.c").write_text(made(C_MAIN))
		command = [GCC or "gcc", "-std=c11", "-pedantic-errors", *strict,
		           "main.c", "rules.c", str(runtime / "c" / "situ.c")]
	elif target == "cpp":
		(where / "main.cpp").write_text(made(CPP_MAIN))
		(where / "situ.o").unlink(missing_ok=True)
		subprocess.run([GCC or "gcc", "-c", str(runtime / "c" / "situ.c"),
		                "-o", "situ.o"], cwd=where, check=True)
		command = [GXX or "g++", "-std=c++17", *strict,
		           f"-I{runtime / 'cpp'}", "main.cpp", "situ.o"]
	else:
		(where / "main.rs").write_text(made(RUST_MAIN))
		shutil.copy(runtime / "rust" / "situ_rt.rs", where)
		text = (where / "situ_rt.rs").read_text().replace("#![no_std]\n", "")
		(where / "situ_rt.rs").write_text(text)
		command = [RUSTC or "rustc", "--edition", "2021", "-A", "dead_code",
		           "-D", "unused_parens", "-C", "overflow-checks=on", "main.rs"]
	done = subprocess.run([*command, "-o", "probe"], cwd=where,
	                      capture_output=True, text=True, timeout=600)
	assert done.returncode == 0, done.stderr[-4000:]
	return [str(where / "probe")]


@pytest.fixture(scope="module")
def drawn(tmp_path_factory: pytest.TempPathFactory
		) -> tuple[Path, list[tuple[str, Term, Term]]]:
	rules = _rules(200)
	path  = tmp_path_factory.mktemp("exact") / "rules.situ"
	path.write_text(HEAD + BODY + "".join(
		f'when {_text(one)} {op} {_text(two)} warn r{at} "r{at}";\n'
		for at, (op, one, two) in enumerate(rules)), encoding="ascii")
	return path, rules


def _wanted(rules: list[tuple[str, Term, Term]],
		held: dict[str, int]) -> list[int]:
	return [at for at, (op, one, two) in enumerate(rules)
	        if (TESTS | JOINS)[op](_exact(one, held), _exact(two, held))]


def _compare(rules: list[tuple[str, Term, Term]], got: list[list[int]],
		who: str) -> None:
	for held, ids in zip(_values(), got, strict=True):
		for at in set(ids) ^ set(_wanted(rules, held)):
			op, one, two = rules[at]
			raise AssertionError(
				f"{who} says {at in ids} of {_text(one)} {op} {_text(two)}"
				f" where {held}: {_exact(one, held)}, {_exact(two, held)}")


@pytest.mark.parametrize("target", ["c", "cpp", "rust"])
def test_a_compiled_reader_is_exact(target: str, tmp_path: Path,
		drawn: tuple[Path, list[tuple[str, Term, Term]]]) -> None:
	if None in (GCC, GXX, RUSTC):
		pytest.skip("needs gcc, g++ and rustc")
	path, rules = drawn
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(path), "--target", target, "--out", str(tmp_path)],
	               check=True, capture_output=True, cwd=ROOT)
	messages = [_bytes(held) for held in _values()]
	done = subprocess.run(_built(target, tmp_path, len(rules),
	                             len(messages[0])),
	                      input=b"".join(messages), capture_output=True,
	                      timeout=120)
	assert done.returncode == 0, done.stderr[-2000:]
	_compare(rules, [[int(one) for one in line.split()]
	                 for line in done.stdout.decode().splitlines()], target)


def test_python_and_the_walker_are_exact(
		drawn: tuple[Path, list[tuple[str, Term, Term]]],
		tmp_path: Path) -> None:
	import importlib.util
	from situc import pack
	from walker import report
	from walker.image import load
	from walker.walk import acquire

	path, rules = drawn
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(path), "--target", "python", "--out", str(tmp_path)],
	               check=True, capture_output=True, cwd=ROOT)
	spec = importlib.util.spec_from_file_location("exact_rules",
	                                              tmp_path / "rules.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	import situ_runtime					# type: ignore[import-not-found]
	_compare(rules, [list(module.s.at(
		situ_runtime.Message(bytearray(_bytes(held))), 0).messages())
		for held in _values()], "python")

	schema   = parse_text(path.read_text())
	resolved = resolve(schema, solve(schema))
	image    = load(pack.pack(schema, resolved, metadata=True)[0])
	index    = next(at for at in range(len(image.structs))
	                if image.struct_name(at) == "s")
	_compare(rules, [[int(name[1:]) for _, name, _ in report.messages(
		image, acquire(image, _bytes(held), index), index)]
		for held in _values()], "the walker")


#: A delimited name in front of the fields, so that only the walk knows
#: where they are: the dissector reads them where it passes them, and a
#: `u64` or a signed field there was read by no rule (26.1621).
LEAD = 'u8 lead[] until "\\0" max 8;'


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
@pytest.mark.parametrize("lead", [False, True], ids=["placed", "behind_a_name"])
def test_a_dissector_is_exact_or_says_nothing(
		drawn: tuple[Path, list[tuple[str, Term, Term]]],
		tmp_path: Path, lead: bool) -> None:
	"""Wireshark's Lua has signed 64-bit integers and `UInt64`, so a rule
	past both is a comment in the script, and any other is right."""
	path, rules = drawn
	if lead:
		text = path.read_text().replace("struct s {\n",
		                                f"struct s {{\n\t{LEAD}\n")
		path = tmp_path / "rules.situ"
		path.write_text(text, encoding="ascii")
	front = b"ab\0" if lead else b""
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                "gen-dissector", str(path), "--out", str(tmp_path)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "rules.lua"
	text   = script.read_text()
	declined = {int(one) for one in re.findall(r"-- r(\d+): its", text)}
	assert len(declined) < len(rules) / 2, len(declined)
	script.write_text(text + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, s)\n")
	(tmp_path / "all.hex").write_text("".join(
		f"0000 {(front + _bytes(held)).hex(' ')}\n" for held in _values()))
	subprocess.run(["text2pcap", "-q", "-l", "147", "all.hex", "all.pcap"],
	               cwd=tmp_path, check=True, capture_output=True)
	shown = subprocess.run(
		["tshark", "-r", "all.pcap", "-X", f"lua_script:{script}", "-T",
		 "fields", "-e", "_ws.expert.message"], cwd=tmp_path,
		capture_output=True, text=True, timeout=300)
	assert "Lua: Error" not in shown.stderr, shown.stderr[:2000]
	lines = shown.stdout.splitlines()
	assert len(lines) == len(_values()), shown.stderr[:2000]
	for held, line in zip(_values(), lines, strict=True):
		said = {int(one[1:]) for one in line.split(",") if one[:1] == "r"}
		for at in said ^ (set(_wanted(rules, held)) - declined):
			op, one, two = rules[at]
			raise AssertionError(
				f"Wireshark says {at in said} of {_text(one)} {op} {_text(two)}"
				f" where {held}: {_exact(one, held)}, {_exact(two, held)}")


def test_messages_survive_a_frame_validate_refuses(tmp_path: Path) -> None:
	"""`messages` is asked of any bytes, and a divisor the schema keeps from
	zero, or a shift it bounds, is zero or past 63 there: Python raised, and
	C was undefined."""
	import fourway

	body = ("struct s { u8 n [min = 1]; u8 a; u8 d [max = 8]; }\n"
	        "when s.a / s.n > 3 warn r0 \"0\";\n"
	        "when s.a % s.n == 1 warn r1 \"1\";\n"
	        "when s.a >> s.d == 0 warn r2 \"2\";\n")
	schema = tmp_path / "rules.situ"
	schema.write_text(HEAD + body, encoding="ascii")
	frames = bytes([0, 9, 200, 2, 9, 1])
	said   = {}
	for target in ("c", "cpp", "rust"):
		where = tmp_path / target
		where.mkdir()
		subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
		                str(schema), "--target", target, "--out", str(where)],
		               check=True, capture_output=True, cwd=ROOT)
		ran = subprocess.run(_built(target, where, 3, 3), input=frames,
		                     capture_output=True, timeout=60)
		assert ran.returncode == 0, ran.stderr
		said[target] = [[int(one) for one in line.split()]
		                for line in ran.stdout.decode().splitlines()]
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(schema), "--target", "python", "--out",
	                str(tmp_path)], check=True, capture_output=True, cwd=ROOT)
	shutil.copy(fourway.RUNTIME / "python" / "situ_runtime.py", tmp_path)
	python = subprocess.run(
		[sys.executable, "-c", "import rules, situ_runtime as r\n"
		 f"print([rules.s.at(r.Message(bytearray(f)), 0).messages() for f in"
		 f" ({frames[:3]!r}, {frames[3:]!r})])"], cwd=tmp_path,
		capture_output=True, text=True)
	assert python.returncode == 0, python.stderr
	said["python"] = json.loads(python.stdout)
	assert said == {name: [[2], [0, 1]] for name in said}


def test_a_rule_past_127_bits_is_refused() -> None:
	with pytest.raises(SituError) as refused:
		schema = parse_text(
			f'{HEAD}{BODY}when s.g * s.k > 1 refuse one "x";\n')
		resolve(schema, solve(schema))
	assert "too wide to compute" in refused.value.diagnostic.message


#: A run's condition and a relation's test, which have renderers of their
#: own: `v + w` is 2^32 and no zero, and the relation's sums pass 2^64.
BESIDE = """target buffer;
endian big;
struct rec { u32 v; u32 w; }
struct recs { rec r[] while (v + w != 0); u8 tail; }
struct q { u32 n; u32 m; u64 a; u64 b; u8 s [max = 40]; }
relation pair(x: q, y: q) {
	must y.n - y.m < x.m;
	must y.a + y.b > x.a;
	must 1 << y.s > x.n;
}
"""


@pytest.mark.skipif(None in (GCC, GXX, RUSTC), reason="needs the compilers")
def test_a_runs_condition_is_exact(tmp_path: Path) -> None:
	import fourway

	schema = tmp_path / "beside.situ"
	schema.write_text(BESIDE[:BESIDE.index("relation")],
	                  encoding="ascii")
	command = fourway.build(tmp_path, schema)
	raw = struct.pack(">IIIIB", 1, 2**32 - 1, 0, 0, 7)
	for name, argv in command.items():
		said = fourway.answers(argv, raw, tmp_path)
		said = said[said.index("-- recs"):].split("-- q")[0]
		assert re.search(r"^tail .*\b7\b", said, re.M), (name, said)


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_a_relations_test_is_exact(target: str, tmp_path: Path) -> None:
	if None in (GCC, GXX, RUSTC):
		pytest.skip("needs gcc, g++ and rustc")
	most  = 2**64 - 1
	# y.n below y.m; a sum past 2^64; both, with the sum or shift refused.
	asked = [((5, 3, 9, 0), (7, 6, 9, 0), (3, 4, most, most)),
	         ((5, 3, 9, 0), (3, 1, most, 1)),
	         ((5, 3, 9, 0), (2, 9, 8, 1)),
	         ((2**32 - 1, 1, 9, 0), (33, 99, 8, 2)),
	         ((2**32 - 1, 1, 9, 0), (31, 99, 8, 2))]
	pairs = [(one[0], two) for one in asked for two in one[1:]]
	want  = "".join(str(int(y[0] - y[1] < x[1] and y[2] + y[3] > x[2]
	                        and 1 << y[0] > x[0])) for x, y in pairs)
	assert "0" in want and "1" in want
	(tmp_path / "beside.situ").write_text(BESIDE, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(tmp_path / "beside.situ"), "--target", target,
	                "--layer", "relate", "--out", str(tmp_path)],
	               check=True, capture_output=True, cwd=ROOT)
	data = [(struct.pack(">IIQQB", *x, 0), struct.pack(">IIQQB", *y, y[0]))
	        for x, y in pairs]
	assert _asked(target, tmp_path, data) == want


def _asked(target: str, where: Path, data: list[tuple[bytes, bytes]]) -> str:
	"""`rel_pair_bytes` of each pair, 1 where it holds."""
	runtime = ROOT / "runtime"
	rows = ", ".join("{" + ", ".join(map(str, x + y)) + "}" for x, y in data)
	if target == "python":
		(where / "situ_runtime.py").write_text(
			(runtime / "python" / "situ_runtime.py").read_text())
		(where / "probe.py").write_text(
			"import beside_relate as r\n"
			f"for x, y in {data!r}:\n"
			"\ttry:\n\t\tr.rel_pair_bytes(bytearray(x), bytearray(y))\n"
			"\t\tprint(1, end='')\n"
			"\texcept Exception:\n\t\tprint(0, end='')\n")
		argv = [sys.executable, "probe.py"]
	else:
		size = len(data[0][0])
		if target == "rust":
			(where / "situ_rt.rs").write_text(
				(runtime / "rust" / "situ_rt.rs").read_text()
				.replace("#![no_std]\n", ""))
			(where / "probe.rs").write_text(
				"mod situ_rt; mod beside; mod beside_relate;\nfn main() {\n"
				f"\tlet rows: [[u8; {2 * size}]; {len(data)}] = "
				f"[{rows.replace('{', '[').replace('}', ']')}];\n"
				f"\tfor r in rows {{ print!(\"{{}}\", "
				f"beside_relate::rel_pair_bytes(&r[..{size}], &r[{size}..])"
				".is_ok() as u8); }\n}\n")
			build = [RUSTC or "rustc", "--edition", "2021", "-A", "dead_code",
			         "-C", "overflow-checks=on", "probe.rs"]
		else:
			call = ("situ_rel_pair_bytes" if target == "c"
			        else "::situ::rel_pair_bytes")
			fine = "SITU_OK" if target == "c" else "::situ::rt::err::ok"
			(where / f"probe.{target}").write_text(
				"#include <stdio.h>\n"
				f'#include "beside_relate.{"h" if target == "c" else "hpp"}"\n'
				f"int main(void) {{\n\tuint8_t rows[][{2 * size}] = {{{rows}}};\n"
				"\tfor (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {\n"
				f'\t\tprintf("%d", {call}(rows[i], {size}u, rows[i] + {size},'
				f" {size}u) == {fine});\n\t}}\n\treturn 0;\n}}\n")
			strict = ["-Wall", "-Wextra", "-Werror", "-Wconversion",
			          "-Wsign-conversion", f"-I{runtime / 'c'}",
			          f"-I{runtime / 'cpp'}", f"-I{where}"]
			subprocess.run([GCC or "gcc", "-c", str(runtime / "c" / "situ.c"),
			                "-o", "situ.o"], cwd=where, check=True)
			build = ([GCC or "gcc", "-std=c11", *strict, "probe.c", "beside.c",
			          "beside_relate.c", "situ.o"] if target == "c" else
			         [GXX or "g++", "-std=c++17", *strict, "probe.cpp",
			          "situ.o"])
		done = subprocess.run([*build, "-o", "probe"], cwd=where,
		                      capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-3000:]
		argv = [str(where / "probe")]
	ran = subprocess.run(argv, cwd=where, capture_output=True, text=True,
	                     timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	return ran.stdout

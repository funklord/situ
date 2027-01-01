"""A length is what its arithmetic says, whatever its members hold (26.1996).

The generated code holds each number a length reads to 2^31 - 1, so that no
sum of them overflows; the walkers hold nothing. That is the same length
wherever it only grows with what it reads, and another wherever it is a
remainder, a quotient, a mask or a comparison: `u8 pad[(n + 1) & 7]` was
empty for every `n` past 2^31, and a message the walkers refused validated.

What each message must read as is worked out here, in Python's integers.
"""

from __future__ import annotations

import random
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_every_vector_target_builds_and_runs as suites	# noqa: E402
from situc.cli import analyse	# noqa: E402
from situc.dissector import generate	# noqa: E402
from situc.parser import parse	# noqa: E402
from test_a_vector_states_a_later_versions_members import _c_suite	# noqa: E402
from test_a_vector_states_a_named_value import LANGUAGES	# noqa: E402
from test_dissector import (LUA, _LUA_53_ONLY,	# noqa: E402
	_without_strings_or_comments, compare)
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402

SCHEMA = """target buffer;
endian little;
struct masks {
	u32 a; u32 b;
	u8 c[(a + 1) & 7]; u8 d[(a * 3 + b) & 7]; u8 e[~a & 7]; u8 f[(a - 12) & 7];
	u8 g[((a >> 3) + 1) & 7]; u8 h[(a + b) % 8];
	u8 z;
}
struct large {
	u64 a; u64 b;
	u8 c[(a + 1) & 7]; u8 d[(a * 3 + b) & 7]; u8 e[~a & 7]; u8 f[(a - 12) & 7];
	u8 g[((a >> 3) + 1) & 7]; u8 h[(a + b) % 8];
	u8 z;
}
struct below {
	i64 a; i64 b;
	u8 c[(a + 1) & 7]; u8 d[(4 - a) & 3]; u8 e[(a * b) & 7];
	u8 z;
}
struct others {
	u32 a; u32 b;
	u8 c[(a + 1) % 5]; u8 d[(a + b) / 1000000000]; u8 e[a > 3000000000];
	u8 f[min(a + 1, 4000000000) % 7]; u8 g[align_up(a, 4) - a]; u8 h[(a + b) >> 30];
	u8 z;
}
struct runs { u32 v[2]; u8 c[(v[0] + v[1]) % 7]; u8 z; }
struct added { u32 v[2]; u8 c[(sum(v) + 1) & 7]; u8 z; }
"""


def _masks(a: int, b: int) -> list[int]:
	return [(a + 1) & 7, (a * 3 + b) & 7, ~a & 7, (a - 12) & 7,
	        ((a >> 3) + 1) & 7, (a + b) % 8]


#: Each struct: how wide its two numbers are, whether signed, and its lengths.
TRUTH: dict[str, tuple[int, bool, Callable[[int, int], list[int]]]] = {
	"masks": (4, False, _masks),
	"large": (8, False, _masks),
	"below": (8, True, lambda a, b: [(a + 1) & 7, (4 - a) & 3, a * b & 7]),
	"others": (4, False, lambda a, b: [
		(a + 1) % 5, (a + b) // 10**9, int(a > 3 * 10**9),
		min(a + 1, 4 * 10**9) % 7, -a % 4, (a + b) >> 30]),
	"runs": (4, False, lambda a, b: [(a + b) % 7]),
	# A sum stops at the most a `u32` holds, in every reader (26.896).
	"added": (4, False, lambda a, b: [(min(a + b, 0xFFFFFFFF) + 1) & 7]),
}


def _numbers(width: int, signed: bool) -> list[tuple[int, int]]:
	most   = (1 << (8 * width - signed)) - 1
	least  = -most - 1 if signed else 0
	draw   = random.Random(1996)
	edges  = [0, 5, (1 << 31) - 1, most, most - 1, least, least + 3]
	return [(draw.choice((*edges, draw.randint(least, most))),
	         draw.choice((*edges, draw.randint(least, most))))
	        for _ in range(24)]


def _message(name: str, a: int, b: int) -> bytes:
	width, signed, lengths = TRUTH[name]
	return (b"".join(one.to_bytes(width, "little", signed=signed)
	                 for one in (a, b))
	        + bytes(range(1, sum(lengths(a, b)) + 1)) + b"\x63")


def _written(tmp_path: Path) -> Path:
	place = tmp_path / "from"
	place.mkdir()
	schema = place / "later.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	schema.with_suffix(".vectors").write_text("".join(
		f"{name} at{at} {_message(name, *pair).hex(' ')}\n\tz = 99\n"
		for name, (width, signed, _) in TRUTH.items()
		for at, pair in enumerate(_numbers(width, signed))), encoding="ascii")
	return schema


def test_a_message_as_long_as_it_says_conforms(tmp_path: Path) -> None:
	schema = _written(tmp_path)
	done = subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, text=True, timeout=120)
	assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("target", LANGUAGES)
def test_every_language_ends_each_member_there(
		tmp_path: Path, target: str) -> None:
	"""`z` stands behind them all, so one length out moves it."""
	if LANGUAGES[target] is None:
		pytest.skip(f"no compiler or interpreter for {target}")
	schema, out = _written(tmp_path), tmp_path / "out"
	if target == "c":
		assert _c_suite(schema, out).returncode == 0
		return
	out.mkdir()
	{"python": suites.test_the_python_vector_suite_runs,
	 "cpp": suites.test_the_cpp_vector_suite_builds_and_runs,
	 "rust": suites.test_the_rust_vector_suite_builds_and_runs,
	 "picolisp": suites.test_the_picolisp_vector_suite_runs}[target](
		schema, out)
	if target == "picolisp":
		# All but the sum of a run of four-byte numbers, which it declines.
		said = "".join(one.read_text() for one in out.glob("later_vectors.*"))
		assert f"{24 * 5} field expectation(s) compared" in said


@pytest.mark.parametrize("name", TRUTH)
def test_one_byte_short_is_refused_by_all(tmp_path: Path, name: str) -> None:
	"""By the walkers and the four backends alike, and every length between."""
	width, signed, _ = TRUTH[name]
	lines = SCHEMA.split("struct ")
	text  = "struct " + next(one for one in lines if one.startswith(name + " ")).replace(
		" {", " [endian = little] {", 1)
	whole = [_message(name, *pair) for pair in _numbers(width, signed)[:12]]
	cut   = [one[:-1] for one in whole] + [one[:2 * width + 2] for one in whole]
	assert _read_alike(text, whole + cut, tmp_path) >= 24


#: A remainder by a power of two, in a length and in a rule, with no mask as
#: the schema writes it: a mask is spelled by its tree and never went wrong.
REMAINDERS = """target buffer;
endian big;
struct s {
	u32 n; u64 m;
	u8 a[(n + 1) % 4]; u8 b[(m * 3 + 1) % 8 + 1]; u8 c[(n * 2 + 1) % 4 + n % 4];
	u8 z;
}
when (s.n * 3 + s.z) % 16 == 5 refuse odd "";
"""


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize("text", [REMAINDERS, SCHEMA],
                         ids=["remainders", "lengths"])
def test_the_dissector_says_so_in_the_lua_wireshark_has(text: str,
		tmp_path: Path) -> None:
	"""`& 7` was what ssh's rule came to, which Lua 5.2 does not parse, and
	what a mask of a sum over a `u64` keeps was worked out from a float, which
	has no low bits of a number that large (26.2006)."""
	schema = tmp_path / "said.situ"
	schema.write_text(text, encoding="ascii")
	said = compare(schema)
	assert said.compared and not said.differ, said.differ
	source, resolved, _ = analyse(schema)
	assert not _LUA_53_ONLY.search(_without_strings_or_comments(
		generate(parse(source), resolved, schema.stem)))

"""A recursive struct is validated in one pass (26.1196).

After 26.1175 a cycle probed once, but each level still measured its
children by walking their subtrees, so validating a document `d` levels
deep walked it about `d` times: nested JSON ran at 0.7 MB/s in C. Each
struct of the cycle now has `situ_<s>_check_fast`, which measures its
members front to back, measures a recursing member by that member's own
fast check, and runs its ordinary checks on what it found. It only
accepts; `check` falls back to the probe and `check_below` for any
refusal, so the verdict and `*which` are theirs.

Held three ways. Structurally: every struct of the three corpus cycles
has one, `check` tries it before the probe, and no fast check or helper
calls a cycle struct's extent, probe or `check_below` -- the calls that
made validation O(n * depth). By agreement: generated with and without
the fast checks, the two `check`s answer every input alike, verdict and
`which`, at every struct of the cycle. And by the fast check's own
answers: where it accepts, the span it reports is the struct's `extent`
and the slow check accepts too -- and it accepts every JSON and
S-expression the slow check does, so the fast path is the one taken.
Turning off the run's "ended by its own rule", a counted run's count, or
the checks after the walk each fails the agreement.
"""

from __future__ import annotations

import random
import re
import shutil
import struct as packing
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"
sys.path.insert(0, str(ROOT))

from situc import traverse				# noqa: E402
from situc.cli import read_source			# noqa: E402
from situc.codegen.c import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402

HOST_CC = shutil.which("gcc") or shutil.which("cc")


def _sanitizes() -> list[str]:
	"""ASan and UBSan where the compiler links them: an overread is what a
	measuring walk gets wrong first, and a verdict cannot show one."""
	if HOST_CC is None:
		return []
	tried = subprocess.run([HOST_CC, "-fsanitize=address,undefined", "-x", "c",
	                        "-", "-o", "/dev/null"], input="int main(void)"
	                       "{return 0;}", capture_output=True, text=True)
	return ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"] \
		if tried.returncode == 0 else []


SANITIZE = _sanitizes()

SCHEMAS = ["json", "sexpr", "cbor"]


def _generate(stem: str, fast: bool,
		monkeypatch: pytest.MonkeyPatch) -> tuple[emit.Generated, list[str]]:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	built = emit.generate(parsed, resolved, stem, one_pass=fast)
	cycle = sorted(name for name in resolved.structs
	               if traverse.is_recursive(resolved.structs, name))
	return built, cycle


def _function(source: str, name: str) -> str:
	head = re.search(rf"^(?:static )?\w[\w ]*\b{name}\([^;{{]*\)\n\{{", source,
	                 re.M)
	assert head is not None, f"no {name}"
	return source[head.end():source.index("\n}\n", head.end())]


@pytest.mark.parametrize("stem", SCHEMAS)
def test_every_level_walks_once(stem: str,
		monkeypatch: pytest.MonkeyPatch) -> None:
	built, cycle = _generate(stem, True, monkeypatch)
	source = built.source
	fast = re.findall(r"^static \w+ (\w+_fast)\(", source, re.M)
	assert fast, f"{stem}: no fast check"
	for name in cycle:
		assert f"situ_{name}_check_fast" in fast, f"{stem}.{name}: none"
		check = _function(source, f"situ_{name}_check")
		tried = check.index(f"situ_{name}_check_fast(view,")
		assert tried < check.index(f"situ_{name}_nesting(view)"), \
			f"situ_{name}_check probes before it tries the one pass"
	for one in fast:
		body = _function(source, one)
		for name in cycle:
			for slow in ("extent", "extent_at", "extent_marked_at", "nesting",
			             "nesting_at", "check_below"):
				assert not re.search(rf"\bsitu_{name}_{slow}\(", body), \
					f"{one} still calls situ_{name}_{slow}"


# -- what the two answer -------------------------------------------------

def _json(rng: random.Random, depth: int) -> str:
	def space() -> str:
		return rng.choice(["", "", " ", "\n", " \t"])
	if depth <= 0 or rng.random() < 0.3:
		return rng.choice(['1', '-2.5', '"a\\"b"', 'true', 'false', 'null',
		                   '""', '12e3'])
	count = rng.randrange(0, 4)
	if rng.random() < 0.5:
		return "{" + ",".join(f'{space()}"k{i}"{space()}:{space()}'
		                      f'{_json(rng, depth - 1)}{space()}'
		                      for i in range(count)) + space() + "}"
	return "[" + ",".join(space() + _json(rng, depth - 1) + space()
	                      for _ in range(count)) + space() + "]"


def _sexpr(rng: random.Random, depth: int) -> str:
	if depth <= 0 or rng.random() < 0.3:
		return rng.choice(["a", "foo", '"x y"', '"q\\"q"', "12"])
	return "(" + " ".join(_sexpr(rng, depth - 1)
	                      for _ in range(rng.randrange(0, 4))) \
		+ rng.choice(["", " "]) + ")"


def _head(major: int, value: int) -> bytes:
	if value < 24:
		return bytes([major << 5 | value])
	if value < 256:
		return bytes([major << 5 | 24, value])
	return bytes([major << 5 | 25]) + packing.pack(">H", value)


def _cbor(rng: random.Random, depth: int) -> bytes:
	kind = rng.randrange(9) if depth > 0 else rng.randrange(4)

	def inner() -> bytes:
		return _cbor(rng, depth - 1)

	if kind == 0:
		return _head(0, rng.randrange(300))
	if kind == 1:
		return _head(1, rng.randrange(30))
	if kind == 2:
		return _head(2, 3) + b"abc"
	if kind == 3:
		return _head(3, 2) + b"hi"
	if kind == 4:
		count = rng.randrange(4)
		return _head(4, count) + b"".join(inner() for _ in range(count))
	if kind == 5:
		count = rng.randrange(3)
		return _head(5, count) + b"".join(inner() + inner()
		                                  for _ in range(count))
	if kind == 6:
		return _head(6, rng.randrange(40)) + inner()
	if kind == 7:
		return b"\x9f" + b"".join(inner() for _ in range(rng.randrange(3))) \
			+ b"\xff"
	return b"\xbf" + b"".join(inner() + inner()
	                          for _ in range(rng.randrange(3))) + b"\xff"


def _mutated(rng: random.Random, data: bytes) -> bytes:
	held = bytearray(data)
	for _ in range(rng.randrange(1, 4)):
		kind = rng.randrange(4)
		if kind == 0 and held:
			held[rng.randrange(len(held))] = rng.randrange(256)
		elif kind == 1 and held:
			at = rng.randrange(len(held))
			del held[at:at + rng.randrange(1, 4)]
		elif kind == 2:
			held.insert(rng.randrange(len(held) + 1),
			            rng.choice(b'{}[],:"() \xff\x9f\xbf\x80\xa1'))
		elif held:
			del held[rng.randrange(len(held) + 1):]
	return bytes(held)


def _inputs(stem: str, count: int) -> Iterator[bytes]:
	rng = random.Random(1196)
	make: dict[str, Callable[[], bytes]] = {
		"json": lambda: _json(rng, rng.randrange(1, 9)).encode(),
		"sexpr": lambda: _sexpr(rng, rng.randrange(1, 9)).encode(),
		"cbor": lambda: _cbor(rng, rng.randrange(1, 7)),
	}
	# Either side of the bound, where the fast check's own count of levels
	# has to give up exactly where the probe refuses.
	deep = {
		"json": [(b"[" * k + b"]" * k) for k in range(14, 19)]
		        + [(b'{"a":' * k + b"1" + b"}" * k) for k in range(14, 19)],
		"sexpr": [(b"(" * k + b")" * k) for k in range(62, 67)],
		"cbor": [b"\x81" * k + b"\x01" for k in range(30, 35)]
		        + [b"\x9f" * k + b"\xff" * k for k in range(30, 35)],
	}[stem]
	good = [make[stem]() for _ in range(count)] + deep
	yield from good
	for _ in range(count * 2):
		yield _mutated(rng, rng.choice(good))
	for _ in range(count // 2):
		yield bytes(rng.randrange(256) for _ in range(rng.randrange(12)))


DRIVER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "%(stem)s.c"

static uint8_t buf[1u << 16];

int main(int argc, char **argv)
{
	FILE *in = argc > 1 ? fopen(argv[1], "rb") : NULL;
	uint32_t len;

	if (in == NULL) {
		return 2;
	}
	while (fread(&len, 4, 1, in) == 1 && len <= sizeof buf
			&& fread(buf, 1, len, in) == len) {
		situ_msg_t  msg;
		situ_view_t view;
		uint32_t    which;

		/* Each message in a block of its own size, so that a read past
		 * it is a read a sanitizer sees rather than the next message. */
		uint8_t *held = malloc(len ? len : 1u);

		if (held == NULL) {
			return 3;
		}
		memcpy(held, buf, len);
		situ_msg_init(&msg, held, len);
		if (situ_view_at(&msg, 0, len, &view) != SITU_OK) {
			printf("noview\\n");
			free(held);
			continue;
		}
%(checks)s
		printf("\\n");
		free(held);
	}
	fclose(in);
	return 0;
}
"""


def _checks(cycle: list[str], source: str | None) -> str:
	"""Each struct's check, and with `source` its fast check's own answer."""
	lines = []
	for name in cycle:
		lines.append(f"\t\t{{ situ_err_t got = situ_{name}_check(view, &which);"
		             ' printf("%d/%u ", (int)got, which);')
		if source is not None:
			marked = re.search(rf"situ_{name}_check_fast\(situ_view_t view,"
			                   r"[^)]*uint32_t \*marks", source)
			marks = "uint32_t marks[8]; " if marked else ""
			lines.append(
				f"\t\t  {{ {marks}uint32_t span = 0u;"
				f" if (situ_{name}_check_fast(view, NULL, 0, &span"
				f"{', marks' if marked else ''}, 0u) == SITU_OK) {{"
				' printf("fast ");'
				f' if (span != situ_{name}_extent(view)) printf("SPAN ");'
				' if (got != SITU_OK) printf("SLOWER ");'
				" } }")
		lines.append("\t\t}")
	return "\n".join(lines)


def _run(tmp: Path, stem: str, built: emit.Generated, checks: str,
		blob: Path) -> list[str]:
	tmp.mkdir()
	(tmp / f"{stem}.h").write_text(built.header)
	(tmp / f"{stem}.c").write_text(built.source)
	(tmp / "driver.c").write_text(DRIVER % {"stem": stem, "checks": checks})
	assert HOST_CC is not None
	made = subprocess.run([HOST_CC, "-std=c11", "-O1", "-Wall", "-Wextra",
	                       "-Werror", "-Wno-unused-function", *SANITIZE,
	                       f"-I{RUNTIME / 'c'}",
	                       "-I.", "driver.c", str(RUNTIME / "c" / "situ.c"),
	                       "-o", "driver"],
	                      cwd=tmp, capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-3000:]
	ran = subprocess.run(["./driver", str(blob)], cwd=tmp, capture_output=True,
	                     text=True, timeout=300)
	assert ran.returncode == 0, ran.stderr[-2000:]
	return ran.stdout.splitlines()


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
@pytest.mark.parametrize("stem", SCHEMAS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	data = list(_inputs(stem, 300))
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	slow, cycle = _generate(stem, False, monkeypatch)
	fast, _     = _generate(stem, True, monkeypatch)
	before = _run(tmp_path / "slow", stem, slow, _checks(cycle, None), blob)
	after  = _run(tmp_path / "fast", stem, fast,
	              _checks(cycle, fast.source), blob)
	assert len(before) == len(after) == len(data)

	accepted = taken = 0
	for at, (old, new) in enumerate(zip(before, after)):
		words = new.split()
		assert "SPAN" not in words, f"{data[at]!r}: a span not the extent"
		assert "SLOWER" not in words, \
			f"{data[at]!r}: the fast check accepts what check refuses"
		assert old.split() == [word for word in words if word != "fast"], \
			f"{data[at]!r}: {old} became {new}"
		accepted += old.split().count("0/4294967295")
		taken += words.count("fast")
	# 80 rather than 100 since `example/json` closed its separators
	# (26.1202): the mutations it accepted dropped to 653 for seven
	# structs, every generated document still among them.
	assert accepted > len(cycle) * 80, f"{stem}: too little is accepted"
	# Every acceptance through the fast path, or it is a slow path with a
	# second walk in front of it. CBOR's `map` once accepted `a2 19` alone,
	# taking a pair cut short for an empty one, and the fast check, which
	# holds a counted run to its count, gave up there (26.1197).
	floor = accepted
	assert taken >= floor, f"{stem}: {taken} of {accepted} taken fast"


def test_an_arm_outside_the_cycle_is_validated_where_it_is_measured(
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""A CBOR item's byte-string arm is no struct of the cycle: the walk
	measured it, and the checks then opened its view and validated it,
	the byte string measuring itself five times for one item (26.1223).
	The walk's helper validates it now, and the item's fast check asks
	no `any_bytes` validator of its own. Measured and checked in one walk
	since 26.1228: the arm's own one-pass check, narrowed, as a run's
	element is, rather than its extent and then its validator."""
	built, _ = _generate("cbor", True, monkeypatch)
	helper = _function(built.source, "situ_item_body_as_bytes_fast")
	assert "situ_any_bytes_check_fast(rest, NULL, 1, &span, 0u)" in helper
	assert "situ_any_bytes_extent(" not in helper
	assert "situ_any_bytes_validate(" not in helper
	fast = _function(built.source, "situ_item_check_fast")
	assert "situ_any_bytes_validate(" not in fast
	assert "situ_item_body_as_bytes_fast(view, at, &ok, &sel_body, depth)" \
		in fast

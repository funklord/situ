"""A cut element is measured in C and C++ as Rust and Python measure it.

hull's `manifest` walks `entry items[] until ")"`, and over nine bytes C and
C++ counted one element where Rust, Python and both walkers counted none
(26.1447). An extent sums lengths read out of its struct's fixed fields, so
C and C++ guard it: short of those bytes, they answered the fixed prefix,
eight here, which fits nine. Rust and Python read a byte past the frame as
zero and go on measuring -- `entry`'s nested `kind` adds its own eight --
and sixteen does not fit. It takes a peek that sizes an arm in front of a
nested struct whose own arms differ in size; either alone and the readers
agreed.

Short of those bytes, C and C++ now measure over a copy of the view that
reads zero past the frame (`situ_view_padded`), sized to every fixed field
the reads can reach, so the answer is Rust's and nothing is read past the
buffer (26.1449).
"""

from __future__ import annotations

import subprocess
import sys
import types
from pathlib import Path

import pytest

import fourway
from situc import traverse
from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_python
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.verify import runtime_source

ROOT     = Path(__file__).resolve().parents[2]
RUNTIME  = ROOT / "runtime"
SANITIZE = ["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]

SCHEMA = """target buffer;
endian big;
const OPEN_DEV = 0x28333a64;
const KIND_REG = 0x333a7265;
struct absent { }
struct dev_entry { u8 a; u8 b; }
struct kind_reg { preamble u8[5] = "3:reg"; }
struct kind_symlink { preamble u8[9] = "7:symlink"; }
struct kind_entry {
	preamble u8[7] = "(4:kind";
	peek u32 spelling;
	variant name switch (spelling) {
		case KIND_REG: kind_reg reg;
		case 0x373a7379: kind_symlink symlink;
		default: error;
	}
	u8 close [must_eq = ')'];
}
struct entry {
	preamble u8[8] = "(5:entry";
	peek u32 first;
	variant dev switch (first) {
		case OPEN_DEV: dev_entry has_dev;
		default: absent no_dev;
	}
	kind_entry kind;
}
struct entry_run { entry items[] until ")"; }
"""

#: A whole `entry`, and every cut of it: twenty-one bytes.
WHOLE = b"(5:entry(4:kind3:reg)"

#: hull's nine bytes, which C and C++ counted as one element.
CUT = bytes.fromhex("39380d39310d383935")


def _built() -> tuple[object, object]:
	schema = parse_text(SCHEMA)
	return schema, resolve(schema, solve(schema))


def _python_extents() -> list[int]:
	"""What Rust and Python measure, each cut in turn."""
	schema, resolved = _built()
	runtime = types.ModuleType("situ_runtime")
	exec(runtime_source(), runtime.__dict__)
	module: dict[str, object] = {"__name__": "unit"}
	with pytest.MonkeyPatch.context() as patch:
		patch.setitem(sys.modules, "situ_runtime", runtime)
		exec(generate_python(schema, resolved,	# type: ignore[arg-type]
		                     "unit").module, module)
		entry = module["entry"]
		message = runtime.Message
		return [entry(message(bytearray(WHOLE[:size])), 0,	# type: ignore[operator]
		              size)._extent for size in range(len(WHOLE) + 1)]


PROBE = """#include "unit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void)
{
	static const char whole[] = "(5:entry(4:kind3:reg)";
	size_t size;
	for (size = 0; size < sizeof whole; size++) {
		uint8_t *p = malloc(size ? size : 1);
		situ_msg_t m;
		situ_view_t view;
		memcpy(p, whole, size);
		situ_msg_init(&m, p, (uint32_t)size);
		if (situ_view_at(&m, 0, (uint32_t)size, &view) != SITU_OK) {
			return 2;
		}
		printf("%u\\n", (unsigned)situ_entry_extent(view));
		free(p);
	}
	return 0;
}
"""


def test_the_copy_covers_every_fixed_field() -> None:
	schema, resolved = _built()
	entry = resolved.structs["entry"]	# type: ignore[attr-defined]
	assert traverse.padded_reach(entry, 8) == 12


def test_an_argument_keeps_the_prefix() -> None:
	"""A copy of the bytes would not carry what the caller handed down."""
	schema = parse_text("target buffer;\nendian big;\n"
	                    "struct t { parameter u8 k [stream]; u8 n; u8 d[n]; }\n")
	held = resolve(schema, solve(schema)).structs["t"]
	assert traverse.padded_reach(held, 1) is None


@pytest.mark.skipif(fourway.HOST_CC is None, reason="no host C compiler")
def test_c_measures_what_python_measures_inside_the_buffer(
		tmp_path: Path) -> None:
	"""Every cut, each over a heap block exactly its size, under ASan."""
	schema, resolved = _built()
	built = generate_c(schema, resolved, "unit")	# type: ignore[arg-type]
	assert "situ_view_padded(view, padded, 12u)" in built.header
	(tmp_path / "unit.h").write_text(built.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text(PROBE, encoding="ascii")
	made = subprocess.run(
		[str(fourway.HOST_CC), "-std=c11", *SANITIZE,
		 f"-I{RUNTIME / 'c'}", f"-I{tmp_path}", str(tmp_path / "main.c"),
		 str(tmp_path / "unit.c"), str(RUNTIME / "c" / "situ.c"),
		 "-o", str(tmp_path / "bin")],
		capture_output=True, text=True, timeout=300)
	assert made.returncode == 0, made.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "bin")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	measured = [int(line) for line in ran.stdout.split()]
	expected = _python_extents()
	# From the prefix on, the same number. Short of it `kind` starts past
	# the frame: C's view of it is refused and adds nothing, Python measures
	# it anyway, and both are more than the bytes there, which is all a
	# walk asks.
	assert measured[8:] == expected[8:]
	assert all(min(one, two) > size for size, (one, two)
	           in enumerate(zip(measured[:8], expected[:8])))
	# Nine bytes: sixteen, which does not fit -- not the prefix, which did.
	assert measured[9] == 16


@pytest.mark.skipif(fourway.HOST_CXX is None, reason="no host C++ compiler")
def test_cpp_takes_the_same_copy() -> None:
	schema, resolved = _built()
	header = generate_cpp(schema, resolved, "unit").header	# type: ignore[arg-type]
	assert "entry(situ_view_padded(raw_, padded, 12u)).extent_padded_()" \
		in header


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_all_four_count_no_element_in_hulls_nine_bytes(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for data in (CUT, WHOLE[:9], WHOLE[:16], WHOLE + b")"):
		answers = {name: fourway.answers(argv, data, tmp_path)
		           for name, argv in command.items()}
		assert len(set(answers.values())) == 1, (data.hex(), answers)
	counted = fourway.answers(command["c"], CUT, tmp_path)
	assert "items count=0" in counted, counted


#: The same shape recursing: C's `_at` extent guarded the peek's byte too,
#: where C++ guards only the prefix and reads the peek as zero, so C alone
#: counted a cut `node` -- before 26.1449, in two bytes of `(n`.
RECURSIVE = """target buffer;
endian big;
struct absent { }
struct dev_entry { u8 a; u8 b; }
struct kind_reg { preamble u8[2] = "rg"; }
struct kind_sym { preamble u8[6] = "symlnk"; }
struct kind_entry {
	preamble u8[3] = "(k:";
	peek u16 spelling;
	variant name switch (spelling) {
		case 0x7267: kind_reg reg;
		case 0x7379: kind_sym sym;
		default: error;
	}
	u8 close [must_eq = ')'];
}
struct node [depth = 8] {
	preamble u8[2] = "(n";
	peek u8 first;
	variant dev switch (first) {
		case 'd': dev_entry has_dev;
		default: absent no_dev;
	}
	kind_entry kind;
	peek u8 more;
	variant rest switch (more) {
		case '(': node child;
		default: absent none;
	}
}
struct node_run { node items[] until ")"; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_all_four_count_no_cut_node(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(RECURSIVE, encoding="ascii")
	command = fourway.build(tmp_path, source)
	for data in (b"(n", b"(xxxxxxx", b"(nd", b"(n((n"):
		answers = {name: fourway.answers(argv, data, tmp_path)
		           for name, argv in command.items()}
		assert len(set(answers.values())) == 1, (data.hex(), answers)
	assert "items count=0" in fourway.answers(command["c"], b"(n", tmp_path)

"""A run with fewer bytes than the struct it `[holds]` opens no view (26.2008).

The view stands in for acquiring one, and the struct's getters trust it as they
trust that: a fixed member is read without asking. C and C++ handed out a view
of a run of none, and the getter of a `u32` in it read past the message. Python
answered 0 for it; Rust refused it all along.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
struct pair { u16 a; u32 b; }
struct s { u8 n; u8 h[n] [holds = pair]; }
"""

C = """#include "held.h"
#include <stdio.h>
#include <stdlib.h>
int main(void)
{
	for (uint32_t n = 0u; n < 9u; n++) {
		uint8_t *sent = calloc(1u, 1u + n);
		situ_msg_t msg;
		situ_view_t view, held;

		if (sent == NULL) return 9;
		sent[0] = (uint8_t)n;
		situ_msg_init(&msg, sent, 1u + n);
		if (situ_s_view(&msg, 0, 1u + n, &view) != SITU_OK) return 8;
		if (situ_s_h_view(view, &held) == SITU_OK)
			printf("%u %u\\n", (unsigned)n, (unsigned)situ_pair_b_get(held));
		free(sent);
	}
	return 0;
}
"""

CPP = """#include "held.hpp"
#include <cstdio>
#include <cstdlib>
int main()
{
	for (std::uint32_t n = 0u; n < 9u; n++) {
		auto *sent = static_cast<std::uint8_t *>(std::calloc(1u, 1u + n));
		if (sent == nullptr) return 9;
		sent[0] = static_cast<std::uint8_t>(n);
		situ::rt::message msg(sent, 1u + n);
		situ::s view;
		situ::pair held;
		if (situ::s::at(msg, 0, 1u + n, view) != situ::rt::err::ok) return 8;
		if (view.h_view(held) == situ::rt::err::ok)
			std::printf("%u %u\\n", static_cast<unsigned>(n),
			            static_cast<unsigned>(held.b()));
		std::free(sent);
	}
}
"""

#: From the six bytes a `pair` takes, and not before.
OPENED = "6 0\n7 0\n8 0\n"


def _built(tmp_path: Path, target: str) -> None:
	schema = tmp_path / "held.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin/situc"), "build",
	                "--target", target, "--out", str(tmp_path), str(schema)],
	               check=True, capture_output=True)


@pytest.mark.parametrize("target,tool,standard,driver", [
	("c", "gcc", "-std=c11", C), ("cpp", "g++", "-std=c++17", CPP)])
def test_no_getter_reads_past_the_message(tmp_path: Path, target: str,
		tool: str, standard: str, driver: str) -> None:
	compiler = shutil.which(tool)
	if compiler is None:
		pytest.skip(f"no {tool}")
	_built(tmp_path, target)
	source = tmp_path / ("ask.c" if target == "c" else "ask.cpp")
	source.write_text(driver, encoding="ascii")
	# The runtime by a C compiler, for C++ would take it as its own.
	subprocess.run(["gcc", "-c", "-g", "-fsanitize=address",
	                f"-I{ROOT / 'runtime/c'}", str(ROOT / "runtime/c/situ.c"),
	                "-o", str(tmp_path / "situ.o")], check=True)
	subprocess.run([compiler, standard, "-g", "-fsanitize=address",
	                f"-I{ROOT / 'runtime/c'}", f"-I{ROOT / 'runtime/cpp'}",
	                f"-I{tmp_path}", str(source), str(tmp_path / "situ.o"),
	                *([str(tmp_path / "held.c")] if target == "c" else []),
	                "-o", str(tmp_path / "ask")], check=True)
	ran = subprocess.run([str(tmp_path / "ask")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[:800]
	assert ran.stdout == OPENED


def test_python_refuses_it_by_name(tmp_path: Path) -> None:
	_built(tmp_path, "python")
	runtime = str(ROOT / "runtime/python")
	if runtime not in sys.path:
		sys.path.insert(0, runtime)
	spec = importlib.util.spec_from_file_location("held", tmp_path / "held.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	opened = []
	for size in range(9):
		view = module.s.at(module.Message(bytearray([size, *bytes(size)])), 0,
		                   1 + size)
		try:
			opened.append(f"{size} {view.h_view.b}\n")
		except module.BoundsError as why:
			assert "shorter than any pair" in str(why)
	assert "".join(opened) == OPENED

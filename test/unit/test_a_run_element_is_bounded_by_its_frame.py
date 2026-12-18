"""Python's element of a fixed-size run is bounded by the frame, not only
by the count (26.1563).

Its docstring said "bounded by the count as well as the extent", and the
code asked only the count: a `group_list` in an extension's arm claiming
four groups in six bytes handed out the third and fourth, read from the
next extension's bytes. C, C++ and Rust refuse them. Found asking a
relation three walks deep over such a hello (26.1562), where Python alone
called the pair well formed.
"""
from __future__ import annotations

import importlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC   = shutil.which("gcc") or shutil.which("cc")

SCHEMA = """target buffer;
endian big;
struct group { u16 id; }
struct group_list { u16 n; group all[n]; }
struct ext {
	u16 kind;
	u16 length;
	variant body[length] switch (kind) {
		case 10: group_list groups;
		default: u8 raw[remaining];
	}
}
struct ext_list { ext all[remaining]; }
"""
#: Four groups claimed in an arm of six bytes, then another extension.
LIST = bytes([0, 10, 0, 6, 0, 4, 0x00, 0x17, 0x00, 0x1D,
              0, 43, 0, 2, 0x03, 0x04])


def _built(tmp_path: Path, target: str) -> Path:
	path = tmp_path / "f.situ"
	path.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", target, "--out", str(tmp_path), str(path)],
	               check=True, capture_output=True, timeout=300)
	return tmp_path


def test_python_refuses_an_element_past_the_frame(tmp_path: Path) -> None:
	out = _built(tmp_path, "python")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", out)
	sys.path.insert(0, str(out))
	try:
		for name in ("f", "situ_runtime"):
			sys.modules.pop(name, None)
		module = importlib.import_module("f")
		runtime = importlib.import_module("situ_runtime")
		view = module.ext_list.at(runtime.Message(bytearray(LIST)), 0,
		                          len(LIST))
		groups = view.all(0).body_groups
		assert groups.all_count == 4
		assert [groups.all(at).id for at in (0, 1)] == [0x17, 0x1D]
		for at in (2, 3):
			with pytest.raises(runtime.BoundsError):
				groups.all(at)
	finally:
		sys.path.remove(str(out))
		for name in ("f", "situ_runtime"):
			sys.modules.pop(name, None)


C_PROBE = r"""
#include <stdio.h>
#include "f.h"
int main(void)
{
	static uint8_t b[] = {0, 10, 0, 6, 0, 4, 0x00, 0x17, 0x00, 0x1D,
	                      0, 43, 0, 2, 0x03, 0x04};
	situ_msg_t m;
	situ_view_t list, ext, groups, one;
	situ_msg_init(&m, b, sizeof b);
	if (situ_ext_list_view(&m, 0u, sizeof b, &list) != SITU_OK
	    || situ_ext_list_all_at(list, 0u, &ext) != SITU_OK
	    || situ_ext_body_groups_view(ext, &groups) != SITU_OK) {
		return 7;
	}
	for (uint32_t i = 0u; i < 4u; i++) {
		printf("%d", situ_group_list_all_at(groups, i, &one) == SITU_OK);
	}
	printf("\n");
	return 0;
}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c_refuses_the_same(tmp_path: Path) -> None:
	"""The reference the Python answer is held to."""
	out = _built(tmp_path, "c")
	(out / "probe.c").write_text(C_PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	subprocess.run([CC or "cc", "-std=c11", f"-I{runtime}", "-I.", "probe.c",
	                "f.c", str(runtime / "situ.c"), "-o", "probe"],
	               cwd=out, check=True, capture_output=True, timeout=300)
	ran = subprocess.run([str(out / "probe")], cwd=out, capture_output=True,
	                     text=True, timeout=60, check=True)
	assert ran.stdout.strip() == "1100"

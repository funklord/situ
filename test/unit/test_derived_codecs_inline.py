"""`gen-derived --inline`: a codec compiled with the check that calls it.

26.1568. The bodies are the ones `<name>_derived.c` has, made static inline and
included before the declarations of them, so what is held here is the form: the
same answers as the linked functions, in one program with them; a header per
codec that two schemas may both bring; and refusals where the order or the
codec is wrong, which would otherwise be a puzzling error or none.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
RUNTIME = ROOT / "runtime"
CC = shutil.which("cc")
CXX = shutil.which("c++")
WARN = ["-Wall", "-Wextra", "-Werror", "-O2",
        f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", "-I."]

needs_cc = pytest.mark.skipif(CC is None, reason="needs cc")


def _situc(where: Path, command: str, schema: Path, *more: str) -> None:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), command,
	                *more, "--out", str(where), str(schema)], check=True,
	               capture_output=True, timeout=300)


def _compile(where: Path, text: str, name: str = "unit.c",
		compiler: str | None = None) -> subprocess.CompletedProcess[str]:
	(where / name).write_text(text, encoding="ascii")
	return subprocess.run([compiler or CC or "cc", *WARN, "-c", name, "-o",
	                       "unit.o"], cwd=where, capture_output=True,
	                      text=True, timeout=300)


@needs_cc
def test_every_sum_answers_as_the_linked_one(tmp_path: Path) -> None:
	"""Both forms of every kernel in `std`, in one program."""
	kernels = ROOT / "std" / "kernels.situ"
	_situc(tmp_path, "build", kernels)
	_situc(tmp_path, "gen-derived", kernels)
	_situc(tmp_path, "gen-derived", kernels, "--inline")
	linked = (tmp_path / "kernels_derived.c").read_text(encoding="ascii")
	names = re.findall(r"(?m)^uint\d+_t (situ_\w+_spans)\(", linked)
	assert len(names) >= 18, names
	table = "\n".join(f"\tT({name});" for name in names)
	for stem, header in (("linked", ""),
	                     ("inlined", '#include "kernels_derived.h"\n')):
		(tmp_path / f"{stem}.c").write_text(
			f'{header}#include "kernels.h"\n#include <stdio.h>\n'
			f"void {stem}(const uint8_t *d, uint32_t n);\n"
			"#define T(f) printf(\"%llu\\n\", (unsigned long long)"
			"f(d, n / 3u, d + n / 3u, n - n / 3u, n / 2u, 3u, 0x20u))\n"
			f"void {stem}(const uint8_t *d, uint32_t n)\n{{\n{table}\n}}\n",
			encoding="ascii")
	(tmp_path / "main.c").write_text("""#include <stdint.h>
#include <stdio.h>
void linked(const uint8_t *d, uint32_t n);
void inlined(const uint8_t *d, uint32_t n);
int main(int argc, char **argv)
{
	uint8_t d[97];
	(void)argv;
	for (uint32_t k = 0; k < sizeof d; k++) d[k] = (uint8_t)(k * 37u + 11u);
	for (uint32_t n = 0; n <= sizeof d; n++) {
		if (argc > 1) inlined(d, n); else linked(d, n);
	}
	return 0;
}
""", encoding="ascii")
	subprocess.run([CC or "cc", *WARN, "main.c", "linked.c", "inlined.c",
	                "kernels.c", "kernels_derived.c",
	                str(RUNTIME / "c" / "situ.c"), "-o", "both"],
	               cwd=tmp_path, check=True, capture_output=True, timeout=300)
	said = [subprocess.run([str(tmp_path / "both"), *argument], check=True,
	                       capture_output=True, text=True, timeout=60).stdout
	        for argument in ([], ["inline"])]
	assert len(said[0].splitlines()) == len(names) * 98
	assert said[0] == said[1]
	# And the second form is its own: a unit that includes it asks nothing of
	# the linker for a codec.
	subprocess.run([CC or "cc", *WARN, "-c", "inlined.c"], cwd=tmp_path,
	               check=True, capture_output=True, timeout=300)
	if shutil.which("nm"):
		wants = subprocess.run(["nm", "-u", "inlined.o"], cwd=tmp_path,
		                       check=True, capture_output=True, text=True,
		                       timeout=60).stdout
		assert "_spans" not in wants, wants


@needs_cc
def test_two_schemas_bring_one_codec(tmp_path: Path) -> None:
	for name in ("ipv4", "icmp"):
		schema = ROOT / "example" / name / f"{name}.situ"
		_situc(tmp_path, "build", schema)
		_situc(tmp_path, "gen-derived", schema, "--inline")
	built = _compile(tmp_path, '#include "ipv4_derived.h"\n'
	                 '#include "ipv4.h"\n#include "icmp_derived.h"\n'
	                 '#include "icmp.h"\nint unit;\n')
	assert built.returncode == 0, built.stderr


@needs_cc
def test_a_wrong_order_or_codec_says_so(tmp_path: Path) -> None:
	schema = ROOT / "example" / "ipv4" / "ipv4.situ"
	_situc(tmp_path, "build", schema)
	_situc(tmp_path, "gen-derived", schema, "--inline")
	late = _compile(tmp_path, '#include "ipv4.h"\n#include "ipv4_derived.h"\n')
	assert late.returncode != 0
	assert "include ipv4_derived.h before ipv4.h" in late.stderr
	other = _compile(tmp_path, "#define SITU_INTERNET_CHECKSUM_INLINE 1u\n"
	                 '#include "ipv4_derived.h"\n')
	assert other.returncode != 0
	assert "two different codecs named internet_checksum" in other.stderr


@pytest.mark.skipif(CXX is None, reason="needs c++")
@pytest.mark.parametrize("name", ["ipv4", "png", "gzip", "slip", "usb"])
def test_cpp_inlines_them_too(tmp_path: Path, name: str) -> None:
	schema = ROOT / "example" / name / f"{name}.situ"
	_situc(tmp_path, "build", schema, "--target", "cpp", "--layer", "edit")
	_situc(tmp_path, "gen-derived", schema, "--inline")
	built = _compile(tmp_path, f'#include "{name}_derived.h"\n'
	                 f'#include "{name}.hpp"\nint unit;\n', "unit.cpp", CXX)
	assert built.returncode == 0, built.stderr


@pytest.mark.parametrize("target", ["rust", "python"])
def test_it_is_c_only(tmp_path: Path, target: str) -> None:
	ran = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                      "gen-derived", "--inline", "--target", target,
	                      "--out", str(tmp_path),
	                      str(ROOT / "example" / "ipv4" / "ipv4.situ")],
	                     capture_output=True, text=True, timeout=120)
	assert ran.returncode != 0
	assert "--inline writes a C header" in ran.stderr
	assert not list(tmp_path.iterdir())

"""A struct inside a sealed region is not reached around the gate (26.1452).

C cut a nested struct's view, and a run of them, from the plain
`situ_view_t`, so `situ_sx_sealed_i_view(view, &out)` handed out the sealed
plaintext with no verification token -- the bypass 26.571 closed for
scanned members. A run of them counted by a field beside it in the region
read that count from outside the region, where it is the codec's output,
and answered a constant zero; counted by an expression, `t1 x[c + 1]`,
situc stopped on the unknown name `c`, in every language's drive layer,
which C's emitter builds. C++ and Rust declined such a member all along,
and C does now; a scalar of the nested struct at a fixed offset stays on
the gate. Found by drawing a sealed region into the random schemas.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import fourway
from situc.cli import main

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"
HEAD    = ("target buffer;\nendian big;\nstruct t1 { u8 a; }\n"
           "codec aead { tag_bytes = 16; nonce_bytes = 12; granularity = byte;"
           " length_preserving; seekable; authenticated; invertible;"
           " deterministic; }\n"
           'impl aead extern "app_aead_open";\n')

#: What the region holds, and whether the drive layer built before.
FORMS = {
	"counted_by_an_expression": "u8 c; t1 x[c + 1];",
	"counted_by_a_field":       "u8 c; t1 x[c];",
	"one_struct":               "t1 i; u8 c;",
}


def _schema(where: Path, form: str) -> Path:
	schema = where / "unit.situ"
	schema.write_text(HEAD + "struct sx { u8 nonce[12];"
	                  " sealed(aead, nonce = nonce) { " + FORMS[form]
	                  + " } tag u8[16]; }\n", encoding="ascii")
	return schema


@pytest.mark.parametrize("form", sorted(FORMS))
@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_every_layer_builds(form: str, target: str, tmp_path: Path) -> None:
	assert main(["build", str(_schema(tmp_path, form)), "--target", target,
	             "--layer", "drive", "--out", str(tmp_path)]) == 0


@pytest.mark.parametrize("form", sorted(FORMS))
def test_c_reaches_nothing_of_it_without_the_gate(form: str,
		tmp_path: Path) -> None:
	assert main(["build", str(_schema(tmp_path, form)), "--target", "c",
	             "--out", str(tmp_path)]) == 0
	header = (tmp_path / "unit.h").read_text(encoding="ascii")
	for name in ("i", "x"):
		assert f"situ_sx_sealed_{name}_view(" not in header
		assert f"situ_sx_sealed_{name}_at(" not in header
		assert f"situ_sx_sealed_{name}_count(" not in header
	assert "uint8_t situ_sx_sealed_c_get(situ_sx_sealed_t gate)" in header
	if form == "one_struct":
		assert "uint8_t situ_sx_sealed_i_a_get(situ_sx_sealed_t gate)" \
			in header


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("form", sorted(FORMS))
def test_c_compiles(form: str, tmp_path: Path) -> None:
	import subprocess

	assert main(["build", str(_schema(tmp_path, form)), "--target", "c",
	             "--layer", "drive", "--out", str(tmp_path)]) == 0
	(tmp_path / "all.c").write_text("".join(
		f'#include "{one.name}"\n' for one in sorted(tmp_path.glob("unit*.h")))
		+ "int unit_used;\n", encoding="ascii")
	done = subprocess.run(
		[str(fourway.HOST_CC), "-std=c11", "-Wall", "-Wextra", "-Werror",
		 "-fsyntax-only", f"-I{RUNTIME / 'c'}", "-I.", "all.c", "unit.c"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr[-3000:]


#: A member of a nested struct of no fixed size: its offset in the region
#: is no constant, and C's gated getter summed `_span_from`s of members
#: nobody emits, so the header did not compile. A member of the REGION
#: after such a struct still does not, in three languages: open, 26.1452.
BEHIND_A_RUN = ("struct t0 { u8 k; u8 r[remaining]; }\n"
                "struct t2 { u8 n [max = 9]; t0 r[n]; u8 after[3]; }\n"
                "struct sx { u8 nonce[12];"
                " sealed(aead, nonce = nonce) { u8 c; t2 i; }"
                " tag u8[16]; }\n")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_nested_member_behind_a_run_is_declined(tmp_path: Path) -> None:
	import subprocess

	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + BEHIND_A_RUN, encoding="ascii")
	assert main(["build", str(schema), "--target", "c", "--layer", "drive",
	             "--out", str(tmp_path)]) == 0
	header = (tmp_path / "unit.h").read_text(encoding="ascii")
	assert "situ_sx_sealed_i_after_ptr" not in header
	assert "No accessor for `sx.sealed.i.after`" in header
	assert "uint8_t situ_sx_sealed_c_get(situ_sx_sealed_t gate)" in header
	(tmp_path / "all.c").write_text("".join(
		f'#include "{one.name}"\n' for one in sorted(tmp_path.glob("unit*.h")))
		+ "int unit_used;\n", encoding="ascii")
	done = subprocess.run(
		[str(fourway.HOST_CC), "-std=c11", "-Wall", "-Wextra", "-Werror",
		 "-fsyntax-only", f"-I{RUNTIME / 'c'}", "-I.", "all.c", "unit.c"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr[-3000:]


#: Reserved bits inside the region. `validate` does not read a sealed
#: interior (26.564), so a check that broke them and asked for a refusal
#: failed over correct code in all four languages.
RESERVED = {
	"reserved": "u8 a; reserved u8[1]; u8 c;",
	"pad":      "u8 a; pad_to(2); u8 c;",
	"nested":   "t2 i;",
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("form", sorted(RESERVED))
def test_the_checks_leave_reserved_bits_behind_the_gate(form: str,
		tmp_path: Path) -> None:
	import os
	import subprocess
	import sys

	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + "struct t2 { u8 f; pad_to(2); u8 g; }\n"
	                  "struct sx { u8 nonce[12]; sealed(aead, nonce = nonce)"
	                  " { " + RESERVED[form] + " } tag u8[16]; }\n",
	                  encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		assert main(["build", str(schema), "--target", target, "--layer",
		             "frame", "--out", str(tmp_path)]) == 0
		assert main(["gen-checks", str(schema), "--target", target,
		             "--out", str(tmp_path)]) == 0
	(tmp_path / "situ_rt.rs").write_text(
		(RUNTIME / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	for command in (
			[str(fourway.HOST_CC), "-std=c11", f"-I{RUNTIME / 'c'}", "-I.",
			 "unit_checks.c", "unit.c", str(RUNTIME / "c/situ.c"), "-o",
			 "run"], ["./run"],
			[str(fourway.HOST_CXX), "-std=c++17", f"-I{RUNTIME / 'c'}",
			 f"-I{RUNTIME / 'cpp'}", "-I.", "unit_checks.cpp",
			 str(RUNTIME / "c/situ.c"), "-o", "run_cpp"], ["./run_cpp"],
			[str(fourway.RUSTC), "--edition", "2021", "-A", "warnings",
			 "--test", "unit_checks.rs", "-o", "run_rs"], ["./run_rs"],
			[sys.executable, "unit_checks.py"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=300,
		                      env={**os.environ, "PYTHONPATH":
		                           f"{RUNTIME / 'python'}:."})
		assert done.returncode == 0, \
			f"{command}\n{done.stdout[-1500:]}{done.stderr[-1500:]}"
	# The struct's own pad is still checked where it is plaintext.
	assert "t2_pad_must_be_zero_is_enforced" in \
		(tmp_path / "unit_checks.c").read_text(encoding="ascii")


#: A member of the region after a struct in it: placed where the struct has
#: a fixed size, declined where it has none -- the four agree, and every
#: one compiles. Before 26.1454 the walk summed the struct and its own
#: members, and C, C++ and Rust called extent functions nobody emits.
AFTER = {
	"behind_a_run_of_structs": ("t2 i; u8 d[m];", False),
	"behind_a_byte_run":       ("t3 i; u8 d[m];", False),
	"behind_a_fixed_struct":   ("t4 i; u8 d[m];", True),
}
TYPES = ("struct t0 { u8 k; u8 r[remaining]; }\n"
         "struct t2 { u8 n [max = 9]; t0 r[n]; u8 after[3]; }\n"
         "struct t3 { u8 n [max = 9]; u8 r[n]; }\n"
         "struct t4 { u8 a; u16 b; }\n")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("form", sorted(AFTER))
def test_a_member_after_a_struct_in_the_region(form: str,
		tmp_path: Path) -> None:
	import os
	import subprocess
	import sys

	body, placed = AFTER[form]
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + TYPES + "struct sx { u8 m [max = 40];"
	                  " u8 nonce[12]; sealed(aead, nonce = nonce) { "
	                  + body + " } tag u8[16]; }\n", encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		assert main(["build", str(schema), "--target", target, "--layer",
		             "drive", "--out", str(tmp_path)]) == 0
	headers = sorted(one.name for one in tmp_path.glob("unit*.h"))
	(tmp_path / "all.c").write_text("".join(f'#include "{one}"\n'
	                                        for one in headers)
	                                + "int unit_used;\n", encoding="ascii")
	(tmp_path / "all.cpp").write_text("".join(
		f'#include "{one.name}"\n' for one in sorted(tmp_path.glob("unit*.hpp"))),
		encoding="ascii")
	(tmp_path / "situ_rt.rs").write_text(
		(RUNTIME / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "lib.rs").write_text("mod situ_rt;\n" + "".join(
		f"pub mod {one.stem};\n" for one in sorted(tmp_path.glob("unit*.rs"))),
		encoding="ascii")
	modules = ", ".join(one.stem for one in sorted(tmp_path.glob("unit*.py")))
	for command in (
			[str(fourway.HOST_CC), "-std=c11", "-Wall", "-Wextra", "-Werror",
			 "-fsyntax-only", f"-I{RUNTIME / 'c'}", "-I.", "all.c", "unit.c"],
			[str(fourway.HOST_CXX), "-std=c++17", "-fsyntax-only",
			 f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", "-I.", "all.cpp"],
			[str(fourway.RUSTC), "--edition", "2021", "-A", "warnings",
			 "--crate-type", "lib", "--emit", "metadata", "lib.rs"],
			[sys.executable, "-c", f"import {modules}"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=300,
		                      env={**os.environ, "PYTHONPATH":
		                           f"{RUNTIME / 'python'}:."})
		assert done.returncode == 0, f"{command}\n{done.stderr[-2000:]}"

	def outside(name: str) -> str:
		"""The file without the struct the region's interior is read as,
		which has every member and is had from the gate alone."""
		parts = re.split(r"(?m)^(?=class |pub struct |impl)",
		                 (tmp_path / name).read_text())
		kept  = [part for part in parts
		         if not re.match(r"[^\n{:]*(_inside|SealedInside)\b", part)]
		assert len(kept) < len(parts), f"{name} has no interior struct"
		return "".join(kept)

	emitted = {
		"c":      "situ_sx_sealed_d_ptr" in (tmp_path / "unit.h").read_text(),
		"cpp":    " d() const" in outside("unit.hpp"),
		"rust":   "pub fn d(" in outside("unit.rs"),
		"python": "def d(" in outside("unit.py"),
	}
	assert set(emitted.values()) == {placed}, emitted

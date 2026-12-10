"""What `situc` generates compiles with what is installed beside it (26.1411).

The packages had C's runtime and no other, so the C++ and Rust an installed
`situc` wrote could be compiled only next to a checkout. Nothing had noticed,
every test having the tree.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
UDP  = "0x04, 0xd2, 0x00, 0x50, 0x00, 0x0c, 0x12, 0x34, 1, 2, 3, 4"


@pytest.fixture(scope="module")
def prefix(tmp_path_factory: pytest.TempPathFactory) -> Path:
	where = tmp_path_factory.mktemp("installed")
	done = subprocess.run(
		["make", "--no-print-directory", "-C", str(ROOT), "install",
		 f"DESTDIR={where / 'root'}", "PREFIX=/usr",
		 f"BUILD_ROOT={where / 'build'}"], capture_output=True, text=True,
		timeout=900, env={**os.environ, "MAKEFLAGS": ""})
	assert done.returncode == 0, done.stderr[-2000:]
	return where / "root/usr"


def _situc(prefix: Path, *asked: str, cwd: Path) -> str:
	"""The installed program, with nothing of this tree in reach."""
	done = subprocess.run(
		[sys.executable, "-I", str(prefix / "bin/situc"), *asked], cwd=cwd,
		capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
	assert done.returncode == 0, done.stderr
	return done.stdout.strip()


def _built(prefix: Path, target: str, where: Path) -> Path:
	"""UDP's accessors in `where`, and the directory the runtimes are in."""
	shared = Path(_situc(prefix, "--print-std-dir", cwd=where))
	assert shared.is_relative_to(prefix)
	_situc(prefix, "build", str(shared / "example/udp/udp.situ"), "--target",
	       target, "--layer", "edit", "--out", str(where), cwd=where)
	return shared / "runtime"


def _ran(command: list[str], where: Path) -> None:
	done = subprocess.run(command, cwd=where, capture_output=True, text=True,
	                      env={"PATH": os.environ["PATH"],
	                           "HOME": os.environ.get("HOME", "/")})
	assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
@pytest.mark.parametrize("linked", [True, False], ids=["package", "vendored"])
def test_c(prefix: Path, linked: bool, tmp_path: Path) -> None:
	runtime = _built(prefix, "c", tmp_path)
	(tmp_path / "main.c").write_text(f"""#include "udp.h"
int main(void)
{{
	uint8_t raw[] = {{ {UDP} }};
	situ_view_t view = {{ raw, sizeof raw, 0, NULL }};

	return situ_udp_header_validate(view) == SITU_OK
		&& situ_udp_header_destination_port_get(view) == 80u ? 0 : 1;
}}
""", encoding="ascii")
	against = [f"-I{prefix / 'include'}", str(prefix / "lib/libsitu.a")] \
		if linked else [f"-I{runtime / 'c'}", str(runtime / "c/situ.c")]
	_ran(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "main.c", "udp.c",
	      *against, "-o", "run"], tmp_path)
	_ran(["./run"], tmp_path)


@pytest.mark.skipif(shutil.which("c++") is None, reason="no C++ compiler")
@pytest.mark.parametrize("linked", [True, False], ids=["package", "vendored"])
def test_cpp(prefix: Path, linked: bool, tmp_path: Path) -> None:
	runtime = _built(prefix, "cpp", tmp_path)
	(tmp_path / "main.cpp").write_text(f"""#include "udp.hpp"
int main()
{{
	std::uint8_t raw[] = {{ {UDP} }};
	::situ::rt::message owner(raw, sizeof raw);
	::situ::udp_header read;

	return ::situ::udp_header::at(owner, 0, sizeof raw, read)
			== ::situ::rt::err::ok
		&& read.validate() == ::situ::rt::err::ok
		&& read.destination_port() == 80 ? 0 : 1;
}}
""", encoding="ascii")
	against = [f"-I{prefix / 'include'}"] if linked \
		else [f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}"]
	_ran(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-c", "main.cpp",
	      *against, "-o", "main.o"], tmp_path)
	_ran(["c++", "main.o", str(prefix / "lib/libsitu.a"), "-o", "run"], tmp_path)
	_ran(["./run"], tmp_path)


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_rust(prefix: Path, tmp_path: Path) -> None:
	runtime = _built(prefix, "rust", tmp_path)
	shutil.copy(runtime / "rust/situ_rt.rs", tmp_path)
	(tmp_path / "main.rs").write_text(f"""#![allow(dead_code)]
mod situ_rt;
mod udp;

fn main() {{
	let raw: [u8; 12] = [{UDP}];
	let read = udp::UdpHeader::new(&raw).unwrap();
	read.validate().unwrap();
	assert_eq!(read.destination_port(), 80);
}}
""", encoding="ascii")
	_ran(["rustc", "--edition", "2021", "main.rs", "-o", "run"], tmp_path)
	_ran(["./run"], tmp_path)


def test_python(prefix: Path, tmp_path: Path) -> None:
	runtime = str(_built(prefix, "python", tmp_path) / "python")
	(tmp_path / "main.py").write_text(f"""import sys
sys.path.insert(0, {runtime!r})
import udp
from situ_runtime import Message

raw  = bytearray([{UDP}])
read = udp.udp_header.at(Message(raw), 0, len(raw))
read.validate()
assert read.destination_port == 80
""", encoding="ascii")
	_ran([sys.executable, "main.py"], tmp_path)


def test_a_runtime_is_where_the_tree_has_it(prefix: Path) -> None:
	"""One path for both, as a schema's is: none of them missed, none stale."""
	for path in sorted((ROOT / "runtime").glob("*/situ*.*")):
		installed = prefix / "share/situc" / path.relative_to(ROOT)
		assert installed.read_bytes() == path.read_bytes(), installed

"""A nested struct in a sealed region: what its gate reads, and what a tag
over the region covers (26.1830, 26.1831).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
import test_walker_c as wc				# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse				# noqa: E402
from test_a_run_in_a_sealed_region_is_held import SUM	# noqa: E402
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

HEAD = ("target buffer;\nendian big;\n"
        "codec gcm { tag_bytes = 2; nonce_bytes = 2; granularity = byte; "
        "length_preserving; seekable; authenticated; invertible; "
        'deterministic; }\nimpl gcm extern "app_open";\n'
        "codec inet { kernel = ones_complement(width = 16); }\n"
        "impl inet derived;\n"
        "struct lv { u8 l; u8 b[l]; }\n"
        "struct fx { u8 k; variant v switch (k) { case 1: u16 a; "
        "default: u8 d[2]; } }\n"
        "struct ck { u8 k; variant v switch (k) { case 1: u16 a; case 2: lv c; "
        "default: u8 d; } }\n"
        "struct pt { u8 a; u8 b[2]; u16 c; }\n")

# Behind `n` and `x` the region starts at 6 and its place is the message's.
MESSAGE = bytes([1, 0xEE, 2, 3, 4, 5, 0, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17])


def _schema(tmp_path: Path, held: str, waived: str = "",
		tag: str = "tag u8 t[2] covers(w)", lead: str = "u8 x[n]; ") -> Path:
	schema = tmp_path / "unit.situ"
	schema.write_text(
		HEAD + f"struct r {{ u8 n; {lead}u8 nonce[2]; {tag}; "
		f"sealed w(gcm, nonce = nonce){waived} {{ {held} }} }}\n",
		encoding="ascii")
	return schema


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("lead, held, read, unread", [
	# At a constant offset its own members are the gate's, and no arm of it
	# is: nothing there asks which was chosen.
	("u8 x; ", "fx z; u8 y;", ["z_k 0", "y 19"], ["z_v_a", "z_v_d"]),
	("u8 x; ", "ck z; u8 y;", ["z_k 0"], ["z_v_a", "z_v_c_l", "z_v_d", "y"]),
	("u8 x; ", "pt z; u8 y;", ["z_a 0", "z_c 4884", "y 21"], []),
	# Where the message places it, its members' offsets count from it: each
	# was read that far from byte 0.
	("u8 x[n]; ", "fx z; u8 y;", ["y 19"], ["z_k", "z_v_a", "z_v_d"]),
	("u8 x[n]; ", "pt z; u8 y;", ["y 21"], ["z_a", "z_b", "z_c"]),
	("u8 x[n]; ", "lv z; u8 y; u8 p[2];", [], ["z_l", "y", "p"]),
])
def test_the_gate_reads_what_it_can_place(tmp_path: Path, lead: str, held: str,
		read: list[str], unread: list[str]) -> None:
	for waived in ("", " [allow_unverified_read]"):
		schema = _schema(tmp_path, held, waived, lead=lead)
		for name, argv in fourway.build(tmp_path, schema).items():
			said = (fourway.answers(argv, MESSAGE, tmp_path)
			        .split("-- r\n")[1].split("\n-- ")[0].splitlines())
			stem = "w_" if waived else ""
			for line in read:
				assert stem + line in said, (name, waived, said)
			for local in unread:
				assert not any(line.startswith(f"{stem}{local} ")
				               for line in said), (name, waived, said)


def test_no_language_names_what_the_gate_cannot_place(tmp_path: Path) -> None:
	schema = _schema(tmp_path, "lv q; ck z;")
	for language, suffix in (("c", "h"), ("cpp", "hpp"), ("rust", "rs"),
	                         ("python", "py")):
		subprocess.run([sys.executable, "-m", "situc.cli", "build", "--target",
		                language, "--out", str(tmp_path), str(schema)],
		               cwd=ROOT, check=True, capture_output=True)
		text = (tmp_path / f"unit.{suffix}").read_text()
		for local in ("z_k", "z_v_a", "z_v_c_l", "z_v_d"):
			assert not any(spelled in text for spelled in (
				f"_w_{local}_get(", f" {local}() const", f"fn {local}(&self",
				f"def {local}(self")), (language, local)


@pytest.mark.skipif(wc.COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("held, wide", [
	("ck z;", 8), ("lv z; u8 y; u8 p[2];", 8), ("u8 y; ck z; u16 e[2];", 8),
	("lv q; pt z;", 8), ("fx z; u8 y;", 4), ("pt z; u8 y;", 6),
])
def test_both_walkers_cover_the_region(tmp_path: Path, held: str,
		wide: int) -> None:
	"""No length is read out of the ciphertext, and what stands behind it is
	not placed by one."""
	schema = _schema(tmp_path, held, "", "checksum u8 t[2] covers(w) is inet")
	source, resolved, _ = analyse(schema)
	blob  = pack(parse(source), resolved, metadata=True)[0]
	image = load(blob)
	shape = [image.struct_name(index)
	         for index in range(len(image.structs))].index("r")
	said  = report.listing(image, MESSAGE).splitlines()
	assert f"t.covered 6+{wide}" in said, said
	wanted = [line for line in said if line.startswith("t.sum ")]
	assert wanted and wanted == wc._run_driver(
		wc._build_driver(tmp_path, blob, SUM), tmp_path, MESSAGE, shape,
		True), said

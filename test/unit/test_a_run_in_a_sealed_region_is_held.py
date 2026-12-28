"""A `[remaining]` run in a sealed region is held to its `max` and to whole
elements where the region is read, and the walkers measure the region
(26.1822, 26.1823).
"""

from __future__ import annotations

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
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

HEAD = ("target buffer;\nendian big;\n"
        "codec gcm { tag_bytes = 2; nonce_bytes = 2; granularity = byte; "
        "length_preserving; seekable; authenticated; invertible; "
        'deterministic; }\nimpl gcm extern "app_open";\n'
        "codec inet { kernel = ones_complement(width = 16); }\n"
        "impl inet derived;\nstruct two { u8 a; u8 b; }\n")
WAIVED = " [allow_unverified_read]"

SUM = """uint32_t sum = 0;
		const situ_walk_err rc = situ_walk_sum(&image, msg, len, shape,
		                                       first + i, &sum);
		if (rc == SITU_WALK_OK) {
			printf("t.sum %u\\n", (unsigned)sum);
		} else if (rc != SITU_WALK_UNSUPPORTED) {
			printf("t.sum refused\\n");
		}"""


def _struct(run: str, waived: str = "", tag: str = "tag u8 t[2] covers(w)"
		) -> str:
	return (f"struct r {{ u8 nonce[2]; {tag}; sealed w(gcm, nonce = nonce)"
	        f"{waived} {{ {run} }} }}\n")


def _message(held: int) -> bytes:
	return bytes([1, 2, 3, 4]) + bytes([5] * held)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("run, whole, broken", [
	("u8 p[remaining] max 4;", 4, 5),
	("u16 p[remaining] max 2;", 4, 6),
	("u16 p[remaining];", 6, 5),
	("two p[remaining] max 2;", 4, 6),
	("two p[remaining];", 6, 5),
])
def test_the_four_hold_it(tmp_path: Path, run: str, whole: int,
		broken: int) -> None:
	"""The open refuses what breaks the rule, and `validate` does where the
	schema waived the gate."""
	for waived in ("", WAIVED):
		schema = tmp_path / "unit.situ"
		schema.write_text(HEAD + _struct(run, waived), encoding="ascii")
		for name, argv in fourway.build(tmp_path, schema).items():
			good, bad = (fourway.answers(argv, _message(held), tmp_path)
			             .split("-- r\n")[1].splitlines()
			             for held in (whole, broken))
			if waived:
				assert ("validate 0" in good, "validate 1" in bad) \
					== (True, True), (name, good, bad)
			else:
				assert ("w refused=1 opened=1" in good,
				        "w refused=1 opened=0" in bad) \
					== (True, True), (name, good, bad)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_view_says_where_a_run_behind_a_run_starts(
		tmp_path: Path) -> None:
	"""C asked the gate for an offset that takes the view, and the header
	did not compile."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + "struct r { u8 n [max = 2]; u8 d[n]; "
	                  "u8 nonce[2]; sealed w(gcm, nonce = nonce) { u8 k; "
	                  "u8 p[remaining] max 2; } tag u8[2]; }\n",
	                  encoding="ascii")
	for name, argv in fourway.build(tmp_path, schema).items():
		said = [fourway.answers(argv, bytes([1] + [5] * held), tmp_path)
		        for held in (7, 8, 9)]
		assert ["w refused=1 opened=1" in one for one in said] \
			== [True, True, False], (name, said)


@pytest.mark.skipif(wc.COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("run", ["u8 p[remaining];", "u16 p[remaining];",
                                 "two p[remaining];"])
def test_both_walkers_sum_a_sealed_region_to_the_end(tmp_path: Path,
		run: str) -> None:
	"""A tag ahead of the region covered nothing to them. Ciphertext of any
	length is summed: its elements are read once it is opened."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + _struct(run, "",
	                  "checksum u8 t[2] covers(w) is inet"),
	                  encoding="ascii")
	source, resolved, _ = analyse(schema)
	blob  = pack(parse(source), resolved, metadata=True)[0]
	image = load(blob)
	shape = [image.struct_name(index)
	         for index in range(len(image.structs))].index("r")
	drive = wc._build_driver(tmp_path, blob, SUM)
	for held in (0, 4, 5):
		message = _message(held)
		said    = report.listing(image, message).splitlines()
		assert f"t.covered 4+{held}" in said, said
		wanted = [line for line in said if line.startswith("t.sum ")]
		assert wanted and wanted == wc._run_driver(
			drive, tmp_path, message, shape, True), (held, said)


@pytest.mark.parametrize("run, asked", [
	("u8 p[remaining];", False), ("u8 p[remaining] max 4;", True),
	("u16 p[remaining];", True),
])
def test_a_walker_declines_what_it_cannot_judge(tmp_path: Path, run: str,
		asked: bool) -> None:
	"""The image carries no such rule of a region's interior, so a walker
	says nothing of the open, nor of `validate` where it is waived."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + _struct(run)
	                  + _struct(run, WAIVED).replace("struct r", "struct s"),
	                  encoding="ascii")
	source, resolved, _ = analyse(schema)
	said = report.listing(load(pack(parse(source), resolved,
	                                metadata=True)[0]), _message(6))
	gated, waived = said.split("-- r\n")[1].split("-- s\n")
	assert ("opened=" in gated) is not asked, gated
	assert ("validate" in waived) is not asked, waived

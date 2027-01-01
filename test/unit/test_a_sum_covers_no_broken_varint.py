"""A tag's span holds no varint that is cut short or spelled too long
(26.1999).

Both walkers summed one: a width of zero places what follows, and the span
came out whole. XZ's index, whose count is a varint in front of what it counts,
is where they parted from the languages. And C took a longer spelling in a run
the schema counts, in the sum and in `validate`, where the others refused it.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway	# noqa: E402
from situc import pack as packer	# noqa: E402
from situc.layout import solve	# noqa: E402
from situc.parser import parse_text	# noqa: E402
from situc.resolve import resolve	# noqa: E402
from test_walker_c import (	# noqa: E402
	_program_answers, image_for, program)	# noqa: F401
from walker import report	# noqa: E402
from walker.image import load	# noqa: E402

HEAD = """target buffer;
endian little;
codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32 derived;
varint_type v { encoding = leb128; max_bits = 21; }
varint_type m { encoding = leb128; max_bits = 21; minimal; }
struct pair { m a; v b; }
"""

BODIES = {
	"one":      "v n; u8 z;",
	"minimal":  "m n; u8 z;",
	"last":     "u8 k; m n;",
	"run":      "u8 k; v n[k & 3];",
	"spelled":  "u8 k; m n[k & 3]; u8 z;",
	"two":      "m n[2]; v o;",
	"counting": "m n; pair each[n];",
	"padded":   "m n; pair each[n]; pad_to(4);",
}


def _sums(said: str, asked: str = "crc.sum ") -> list[str]:
	return [line.split()[-1] for line in said.splitlines()
	        if line.startswith(asked)]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", BODIES)
def test_the_walkers_sum_what_the_languages_do(
		tmp_path: Path, program: Path,	# noqa: F811
		name: str) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(
		f"{HEAD}struct s {{ authenticated whole {{ {BODIES[name]} }}\n"
		"checksum u8 crc[4] covers(whole) is crc32; }\n", encoding="ascii")
	four  = fourway.build(tmp_path, schema)
	(tmp_path / "unit.img").write_bytes(image_for(schema))
	parsed = parse_text(schema.read_text())
	shapes = resolve(parsed, solve(parsed))
	image  = load(packer.pack(parsed, shapes, metadata=True)[0])
	index  = list(shapes.structs).index("s")
	draw   = random.Random(1999)
	summed = refused = 0
	for _ in range(90):
		message = bytes(draw.choice((0, 1, 1, 2, 3, 0x80, 0x81, 0xFF))
		                for _ in range(draw.randrange(5, 14)))
		told = {language: fourway.answers(command, message, tmp_path)
		        .rpartition("-- s\n")[2] for language, command in four.items()}
		for asked in ("crc.sum ", "validate "):
			said = {language: tuple(_sums(one, asked))
			        for language, one in told.items()}
			assert len(set(said.values())) == 1, (message.hex(), said)
		want = _sums(told["c"])
		walked = report.listing(image, message).rpartition("-- s\n")[2]
		ran = _program_answers(program, tmp_path / "unit.img", message, index)
		lines = [line for line in ran.stdout.splitlines() if "sum" in line]
		if not want:
			continue		# the frame is no view
		assert _sums(walked) == want, (message.hex(), want)
		assert len(lines) == 1 and (
			lines[0].endswith(f"sum = {want[0]}") if want != ["refused"]
			else "sum -- " in lines[0]), (message.hex(), want, lines)
		refused += want == ["refused"]
		summed  += want != ["refused"]
	assert refused > 2 and summed > 2

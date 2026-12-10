"""A length in packed decimal is the number its digits state (26.1396).

`bcd2 t; u8 x[t]` over 0x12 is twelve bytes. C and both walkers said so; C++,
Rust and Python sized `x` by the byte, eighteen, and so did an expression over
one in a nested struct. A digit under ten reads the same either way, which is
what hid it from messages made of small numbers.

And framing in Python asked `self` for a nested discriminant inside a static
function, so `required` raised NameError for any message whose `switch` reads
its header's field (26.1394).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402

SCHEMA = """target buffer;
endian little;
struct inner { bcd2 t; u8 w; }
struct own    { bcd2 t; u8 x[t]; u8 last; }
struct summed { bcd2 t; u8 x[t + 1]; u8 last; }
struct nested { inner held; u8 x[held.t]; u8 last; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("struct, ahead, size", [
	("own", "12", 12), ("summed", "12", 13), ("nested", "1200", 12)])
def test_twelve_is_twelve(struct: str, ahead: str, size: int,
		tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	message = bytes.fromhex(ahead) + b"A" * size + b"\x77" + b"B" * 8
	for name, command in fourway.build(tmp_path, schema).items():
		text  = fourway.answers(command, message, tmp_path)
		lines = text.split(f"-- {struct}\n", 1)[1].split("\n-- ")[0]
		assert f"x len={size} first=65" in lines, (name, lines)
		assert "last 119" in lines, (name, lines)


def test_python_frames_a_switch_over_its_header(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text("""target buffer;
endian little;
struct header { u8 kind; u8 w; }
struct two { u8 a; u8 b; }
struct message {
	header h;
	variant body switch (h.kind) { case 1: two pair; default: u8 one; }
	u8 last;
}
""", encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", "--out", str(tmp_path),
	                str(tmp_path / "unit.situ")],
	               check=True, capture_output=True)
	paths = [str(ROOT / "runtime" / "python"), str(tmp_path)]
	done = subprocess.run([sys.executable, "-c", f"""import sys
sys.path[:0] = {paths!r}
from unit import message
# The header, then two bytes or one as `kind` says, then `last`.
print(message.required(bytes.fromhex("0100aabbcc")),
      message.required(bytes.fromhex("0200aabb")))
"""], capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
	assert done.stdout == "5 4\n"

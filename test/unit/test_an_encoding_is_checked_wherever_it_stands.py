"""`[encoding]` is asked of a run wherever it stands (26.1540).

MQTT's topics found it: text in a variant's arm, of a length the message
states, was checked by C and by nobody else. Behind any member of no fixed
size it was the other way round, C and both walkers taking what the other
three refuse; and 16-bit text there was checked by none of the four. Each
place, with text that is well formed, text that is not, and a length past the
frame, in six readers.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict

PRE  = "u8 m; u8 p[m]; "
UTF8 = "[encoding = utf8]"
WIDE = "[encoding = utf16be]"


def _arm(run: str) -> str:
	return f"switch (k) {{ case 9: u8 other; default: {run}; }}"


#: The struct's body, then good and bad text, and a length past the frame.
PLACES = {
	"first":      (f"u8 n; u8 t[n] {UTF8};", "0161", "01ff", "c861"),
	"behind":     (f"{PRE}u8 n; u8 t[n] {UTF8};", "01ee0161", "01ee01ff",
	               "01eec861"),
	"to_the_end": (f"{PRE}u8 t[remaining] {UTF8};", "01ee61", "01eeff", None),
	"counted":    (f"{PRE}u8 t[1] {UTF8};", "01ee61", "01eeff", "01ee"),
	"arm":        (f"u8 k; u8 n; variant v {_arm(f'u8 t[n] {UTF8}')}",
	               "000161", "0001ff", "00c861"),
	"arm_end":    (f"u8 k; variant v {_arm(f'u8 t[remaining] {UTF8}')}",
	               "0061", "00ff", None),
	"arm_sized":  (f"u8 k; u8 n; variant v[n] {_arm(f'u8 t[remaining] {UTF8}')}"
	               " u8 z;", "00016100", "0001ff00", "00c86100"),
	"arm_behind": (f"{PRE}u8 k; u8 n; variant v {_arm(f'u8 t[n] {UTF8}')}",
	               "01ee000161", "01ee0001ff", "01ee00c861"),
	"wide":       (f"{PRE}u8 n; u16 t[n] {WIDE};", "01ee010061", "01ee01d800",
	               "01eec80061"),
	"wide_arm":   (f"{PRE}u8 k; u8 n; variant v {_arm(f'u16 t[n] {WIDE}')}",
	               "01ee00010061", "01ee0001d800", "01ee00c80061"),
}


def _cases(name: str) -> list[tuple[bytes, str]]:
	_, good, bad, past = PLACES[name]
	cases = [(bytes.fromhex(good), "0"), (bytes.fromhex(bad), "2")]
	if past is not None:
		cases.append((bytes.fromhex(past), "1"))
	if "arm" in name:		# another arm's byte is no text to check
		at = 2 if "behind" in name or "wide" in name else 0
		other = bytearray.fromhex(bad)
		other[at] = 9
		cases.append((bytes(other), "0"))
	return cases


def _schema(tmp_path: Path, name: str) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text("target buffer;\nendian big;\nstruct s { "
	                + PLACES[name][0] + " }\n", encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(PLACES))
def test_four_backends_ask_it(name: str, tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path, name))
	for data, want in _cases(name):
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path).split("-- s\n")[1]
			verdict = [line.split()[1] for line in said.splitlines()
			           if line.startswith("validate ")] or ["1"]
			assert verdict == [want], (one, data.hex())


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name", sorted(PLACES))
def test_both_walkers_ask_it(name: str, tmp_path: Path) -> None:
	blob = image_for(_schema(tmp_path, name))
	for data, want in _cases(name):
		if len(data) < 3 and name == "counted":
			continue		# no view to validate
		assert python_verdict(blob, data, 0) == want, data.hex()
		assert c_verdict(tmp_path, blob, data, 0) == want, data.hex()

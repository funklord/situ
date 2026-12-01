"""What `example/json` accepts whole, Python's `json` accepts too.

The schema frames JSON and says which subset it describes; a superset
it does not say. Until 2026-12-01 a member's `colon` and `sep`, an
element's `sep` and a key's opening quote were bare `u8`s, so
`{"a";1}`, `[1;2]` and `{'a':1}`-shaped documents validated in every
backend while `json.loads` refused them -- and the four readers agreed,
which is why no differential saw it.

Held here against CPython's decoder, which nothing in situ wrote: every
document of a small corpus, and every one-byte change to a structural
byte of it -- a byte outside a string, set to each byte JSON uses as
punctuation and a few it does not -- either is refused, or measured short
of its length, or is a document `json.loads` reads. String content is
left alone: the schema frames a string and does not decode it, and says
so, so `"\\q"` is the reader's to refuse.

No spelling is excepted. A number with a leading zero (`01`, `-01`)
was, until the schema's `number` said `[leading_zeros = refused]`
(26.1205); `scaled` is permissive unless told. Run against the schema
before the separators closed, this test counts 440 of 1783 changed
documents accepted and not JSON.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))

from situc.cli import read_source			# noqa: E402
from situc.codegen.python import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402

DOCUMENTS = [
	b'{"a":1}',
	b'{"a":[1,2],"bb":"x"}',
	b'{ "a" :\n [ 1 , 2 ] , "b":true}',
	b'[{"k":7},{"k":8,"m":[9,[10]]}]',
	b'{"deep":{"er":{"est":[1,2,3]}},"n":null,"f":false}',
	b'[[],{},[{}],{"e":[]}]',
	b'[0,-0,0.5,-0.25,0e3,10,100]',
]

#: What a structural byte is changed to: JSON's punctuation and
#: whitespace, and a few bytes it gives no meaning outside a string.
REPLACEMENTS = b'{}[],:" \n' + b"';x0-"


def _module(tmp: Path) -> ModuleType:
	stem     = "json"
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	path     = tmp / "json_situ.py"
	path.write_text(emit.generate(parsed, resolved, stem).module,
	                encoding="utf-8")
	spec = importlib.util.spec_from_file_location("json_situ", path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _whole(module: ModuleType, data: bytes) -> bool:
	"""Whether situ accepts `data` as one value that is all of it."""
	try:
		view = module.value(module.Message(bytearray(data)), 0, len(data))
		view.validate()
	except module.SituError:
		return False
	return int(view._extent) == len(data)


def _outside_strings(data: bytes) -> list[int]:
	"""Offsets of the bytes no string holds, its quotes included."""
	found, inside, escaped = [], False, False
	for at, byte in enumerate(data):
		if inside:
			if escaped:
				escaped = False
			elif byte == 0x5C:
				escaped = True
			elif byte == 0x22:
				inside = False
				found.append(at)
			continue
		found.append(at)
		inside = byte == 0x22
	return found


def _json_reads(data: bytes) -> bool:
	try:
		json.loads(data)
	except ValueError:
		return False
	return True


def test_every_document_is_accepted(tmp_path: Path) -> None:
	module = _module(tmp_path)
	for data in DOCUMENTS:
		assert _json_reads(data)
		assert _whole(module, data), data


def test_a_spoiled_document_is_not_accepted(tmp_path: Path) -> None:
	module = _module(tmp_path)
	asked = wrong = 0
	found: list[bytes] = []
	for data in DOCUMENTS:
		for at in _outside_strings(data):
			for byte in REPLACEMENTS:
				if byte == data[at]:
					continue
				spoiled = data[:at] + bytes([byte]) + data[at + 1:]
				asked += 1
				if _whole(module, spoiled) and not _json_reads(spoiled):
					wrong += 1
					if len(found) < 8:
						found.append(spoiled)
	assert asked > 1000, asked
	assert not wrong, f"{wrong} of {asked} accepted and not JSON: {found}"


def test_a_leading_zero_is_refused(tmp_path: Path) -> None:
	"""JSON's integer part, worked by hand: a zero opening it is all of
	it (26.1205)."""
	module = _module(tmp_path)
	for data in (b"[01]", b"[-01]", b"[00.5]", b"[00]", b'{"a":007}'):
		assert not _json_reads(data), data
		assert not _whole(module, data), data
	for data in (b"[0]", b"[-0]", b"[0.5]", b"[0e3]", b"[10]"):
		assert _json_reads(data), data
		assert _whole(module, data), data

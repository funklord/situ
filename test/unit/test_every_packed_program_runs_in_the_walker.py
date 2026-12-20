"""Every `let` and message program the packer encodes runs in the walker.

The walker's report catches `VmError` around a `let` and a `when`, and with
reason: a program this image cannot answer is left out rather than guessed
at. But the packer records what it cannot encode, so a program in the image
that raises `VmError` is the walker lacking an operator the packer emits --
and the catch made that silent. Every `let` that compares numbers was such a
program from 26.1079 to 26.1431, and neither walker computed one, with
nothing to say so; no corpus schema had one, which is why nothing failed.
(A token test, `member == set.arm`, is `SPELLS` and always ran.)

So every corpus schema's programs are run over random messages, and a
`VmError` fails here. `Refused` is an answer about the bytes and is fine.

A rule over a run is walked by `walker.report`, which installs the walk in
`walker.walk` as it loads. Run alone this test loaded no report, and every
schema with such a rule failed here for the walker lacking what it has;
in a whole suite another test had loaded it first.
"""

from __future__ import annotations

import random

import pytest

from every_schema import SCHEMAS, ids
from fourway import draw
from situc import pack as packer
from situc.cli import analyse
from situc.parser import parse
from walker import report as _report	# noqa: F401 -- walks a rule's run
from walker import vm
from walker.image import _string_at, load
from walker.walk import Refused, Unplaceable, Unsupplied, _evaluate, acquire

#: Messages drawn per struct: enough that most structs are acquired once.
DRAWS = 12


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_no_program_needs_an_operator_the_walker_lacks(path) -> None:  # type: ignore[no-untyped-def]
	source, resolved, _ = analyse(path)
	image = load(packer.pack(parse(source), resolved, metadata=True)[0])
	owners = {held.owner for held in image.lets} \
		| {held.owner for held in image.messages}
	programs = [(held.owner, held.name, held.code) for held in image.lets] \
		+ [(held.owner, held.name, held.code) for held in image.messages]
	rng = random.Random(f"{path.name}-26.1431")
	lacking: list[str] = []
	for shape in sorted(owners):
		for _ in range(DRAWS):
			try:
				view = acquire(image, draw(rng), shape)
			except (Refused, Unplaceable, Unsupplied, vm.VmError):
				continue
			for owner, name, code in programs:
				if owner != shape:
					continue
				try:
					_evaluate(view, code)
				except Refused:
					pass
				except vm.VmError as why:
					lacking.append(f"{_string_at(image.strings, name)}: {why}")
	assert not lacking, sorted(set(lacking))


def test_a_comparing_let_is_one_of_them(tmp_path) -> None:  # type: ignore[no-untyped-def]
	"""The guard above can fail: with comparisons taken out of the walker's
	named-value arithmetic, a `let` that compares raises again."""
	schema = tmp_path / "c.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct c { u8 a; let u8 small = a < 3; }\n",
	                  encoding="ascii")
	source, resolved, _ = analyse(schema)
	image = load(packer.pack(parse(source), resolved, metadata=True)[0])
	view = acquire(image, bytes([2]), 0)
	assert _evaluate(view, image.lets[0].code) == 1
	saved = dict(vm.COMPARE)
	vm.COMPARE.clear()
	try:
		with pytest.raises(vm.VmError):
			_evaluate(view, image.lets[0].code)
	finally:
		vm.COMPARE.update(saved)

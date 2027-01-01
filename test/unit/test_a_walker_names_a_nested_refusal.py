"""The Python walker names a refusal made inside a nested struct (26.1237).

`report.failed_check` names the check that refused from what the walk
recorded on its way out, and the walk handed nothing down to a nested
struct, an arm, or an element of a run: a refusal made in one recorded no
identity, and the answer was CANNOT_SAY. The C walker named the inner
check. Over the corpus's vectors, each cut by a byte and with each of its
first 24 bytes flipped, 315 of 1325 refusals were CANNOT_SAY here. Handing
the record down names 260 of them and finds 24 to be a nested `when`
(BY_MESSAGE, which names no member); the last 31 were a bare BOUNDS or
VERSION from an arm, which the C walker names as the variant's, and so
does this now. The identity comparison in `test_walker_c` skips
CANNOT_SAY, which is how none of it was compared -- an intersection
hiding what one side omits.

Held here without a compiler: every refusal over that population is named.
Against the C walker, all 1300 the two can be asked agreed when the change
was made; `test_walker_c`'s identity comparison now reaches them, and the
pcapng case below is pinned in both.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from every_schema import ROOT
from situc.cli import read_source
from situc.codegen.c.vectors import parse_vectors
from situc.diagnostics import Source
from situc.parser import parse
from test_walker_c import (COMPILER, WHY, _build_driver, argued_by_index,
                           c_why, image_for)
from walker import report
from walker.image import load
from walker.walk import Refused, Unplaceable, Unsupplied, acquire


def _mutants(data: bytes) -> list[bytes]:
	return [data[:-1]] + [data[:at] + bytes([data[at] ^ 0xFF]) + data[at + 1:]
	                      for at in range(min(len(data), 24))]


def test_every_refusal_over_the_corpus_is_named() -> None:
	refused = 0
	unnamed: list[str] = []
	# Not judged at all, which is no refusal: OpenType's layout tables nest
	# past the eight levels a walker follows, valid ones too (26.1923).
	unjudged: set[str] = set()
	for vectors in sorted(ROOT.glob("example/*/*.vectors")):
		schema = vectors.with_suffix(".situ")
		if not schema.exists():
			continue
		cases = [case for case in parse_vectors(read_source(vectors))
		         if case.data]
		if not cases:
			continue
		image  = load(image_for(schema))
		names  = [struct.name for struct in parse(Source(
			str(schema), schema.read_text(encoding="ascii"))).structs()]
		argued = argued_by_index(schema)
		for case in cases:
			if case.struct not in names:
				continue
			which  = names.index(case.struct)
			handed = argued[which] if which < len(argued) else []
			for message in _mutants(bytes(case.data)):
				try:
					said = report.failed_check(
						image, acquire(image, message, which, handed), which)
				except (Refused, Unplaceable, Unsupplied):
					continue
				if said in (report.CLEAN, report.BY_MESSAGE):
					continue
				if said == report.CANNOT_SAY and report._validate(
						image, acquire(image, message, which, handed),
						which) is None:
					unjudged.add(schema.stem)
					continue
				refused += 1
				if said == report.CANNOT_SAY:
					unnamed.append(f"{schema.stem} {case.struct} {message.hex()}")
	assert not unnamed, f"{len(unnamed)} refusals unnamed: {unnamed[:5]}"
	# Past the eight structs this walker follows, which a build of C's may
	# raise: a dex class's annotations, through what is `placed` there.
	assert unjudged == {"dex", "opentype"}, unjudged
	# The population: a sweep that reached no refusal names every one.
	assert refused > 1000, f"only {refused} refusals asked"


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_name_the_pad_inside_pcapng_s_packet(
		tmp_path: Path) -> None:
	"""26.1236's message: the refusal is the packet's pad, two levels down,
	and both walkers name it."""
	schema = ROOT / "example" / "pcapng" / "pcapng.situ"
	blob   = image_for(schema)
	image  = load(blob)
	names  = [struct.name for struct in parse(Source(
		str(schema), schema.read_text(encoding="ascii"))).structs()]
	which  = names.index("block")
	data   = bytes.fromhex("060000002d000000" + "00" * 12 + "2d" + "00" * 10
	                       + "b7" * 24 + "00" * 10 + "02" + "00" * 7
	                       + "080000" + "000010")
	# `image_for` packs no names, so a member is spelled by its index; the
	# index is the pad's, read from an image that carries them.
	from situc.layout import solve
	from situc.pack import pack
	from situc.resolve import resolve
	parsed = parse(Source(str(schema), schema.read_text(encoding="ascii")))
	pad    = load(pack(parsed, resolve(parsed, solve(parsed)), metadata=True)[0]) \
		.placement_names.index("enhanced_packet.<pad>")
	said = report.failed_check(image, acquire(image, data, which, []), which)
	assert said == (f"placement[{pad}]", "zero_run")
	drive = _build_driver(tmp_path, blob, WHY)
	assert c_why(tmp_path, blob, data, which, drive) == said


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_name_a_refused_follow(tmp_path: Path) -> None:
	"""26.1486: a `follow`'s chain refused was CANNOT_SAY in this walker
	and named nothing in the C walker -- no check row carries it, so the
	walk recorded none. Both name it now, `follow` on the run followed.

	The corpus sweep above found it: dnsname's name with its first byte
	flipped to `f6` is a pointer to 0x366c, past itself."""
	schema = ROOT / "example" / "dnsname" / "dnsname.situ"
	blob   = image_for(schema)
	image  = load(blob)
	names  = [struct.name for struct in parse(Source(
		str(schema), schema.read_text(encoding="ascii"))).structs()]
	which  = names.index("name")
	from situc.layout import solve
	from situc.pack import pack
	from situc.resolve import resolve
	parsed = parse(Source(str(schema), schema.read_text(encoding="ascii")))
	run    = load(pack(parsed, resolve(parsed, solve(parsed)),
	                   metadata=True)[0]).placement_names.index("name.labels")
	drive  = _build_driver(tmp_path, blob, WHY)
	for data in (bytes.fromhex("f66c6f63616c686f737400"),	# forward
	             bytes.fromhex("c000")):			# itself
		said = report.failed_check(image, acquire(image, data, which, []),
		                           which)
		assert said == (f"placement[{run}]", "follow"), (data.hex(), said)
		assert c_why(tmp_path, blob, data, which, drive) == said
	# And a name that is whole is clean in both.
	data = bytes.fromhex("096c6f63616c686f737400")
	assert report.failed_check(image, acquire(image, data, which, []),
	                           which) == report.CLEAN

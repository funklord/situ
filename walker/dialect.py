"""Where two readers of one format part ways (decision 0071).

`situ-walk dialect left.image right.image`, over two images `situc pack
--metadata` wrote: the walker consumes images and `situc` never walks
one (0026, as amended), so the comparison lives here.

A schema states one agreed reading of the bytes. Deployed formats have
several: a proxy and the server behind it, a lax parser and a strict one,
two vendors of one protocol. Each reads the same field by its own
definition, and the failures that matter live exactly where they part --
a request one side frames as one message and the other as two, a number
one side takes and the other refuses. A situ schema can state each side's
reading, since a dialect is just a description; this module asks the two
the same bytes and reports where they answer differently.

**Two kinds of disagreement, and the second is the dangerous one.**

- *acceptance*: one dialect takes the bytes and the other refuses them.
  Ordinary between a lax reader and a strict one, and a hazard only where
  the lax one stands in front.
- *meaning*: both take the bytes and read something different out of
  them -- a length, a value, which arm is present. Neither side can see
  it from where it stands, which is what makes it the smuggling case.

**The reading is the walker's listing** (`walker/report.py`), the same
canonical lines the six-reader differential compares. Lines are matched
by what they name, and only lines both dialects render are compared: a
member one dialect describes and the other does not is a difference of
description, which `situc diff` and `situc wire` answer, not a
disagreement about the bytes.

**The inputs are the caller's vectors and seeded mutations of them.**
A nearly right message reaches what neither random nor valid bytes do --
a digit inserted, a length cut, a byte from elsewhere in the corpus. The
seed is fixed, so a run is reproducible and a found input is re-found.
Each disagreement is shrunk to as few bytes as still show it, since the
interesting part of a smuggled request is short.

This is a search and not a proof: no disagreement found means none in
what was tried, and the report says how much that was.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from walker.image import Image
from walker.report import listing_of

ACCEPTANCE = "acceptance"
MEANING    = "meaning"

#: How many inputs a shrink may try per disagreement: enough to cut a
#: few hundred bytes to the handful that matter, and bounded so that one
#: slow schema cannot make the command run unbounded.
SHRINK_TRIES = 4000


@dataclass(frozen=True)
class Reading:
	"""What one dialect says about one buffer, for one struct."""

	accepted: bool
	verdict:  str                      # the line that decided `accepted`
	lines:    dict[tuple[str, int], str]


@dataclass(frozen=True)
class Disagreement:
	struct: str
	kind:   str
	data:   bytes
	left:   str                        # what the first dialect said
	right:  str                        # and the second


class Dialect:
	"""One reader's description, as a packed image with its names."""

	def __init__(self, image: Image) -> None:
		self.image = image

	def names(self) -> list[str]:
		return list(self.image.struct_names)

	def read(self, data: bytes, struct: str) -> Reading:
		return _reading(listing_of(self.image, data,
		                           self.image.struct_names.index(struct)))


def vector_bytes(text: str) -> list[bytes]:
	"""The messages of a vectors file, and nothing else of it.

	The format's reader is `situc`'s (`codegen/c/vectors.py`), which the
	walker may not import; a seed needs only each case's bytes -- a line
	that is not indented, after `<struct> <case-name>` -- so this reads
	those and leaves the expectations to `situc verify`."""
	found: list[bytes] = []
	for raw in text.splitlines():
		line = raw.split("//")[0].split("#")[0].rstrip()
		if not line.strip() or line[0].isspace():
			continue
		parts = line.split()
		if len(parts) >= 3:
			found.append(bytes.fromhex("".join(parts[2:])))
	return found


def _reading(lines: Sequence[str]) -> Reading:
	keyed: dict[tuple[str, int], str] = {}
	seen:  dict[str, int] = {}
	verdict, accepted = "accepted", True
	for line in lines:
		if line in ("no-view", "needs-arguments"):
			return Reading(False, line, {})
		key = line.split(" ", 1)[0]
		if key == "validate":
			verdict  = line
			accepted = line == "validate 0"
			continue
		nth = seen.get(key, 0)
		seen[key] = nth + 1
		keyed[(key, nth)] = line
	return Reading(accepted, verdict, keyed)


def classify(left: Reading, right: Reading
		) -> tuple[str, str, str] | None:
	"""The kind of disagreement and what each side said, or None."""
	if left.accepted != right.accepted:
		return ACCEPTANCE, left.verdict, right.verdict
	if not left.accepted:
		return None
	for key in left.lines:
		if key in right.lines and left.lines[key] != right.lines[key]:
			return MEANING, left.lines[key], right.lines[key]
	return None


def mutants(seeds: Sequence[bytes], count: int, seed: int) -> Iterable[bytes]:
	"""`count` nearly right inputs grown from `seeds`, deterministically."""
	rng  = random.Random(seed)
	pool = b"".join(seeds) or bytes(range(256))
	for _ in range(count):
		held = bytearray(rng.choice(seeds) if seeds else b"")
		for _ in range(rng.randrange(1, 4)):
			kind = rng.randrange(6)
			if kind == 0 and held:
				held[rng.randrange(len(held))] = rng.randrange(256)
			elif kind == 1 and held:
				at = rng.randrange(len(held))
				del held[at:at + rng.randrange(1, 4)]
			elif kind == 2:
				held.insert(rng.randrange(len(held) + 1),
				            pool[rng.randrange(len(pool))])
			elif kind == 3 and held:
				at = rng.randrange(len(held))
				held[at] = (held[at] + rng.choice((1, 255))) & 0xFF
			elif kind == 4 and held:
				# A byte said twice: the zero before a digit, the
				# doubled separator, the repeated header line.
				at = rng.randrange(len(held))
				held.insert(at, held[at])
			elif held:
				del held[rng.randrange(len(held) + 1):]
		yield bytes(held)


def shrink(data: bytes, still: Callable[[bytes], bool]) -> bytes:
	"""As few bytes as `still` holds for: runs removed, halving down to
	single bytes, until nothing more can go or the tries run out."""
	tries = 0
	width = max(1, len(data) // 2)
	while width >= 1:
		at, cut = 0, False
		while at < len(data):
			tries += 1
			if tries > SHRINK_TRIES:
				return data
			shorter = data[:at] + data[at + width:]
			if still(shorter):
				data, cut = shorter, True
			else:
				at += width
		if not cut:
			width //= 2
	return data


@dataclass
class Report:
	left_path:  str
	right_path: str
	structs:    list[str]
	tried:      int
	found:      list[Disagreement]
	# Inputs either side opened, per struct: a struct neither ever read
	# was compared on nothing, and its silence is no agreement.
	opened:     dict[str, int] = field(default_factory=dict)
	needs:      list[str]      = field(default_factory=list)

	def unread(self) -> list[str]:
		return [name for name in self.structs
		        if not self.opened.get(name) and name not in self.needs]


def compare(left: Dialect, right: Dialect, inputs: Iterable[bytes],
		structs: Sequence[str]) -> Report:
	"""Every struct asked every input once; the first disagreement of each
	(struct, kind) pair is kept and shrunk."""
	found: dict[tuple[str, str], Disagreement] = {}
	opened = dict.fromkeys(structs, 0)
	needs: set[str] = set()
	tried = 0
	for data in inputs:
		tried += 1
		for struct in structs:
			left_read  = left.read(data, struct)
			right_read = right.read(data, struct)
			if "needs-arguments" in (left_read.verdict, right_read.verdict):
				needs.add(struct)
			elif _opened(left_read) or _opened(right_read):
				opened[struct] += 1
			said = classify(left_read, right_read)
			if said is None or (struct, said[0]) in found:
				continue
			kind = said[0]

			def still(candidate: bytes, struct: str = struct,
			          kind: str = kind) -> bool:
				again = classify(left.read(candidate, struct),
				                 right.read(candidate, struct))
				return again is not None and again[0] == kind

			small = shrink(data, still)
			again = classify(left.read(small, struct),
			                 right.read(small, struct))
			assert again is not None
			found[(struct, kind)] = Disagreement(struct, kind, small,
			                                     again[1], again[2])
	order = sorted(found.values(),
	               key=lambda one: (one.kind != MEANING, one.struct))
	return Report("", "", list(structs), tried, order, opened,
	              [name for name in structs if name in needs])


def _opened(reading: Reading) -> bool:
	return reading.verdict not in ("no-view", "needs-arguments")


def render(report: Report) -> str:
	lines = [f"dialects: {report.left_path} | {report.right_path}",
	         f"structs compared: {', '.join(report.structs)}",
	         f"inputs tried: {report.tried}"]
	if report.needs:
		lines.append(f"not read, needs arguments: {', '.join(report.needs)}")
	if report.unread():
		lines.append(f"not read, no input opened: {', '.join(report.unread())}")
	if not report.found:
		lines.append("no disagreement in what was tried")
		return "\n".join(lines) + "\n"
	for one in report.found:
		lines.append("")
		lines.append(f"{one.kind}: {one.struct}  bytes {one.data.hex() or '(none)'}"
		             f"  {_printable(one.data)}")
		lines.append(f"  {report.left_path}: {one.left}")
		lines.append(f"  {report.right_path}: {one.right}")
	return "\n".join(lines) + "\n"


def _printable(data: bytes) -> str:
	if data and all(32 <= byte < 127 for byte in data):
		return repr(data.decode("ascii"))
	return ""


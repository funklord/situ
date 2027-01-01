"""The embedded walker, held to the Python one (0035).

The C walker is the walker decision 0026 was argued from -- a device whose
framing changes without a firmware rebuild -- and the Python one is the
fifth column of the differential check. So the check that matters is that
they agree: two independent readers of one image over the same bytes, which
is the same argument the four backends are held to.

What this build of the C walker does not render is refused by name, and the
tests assert the refusals as well as the answers. A walker that returned a
number for a member it could not place would be returning a wrong length
that reads exactly like a right one.
"""

from __future__ import annotations

import functools
import re
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from pathlib import Path

import pytest

import random

from every_schema import ROOT, SCHEMAS, ids
from fourway import LONGEST, draw
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse
from situc.resolve import resolve
from situc.diagnostics import Source
from walker.image import load
from walker import report, walk
from walker.image import NONE, Image
from walker.walk import (Refused, Unplaceable, Unsupplied, acquire,
                         offset_bits, read_bytes, read_scalar,
                         size_bits)

COMPILER = shutil.which("cc") or shutil.which("gcc")
WALKER   = ROOT / "walker" / "c"

#: The same flags `make test-c` builds generated code with. An embedded
#: walker that needs a relaxed warning set is one nobody can put in a build.
WARNINGS = ("-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wconversion", "-Wsign-conversion")

DRIVER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "situ_walk.h"

SHOW
int main(int argc, char **argv)
{
	static uint8_t img[65536];
	uint8_t       *msg;

	(void)show;	/* the width ask has no value to print */

	if (argc < 3) {
		return 2;
	}

	FILE *f = fopen(argv[1], "rb");
	if (!f) {
		return 2;
	}
	const size_t n = fread(img, 1, sizeof img, f);
	fclose(f);

	/* Poisoned before opening, in every case this file runs. A caller
	 * declares this struct on the stack, and `situ_walk_open` is what has to
	 * leave every table it did not find reading as empty -- it did not, and
	 * an image with no varint section searched whatever was there. A zero
	 * stack is not a test of that. */
	situ_walk_image image;
	memset(&image, 0xAA, sizeof image);
	if (situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK) {
		printf("malformed\\n");
		return 1;
	}

	/* Exactly the message, which is the differ's driver's answer to the
	 * same question (26.317): a fixed buffer with the message at the front
	 * hands an accessor a tail of slack, and a read past the frame that
	 * lands there is a valid read of a valid object.
	 *
	 * Here it was worse than blind. `msg` was a 512-byte static with
	 * `img` 32 bytes behind it, the draw this file's corpus tests deal
	 * reaches 1196 bytes, and the loop had no bound -- so a long draw
	 * wrote over the IMAGE the walk was about to read, and the twelfth
	 * packet of the identity deal is 1019 bytes (26.718). */
	uint32_t len = (uint32_t)(strlen(argv[2]) / 2u);

	msg = (uint8_t *)malloc(len != 0u ? len : 1u);
	if (msg == NULL) {
		return 2;
	}
	len = 0;
	for (const char *p = argv[2]; p[0] && p[1]; p += 2) {
		char pair[3];
		pair[0] = p[0];
		pair[1] = p[1];
		pair[2] = 0;
		msg[len++] = (uint8_t)strtoul(pair, NULL, 16);
	}

	/* Which struct, because the first one in an image is whichever the
	 * packer put there and a run's *container* is the interesting one. */
	const uint32_t shape = (argc > 3) ? (uint32_t)strtoul(argv[3], NULL, 10)
	                                  : 0u;

	/* The struct's `parameter` arguments, positionally, after the shape:
	 * the values the backends' drivers hand an argued struct (26.1051), so
	 * the two walks compare it rather than skipping it (26.1104). */
	int64_t  args[16];
	uint32_t argn = 0u;
	for (int a = 4; a < argc && argn < 16u; a++) {
		args[argn++] = (int64_t)strtoll(argv[a], NULL, 10);
	}
	if (argn > 0u && situ_walk_acquire(&image, shape, args, argn)
	                != SITU_WALK_OK) {
		free(msg);
		return 1;
	}

	uint32_t first = 0;
	uint32_t count = 0;
	if (situ_walk_members(&image, shape, &first, &count) != SITU_WALK_OK) {
		free(msg);
		return 1;
	}
	for (uint32_t i = 0; i < count; i++) {
		ASK
	}
	free(msg);
	return 0;
}
"""

#: Print one value the way its own placement says to read it. A value comes
#: back sign-extended through a `uint64_t`, so `-2` and 18446744073709551614
#: are the same answer and only `SITU_WALK_SIGNED` says which -- printing it
#: unsigned reported a disagreement with the Python walk that was not there.
SHOW = """static void show(const situ_walk_placement *held, uint64_t value,
                 const char *end)
{
	if ((held->flags & SITU_WALK_SIGNED) != 0u) {
		printf("%lld%s", (long long)value, end);
	} else {
		printf("%llu%s", (unsigned long long)value, end);
	}
}
"""

#: Every accessor, asked of one ARM, in a line of fixed shape.
#:
#: The shape is fixed on purpose and no field is chosen by a dispatch. The
#: differ picks one question per arm from a member's kind, and reproducing
#: that choice here would compare two dispatches before comparing any
#: answer -- so each accessor is asked and prints its own answer or `-`,
#: and a disagreement about WHICH question an arm should get shows up as a
#: field differing rather than as a line nobody emitted.
#:
#: Keyed by placement index rather than by name: names live in the image's
#: optional tail and a device omits them, so the index is the one thing
#: both walkers always have.
ARMS = """uint32_t arm_count = 0;
		if (situ_walk_arms(&image, first + i, &arm_count) != SITU_WALK_OK) {
			continue;
		}
		for (uint32_t a = 0; a < arm_count; a++) {
			situ_walk_arm arm;
			if (situ_walk_arm_at(&image, first + i, a, &arm)
					!= SITU_WALK_OK) {
				return 1;
			}
			/* `default:` matches whatever matched nothing and `default:
			 * error` matches nothing at all, so neither names a case value
			 * to compare a discriminant against. The Python walk drops both
			 * on the same test. */
			if ((arm.flags & (SITU_WALK_ARM_DEFAULT | SITU_WALK_ARM_ERROR))
					!= 0u || arm.chosen == SITU_WALK_NONE) {
				continue;
			}

			situ_walk_placement sel;
			uint64_t            which  = 0;
			int                 picked = 0;
			const uint8_t      *run    = NULL;
			uint32_t            bytes  = 0;
			if (situ_walk_placement_at(&image, arm.selects, &sel)
					== SITU_WALK_OK
					&& (sel.array_count != SITU_WALK_NONE
					    || sel.size_code != SITU_WALK_NONE)
					&& situ_walk_bytes(&image, msg, len, shape, arm.selects,
					                   &run, &bytes) == SITU_WALK_OK
					&& bytes <= 8u) {
				/* A byte-run enum selects as its word, first byte most
				 * significant (26.1468); `walk.discriminant`. */
				for (uint32_t b = 0; b < bytes; b++) {
					which = (which << 8) | run[b];
				}
				picked = which == (uint64_t)arm.when;
			} else if (situ_walk_placement_at(&image, arm.selects, &sel)
					== SITU_WALK_OK
					&& situ_walk_read(&image, msg, len, shape, arm.selects,
					                  &which) == SITU_WALK_OK) {
				/* A value comes back sign-extended through a `uint64_t`, so
				 * the comparison has to know which it is looking at -- the
				 * same reason `show` exists. */
				picked = ((sel.flags & SITU_WALK_SIGNED) != 0u)
				         ? ((int64_t)which == arm.when)
				         : (which == (uint64_t)arm.when);
			}

			printf("arm%u ok=%d", arm.chosen, picked);
			if (!picked) {
				printf("\\n");
				continue;
			}

			situ_walk_placement held;
			if (situ_walk_placement_at(&image, arm.chosen, &held)
					!= SITU_WALK_OK) {
				return 1;
			}

			uint64_t value = 0;
			if (situ_walk_read(&image, msg, len, shape, arm.chosen, &value)
					== SITU_WALK_OK) {
				printf(" read=");
				show(&held, value, "");
			} else {
				printf(" read=-");
			}

			const uint8_t *raw = NULL;
			uint32_t       n   = 0;
			if (situ_walk_bytes(&image, msg, len, shape, arm.chosen, &raw, &n)
					== SITU_WALK_OK) {
				printf(" bytes=%u", n);
			} else {
				printf(" bytes=-");
			}

			uint32_t held_count = 0;
			if (situ_walk_count(&image, msg, len, shape, arm.chosen,
			                    &held_count) == SITU_WALK_OK) {
				uint64_t zero = 0;
				printf(" count=%u", held_count);
				if (held_count > 0u
						&& situ_walk_element(&image, msg, len, shape,
						                     arm.chosen, 0u, &zero)
						   == SITU_WALK_OK) {
					printf(" elem0=");
					show(&held, zero, "");
				} else {
					printf(" elem0=-");
				}
			} else {
				printf(" count=- elem0=-");
			}

			/* `situ_walk_scan` takes an absolute offset where the Python one
			 * derives it, so the driver derives it the same way and declines
			 * a member that does not start on a byte -- which is what the
			 * Python scan's own guard does. */
			uint32_t off = 0;
			if (situ_walk_offset_bits(&image, msg, len, shape, arm.chosen,
			                          &off) == SITU_WALK_OK
					&& (off % 8u) == 0u) {
				uint32_t content = 0;
				int      term    = 0;
				uint32_t took    = 0;
				if (situ_walk_scan(&image, msg, len, arm.chosen, off / 8u,
				                   &content, &term, &took) == SITU_WALK_OK) {
					printf(" scan=%u/%d/%u", content, term, took);
				} else {
					printf(" scan=-");
				}
			} else {
				printf(" scan=-");
			}
			printf("\\n");
		}"""


#: The value read: what a caller asks a member for.
VALUES = """uint64_t value = 0;
		situ_walk_placement held;
		if (situ_walk_placement_at(&image, first + i, &held) != SITU_WALK_OK) {
			return 1;
		}
		if (situ_walk_read(&image, msg, len, shape, first + i, &value)
				== SITU_WALK_OK) {
			show(&held, value, "\\n");
		} else {
			printf("refused\\n");
		}"""

#: A run's elements, as `count:e0,e1,...`. The third quantity the walk
#: computes and the one a caller of a run actually wants: `situ_walk_read`
#: refuses a run because it has no single value, which says nothing about the
#: values it does have.
ELEMENTS = """uint32_t n = 0;
		situ_walk_placement held;
		if (situ_walk_placement_at(&image, first + i, &held) != SITU_WALK_OK) {
			return 1;
		}
		if (situ_walk_count(&image, msg, len, shape, first + i, &n)
				!= SITU_WALK_OK) {
			printf("refused\\n");
			continue;
		}
		printf("%u:", n);
		for (uint32_t e = 0; e < n; e++) {
			uint64_t one = 0;
			const char *end = (e + 1 == n) ? "" : ",";
			if (situ_walk_element(&image, msg, len, shape, first + i, e, &one)
					== SITU_WALK_OK) {
				show(&held, one, end);
			} else {
				printf("refused%s", end);
			}
		}
		printf("\\n");"""

#: The width, in bytes. A member the walk declines to *value* still has an
#: extent, and the extent is what places everything after it -- so a walker
#: can agree about every value in a struct and still disagree about the
#: struct. The delimiter scan is an answer this asks for directly rather than
#: inferring from the next member's offset, which says nothing about the
#: last member.
WIDTHS = """uint32_t bits = 0;
		if (situ_walk_size_bits(&image, msg, len, shape, first + i, &bits)
				== SITU_WALK_OK) {
			printf("%u\\n", bits / 8u);
		} else {
			printf("refused\\n");
		}"""

#: A `tlv` region's item count and an `indexed` region's entry count -- the
#: two `situ_walk_count` does not answer, being about a counted run. Both in
#: one ask because a struct has at most one of them and the probe stays one
#: line per member.
REGION_COUNTS = """uint32_t n = 0;
		if (situ_walk_tlv_count(&image, msg, len, shape, first + i, &n)
				== SITU_WALK_OK) {
			printf("tlv=%u\\n", n);
		} else if (situ_walk_index_count(&image, msg, len, shape, first + i, &n)
				== SITU_WALK_OK) {
			printf("indexed=%u\\n", n);
		} else {
			printf("refused\\n");
		}"""

#: Where a member starts, in bytes. The width probe above cannot see this:
#: a chain that overshoots a short frame and one that stops at it produce the
#: same widths, and differ only in the offset they hand the member after.
OFFSETS = """uint32_t bits = 0;
		if (situ_walk_offset_bits(&image, msg, len, shape, first + i, &bits)
				== SITU_WALK_OK) {
			printf("%u\\n", bits / 8u);
		} else {
			printf("refused\\n");
		}"""

#: An endian marker's verdict: whether its field, read big-endian, equals the
#: `little` sentinel. A non-marker member refuses, which is the same shape as
#: every other probe -- what this build declines is part of what it says.
MARKERS = """uint32_t little = 0;
		if (situ_walk_marker(&image, msg, len, shape, first + i, &little)
				== SITU_WALK_OK) {
			printf("little=%u\\n", little);
		} else {
			printf("refused\\n");
		}"""

#: A tag's presence: whether its span is inside the frame. The caller runs
#: the verification algorithm; the walker only says the bytes are there, which
#: is exactly what `situ_walk_bytes` answers. A non-tag member refuses, so the
#: two walkers' lists line up member for member.
TAGS = """situ_walk_placement held;
		if (situ_walk_placement_at(&image, first + i, &held) != SITU_WALK_OK) {
			return 1;
		}
		if ((held.flags & SITU_WALK_IS_TAG) == 0u) {
			printf("refused\\n");
			continue;
		}
		const uint8_t *at = NULL;
		uint32_t       n  = 0;
		if (situ_walk_bytes(&image, msg, len, shape, first + i, &at, &n)
				== SITU_WALK_OK) {
			printf("present=1\\n");
		} else {
			printf("present=0\\n");
		}"""

#: A sealed region's gate, and the interior it opens. The gate's own verdict
#: does not depend on the bytes -- situ guards them, the caller runs the
#: cipher -- so `refused=1 opened=1` is constant; what is worth comparing is
#: the scalars *inside*, the half a tag exists to protect, read through the
#: gate. A non-gate member refuses, so the two walkers line up.
GATES = """uint32_t opened = 0, refused = 0;
		if (situ_walk_gate(&image, first + i, &opened, &refused)
				!= SITU_WALK_OK) {
			printf("refused\\n");
			continue;
		}
		printf("refused=%u opened=%u\\n", refused, opened);
		uint32_t ord = 0, inside = 0;
		while (situ_walk_gated(&image, first + i, ord, &inside)
				== SITU_WALK_OK) {
			uint64_t value = 0;
			situ_walk_placement ih;
			if (situ_walk_placement_at(&image, inside, &ih) != SITU_WALK_OK) {
				return 1;
			}
			if (situ_walk_read(&image, msg, len, shape, inside, &value)
					== SITU_WALK_OK) {
				show(&ih, value, "\\n");
			} else {
				printf("refused\\n");
			}
			ord++;
		}"""


def image_for(path: Path) -> bytes:
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	return pack(schema, resolved)[0]


def shape_named(path: Path, name: str) -> int:
	"""The index of a struct in `image_for`'s blob, asked rather than counted.

	That blob is packed without metadata, so it carries no names; this packs
	the same schema WITH them and looks the name up. The index transfers,
	because metadata adds sections rather than reordering one.

	Written after a hard-coded 11 quietly became a different struct. A schema
	gained a struct above `constrained`, every index below it shifted, and
	the two walkers went on agreeing with each other perfectly -- what failed
	was only the expectation about WHICH struct was being asked, which is a
	wrong-population read wearing a disagreement's clothes.
	"""
	return shape_named_text(path.read_text(encoding="ascii"), name,
	                        str(path))


def shape_named_text(text: str, name: str, whence: str = "inline.situ") -> int:
	"""`shape_named` for a schema written into this file rather than on disk.

	The inline schemas here go through `packed_text`, which has no path to
	hand `shape_named`, and counting the structs by hand is the hard-coded 11
	above."""
	source   = Source(whence, text)
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	return load(pack(schema, resolved, metadata=True)[0]).struct_names.index(name)


def python_answers(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		try:
			found.append(str(read_scalar(view, index)))
		except Refused:
			found.append("refused")
	return found


def python_widths(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		try:
			found.append(str(size_bits(view, index) // 8))
		except (Refused, Unplaceable):
			found.append("refused")
	return found


#: The `img` array every driver in this file declares. The drivers read the
#: image with `fread(img, 1, sizeof img, f)` and pass what they got to
#: `situ_walk_open` -- and a truncated image is not a malformed one, since
#: the tables it finds are the ones the header points at and a header near
#: the front still points at them. So an image past this would be compared
#: against in silence.
#:
#: 65536 against a largest corpus image of 45538 bytes -- `edges.situ`
#: packed WITH metadata, which several tests here need for struct names;
#: `image_for` packs without and gives 31202. So the headroom is a factor
#: of 1.44 rather than the 2.1 the smaller figure suggests, on the file
#: this project's own practice grows one struct per construct no worked
#: example carries.
#:
#: The failure when it runs out is 26.718's: the driver fails at
#: `situ_walk_open`, exits 1, trips `_run_driver`'s assertion, and all
#: four sweeps catch that and skip the struct as a shape no driver can
#: acquire. Asserted on this side for exactly that reason -- the Python
#: side has the blob, and a refusal written in C would land in the
#: `except AssertionError` that hid 26.718 for eleven weeks (26.722).
DRIVER_IMAGE_MAX = 65536


def _per_struct(driver: str, ask: str) -> str:
	"""The member loop run once at least where the ask is about the struct.

	`VERDICT` and `WHY` answer once per struct from inside a loop over its
	members, so a struct with none -- `struct jpeg { }`, all an import of
	Kaitai's JPEG kept -- printed nothing, where the Python walk says `0`:
	no verdict at all, which a caller reads as an empty answer rather than
	as a disagreement (26.1356). A per-member ask keeps the plain loop,
	having no member to ask about."""
	if "one answer per struct" not in ask:
		return driver
	plain = "for (uint32_t i = 0; i < count; i++) {"
	assert driver.count(plain) == 1, "the member loop is not where it was"
	return driver.replace(plain,
	                      "for (uint32_t i = 0; i < count || i == 0; i++) {")


#: Holds the walker's object for the life of the process, which removes it.
_BUILT = tempfile.TemporaryDirectory(prefix="situ-walker-c-")


@functools.cache
def _walker_object(flags: tuple[str, ...]) -> Path:
	"""The walker compiled once in a process with these `flags`, four seconds
	of every driver's five; a test that draws schemas builds hundreds."""
	assert COMPILER is not None
	held  = Path(tempfile.mkdtemp(dir=_BUILT.name)) / "situ_walk.o"
	built = subprocess.run(
		[COMPILER, *flags, "-c", str(WALKER / "situ_walk.c"),
		 "-o", str(held)], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	return held


def _build_driver(tmp_path: Path, blob: bytes, ask: str) -> Path:
	"""Write the image and compile one driver, answering where it landed.

	Split out from `_drive` because compiling is the whole cost: a driver
	is about five seconds and running it is milliseconds, so a test asking
	thirty messages spent thirty compilations on one binary. The one-shot
	wrapper below keeps every existing caller unchanged.
	"""
	assert len(blob) <= DRIVER_IMAGE_MAX, (
		f"the image is {len(blob)} bytes and every driver in this file "
		f"reads at most {DRIVER_IMAGE_MAX}; raise `img` in DRIVER, "
		f"ARG_DRIVER and CROSS_DRIVER together with this figure")
	(tmp_path / "img").write_bytes(blob)
	(tmp_path / "drive.c").write_text(
		_per_struct(DRIVER, ask).replace("SHOW", SHOW).replace("ASK", ask),
		encoding="ascii")

	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, *WARNINGS, f"-I{WALKER}", str(tmp_path / "drive.c"),
		 str(_walker_object(tuple(WARNINGS))), "-o", str(tmp_path / "drive")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	return tmp_path / "drive"


def _run_driver(drive: Path, tmp_path: Path, message: bytes, shape: int,
		by_line: bool, args: Sequence[int] = ()) -> list[str]:
	ran = subprocess.run([str(drive), str(tmp_path / "img"),
	                      message.hex(), str(shape), *map(str, args)],
	                     capture_output=True, text=True)
	# Not an assertion. Four sweeps read AssertionError as "no driver can
	# acquire this shape" and go on, which filed a walker that overflowed
	# its stack on every radiotap message as a skip (26.901).
	if ran.returncode < 0:
		raise RuntimeError(f"the driver died on signal {-ran.returncode} "
		                   f"over {message.hex()}: {ran.stderr[:500]}")
	assert ran.returncode == 0, ran.stdout + ran.stderr
	# Whitespace for the asks that print one token a line, and lines for
	# the ones that print fields. Splitting an `ARMS` line on spaces would
	# compare six answers as six unlabelled tokens and report the first
	# difference as a disagreement about whichever field happened to align.
	if by_line:
		return [one for one in ran.stdout.splitlines() if one]
	return ran.stdout.split()


def _drive(tmp_path: Path, blob: bytes, message: bytes, ask: str,
		shape: int = 0, by_line: bool = False,
		drive: Path | None = None, args: Sequence[int] = ()) -> list[str]:
	"""One answer, building the driver unless the caller already has one.

	`drive` is a driver already built for this `blob` and this `ask`, and
	passing it is what the corpus sweeps do. Measured: compiling is 2.61
	seconds and running is 2 milliseconds, a ratio of about 1500 -- and
	the three sweeps were calling the one-shot form once per packet, so
	each of some four hundred comparisons paid a whole compile for a two
	millisecond answer. `_build_driver` was split out for exactly this and
	its docstring says why; the sweeps never took it up (26.720).
	"""
	if drive is None:
		drive = _build_driver(tmp_path, blob, ask)
	return _run_driver(drive, tmp_path, message, shape, by_line, args)


def c_answers(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0, drive: Path | None = None) -> list[str]:
	return _drive(tmp_path, blob, message, VALUES, shape, drive=drive)


def c_arms(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, ARMS, shape, by_line=True)


def python_arms(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	"""The same six questions, asked of the Python walk.

	Every field is asked and every field prints, `-` where the accessor
	refused. The alternative is choosing one question per arm from its
	kind, which would put a dispatch on each side of the comparison and
	compare those before comparing an answer.
	"""
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []

	for index in image.members(image.structs[shape]):
		if index not in image.arms:
			continue
		selects, arms = image.arms[index]
		for case, chosen, flags in arms:
			if flags or chosen == NONE:
				continue
			picked = False
			# `switch (remaining)` selects by the frame (26.1125): its
			# selector is no placement to read, and this read past the
			# table, raising IndexError on every NTP message.
			if selects != NONE and selects < len(image.placements):
				try:
					picked = walk.discriminant(view, selects) == case
				except (Refused, Unplaceable, Unsupplied):
					picked = False
			if not picked:
				found.append(f"arm{chosen} ok=0")
				continue

			placement = image.placements[chosen]
			parts = [f"arm{chosen} ok=1"]

			def _ask(label: str, call: object) -> None:
				try:
					parts.append(f"{label}={call()}")	# type: ignore[operator]
				except (Refused, Unplaceable, Unsupplied):
					parts.append(f"{label}=-")

			_ask("read", lambda: read_scalar(view, chosen))
			_ask("bytes", lambda: len(read_bytes(view, chosen)))

			# The same split `test_it_agrees_with_the_python_walker` makes:
			# a `while` run answers through the walk and everything else
			# through `_count`, which is what `situ_walk_count` resolves to.
			def _count() -> int:
				if placement.repeat_code != NONE:
					return walk.while_count(view, chosen)
				# `situ_walk_count` declines a text number: its bracket
				# is digits, not elements. `_count` answers the digits,
				# which is what `sum` needs and no count of numbers
				# (26.957); an arm reached at all showed the difference.
				if placement.radix:
					raise Refused("a text number's bracket is no count")
				return walk._count(view, chosen)

			try:
				held = _count()
				parts.append(f"count={held}")
				if held > 0:
					try:
						parts.append(f"elem0={report._element(view, chosen, 0)}")
					except (Refused, Unplaceable, Unsupplied):
						parts.append("elem0=-")
				else:
					parts.append("elem0=-")
			except (Refused, Unplaceable, Unsupplied):
				parts.extend(["count=-", "elem0=-"])

			try:
				content, terminated, took = walk.scan(view, chosen)
				parts.append(f"scan={content}/{1 if terminated else 0}/{took}")
			except (Refused, Unplaceable, Unsupplied):
				parts.append("scan=-")

			found.append(" ".join(parts))

	return found


def c_widths(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, WIDTHS, shape)


def c_offsets(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0, drive: Path | None = None) -> list[str]:
	return _drive(tmp_path, blob, message, OFFSETS, shape, drive=drive)


def c_region_counts(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, REGION_COUNTS, shape)


def python_region_counts(blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	"""The same two questions of the fifth column, in the same order.

	`tlv` first and `indexed` second, because the C probe asks them that way
	and a member is at most one of them -- so the order decides nothing
	except that the two lists line up member for member.
	"""
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		try:
			found.append(f"tlv={walk.tlv_count(view, index)}")
			continue
		except (Refused, Unplaceable):
			pass
		table = image.indexes.get(index)
		if table is None or table[1] == NONE:
			found.append("refused")
			continue
		try:
			here = offset_bits(view, index) // 8
			found.append(f"indexed={walk._evaluate(view, table[1], here)}")
		except (Refused, Unplaceable):
			found.append("refused")
	return found


def python_offsets(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		try:
			found.append(str(offset_bits(view, index) // 8))
		except Refused:
			found.append("refused")
	return found


def c_markers(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, MARKERS, shape)


def c_tags(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, TAGS, shape)


def python_tags(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	"""A tag's presence, spelled the Python walker's way (report._members):
	`read_bytes` succeeds where the span is in the frame. A non-tag member
	refuses, matching the C driver, so the two lists line up member for
	member."""
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		if not image.placements[index].is_tag:
			found.append("refused")
			continue
		try:
			read_bytes(view, index)
			found.append("present=1")
		except (Refused, Unplaceable):
			found.append("present=0")
	return found


def c_gates(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, GATES, shape)


def python_gates(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	"""A sealed gate and its interior, the Python walker's way (report._gates
	and report._gated). The gate verdict is constant -- `refused=1 opened=1`,
	the claim every backend keeps -- and the interior scalars are read through
	it. A non-gate member refuses, so the two walkers line up member for
	member with the interior scalars spliced in after their gate."""
	image = load(blob)
	view  = acquire(image, message, shape)
	gates = set(report._gates(image, shape))
	found = []
	for index in image.members(image.structs[shape]):
		if index not in gates:
			found.append("refused")
			continue
		found.append("refused=1")
		found.append("opened=1")
		for inside in report._gated(image, index):
			try:
				found.append(str(read_scalar(view, inside)))
			except (Refused, Unplaceable):
				found.append("refused")
	return found


def python_markers(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	"""The marker verdict, spelled the Python walker's way (report._members).

	Read big-endian whatever the marker says -- it decides the byte order, so
	it cannot be read in the order it is about -- and compared against the
	`little` sentinel. A non-marker member refuses, matching the C driver's
	UNSUPPORTED, so the two lists line up member for member.
	"""
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		if index not in image.markers:
			found.append("refused")
			continue
		try:
			start = view.at + offset_bits(view, index) // 8
			width = size_bits(view, index) // 8
			if start + width > view.limit:
				raise Refused("the frame does not reach the marker")
			held = int.from_bytes(view.buffer[start:start + width], "big")
			found.append(f"little={1 if held == image.markers[index] else 0}")
		except (Refused, Unplaceable):
			found.append("refused")
	return found


def c_elements(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0) -> list[str]:
	return _drive(tmp_path, blob, message, ELEMENTS, shape)


def python_elements(blob: bytes, message: bytes, shape: int = 0) -> list[str]:
	"""The same question of the Python walk, spelled its way.

	`report._element` is where the fifth column reads one, and `walk._count`
	is what says how many -- the two the C API had no equivalent of until a
	run was more than a span to skip over.
	"""
	image = load(blob)
	view  = acquire(image, message, shape)
	found = []
	for index in image.members(image.structs[shape]):
		placement = image.placements[index]
		try:
			if placement.radix:
				raise Refused("a text number's bracket is digits")
			# A `while` run answers now, through the walk rather than
			# through `_count` -- which knows a declared count and a
			# `size_code` program and neither is what a `while` run has.
			# `situ_walk_count` refused this until 26.345 and this mirrored
			# the refusal, so the two agreed about a question neither
			# answered.
			#
			# Not `_count` itself: that is what `OP_COUNT` resolves to, and
			# the C evaluator refuses that opcode outright. Widening it here
			# would move expression semantics on one side only.
			if placement.repeat_code != NONE:
				count = walk.while_count(view, index)
			elif index in image.varints:
				# A varint run's own count: `x[remaining]` is BYTES, and
				# `_count` answered four for a four-byte frame of three
				# varints where the walk and C say three (26.1148's replay).
				count = walk.varint_run_count(view, index)
			else:
				# Held at zero, as every public count is (14.2b): a
				# `value[length - 1]` with `length` 0 printed `-1:`.
				count = max(walk._count(view, index), 0)
		except (Refused, Unplaceable):
			found.append("refused")
			continue
		held = []
		for at in range(count):
			try:
				held.append(str(report._element(view, index, at)))
			except (Refused, Unplaceable):
				held.append("refused")
		found.append(f"{count}:" + ",".join(held))
	return found


def test_every_driver_reads_the_image_size_the_guard_asserts() -> None:
	"""The figure in one place and the arrays in three.

	`DRIVER_IMAGE_MAX` is what `_build_driver` holds every blob to, and it
	is a claim about C that lives in Python. A driver whose `img` shrank
	below it would read a truncated image with nothing saying so, which is
	the whole of what the assertion exists to prevent -- so the three
	declarations are read back and compared (26.722).
	"""
	declared = {name: re.findall(r"static uint8_t img\[(\d+)\]", text)
	            for name, text in (("DRIVER", DRIVER),
	                               ("ARG_DRIVER", ARG_DRIVER),
	                               ("CROSS_DRIVER", CROSS_DRIVER))}

	for name, found in declared.items():
		assert found == [str(DRIVER_IMAGE_MAX)], (
			f"{name} declares img{found} where the guard asserts "
			f"{DRIVER_IMAGE_MAX}")


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_it_compiles_under_the_same_warnings(tmp_path: Path) -> None:
	"""An embedded walker needing a relaxed warning set is one nobody can
	put in a build."""
	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, *WARNINGS, "-c", str(WALKER / "situ_walk.c"),
		 "-o", str(tmp_path / "o.o")],
		capture_output=True, text=True)

	assert built.returncode == 0, built.stderr


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_it_agrees_with_the_python_walker(tmp_path: Path) -> None:
	"""Two independent readers of one image over the same bytes.

	Including the refusals: what this build declines is part of what it
	says, and a disagreement about *that* is as real as one about a value.
	"""
	blob    = image_for(ROOT / "example" / "udp" / "udp.situ")
	message = bytes.fromhex("1f90238200105f2a")

	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)


_MARKER_SCHEMA = """target buffer;

endian_marker order : u16 {
	little = 0x4949,
	big    = 0x4D4D,
}

struct m [endian = from(order)] {
	endian_marker  order;
	u16            x;
}
"""


def _inline_image(text: str) -> bytes:
	source   = Source("marker.situ", text)
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	return pack(schema, resolved)[0]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_an_endian_marker(tmp_path: Path) -> None:
	"""The marker decides the message's byte order, so both walkers read it
	big-endian and ask whether it equals the `little` sentinel -- the one
	probe whose answer cannot depend on the answer. A non-marker member
	refuses in both, which is part of what agreement means (0035)."""
	blob = _inline_image(_MARKER_SCHEMA)

	little = bytes.fromhex("49490500")	# order = II, then x
	big    = bytes.fromhex("4d4d0500")	# order = MM

	assert c_markers(tmp_path, blob, little) == python_markers(blob, little)
	assert c_markers(tmp_path, blob, little) == ["little=1", "refused"]
	assert c_markers(tmp_path, blob, big) == python_markers(blob, big)
	assert c_markers(tmp_path, blob, big) == ["little=0", "refused"]


_DIGITS_SCHEMA = """target buffer;
endian big;

struct s {
	hex u32  n[4];
	u8       body[n];
	u16      tail;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_a_bad_digit_sizes_a_member_at_zero(
		tmp_path: Path) -> None:
	"""A text number has two readers, and an expression wants the lax one.

	Every backend emits both: `_get` returns an error when the bytes are
	not digits, and `_value` cannot fail and yields zero. A length
	expression calls `_value` -- the next member has to be placed whether
	or not the field parsed -- and `validate` calls `_get`, which is where
	a field that is not a number is called malformed.

	This walker read both through the strict one, so a driver holding
	`ZZZZ` refused the length and every member after it went with it.
	`walk.py` carried the same fault and its `_value_of` records the fix;
	this is the second implementation of that module and had not inherited
	it (26.271).

	Both digit strings are asserted. A walker that sized everything at
	zero would pass the bad one on its own -- and the valid case is what
	says the lax reader still reads.
	"""
	blob = _inline_image(_DIGITS_SCHEMA)

	good = b"0006" + b"aaaaaa" + b"\xbe\xef"
	bad  = b"ZZZZ" + b"aaaaaa" + b"\xbe\xef"

	assert python_widths(blob, good) == ["4", "6", "2"]
	assert c_widths(tmp_path, blob, good) == ["4", "6", "2"]
	assert python_widths(blob, bad) == ["4", "0", "2"]
	assert c_widths(tmp_path, blob, bad) == ["4", "0", "2"]


_NEGATIVE_SCHEMA = """target buffer;
endian big;

struct s {
	u8   n  [min = 5];
	u8   body[(n - 5) * 4];
	u16  tail;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_a_negative_length_reads_as_zero(
		tmp_path: Path) -> None:
	"""14.2b: a length expression that goes negative reads as zero.

	Every other description does it. The generated C spells it
	`situ_nonneg_u32`, and `walk.py` clamps with `min(max(count, 0), ...)`
	under a comment saying the clamp is there "to agree with the three
	backends that do rather than for its own sake". This walker returned
	BOUNDS instead, so `example/tcp`'s `options[(data_offset - 5) * 4]` --
	whose own schema comment says a negative "reads as zero rather than as
	a length" -- was refused here and answered 0 by the other five, taking
	every member after it with it.

	Both `n` values are asserted, because a walker that answered 0 for
	everything would pass the negative case alone.

	`[min = 5]` is what makes the schema legal -- without it the solver
	refuses the member outright, "array length [-20, 1000] may be
	negative". The constraint bounds the range at COMPILE time and a
	message can still carry less, which is the whole reason 14.2b has
	something to say: `validate` reports such a message as malformed and
	the accessor still has to answer. `example/tcp` declares
	`u4 data_offset [min = 5]` for the same reason.
	"""
	blob = _inline_image(_NEGATIVE_SCHEMA)

	short = bytes.fromhex("02") + b"\xbe\xef"          # n = 2, so (2-5)*4 < 0
	long_ = bytes.fromhex("06") + b"aaaa" + b"\xbe\xef"  # n = 6, so 4 bytes

	assert python_widths(blob, short) == ["1", "0", "2"]
	assert c_widths(tmp_path, blob, short) == ["1", "0", "2"]
	assert python_widths(blob, long_) == ["1", "4", "2"]
	assert c_widths(tmp_path, blob, long_) == ["1", "4", "2"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_length_past_int64_is_past_the_frame_not_negative(
		tmp_path: Path) -> None:
	"""A compact size of 2^63 or more cast to `int64_t` read below zero, and
	the negative-length clamp above made the script empty: bitcoin's
	`output` over `ff 00000000ffffffff` was accepted by this walker and
	refused by `walk.py` and the four backends, a length that large being
	past any frame (26.1148). Found replaying the C walker's own fuzz
	corpora against the Python walker. 2^32 is the control, which both
	already refused; the last message is a well-formed output."""
	blob = image_for(ROOT / "example" / "bitcoin" / "bitcoin.situ")
	value = "0100ffff55ffffff"
	drive = _build_driver(tmp_path, blob, VERDICT)
	for length, want in (("ff00000000ffffffff", "1"),
	                     ("ffffffbcfeff5832cd", "1"),
	                     ("ff0000000001000000", "1"),
	                     ("03aabbcc",            "0")):
		message = bytes.fromhex(value + length)
		assert python_verdict(blob, message, 1) == want, length
		assert c_verdict(tmp_path, blob, message, 1, drive) == want, length


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("schema", [
	"struct s { u64 x [max = 1000]; }",
	"struct s { u64 x [min = 5]; }",
	"struct s { u64 x [must_eq = 3]; }",
	"struct s { i64 x [min = -5, max = 5]; }",
	"struct s { u8 k; variant v switch (k) { case 1: u64 a [max = 9]; "
	"default: u8 b; } }",
])
def test_a_u64_past_int64_is_held_to_its_bounds_as_unsigned(
		tmp_path: Path, schema: str) -> None:
	"""The `[min]`, `[max]` and `[must_eq]` comparisons cast the value to
	`int64_t`, so a `u64` holding 2^63 or more read negative: `[max = 1000]`
	passed 2^64 - 1 and `[min = 5]` refused it, the reverse of `walk.py`
	(26.1148). The member's own signedness decides now, in a member's
	checks and in a variant arm's."""
	blob = _inline_image(f"target buffer;\nendian big;\n{schema}\n")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message in ("ffffffffffffffff", "8000000000000000",
	                "0000000000000003", "fffffffffffffffb",
	                "01ffffffffffffffff", "010000000000000009"):
		data = bytes.fromhex(message)
		assert c_verdict(tmp_path, blob, data, 0, drive) \
			== python_verdict(blob, data), message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_variant_has_no_scalar_value_in_either_walker(
		tmp_path: Path) -> None:
	"""`walk.read_scalar` refuses a variant -- the arm holds the value,
	through its own placement -- and this walker read the arm's first
	bytes as an integer: CBOR's `any_array.form` over `80` answered 128
	(26.1149). The discriminant beside it still reads."""
	blob = _inline_image("target buffer;\nendian big;\n"
	                     "struct s { u8 k; variant v switch (k) { "
	                     "case 1: u16 a; default: u8 b; } }\n")
	drive = _build_driver(tmp_path, blob, VALUES)
	for message in ("01abcd", "02ef"):
		data = bytes.fromhex(message)
		assert c_answers(tmp_path, blob, data, 0, drive) \
			== python_answers(blob, data) \
			== [str(data[0]), "refused"], message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_lone_zero_before_its_delimiter_is_minimal(tmp_path: Path) -> None:
	"""HTTP's `decimal u16 code until " " [minimal]` over `0 `: the C
	walker's `[minimal]` took the member's span, delimiter and all, so
	the lone `0` was two characters opening with a zero and refused, where
	`walk.py` and the four backends ask the digits alone (26.1154). Found
	by `make fuzz-walker-c-differ` on its first full pass. `01` is the
	control that is refused everywhere."""
	from situc.cli import analyse
	from situc.parser import parse

	source, resolved, _ = analyse(ROOT / "example" / "http" / "http.situ")
	blob  = pack(parse(source), resolved, metadata=True)[0]
	image = load(blob)
	shape = next(index for index in range(len(image.structs))
	             if image.struct_name(index) == "status_line")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, want in ((b"HTTP/1.1 0 x\r\n", "0"),
	                      (b"HTTP/1.1 200 OK\r\n", "0"),
	                      (b"HTTP/1.1 01 x\r\n", "2")):
		assert python_verdict(blob, message, shape) == want, message
		assert c_verdict(tmp_path, blob, message, shape, drive) == want, \
			message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_count_over_a_huge_unsigned_is_past_the_frame(
		tmp_path: Path) -> None:
	"""`edges`' `varint_driver`: `u16 d[n + 1]` over a varint `n` past
	INT64_MAX. 26.1148 saturated a length that IS one field; `n + 1`
	wrapped -- for `n` = 2^64 - 1 to exactly zero -- so the run was empty
	and the message accepted, where `walk.py` and the four backends
	measure it past the frame (26.1156, found by `make
	fuzz-walker-c-differ`). A program that can make the value smaller
	keeps its bits, `popcount`'s case."""
	from situc.cli import analyse
	from situc.parser import parse

	source, resolved, _ = analyse(ROOT / "test" / "schema" / "edges.situ")
	blob  = pack(parse(source), resolved)[0]
	named = load(pack(parse(source), resolved, metadata=True)[0])
	shape = next(index for index in range(len(named.structs))
	             if named.struct_name(index) == "varint_driver")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, want in (("d3b6b6b6969696969628b6", "1"),
	                      ("ffffffffffffffff7f" + "00" * 6, "1"),
	                      ("00aaaabbbb", "0")):
		data = bytes.fromhex(message)
		assert python_verdict(blob, data, shape) == want, message
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_an_arm_reaching_past_2_to_the_32_bits_is_past_the_frame(
		tmp_path: Path) -> None:
	"""wasm's `section` over `ff ff ff ff ff 01`: the default arm's size is
	0x1FFFFFFF, its width 0xFFFFFFF8 bits, and the arm's fit check added
	the offset in 32 bits, wrapped, and passed a section reaching half a
	gigabyte past a six-byte message (26.1161, found by `make
	fuzz-walker-c-differ`). The sizes beside it were refused already."""
	from situc.cli import analyse
	from situc.parser import parse

	source, resolved, _ = analyse(ROOT / "example" / "wasm" / "wasm.situ")
	blob  = pack(parse(source), resolved)[0]
	named = load(pack(parse(source), resolved, metadata=True)[0])
	shape = next(index for index in range(len(named.structs))
	             if named.struct_name(index) == "section")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, want in (("ffffffffff01", "1"), ("ffffffff0f01", "1"),
	                      ("ff7f" + "00" * 127, "0")):
		data = bytes.fromhex(message)
		assert python_verdict(blob, data, shape) == want, message
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_an_indexed_region_is_not_held_to_its_own_reach(
		tmp_path: Path) -> None:
	"""A sqlite leaf page of no cells whose bytes after the header read
	as one cell with a payload past the frame: the region's reach could
	not be counted, and the C walker refused it as too wide where the
	readers and `walk.py` ask only that the offset TABLE fit (26.1162,
	found by `make fuzz-walker-c-differ`). A table that does not fit is
	still refused."""
	from situc.cli import analyse
	from situc.parser import parse

	source, resolved, _ = analyse(ROOT / "example" / "sqlite" / "sqlite.situ")
	blob  = pack(parse(source), resolved)[0]
	named = load(pack(parse(source), resolved, metadata=True)[0])
	shape = next(index for index in range(len(named.structs))
	             if named.struct_name(index) == "btree_leaf_page")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, want in (("0d13190000b5fcd4ffd2e8e6ffffff00", "0"),
	                      ("0d1319000a00fcd4", "1"),
	                      ("0d13190000b5fcd4", "0")):
		data = bytes.fromhex(message)
		assert python_verdict(blob, data, shape) == want, message
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_tail_after_a_variant_with_a_measured_run_is_asked_after_its_arm(
		tmp_path: Path) -> None:
	"""`edges.hands_on_arms`: arm 1's `negotiated` ends on an inner
	`default: error`, and `after` lies past the frame. The four backends
	held the fixed members after the variant to the frame before validating a
	nested arm (26.779) while its other arm, a run of records, was one they
	did not measure, and answered BOUNDS where both walkers said VERSION
	(26.1163). They walk that run now (26.1877), so the arm's own checks come
	first and all six say VERSION, `after` there or not."""
	from situc.cli import analyse
	from situc.parser import parse

	source, resolved, _ = analyse(ROOT / "test" / "schema" / "edges.situ")
	blob  = pack(parse(source), resolved)[0]
	named = load(pack(parse(source), resolved, metadata=True)[0])
	shape = next(index for index in range(len(named.structs))
	             if named.struct_name(index) == "hands_on_arms")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, want in (("0101010000a6010000", "3"),
	                      ("0101010000a601000000", "3"),
	                      ("0101010000a6010101", "1")):
		data = bytes.fromhex(message)
		assert python_verdict(blob, data, shape) == want, message
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_tail_after_a_measured_variant_comes_after_its_arm(
		tmp_path: Path) -> None:
	"""26.1163's order is an unmeasurable variant's only. pcapng's `block`
	selects an `enhanced_packet` every backend measures, so the four
	validate the packet before asking `trailing_length` to fit: cut a byte
	short with a nonzero pad in the packet, the message is CONSTRAINT
	there, and both walkers, asking the tail first of every variant, said
	BOUNDS (26.1236, found by `make fuzz-walker-c-differ`). With the pad
	zeroed all six say BOUNDS, for the tail."""
	from situc.cli import analyse
	from situc.parser import parse

	source, resolved, _ = analyse(ROOT / "example" / "pcapng" / "pcapng.situ")
	blob  = pack(parse(source), resolved)[0]
	named = load(pack(parse(source), resolved, metadata=True)[0])
	shape = next(index for index in range(len(named.structs))
	             if named.struct_name(index) == "block")
	drive = _build_driver(tmp_path, blob, VERDICT)
	head  = "060000002d000000" + "00" * 12 + "2d" + "00" * 10 + "b7" * 24 \
	        + "00" * 10 + "02" + "00" * 7
	for pad, want in (("080000", "2"), ("000000", "1")):
		data = bytes.fromhex(head + pad + "000010")
		assert len(data) == 79
		assert python_verdict(blob, data, shape) == want, pad
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, pad


_BITS_SCHEMA = """target buffer;
endian big;
bit_order BITORDER;

struct s {
	u3  low;
	u5  high;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_bit_packed_field(tmp_path: Path) -> None:
	"""A field that starts or ends inside a byte, from both ends.

	This walker refused every one of them. The guard tested ALIGNMENT --
	`start_bits % 8u || width_bits % 8u` -- while the comment above it
	argued that the solver will not place a bit-packed field at a DYNAMIC
	offset. Both sentences are true and the second does not license the
	first, so tcp's flags, dnsname's `u2 form`, and the same fields in
	ipv4, dns, ntp, mqtt and rtc were declined along with everything a
	variant of theirs selects.

	The numbers are `walk.py`'s own, from the comment recording the day it
	learned to consult `bit_order`: "for `u3 low; u5 high;` over `0xAB`
	under `lsb_first` it answers 3 and 21 where this answered 5 and 11".
	Pinning them rather than only comparing the two readers is what makes
	this a test of the values instead of a test that both were changed
	together -- and they come from a specification neither reader wrote.
	"""
	for order, expected in (("msb_first", ["5", "11"]),
	                        ("lsb_first", ["3", "21"])):
		blob = _inline_image(_BITS_SCHEMA.replace("BITORDER", order))
		message = bytes.fromhex("ab")

		assert python_answers(blob, message) == expected, order
		assert c_answers(tmp_path, blob, message) == expected, order


_NESTED_SCHEMA = """target buffer;
endian big;

struct inner {
	u8  n;
	u8  body[n];
}

struct outer {
	inner  head;
	u16    tail;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_nested_variable_struct(tmp_path: Path) -> None:
	"""A member whose type is a struct with no single size.

	It carries no length program, because its extent is the sum of its own
	members and only `struct_extent` knows it. This walker fell through to
	the placement's `size_bits`, which is the MINIMUM -- and a minimum is
	not a refusal, so it answered. `head` came out one byte instead of
	four, `tail` was read at offset 1 instead of 4, and 0x6162 was
	reported as its value: inside the frame, so nothing complained.

	`walk.py` carries this same fix and the comment recording the same
	symptom on dnsname's `qname` -- one byte where it is seventeen, with
	`qtype` read at 1. Two independent readers of one image, and only one
	of them had been corrected.

	The widths are pinned as well as compared. Agreement alone would hold
	if both answered the minimum, which is exactly the state this came
	from.
	"""
	blob    = _inline_image(_NESTED_SCHEMA)
	message = bytes.fromhex("03616263beef")	# n=3, "abc", then 0xbeef

	assert python_widths(blob, message, 1) == ["4", "2"]
	assert c_widths(tmp_path, blob, message, 1) == ["4", "2"]

	# `tail` read where the nested struct ends rather than where its
	# minimum would have put it. 0x6162 was the old answer, and it is the
	# one worth pinning: agreement on 0xbeef is what the offset being right
	# looks like from outside.
	assert c_answers(tmp_path, blob, message, 1)[1] == "48879"
	assert python_answers(blob, message, 1)[1] == "48879"

	# **And they agree about the struct-typed member itself, which they did
	# not until 26.837.** C read one byte and answered 3 where `walk.py`
	# read four and answered 0x03616263; this assertion pinned that gap
	# deliberately, so that somebody comparing the two would meet it here
	# rather than rediscover it.
	#
	# What closed it: `situ_walk_read` ended in `read_at(..., held.size_bits,
	# ...)`, the row's own figure, which for a member whose extent the
	# message decides is the MAXIMUM -- so C read the declared width and not
	# the measured one. It asks `content_bits_deep` now, as the text-number
	# path in the same function already did. The width assertions above were
	# always 4; C's VALUE disagreed with C's own WIDTH, which is the cheapest
	# possible tell and nothing was comparing them.
	assert c_answers(tmp_path, blob, message, 1)[0] == "56713827"
	assert python_answers(blob, message, 1)[0] == "56713827"


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_whether_a_tag_is_present(tmp_path: Path) -> None:
	"""A tag's presence is whether its span is inside the frame -- the caller
	runs the verification, the walker only says the bytes are there. Both read
	that from the same place, so a whole header answers `present=1` and one cut
	short of the checksum answers `present=0`, member for member (0035).

	`ipv4_header`'s `header_checksum` sits at byte 10 (two bytes) and is the
	tag; the shape is struct 1."""
	blob  = image_for(ROOT / "example" / "ipv4" / "ipv4.situ")
	whole = bytes(range(20))		# reaches the checksum at 10..11
	short = bytes(range(6))			# stops before it

	assert c_tags(tmp_path, blob, whole, shape=1) == python_tags(blob, whole, 1)
	assert c_tags(tmp_path, blob, short, shape=1) == python_tags(blob, short, 1)
	assert "present=1" in c_tags(tmp_path, blob, whole, shape=1)
	assert "present=0" in c_tags(tmp_path, blob, short, shape=1)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_sealed_gate_and_its_interior(
		tmp_path: Path) -> None:
	"""A sealed region's gate answers `refused=1 opened=1` -- situ guards the
	bytes and the caller runs the cipher, so the verdict does not depend on
	the bytes -- and its interior scalars are read through the gate, the half
	a tag protects. Both walkers agree member for member, the interior spliced
	in after the gate, and every non-gate member refuses (0035, 14.3).

	`packet`'s `sealed(aes_gcm_128, ...)` region is struct 1's fifth member;
	`inner_kind` (u16) and `inner_seq` (u32) sit at its start."""
	blob    = image_for(ROOT / "example" / "packet" / "packet.situ")
	message = bytes(range(48))		# reaches the region interior and the tag

	assert (c_gates(tmp_path, blob, message, shape=1)
	        == python_gates(blob, message, 1))
	got = c_gates(tmp_path, blob, message, shape=1)
	assert "refused=1" in got and "opened=1" in got


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_versioned_member(tmp_path: Path) -> None:
	"""A `[since]` member is there only in a message whose own version reaches
	it, and `validate` reads that version first and skips the member below it
	(0035). This build used to refuse every struct carrying one; now it reads
	the version field the packer names per shape and gates on it, member for
	member with the Python walk.

	`edges`' `constrained [version = rev]` is the case, looked up by name
	rather than numbered (`shape_named`): `rev` at byte
	zero, then `magic [since = 2, must_eq = 0x1234]`, `how [since = 3]` and
	`pad [since = 3, must_eq = 0]`. The endianness is `edges`' own, big. The
	gate has to *gate*: a v1 message whose later bytes would fail `magic`'s
	`must_eq` is well-formed, because at version one there is no `magic` to
	check -- and a walker that read it anyway would answer CONSTRAINT for a
	field the message never claimed to carry.
	"""
	edges = ROOT / "test" / "schema" / "edges.situ"
	blob  = image_for(edges)
	shape = shape_named(edges, "constrained")

	# (message, expected verdict): 0 OK, 2 CONSTRAINT.
	cases = [
		(bytes.fromhex("01"),           "0"),  # v1: magic/how/pad all excluded
		(bytes.fromhex("01ffff"),       "0"),  # v1: bad `magic` bytes, but it is excluded
		(bytes.fromhex("02ffff"),       "2"),  # v2: `magic` included and wrong
		(bytes.fromhex("021234"),       "0"),  # v2: `magic` = 0x1234
		(bytes.fromhex("0312340100"),   "0"),  # v3: magic ok, how=plain, pad=0
		(bytes.fromhex("03123401ff"),   "2"),  # v3: `pad` must be zero
		(bytes.fromhex("0312340900"),   "2"),  # v3: `how` is not a known dialect
	]
	for message, want in cases:
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message.hex()
		assert verdict == want, message.hex()


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_located_offset_past_the_frame_is_not_bounds(tmp_path: Path) -> None:
	"""The sixth description of 26.446, and it had the fault twice over.

	`at off` reaches past the frame by construction (9.8), and both
	walkers refused an out-of-range one from their own fixed-size-at-a-
	dynamic-offset arithmetic -- a pair a located member satisfies by
	construction. All four backends accept it.

	The control differs in nothing but `at`: `tag[4]` behind a variable
	`v[n]` is the same pair without the construct that excuses it, and it
	must still be BOUNDS. Its frame is six bytes rather than four so that
	the struct's own minimum is met and this check is the only thing that
	can answer -- a shorter one is refused on entry and proves nothing.
	"""
	located = tmp_path / "located.situ"
	located.write_text("target buffer;\nendian big;\n\n"
	                   "struct s {\n\tu8 off;\n\tu8 payload[2] at off;\n"
	                   "\tu8 tail;\n}\n", encoding="ascii")
	plain = tmp_path / "plain.situ"
	plain.write_text("target buffer;\nendian big;\n\n"
	                 "struct s {\n\tu8 n;\n\tu8 v[n];\n\tu8 tag[4];\n}\n",
	                 encoding="ascii")

	for path, message, want in (
			(located, bytes.fromhex("ff0203"),       "0"),
			(located, bytes.fromhex("0102030405"),   "0"),
			(plain,   bytes.fromhex("01aa01020304"), "0"),
			(plain,   bytes.fromhex("04aabbccdd01"), "1"),
	):
		blob    = image_for(path)
		verdict = c_verdict(tmp_path, blob, message)
		assert verdict == python_verdict(blob, message), message.hex()
		assert verdict == want, (path.name, message.hex())


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_an_encoding_the_message_names(tmp_path: Path) -> None:
	"""`[encoding = from(f)]`: the check the message's own field picks (0058).

	`edges`' `declared_text` is the case -- `document_charset says until ";"`
	and then `u8 body[] until "\0" [encoding = from(says)]` -- and the arms of
	the set ARE the encodings, so `utf-8` selects the utf8 validator and
	`us-ascii` the ascii one.

	The vectors are built here rather than typed as hex for a reason that has
	already cost this file a wrong finding: a shell quoting the same bytes
	produced `c3 83` where `c3 28` was meant, and a non-existent utf-8 defect
	was reported and chased.

	Three of the six separate the two arms rather than merely exercising one.
	`c3 a9` is valid utf8 and is refused under `us-ascii`; a plain ascii body
	passes under both; and `c3 28` is refused under `utf-8` and would pass any
	check that read the wrong arm. So a walk that picked a constant encoding,
	or read the arms in the wrong order, fails here rather than agreeing.

	The sixth is the ordering: `latin-1` is not an arm of the set, and the
	answer is the set's own membership check rather than this one, because the
	source is earlier in placement order. That is what lets the arm lookup
	treat "no arm" as a silence instead of a verdict.
	"""
	edges = ROOT / "test" / "schema" / "edges.situ"
	blob  = image_for(edges)
	shape = shape_named(edges, "declared_text")

	# (message, expected verdict): 0 OK, 2 CONSTRAINT.
	cases = [
		(b"utf-8;hello\x00",      "0"),
		(b"utf-8;\xc3\xa9\x00",   "0"),   # valid utf8
		(b"utf-8;\xc3\x28\x00",   "2"),   # a continuation byte that is not one
		(b"us-ascii;plain\x00",   "0"),
		(b"us-ascii;\xc3\xa9\x00", "2"),  # valid utf8, and not ascii
		(b"latin-1;plain\x00",    "2"),   # refused by the set, not by this
	]
	for message, want in cases:
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message
		assert verdict == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_named_encoding_over_a_counted_run(
		tmp_path: Path) -> None:
	"""The same construct over a member whose width the schema fixed.

	`edges`' `declared_fixed` is `document_charset kind until ";"` and then
	`u8 label[16] [encoding = from(kind)]`. This shape was accepted by the
	front end and checked by nobody in any of the six readings: all four
	backends reached the declared-encoding emitter only from their delimited
	branch, and the packer's fixed-count branch deferred the struct.

	Neither walker needed a line for it. `encoded_from` reads whatever span
	the member has, and a declared count is a span like any other -- which is
	the argument for putting the check on the span rather than on the member
	kind, made after the fact by its costing nothing.

	`\xc3\xa9` is the vector that separates the arms: valid utf8, not ascii,
	and refused under `us-ascii` alone. The short frame is BOUNDS in both,
	which is the ordering claim -- the run has to be known present before
	anything scans it, and every backend emits that check above this one.
	"""
	edges = ROOT / "test" / "schema" / "edges.situ"
	blob  = image_for(edges)
	shape = shape_named(edges, "declared_fixed")

	# (message, expected verdict): 0 OK, 1 BOUNDS, 2 CONSTRAINT.
	cases = [
		(b"utf-8;\xc3\xa9" + b"a" * 14,    "0"),
		(b"utf-8;\xc3\x28" + b"a" * 14,    "2"),
		(b"us-ascii;" + b"a" * 16,        "0"),
		(b"us-ascii;\xc3\xa9" + b"a" * 14, "2"),  # valid utf8, not ascii
		(b"utf-8;" + b"a" * 11,           "1"),  # the run does not fit
	]
	for message, want in cases:
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message
		assert verdict == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_which_arm_a_discriminant_selects(
		tmp_path: Path) -> None:
	"""`arm_selected`, which the C build declined for every struct holding a
	variant until it had a spelling for the answer.

	`dnsname`'s `label` is the case and it documents itself: the top two bits
	of the first byte are the form -- `00` a length and that many bytes of
	text, `11` a pointer, and `01` and `10` reserved, which `default: error`
	refuses rather than guessing which of the two they resemble. So one
	struct produces three of the four verdicts.

	VERSION is the point of the `default: error` rows. An unmatched
	discriminant is a message this build cannot READ, not one that breaks a
	rule -- 14.5's distinction and the schema's, not the walker's. The C
	walker had no `SITU_WALK_VERSION` while it declined every variant, and
	adding the check without adding the code would have folded the answer
	into CONSTRAINT at the one moment the two walkers finally had something
	to compare.

	The three short frames are not decoration. Every arm has to fit, whether
	or not it is a struct, and a first draft returned early for an arm that
	was a plain run -- so `03 41`, three bytes of text declared over one,
	answered OK here while the Python walk and the C backend both answered
	BOUNDS. Random draws had not found it and could not have: they were 64
	bytes long, and a short frame is what this construct gets wrong.
	"""
	dns   = ROOT / "example" / "dnsname" / "dnsname.situ"
	blob  = image_for(dns)
	shape = shape_named(dns, "label")

	# (message, expected verdict): 0 OK, 1 BOUNDS, 3 VERSION.
	cases = [
		(bytes([0x03, 0x41, 0x42, 0x43]), "0"),  # a length, and the text
		(bytes([0x03, 0x41]),             "1"),  # three declared, one there
		(bytes([0x03]),                   "1"),  # three declared, none there
		(bytes([0xC0, 0x10]),             "0"),  # a pointer, and its low byte
		(bytes([0xC0]),                   "1"),  # a pointer missing it
		(bytes([0x40, 0x00, 0x00, 0x00]), "3"),  # reserved `01`
		(bytes([0x80, 0x00, 0x00, 0x00]), "3"),  # reserved `10`
		(bytes([0x00]),                   "0"),  # the root label
	]
	for message, want in cases:
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message
		assert verdict == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_region_sized_by_another_member(
		tmp_path: Path) -> None:
	"""A region's size program answers BYTES, not a count of elements.

	`edges`' `coded_run` is `u8 n`, then `coded body(doubling) { u8
	content[n]; }`, then a trailer. Two things had to hold before this
	walker could answer for it, and it had neither:

	`size(...)` had to evaluate. The bytecode's `OP_SIZE`, `OP_OFFSET` and
	`OP_COUNT` were refused by name, so any expression naming another
	member's size stopped the walk. This struct is the one in the corpus
	that needs it.

	And a region had to stop being read as a run. A member with a size
	program, no element width and no element type is not a run of anything
	-- it is a region, and its program is a byte count. `walk.py` has always
	defaulted the element to one byte where neither field says otherwise,
	which makes the arithmetic come out right; this walker refused instead,
	and five of `edges`' regions were walkable there and unanswerable here.

	Both verdicts appear, which is what stops this being a comparison of two
	readers that both say OK. `02 01 02 03 04 05` holds a doubled two-byte
	body and a trailer; one byte shorter is BOUNDS. The generated C backend
	answers the same for all six, asked separately.
	"""
	edges = ROOT / "test" / "schema" / "edges.situ"
	blob  = image_for(edges)
	shape = shape_named(edges, "coded_run")

	# (message, expected verdict): 0 OK, 1 BOUNDS.
	cases = [
		(bytes.fromhex("020102030405"),           "0"),
		(bytes.fromhex("0201020304"),             "1"),  # a byte short
		(bytes.fromhex("0001"),                   "0"),  # empty body
		(bytes.fromhex("050102030405060708090a0b"), "0"),
		(bytes.fromhex("050102030405060708090a"),   "1"),  # a byte short
	]
	for message, want in cases:
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message
		assert verdict == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_one_byte_has_no_byte_order_to_decline_over(tmp_path: Path) -> None:
	"""A single byte has no ends to put in an order.

	The C walker refuses a whole-byte read whose declared order is neither
	little nor big, under a comment about `native`: "the capture and the
	machine reading it are different machines". That argument is about a
	MULTI-byte read, and the guard covered every width -- 26.264's shape in
	the same function, a justification for a narrow case written over a
	guard for a wide one. The comment even names the other case where the
	question does not arise, the bit-packed read, and stops one short.

	`edges`' `marked` is the struct it cost. Its order comes from a marker,
	so the image records the order as UNSTATED rather than as either end,
	and the only value `validate` reads is `n [max = 4]` -- a `u8`, where
	both loops produce the same byte. It was unanswerable here and answered
	everywhere else.

	The marker is written both ways round, because the point is that it
	does not matter: nothing else this struct validates depends on which
	end anything starts at. The generated C backend was asked the same
	buffers separately and agrees, including that `n = 5` breaks `[max =
	4]` -- so the check is live rather than the comparison being two
	readers that both say OK.

	These were written with markers `1234` and `3412`, neither of which is
	`edge_order`'s, and a zero marker was the last case and validated: a
	marker stating no order read as big everywhere. It is a constraint
	failure now (26.964), so the cases carry the two literals and the zero
	marker is the refusal.
	"""
	edges = ROOT / "test" / "schema" / "edges.situ"
	blob  = image_for(edges)
	shape = shape_named(edges, "marked")

	# (message, expected verdict): 0 OK, 1 BOUNDS, 2 CONSTRAINT.
	cases = [
		(bytes.fromhex("4949020000000000000000"), "0"),
		(bytes.fromhex("4949050000000000000000"), "2"),  # `n` over `[max]`
		(bytes.fromhex("4949000000"),             "0"),  # n = 0
		(bytes.fromhex("494904"),                 "1"),  # the frame stops
		(bytes.fromhex("4d4d020000000000000000"), "0"),  # marker the other way
		(bytes.fromhex("0000020000000000000000"), "2"),  # no marker at all
	]
	for message, want in cases:
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message
		assert verdict == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_pad_s_declared_bounds(tmp_path: Path) -> None:
	"""`pad_random(min, max)`, which is 14.7's construct minus what situ
	cannot generate (0045).

	A random pad LENGTH is the sender's choice at send time and this compiler
	writes readers, so `pad_random` is not "emit a padder" -- it is a claim
	checked on parse, and the claim is the bounds. They are the part nothing
	else expresses: `[max = N]` is refused on an array because an array has
	no single value to bound, and there is no minimum at all.

	`edges`' `padded_frame` declares `pad_random(2, 6) u8[remaining]`, so a
	two-byte body leaves a pad of whatever the frame has left. Both arms of
	the bound appear, which is what stops this passing on a check that only
	ever refuses one way.

	The length is what is LEFT of the frame, not the member's `size_bits`. A
	`[remaining]` run carries no size program, so `size_bits` answers the
	static minimum -- and the minimum is one of the bounds, so a walk
	comparing it against them accepted every pad of every length. Both
	walkers measure it the way the four backends do.
	"""
	edges = ROOT / "test" / "schema" / "edges.situ"
	blob  = image_for(edges)
	shape = shape_named(edges, "padded_frame")

	# `n` = 2, two body bytes, then the pad. (pad length, verdict).
	cases = [
		(0, "2"),   # below the minimum
		(1, "2"),
		(2, "0"),   # the minimum exactly
		(4, "0"),
		(6, "0"),   # the maximum exactly
		(7, "2"),   # above it
		(9, "2"),
	]
	for pad, want in cases:
		message = bytes([2, 0xAA, 0xBB]) + bytes(pad)
		verdict = c_verdict(tmp_path, blob, message, shape=shape)
		assert verdict == python_verdict(blob, message, shape=shape), message
		assert verdict == want, message


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_variable_member_is_refused_rather_than_guessed(
		tmp_path: Path) -> None:
	"""udp's payload has no constant extent, and this build says so. A
	number here would be a wrong length that reads like a right one.

	The scalars ahead of it are the control: they are read, so the refusal
	is about the payload rather than about the walk giving up. The checksum
	between them is a two-byte run and `read_scalar` refuses a run whatever
	the frame -- a checksum carries a length by construction, so there is no
	spelling of it that is a scalar, and asserting otherwise would tie this
	test to a shape `example/udp` is free to change.
	"""
	blob = image_for(ROOT / "example" / "udp" / "udp.situ")

	answers = c_answers(tmp_path, blob, bytes.fromhex("1f90238200105f2a"))

	assert answers[-1] == "refused"
	# The three scalars: ports and length, all inside the covered region and
	# all readable, which is what says the walk reached them at all.
	assert answers[:3] == ["8080", "9090", "16"]


VARIABLE = """target buffer;
endian big;

struct label {
	u16 id;
	u8  n;
	u8  name[n];
	u8  tail;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_where_the_data_decides_a_length(tmp_path: Path) -> None:
	"""The case that once disagreed, and the reason the claim is no longer
	narrowed to schemas whose members are all scalars.

	Python's `read_scalar` answered a byte run -- "hello" came back as
	448378203247 -- and the C walker refused it. `read_scalar` refuses one
	now, so both decline the run and both place `tail` *after* it, which is
	the offset chain working in two independent implementations.
	"""
	source   = parse(Source("var.situ", VARIABLE))
	resolved = resolve(source, solve(source))
	blob     = pack(source, resolved)[0]
	message  = bytes.fromhex("12340568656c6c6f7f")

	answers = c_answers(tmp_path, blob, message)

	assert answers == python_answers(blob, message)
	assert answers == ["4660", "5", "refused", "127"]


VARINT = """target buffer;
endian big;

varint_type small {
	encoding  = leb128;
	max_bits  = 32;
	max_bytes = 5;
}

struct counted {
	u8    lead;
	small n;
	u8    after;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_what_a_varint_holds(tmp_path: Path) -> None:
	"""Both walkers read the bytes rather than the value, and neither said so.

	Python answered `ac 02` as 44034, those two bytes as an integer; the C
	side answered 172, the first of them, because a varint's record carries
	the one-byte lower bound as its width. Both decode now, which is what
	every compiled backend's `_get` does.

	The bytes matter to this test. `96 01` is 150 decoded and 0x96 is 150
	raw, so a walker reading one byte and a walker decoding two agree on it
	by coincidence -- and that pair is what the divergence was first written
	up from, which had the C side down as already correct. Nothing here uses
	a number two readings can produce.
	"""
	source   = parse(Source("varint.situ", VARINT))
	resolved = resolve(source, solve(source))
	blob     = pack(source, resolved)[0]
	message  = bytes.fromhex("11ac0222")

	answers = c_answers(tmp_path, blob, message)

	assert answers == python_answers(blob, message)
	assert answers == ["17", "300", "34"]


WIDE = """target buffer;
endian big;

varint_type wide {
	encoding  = be128;
	max_bits  = 64;
	max_bytes = 9;
}

struct counted {
	u8   lead;
	wide n;
	u8   after;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_the_other_varint_encoding(tmp_path: Path) -> None:
	"""`be128` takes the high group first -- ASN.1's identifier octets and
	SQLite's record varints -- and is the other byte order rather than the
	same one spelled differently. `81 00` holds 128 there and 33024 read as
	raw bytes, so the two encodings are told apart by this and not only the
	decode from the raw read."""
	source   = parse(Source("wide.situ", WIDE))
	resolved = resolve(source, solve(source))
	blob     = pack(source, resolved)[0]
	message  = bytes.fromhex("11810022")

	answers = c_answers(tmp_path, blob, message)

	assert answers == python_answers(blob, message)
	assert answers == ["17", "128", "34"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_a_truncated_varint_has_no_value(
		tmp_path: Path) -> None:
	"""The width answers zero and the value refuses, in both.

	Two readers, as for a text number: the generated `_len` gives a truncated
	varint no bytes and goes on placing what follows, because the length
	arithmetic downstream of it is not fallible, and only `_get` refuses. The
	C walker refused the width and so dropped `after` out of a struct four
	backends read to the end -- the same rule Python learned in 26.94, learned
	again by the implementation written after it was recorded.

	`after` is asserted, not just the refusal: it is the whole of what the lax
	reader buys, and a walker that refuses the width passes a test that only
	looks at the varint.
	"""
	source   = parse(Source("varint.situ", VARINT))
	resolved = resolve(source, solve(source))
	blob     = pack(source, resolved)[0]
	message  = bytes.fromhex("11ac")

	answers = c_answers(tmp_path, blob, message)

	assert answers == python_answers(blob, message)
	assert answers == ["17", "refused", "172"]


DELIMITED = """target buffer;
endian big;

struct line {
	u8  verb[] until " " max 8;
	u16 code;
}
"""

QUOTED = """target buffer;
endian big;

struct row {
	u8  field[] until "," max 16 [quoted = "\\""];
	u16 after;
}
"""

ESCAPED = """target buffer;
endian big;

struct row {
	u8  field[] until "," max 16 [escape = "\\\\"];
	u16 after;
}
"""


def packed_text(text: str) -> bytes:
	source   = parse(Source("scan.situ", text))
	resolved = resolve(source, solve(source))
	return pack(source, resolved)[0]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_where_a_delimiter_decides_the_end(tmp_path: Path) -> None:
	"""The third construct to reach the scalar read as bits, and the second
	settled by refusing.

	Python answered `"GET "` as 1195725856, the span read as an integer; the
	C walker had no scan at all, so it took the record's `size_bits` -- which
	for a delimited member is its *delimiter's* width, the one number that is
	not the answer -- and gave 0x47 for the member and offset 1 for the `u16`
	after it, where it belongs at 4.

	Neither answers a value now, and the widths are compared rather than
	inferred: 4 is the content plus the delimiter, which is what places
	`code`.
	"""
	blob    = packed_text(DELIMITED)
	message = b"GET \x00\xff"

	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)
	assert c_answers(tmp_path, blob, message) == ["refused", "255"]
	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)
	assert c_widths(tmp_path, blob, message) == ["4", "2"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_an_unterminated_member_reaches_its_cap(
		tmp_path: Path) -> None:
	"""A delimiter that never arrives leaves the member truncated, not
	unplaceable: it reaches as far as `max` allowed and `code` begins there.
	Refusing instead drops every member after it, which is not what any
	backend does -- and the delimiter is not part of the member when it is
	not there, so the width is 8 rather than 9."""
	blob    = packed_text(DELIMITED)
	message = b"GETTINGX\x00\xff"

	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)
	assert c_widths(tmp_path, blob, message) == ["8", "2"]
	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)
	assert c_answers(tmp_path, blob, message) == ["refused", "255"]


SKIPPED = """target buffer;
endian big;
whitespace ' ' | '\\t';

struct counted {
	u8  a;
	u8  b  skip;
	u8  c;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_where_whitespace_precedes_a_member(tmp_path: Path) -> None:
	"""A lead is the newest place two readers of one image can come apart,
	and it is the first construct that moves a member's OWN offset rather
	than the offsets after it.

	Both halves are asserted because either alone passes with the lead
	counted twice: the value says the member was found past the whitespace,
	and the width says the whitespace was charged to it exactly once. A
	walker that added the lead to the offset and not to the span would
	answer `b` correctly and place `c` on top of it."""
	blob    = packed_text(SKIPPED)
	message = b"a  \tbc"

	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)
	assert c_answers(tmp_path, blob, message) == ["97", "98", "99"]
	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)
	assert c_widths(tmp_path, blob, message) == ["1", "4", "1"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_an_absent_lead_costs_nothing(tmp_path: Path) -> None:
	"""The control for the case above, and the one that separates "the lead
	was read" from "the lead was assumed": the same schema over bytes with
	no whitespace in them must give the same answers a schema without
	`skip` would."""
	blob    = packed_text(SKIPPED)
	message = b"abc"

	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)
	assert c_answers(tmp_path, blob, message) == ["97", "98", "99"]
	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)
	assert c_widths(tmp_path, blob, message) == ["1", "1", "1"]


TEXT_FIXED = """target buffer;
endian big;

struct counted {
	decimal u32  n[4];
	u8           after;
}
"""

TEXT_HEX = """target buffer;
endian big;

struct counted {
	hex u32  n[4];
	u8       after;
}
"""

TEXT_DELIMITED = """target buffer;
endian big;

struct counted {
	decimal u32  n[] until " " max 4;
	u8           after;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_text_number(tmp_path: Path) -> None:
	"""The last construct in the bits-versus-values pattern, and the one the
	C walker was refusing for the wrong reason.

	`decimal u32 n[4]` is one number in four digits, so the run refusal
	declined it -- a true answer drawn from a false premise, since the digit
	count is not a count of numbers. It parses now, in both radices, and the
	upper and lower case of a hex digit are one number.

	The widths are asserted because that is where the second bug was.
	`size_code` is set on a fixed-width text number, so the sized-run branch
	read `[4]` as four 32-bit elements and answered sixteen bytes -- the same
	arithmetic that once put `edges`' `text_driver` tail twelve bytes past
	where every backend places it. It was invisible through the values alone:
	the solver hands a member after a fixed-width text number a constant
	offset, so `after` was read correctly out of a struct measured four times
	too long.
	"""
	for text, message, expected, widths in (
			(TEXT_FIXED,     b"0123\xff", ["123", "255"],     ["4", "1"]),
			(TEXT_FIXED,     b"12x4\xff", ["refused", "255"], ["4", "1"]),
			(TEXT_HEX,       b"00ff\xff", ["255", "255"],     ["4", "1"]),
			(TEXT_HEX,       b"00FF\xff", ["255", "255"],     ["4", "1"]),
			(TEXT_DELIMITED, b"250 \xff", ["250", "255"],     ["4", "1"]),
			(TEXT_DELIMITED, b"7 \xff",   ["7", "255"],       ["2", "1"]),
	):
		blob = packed_text(text)

		assert c_answers(tmp_path, blob, message) \
			== python_answers(blob, message), message
		assert c_answers(tmp_path, blob, message) == expected, message
		assert c_widths(tmp_path, blob, message) \
			== python_widths(blob, message), message
		assert c_widths(tmp_path, blob, message) == widths, message


RUNS = {
	"a counted run":
		("struct s { u16 xs[3]; u8 tail; }",
		 bytes.fromhex("0001000200037f"), ["3:1,2,3", "refused"]),
	"a run the message sizes":
		("struct s { u8 n; u16 xs[n]; u8 tail; }",
		 bytes.fromhex("02000100027f"), ["refused", "2:1,2", "refused"]),
	"a run the message sizes to nothing":
		("struct s { u8 n; u16 xs[n]; u8 tail; }",
		 bytes.fromhex("007f"), ["refused", "0:", "refused"]),
	"a signed element":
		("struct s { i16 xs[2]; u8 tail; }",
		 bytes.fromhex("fffe00027f"), ["2:-2,2", "refused"]),
	"a byte run":
		("struct s { u8 n; u8 xs[n]; u8 tail; }",
		 bytes.fromhex("034142437f"), ["refused", "3:65,66,67", "refused"]),
}


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_run_element_by_element(tmp_path: Path) -> None:
	"""What a run holds, which `situ_walk_read` refusing one says nothing
	about.

	A run has no single value and both walkers decline to give it one; the
	values it *does* have needed an accessor, and the C walker had none --
	so a device could be told a run is fourteen bytes long and had no way to
	read any of them. `situ_walk_count` and `situ_walk_element` are that,
	and the element read is the scalar read at a different offset rather
	than a second spelling of it.

	The signed case earns its place. A value comes back sign-extended
	through a `uint64_t`, so `-2` and 18446744073709551614 are the same
	answer, and the walker had no way for a caller to ask which it was
	looking at -- this test printed one unsigned and reported a
	disagreement that was not there. `SITU_WALK_SIGNED` is named in the
	header now, which is what a missing accessor costs when it is only
	found from outside.

	A run of zero elements is a run, not a refusal: `n = 0` answers `0:`
	in both, and nothing after it moves.
	"""
	for label, (body, message, expected) in RUNS.items():
		blob = packed_text(f"target buffer;\nendian big;\n\n{body}\n")

		assert c_elements(tmp_path, blob, message) \
			== python_elements(blob, message), label
		assert c_elements(tmp_path, blob, message) == expected, label


#: `validate`'s verdict, or `cannot-say` where this build declines to answer
#: for the struct at all. The two are different questions: the verdict is
#: about the message and the refusal is about the walker, and folding them
#: together would report a struct whose rules are not carried as well-formed.
#: Which check refused, beside the verdict (0051). `validate` is untouched
#: and this is a second question about the same call -- the walk records the
#: identity on its way out, so the two cannot disagree about which check
#: answered.
WHY = """situ_walk_err verdict = SITU_WALK_OK;
		situ_walk_why why;
		const situ_walk_err e = situ_walk_failed_check(&image, msg, len, shape,
		                                               &verdict, &why);
		if (i > 0) {
			continue;	/* one answer per struct, not per member */
		}
		if (e != SITU_WALK_OK) {
			printf("cannot-say\\n");
		} else if (verdict == SITU_WALK_OK) {
			printf("clean\\n");
		} else {
			printf("%u %u\\n", why.placement, (unsigned)why.check);
		}"""


def c_why(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0, drive: Path | None = None,
		args: Sequence[int] = ()) -> tuple[str, str] | str:
	"""The C walk's `(member, check)`, spelled the Python walk's way.

	`_drive` splits on whitespace, so a refusal comes back as two fields and
	`clean` or `cannot-say` as one -- which is the same three-way answer
	`report.failed_check` gives, and is why this renders the ids rather than
	the names: the names are a rendering and the ids are the contract.
	"""
	said = _drive(tmp_path, blob, message, WHY, shape, drive=drive,
	              args=args)
	if len(said) == 1:
		return report.CLEAN if said[0] == "clean" else report.CANNOT_SAY

	placement, check = int(said[0]), int(said[1])
	image  = load(blob)
	member = report._local(image, placement) if placement != NONE else "?"
	return member, report.CHECK_NAMES.get(check, "bounds")


VERDICT = """situ_walk_err verdict = SITU_WALK_OK;
		const situ_walk_err e = situ_walk_validate(&image, msg, len, shape,
		                                           &verdict);
		if (i > 0) {
			continue;	/* one answer per struct, not per member */
		}
		printf("%s\\n", e != SITU_WALK_OK ? "cannot-say"
		       : (verdict == SITU_WALK_OK ? "0"
		          : (verdict == SITU_WALK_BOUNDS ? "1"
		             : (verdict == SITU_WALK_VERSION ? "3" : "2"))));"""


def c_verdict(tmp_path: Path, blob: bytes, message: bytes,
		shape: int = 0, drive: Path | None = None,
		args: Sequence[int] = ()) -> str:
	return _drive(tmp_path, blob, message, VERDICT, shape, drive=drive,
	              args=args)[0]


def python_verdict(blob: bytes, message: bytes, shape: int = 0,
		args: Sequence[int] = ()) -> str:
	"""The same question of the fifth column.

	A frame too short for the struct's own minimum is refused when the view
	is *acquired* here and reached by placing members there, so the one
	raises and the other answers BOUNDS. Same check, same verdict, different
	place -- named rather than papered over, because it is the only
	structural difference between the two validators.
	"""
	image = load(blob)
	try:
		view = acquire(image, message, shape, args)
	except Refused:
		return "1"
	answer = report._validate(image, view, shape)
	return "cannot-say" if answer is None else str(answer)


#: Each is `hdr` plus whatever it needs, and the messages are chosen so that
#: every verdict appears: well-formed, a rule broken, and a frame too short.
VALIDATED = {
	"a constrained header": (
		"struct hdr { u16 magic [must_eq = 0x1234]; u8 n [min = 1, max = 4];"
		" u8 pad [must_eq = 0]; u16 tail; }",
		[("12340200beef", "0"), ("99990200beef", "2"), ("12340900beef", "2"),
		 ("12340000beef", "2"), ("12340207beef", "2"), ("123402", "1")]),
	"an enum that rejects the unknown": (
		"enum kind : u8 { a = 0x11, b = 0x22, default = error, }\n"
		"struct hdr { kind k; u16 tail; }",
		[("1100ff", "0"), ("9900ff", "2"), ("11", "1")]),
	"a nested struct's own rules": (
		"struct inner { u16 m [must_eq = 1]; }\n"
		"struct hdr { inner i; u16 tail; }",
		[("0001beef", "0"), ("0002beef", "2"), ("00", "1")]),
	"a text number in range": (
		"struct hdr { decimal u16 n[3] [max = 500]; u8 tail; }",
		[("313233ff", "0"), ("393939ff", "2"), ("3132ff", "1"),
		 ("3132ffff", "2")]),
	# The checks below read a member's *span* rather than its value, which
	# is what separates them from everything above.
	"a nul terminator that has to be there": (
		"struct hdr { u8 name[4] [nul_terminated]; u8 tail; }",
		[("41420000ff", "0"), ("41424344ff", "2")]),
	"bytes that have to be ASCII": (
		"struct hdr { u8 name[4] [nul_terminated, encoding = ascii];"
		" u8 tail; }",
		[("41420000ff", "0"), ("41ff0000ff", "2")]),
	# UTF-8 is the one that could be got subtly wrong rather than plainly:
	# a bad continuation byte and a surrogate half both look like text.
	"bytes that have to be UTF-8": (
		"struct hdr { u8 name[4] [nul_terminated, encoding = utf8];"
		" u8 tail; }",
		[("c3a90000ff", "0"), ("c3280000ff", "2"), ("eda08000ff", "2")]),
	"a reserved run that has to be zero": (
		"struct hdr { u8 v; reserved u8[2] [must_be_zero]; u8 tail; }",
		[("010000ff", "0"), ("010100ff", "2")]),
	# `[remaining]` is here because it is what caught the walker measuring
	# it from the start of the buffer rather than from the member.
	"a delimiter that has to be there": (
		'struct hdr { u8 verb[] until " " max 4; u8 rest[remaining]; }',
		[("47455420ff", "0"), ("47455454ff", "2"), ("4720ffffff", "0")]),
	# And the cap that counts ELEMENTS rather than bytes, which is the
	# whole frame's bound because such a run is the last member (0059).
	# The boundary from both sides: 5 bytes is the last frame the schema
	# allows and 6 is the first it does not, because a guard tested only
	# on the bad side passes just as well when it refuses everything.
	"a `[remaining]` run that reaches no further than its cap": (
		"struct hdr { u8 kind; u8 content[remaining] max 4; }",
		[("11", "0"), ("1100000000", "0"), ("110000000000", "1")]),
	# And the same cap at an offset the DATA decides, which no schema in
	# the corpus wrote. The reach is `offset_bits + size_max_bits`, NONE is
	# a sentinel rather than a number, and nothing checked `offset_bits`
	# for it: Python added 0xFFFFFFFF to 32 and got a bound nothing
	# reaches, while the C walk's `uint32_t` wrapped the same sum to 4 and
	# refused every frame over four bytes -- for a struct whose maximum is
	# 65,541. One missing condition, two walkers wrong in opposite
	# directions, and this table is where they would have met (26.558).
	#
	# The first two are VALID frames on the far side of where C used to
	# stop, and the third is the boundary: a tail of five against a cap of
	# four.
	#
	# **The third was pinned here as ACCEPTED, with a comment saying every
	# one of the six readers took it and that the limit was recorded for
	# the holder.** It was this table's own record of a defect -- the cap
	# compared against the struct's whole maximum, which an earlier `u16
	# len` makes 65,541 -- and bbq-predictor then reported that defect from
	# a tree that had hit it for real, as `u8 t[remaining] max 2` accepting
	# four bytes. 26.681 fixes it: the run's own length is checked against
	# its cap, so all six refuse the frame and the expectation is `1`.
	#
	# Worth keeping as a lesson about pinning. A number pinned with
	# "recorded for the holder" is a finding that has been written into a
	# test rather than reported, and the test then PASSES for as long as
	# the defect survives -- which made this row evidence of agreement
	# where it was evidence of a shared fault. The pair either side of it
	# is what a cap check wants: four bytes accepted, five refused, so a
	# guard that refuses everything fails the row above.
	"a `[remaining]` cap after a member the data sizes": (
		"struct hdr { u16 len; u8 v[len]; u8 tail[remaining] max 4; }",
		[("000000000000", "0"), ("00014100000000", "0"),
		 ("00000000000000", "1")]),
}


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_whether_a_message_is_well_formed(
		tmp_path: Path) -> None:
	"""`validate` in C, held to the fifth column.

	This is the answer a device wants and could not get: the walker could
	say where every member is and what it holds, and not whether the message
	is a legal instance of the schema.

	Whole or nothing, which is the part that needed building rather than
	porting. Every other probe renders per member and skips what it cannot
	do; `validate` is one verdict about a whole struct, so a partial one
	reports OK for the rules it happened to be given. The image carries a
	bit per struct saying it holds every check, and a kind of check this
	build does not render refuses the *struct* rather than skipping the
	member.

	The messages cover each verdict for each shape, because a validator that
	has only seen well-formed input has not been asked anything -- and the
	short frames are there for the one structural difference between the two
	validators, which `python_verdict` names.
	"""
	for label, (body, cases) in VALIDATED.items():
		blob, image = _packed_named(f"target buffer;\nendian big;\n\n{body}\n")
		shape = [image.struct_name(i)
		         for i in range(len(image.structs))].index("hdr")

		for hexed, expected in cases:
			message = bytes.fromhex(hexed)
			assert c_verdict(tmp_path, blob, message, shape) \
				== python_verdict(blob, message, shape), f"{label}: {hexed}"
			assert c_verdict(tmp_path, blob, message, shape) == expected, \
				f"{label}: {hexed}"


def _packed_named(text: str) -> tuple[bytes, Image]:
	"""An image with its metadata tail, so a struct can be found by name."""
	source   = parse(Source("named.situ", text))
	resolved = resolve(source, solve(source))
	blob, _  = pack(source, resolved, metadata=True)
	return blob, load(blob)


#: Deliberately without `[equalize]`. Padding every arm to the largest is
#: what buys back the offset axis, and it would also hide a walk that picked
#: the wrong arm: every answer would be right by construction.
VARIANT = """target buffer;
endian big;

enum kind : u8 {
	small = 0x11,
	large = 0x22,
	default = error,
}

struct sized {
	kind  which;
	variant body switch (which) {
		case kind.small: u8  a[2];
		case kind.large: u8  b[8];
	}
	u16  tail;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_the_arm_a_discriminant_selects(
		tmp_path: Path) -> None:
	"""A variant's extent is a switch, not the minimum and not the worst
	case.

	Reading the minimum instead is what made a dnsname label one byte long
	and walked thirty-nine of them through a thirty-eight byte buffer. The
	arms here are two bytes and eight, so `tail` lands at 3 or at 9 and a
	walk that took either the smallest or the largest would be caught by one
	of the two messages.

	An unrecognised discriminant is nought bytes rather than a refusal: that
	is a malformed message and saying so is `validate`'s job, not the
	extent's -- the generated C has the same `: 0u`.

	And the *value* is refused in both, which it was not. Python read the
	selected arm's bytes as an integer, so the two-byte arm came back as
	43707 -- the fifth construct to reach the scalar read as bits, and the
	third settled by refusing. A variant is a shape the discriminant chooses;
	the arm is what holds a value, and it has its own placement.
	"""
	source   = parse(Source("variant.situ", VARIANT))
	resolved = resolve(source, solve(source))
	blob, _  = pack(source, resolved, metadata=True)
	image    = load(blob)
	shape    = [image.struct_name(i)
	            for i in range(len(image.structs))].index("sized")

	for message, widths, values in (
			(bytes.fromhex("11aabbbeef"),
			 ["1", "2", "2"], ["17", "refused", "48879"]),
			(bytes.fromhex("220011223344556677beef"),
			 ["1", "8", "2"], ["34", "refused", "48879"]),
			(bytes.fromhex("99aabbbeef"),
			 ["1", "0", "2"], ["153", "refused", "43707"]),
	):
		assert c_widths(tmp_path, blob, message, shape) \
			== python_widths(blob, message, shape), message.hex()
		assert c_widths(tmp_path, blob, message, shape) == widths, \
			message.hex()
		assert c_answers(tmp_path, blob, message, shape) \
			== python_answers(blob, message, shape), message.hex()
		assert c_answers(tmp_path, blob, message, shape) == values, \
			message.hex()


#: `beats` from `test/schema/edges.situ`, whose header says the walk is
#: there so a termination bug in it has somewhere to show.
WHILE_RUN = """target buffer;
endian big;

struct beat {
	u8  kind;
	u8  payload;
}

struct beats {
	beat  pulse[] while (kind == 0x33) max 6;
	u16   after;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_where_a_while_run_stops(tmp_path: Path) -> None:
	"""A run that ends at whichever element first fails the predicate.

	Four ways to stop and a case for each, because every guard in that loop
	is there for an adversary who picks the bytes:

	  - the predicate goes false, which is the construct's own reason;
	  - the frame runs out mid-run, and the elements that fit still count;
	  - the cap is reached, `max 6` over nine elements' worth of input;
	  - and the first element already fails, which is one element and not
	    zero -- `while` asks about the element just parsed, which is the
	    whole difference from `until`.

	The struct is named rather than assumed. `beats` is the container and
	`beat` is the element, and the packer put the element first -- so a
	harness that always walked struct 0 was measuring the wrong struct and
	agreeing with itself about it.
	"""
	source   = parse(Source("beats.situ", WHILE_RUN))
	resolved = resolve(source, solve(source))
	blob, _  = pack(source, resolved, metadata=True)
	image    = load(blob)
	shape    = [image.struct_name(i)
	            for i in range(len(image.structs))].index("beats")

	for message, widths in (
			(bytes.fromhex("3301330233ffbeef"),                 ["8", "2"]),
			(bytes.fromhex("4401beef"),                         ["2", "2"]),
			(bytes.fromhex("33013302"),                         ["4", "2"]),
			(bytes.fromhex("33013302330333043305330633073308beef"),
			                                                    ["12", "2"]),
	):
		assert c_widths(tmp_path, blob, message, shape) \
			== python_widths(blob, message, shape), message.hex()
		assert c_widths(tmp_path, blob, message, shape) == widths, \
			message.hex()


LOCATED = """target buffer;
endian big;

struct s {
	u8   where;
	u8   pad;
	u16  tail at where;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_member_that_says_where_it_is(
		tmp_path: Path) -> None:
	"""`at expr`: a member that joins no offset chain.

	The C walker refused one outright and the offset is the whole of the
	construct, so the program answers it. Two messages rather than one,
	because a located member whose expression happens to land where the chain
	would have put it is a member that proves nothing: `where = 4` reads the
	`u16` at 4, and `where = 2` reads it at 2, overlapping `pad`.

	Overlapping deliberately. `at` is what a format uses when a header
	declares an offset, and nothing says the regions it names are disjoint --
	bmp's `pixels at file.pixel_offset` is the case in the tree.
	"""
	blob = packed_text(LOCATED)

	for message, expected in ((bytes.fromhex("0400deadbeef"),
	                           ["4", "0", "48879"]),
	                          (bytes.fromhex("02aabbcc"),
	                           ["2", "170", "48076"])):
		assert c_answers(tmp_path, blob, message) \
			== python_answers(blob, message), message.hex()
		assert c_answers(tmp_path, blob, message) == expected, message.hex()


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_a_quoted_delimiter_is_content(tmp_path: Path) -> None:
	"""8.6.1's other half: inside a quoted run the delimiter is data. `"a,b",`
	ends at the fifth byte and not the second, so the member is six bytes with
	its delimiter and `after` starts there."""
	blob    = packed_text(QUOTED)
	message = b'"a,b",\x00\xff'

	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)
	assert c_widths(tmp_path, blob, message) == ["6", "2"]
	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)
	assert c_answers(tmp_path, blob, message) == ["refused", "255"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_an_escaped_delimiter_is_content(
		tmp_path: Path) -> None:
	"""The same question answered the other way: the byte after the escape is
	content whatever it is, itself included. `a\\,b,` ends at the fifth byte,
	so the member is five bytes and `after` starts there."""
	blob    = packed_text(ESCAPED)
	message = b"a\\,b,\x00\xff"

	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)
	assert c_widths(tmp_path, blob, message) == ["5", "2"]
	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)
	assert c_answers(tmp_path, blob, message) == ["refused", "255"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_table_the_image_omits_reads_as_empty(tmp_path: Path) -> None:
	"""An absent section must not leave the caller's stack deciding.

	`situ_walk_open` cleared each table it knew about by name, and the varint
	table was added to the struct and to the section loop without being added
	to that list. udp has no varints, so `varint_rules` binary-searched a
	pointer and a count that were never written -- a segfault under a
	poisoned struct, and correct for as long as the stack happened to be
	zero. It clears the whole struct now, which is the version of this that
	cannot go stale when the next table arrives.

	Every case in this file runs against a poisoned struct, so this is the
	name rather than the only coverage.
	"""
	blob    = image_for(ROOT / "example" / "udp" / "udp.situ")
	message = bytes.fromhex("1f90238200105f2a")

	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_truncated_image_is_malformed_rather_than_read(
		tmp_path: Path) -> None:
	"""The image is the least trusted input this component has, so every
	table it names is checked against the whole before anything indexes
	one."""
	blob = image_for(ROOT / "example" / "udp" / "udp.situ")
	(tmp_path / "img").write_bytes(blob[:len(blob) // 2])
	(tmp_path / "drive.c").write_text(
		DRIVER.replace("SHOW", SHOW).replace("ASK", VALUES), encoding="ascii")

	assert COMPILER is not None
	# Not `check=True`, which throws the compiler's own sentence away and
	# leaves a status code to explain a build (invariant 115).
	built = subprocess.run(
		[COMPILER, *WARNINGS, f"-I{WALKER}", str(tmp_path / "drive.c"),
		 str(_walker_object(tuple(WARNINGS))), "-o", str(tmp_path / "drive")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	ran = subprocess.run([str(tmp_path / "drive"), str(tmp_path / "img"), "00"],
	                     capture_output=True, text=True)

	assert ran.stdout.strip() == "malformed"


_RECURSIVE = """target buffer;
endian big;

struct node [depth = 32, limit = {limit}] {{
	{head}
	{run}
}}
"""

#: The two shapes a struct holds a run of itself in. They share nothing above
#: `struct_extent`: a `while` run asks a predicate after each element, a
#: counted run asks a length program once and multiplies -- except that a
#: recursive element has no width to multiply, which is the case this walker
#: refused outright while `walk.py` walked it.
_RUNS = {
	"while":   ("u8    more;", "node  kids[] while (more != 0);"),
	"counted": ("u8    count;", "node  kids[count];"),
}


def _nest(levels: int) -> bytes:
	"""A message nested `levels` deep, read the same way by both shapes: one
	byte per level, meaning "another follows" as a predicate and "one child"
	as a count."""
	return bytes(1 if i + 1 < levels else 0 for i in range(levels))


def _recursive_image(shape: str, limit: int) -> bytes:
	head, run = _RUNS[shape]
	return _inline_image(_RECURSIVE.format(limit=limit, head=head, run=run))


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("shape", sorted(_RUNS))
@pytest.mark.parametrize("levels", [1, 4, 9, 10])
def test_they_agree_about_a_run_of_a_recursive_struct(
		tmp_path: Path, shape: str, levels: int) -> None:
	"""Both run shapes, on both sides of the ceiling, in both walkers.

	This found two faults that neither walker's own tests could, because
	each was internally consistent:

	The counted run of variable-length elements was `SITU_WALK_UNSUPPORTED`
	here and walked in `walk.py` since 26.267 -- so `node children[count]`,
	which is the shape a recursive type most naturally takes, was measurable
	in one reader and not the other.

	And `depth` counted hops through `situ_walk.c` rather than levels of
	struct: `struct_extent` spent one reaching a member and `size_bits_deep`
	spent another descending into it, so a struct level cost two and
	`[limit = 8]` bought four here against `walk.py`'s eight. Both walkers
	refused deep messages and both refused them by name; they simply refused
	different messages, which is invisible to either one alone.

	`levels` straddles the ceiling deliberately: nine structs is the last
	message a `[limit = 8]` schema admits -- the bound counts edges and the
	root is zero -- and ten is the first it does not, so a walker that stops
	early and one that stops late are both caught, and a walker that never
	stops is caught by the second of them.
	"""
	blob    = _recursive_image(shape, 8)
	message = _nest(levels)

	assert c_widths(tmp_path, blob, message) == python_widths(blob, message)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("shape", sorted(_RUNS))
def test_the_schema_moves_both_walkers_together(
		tmp_path: Path, shape: str) -> None:
	"""Agreement is worth nothing if both agree on a constant.

	The test above compares two readers at one limit, and would pass for two
	walkers that had both ignored the schema and used the same built-in
	number -- which is exactly the state 0054 was written to leave. So this
	one changes the schema and asserts that what both walkers admit changes
	with it: a four-level message is refused under `[limit = 2]` and read
	under `[limit = 8]`, in C and in Python.
	"""
	deep = _nest(4)

	shallow_c = c_widths(tmp_path, _recursive_image(shape, 2), deep)
	deeper_c  = c_widths(tmp_path, _recursive_image(shape, 8), deep)

	assert shallow_c == python_widths(_recursive_image(shape, 2), deep)
	assert deeper_c  == python_widths(_recursive_image(shape, 8), deep)
	assert "refused" in shallow_c, shallow_c
	assert "refused" not in deeper_c, deeper_c


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("shape", sorted(_RUNS))
@pytest.mark.parametrize(("levels", "expected"),
                         [(3, "0"), (9, "0"), (10, "cannot-say")])
def test_a_message_past_the_ceiling_is_unanswerable_in_both(
		tmp_path: Path, shape: str, levels: int, expected: str) -> None:
	"""`validate` has two channels, and the ceiling belongs to the other one.

	Past `[limit]` a message is *well formed* and refused anyway -- 26.284's
	reasoning, and why the four generated backends spell it `SITU_ERR_DEPTH`
	rather than a constraint error. The walker has no such verdict and should
	not grow one: what it has is the second channel, "this build cannot say",
	which carries exactly that meaning.

	Python answered **0** here, off a walk that had stopped: `_validate`
	breaks on `Unplaceable`, correctly, for a member no backend emits an
	offset for -- and the ceiling was arriving wearing that exception. C
	answered `cannot-say` for the same bytes throughout. Two validators, one
	image, opposite answers, and the differential that exists to catch
	exactly this had no recursive schema in its corpus.

	The expected values are pinned rather than only compared, because two
	walkers agreeing on OK for a message neither followed is agreement.

	Nine and ten rather than eight and nine: `[limit = 8]` counts EDGES, so
	nine structs is the deepest message inside it. The pair moved when the
	walkers were held to the generated code for the first time and turned
	out to have been refusing one level early -- for every recursive schema,
	not only a mutual one (26.288). This test was pinning the walkers'
	answer to each other, which they had agreed on and which was wrong.
	"""
	blob    = _recursive_image(shape, 8)
	message = _nest(levels)

	# A `while` run is never empty, so the leaf here -- `00`, its run cut
	# off by the frame -- never reads the element that ends it. That was
	# BOUNDS, the leaf being shorter than its own minimum (26.791); a run
	# the frame cuts is asked first now and is CONSTRAINT, in the four
	# backends as in both walkers (26.927).
	if shape == "while" and expected == "0":
		expected = "2"

	assert c_verdict(tmp_path, blob, message) == python_verdict(blob, message)
	assert c_verdict(tmp_path, blob, message) == expected


OVERSHOT = """target buffer;
endian big;

struct inner {
	u8  a[]  until ";";
}

struct outer {
	u8     key[]  until ",";
	u8     one;
	u8     two;
	inner  held;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_an_offset_stops_at_a_short_frame(
		tmp_path: Path) -> None:
	"""An offset chain saturates at the frame, as `situ_advance_u32` does.

	`key` has no delimiter in these bytes, so it reaches the end and the two
	scalars after it are chains that overshoot: 29 + 1 + 1 against a frame of
	29. Both walkers summed without a cap, agreed with each other perfectly,
	and disagreed with all four backends -- they produced 30 and 31, refused
	the reads behind them, and `held` came back `ok=0`.

	The generated C for this schema, measured, answers `0 29 29 29`, because
	every term goes through `situ_advance_u32(offset, term, view.limit)`.
	`held` sits at the frame's end; its sub-view was handed out empty
	(`ok=1 extent=0`) until 26.1466, and is refused now, an `inner` being
	at least its terminator -- the view's question, not the offset's. 26.27 argues the rule: a term
	is a length the message chose, and an offset past a short frame is a
	pointer nothing downstream can check. Calling such a message malformed
	is `validate`'s job, not a measurement's.

	So the numbers are pinned to the BACKENDS' answer rather than only
	compared between the walkers -- which is the whole finding, since the two
	walkers being one witness is what let this stand.
	"""
	blob    = packed_text(OVERSHOT)
	message = bytes.fromhex("b19e18d650128f00a574a0d06dce57b3c7718ecaf121b"
	                        "b6023bc31dbcc")
	outer   = shape_named_text(OVERSHOT, "outer")

	assert len(message) == 29
	assert b"," not in message

	assert c_offsets(tmp_path, blob, message, outer) == python_offsets(
		blob, message, outer)
	assert c_offsets(tmp_path, blob, message, outer) == ["0", "29", "29", "29"]


UNREACHED = """target buffer;
endian big;

struct short_arm { u8  a; }
struct long_arm  { u8  a; u8  b; u8  c; }

struct dispatched {
	u8  key[]  until ",";
	u8  kind;
	variant body switch (kind) {
		case 'x': short_arm  as_short;
		default:  long_arm   as_long;
	}
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_an_unreached_discriminant_reads_as_zero(
		tmp_path: Path) -> None:
	"""A discriminant the frame does not reach is 0, and the default arm
	answers -- which is what the four backends do, not a choice made here.

	Their generated getter carries the guard and the reason: "Its offset is a
	sum of lengths the message chose, and the frame does not reach it.
	`validate` reports such a message." Both walkers refused instead, and the
	refusal did not stay local: `struct_extent` sums `size_bits`, so ONE
	unreachable discriminant made the whole enclosing struct unmeasurable.

	Found in json, where `member.held` answered `ok=0` against all four
	backends' `ok=1 extent=0` -- and `variant_bits` already said two lines
	below the read that a discriminant naming no arm is `validate`'s business
	and not an extent's. The unreachable case is the same sentence one step
	earlier, and only the reachable half had been written.

	`key` eats the frame here, so `kind` sits at the limit and reads as 0,
	which selects `long_arm` -- three bytes, none of them present. The extent
	is what a measurement says and `validate` is what complains.

	The numbers are the BACKENDS' and not the two walkers'. Generated C for
	this schema and these bytes, measured:

	    key span       17
	    kind offset    17
	    kind value      0      <- the rule, stated by the code that has it
	    as_long offset 17
	    as_long view   refused <- the VIEW, which is a different question

	A measurement of 3 and a refused sub-view are both right and are not the
	same answer: `situ_view_sub` will not hand out bytes that are not there,
	while the extent says how far the member would reach. The walkers are
	held to the first.
	"""
	blob    = packed_text(UNREACHED)
	message = b"no delimiter here"
	shape   = shape_named_text(UNREACHED, "dispatched")

	assert b"," not in message

	assert c_widths(tmp_path, blob, message, shape) == python_widths(
		blob, message, shape)
	assert c_widths(tmp_path, blob, message, shape) == ["17", "1", "3"]


INDEXED = """target buffer;
endian big;

struct cell {
	u8  payload[2];
}

struct paged {
	u8   kind  [must_eq = 13];
	u16  count;

	indexed(offset_type = u16, count = count, base = kind) {
		cell  cells[];
	}
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_that_an_index_table_has_to_fit_the_frame(
		tmp_path: Path) -> None:
	"""An `indexed` region's offset table is `count` entries of its entry
	width, and `validate` is where a count the frame cannot hold is called
	malformed.

	Neither walker could ask this. The image has written an INDEXES section
	since indexed regions arrived, nothing in `walker/` loaded it, AND the
	packer wrote `none` into the section's `count_code` -- so loading it
	alone would not have been enough either. The packer therefore marked any
	struct holding an indexed region unvalidatable, and both walkers said
	`cannot-say` where four backends answer.

	Found when a differential alphabet change drew a sqlite page declaring
	2644 cells in a 46-byte frame: C said BOUNDS, the walk said clean, and
	it had been saying so for as long as the construct existed -- invisible
	because no draw had reached it.

	The boundary is pinned rather than only the two extremes, because a
	check that fires for every count and one that fires for the right ones
	both refuse 2644. Here the table starts at byte 3 of a 16-byte frame and
	each entry is 2 bytes, so 6 fit and 7 do not. `example/sqlite` gives the
	same arithmetic against the generated C: a 46-byte page with the table
	at 8 and 2-byte entries validates at 19 cells and refuses at 20.
	"""
	blob, image = _packed_named(INDEXED)
	shape = [image.struct_name(i)
	         for i in range(len(image.structs))].index("paged")

	def page(count: int) -> bytes:
		return bytes([13]) + count.to_bytes(2, "big") + bytes(13)

	# "0" is OK and "1" is BOUNDS, which is `situ_err_t`'s own numbering and
	# the vocabulary every other case in this file is written in.
	for count, expected in ((0, "0"), (6, "0"), (7, "1"), (2644, "1")):
		message = page(count)
		assert len(message) == 16
		assert c_verdict(tmp_path, blob, message, shape) \
			== python_verdict(blob, message, shape), f"count={count}"
		assert c_verdict(tmp_path, blob, message, shape) == expected, \
			f"count={count}"


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_tlv_region_s_item_count(tmp_path: Path) -> None:
	"""Every one of section 9.5's four ways a value says where it ends, in
	the C walker as well.

	The Python walk gained this when the image learned to describe a `tlv`
	region at all; this build had neither section loaded, so it answered
	`refused` where the other four readers count. Two walkers, one design,
	and the whole reason this file exists is that they must not drift.

	The same vectors the five-reader test uses, for its reason: the random
	draws reach counts of 0 and 1, which exercise the loop and none of the
	rules.
	"""
	schema = ROOT / "example" / "protobuf" / "protobuf.situ"
	blob   = image_for(schema)
	shape  = shape_named(schema, "proto_message")

	def leb(value: int) -> bytes:
		out = bytearray()
		while True:
			group = value & 0x7F
			value >>= 7
			out.append(group | (0x80 if value else 0))
			if not value:
				return bytes(out)

	varint   = leb(1 << 3 | 0) + leb(150)
	prefixed = leb(2 << 3 | 2) + leb(3) + b"abc"
	fixed    = leb(3 << 3 | 5) + b"\x01\x02\x03\x04"

	for label, message, expected in (
			("nothing at all",    b"",                            "tlv=0"),
			("one varint",        varint,                         "tlv=1"),
			("varint, prefixed",  varint + prefixed,              "tlv=2"),
			("three, all kinds",  varint + prefixed + fixed,      "tlv=3"),
			("wire 1, fixed 8",   leb(4 << 3 | 1) + bytes(8),     "tlv=1"),
			("wire 3 is error",   leb(1 << 3 | 3) + bytes(1),     "tlv=0"),
			("a length past the frame",
			                      leb(2 << 3 | 2) + leb(9) + b"ab", "tlv=0"),
			("a fixed 4 in two bytes",
			                      leb(3 << 3 | 5) + b"ab",        "tlv=0")):
		assert c_region_counts(tmp_path, blob, message, shape) \
			== python_region_counts(blob, message, shape), label
		assert c_region_counts(tmp_path, blob, message, shape) \
			== [expected], label


#: The fifth way a value says where it ends: a count the tag's own parts
#: give, which `example/protobuf` has none of.
TAG_SIZED_C = (
	"target buffer;\n"
	"endian big;\n"
	"bit_order msb_first;\n"
	"struct tagged {\n"
	"\tu8 head;\n"
	"\ttlv options (\n"
	"\t\ttag_type = u8,\n"
	"\t\ttag_decode = { delta = tag >> 4, length = tag & 0x0F },\n"
	"\t\ttag_identity = delta,\n"
	"\t\tvalue_size = switch (delta) { default: length },\n"
	"\t);\n"
	"}\n")


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_a_tag_sized_value(tmp_path: Path) -> None:
	"""The fifth rule in this build too, which is a sixth reader of it.

	This file exists because two walkers must not drift, and a rule kind is
	exactly where they can: each holds its own copy of the numbering, and a
	kind one knows and the other does not reads as "the count stops here"
	rather than as an error. So the kind added to `walk.py` is added here,
	and the vectors are the five-reader test's.

	`0x30` is a length of zero -- an item that is only its tag -- and the
	walk still advances, because the tag moved first.
	"""
	blob  = packed_text(TAG_SIZED_C)
	shape = shape_named_text(TAG_SIZED_C, "tagged")

	# One answer per member, so `head` is the `refused` in front: it is a
	# field rather than a region and neither walker counts it.
	for label, message, expected in (
			("nothing but the head",  b"\xAA",                   "tlv=0"),
			("one option, one byte",  b"\xAA\x31\x77",           "tlv=1"),
			("two options",           b"\xAA\x31\x77\x52\x01\x02", "tlv=2"),
			("an empty value",        b"\xAA\x30",               "tlv=1"),
			# A tag with its high bit set, which is a delta of 8 or more --
			# every vector here kept below that while a `u8` tag was read as
			# a leb128, and this one is why (26.664): as a varint `0x82`
			# consumes `0x01` too and the item ends a byte late.
			("a delta above seven",   b"\xAA\x82\x01\x02",       "tlv=1"),
			("then another after it", b"\xAA\x82\x01\x02\x30",   "tlv=2"),
			("a length past the frame",
			                          b"\xAA\x3F\x01",           "tlv=0")):
		assert c_region_counts(tmp_path, blob, message, shape) \
			== python_region_counts(blob, message, shape), label
		assert c_region_counts(tmp_path, blob, message, shape) \
			== ["refused", expected], label


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_about_an_index_table_s_entry_count(
		tmp_path: Path) -> None:
	"""An `indexed` region's entry count is an evaluation and not a walk --
	the number is a program the image carries -- so the two walkers agree by
	running the same bytecode rather than by two loops matching.

	The count is what the message declares and is NOT clamped to the frame:
	2644 cells in a 46-byte page is what `cell_count` says, and calling such
	a message malformed is `validate`'s job. That is the same split the
	generated `situ_btree_leaf_page_cells_count` makes, which reads the
	field and nothing else.
	"""
	schema = ROOT / "example" / "sqlite" / "sqlite.situ"
	blob   = image_for(schema)
	shape  = shape_named(schema, "btree_leaf_page")

	def page(count: int) -> bytes:
		return bytes([13]) + bytes(2) + count.to_bytes(2, "big") + bytes(41)

	for count in (0, 3, 19, 20, 2644):
		message = page(count)
		assert len(message) == 46
		assert c_region_counts(tmp_path, blob, message, shape) \
			== python_region_counts(blob, message, shape), f"count={count}"
		assert c_region_counts(tmp_path, blob, message, shape)[-1] \
			== f"indexed={count}", f"count={count}"


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_they_agree_how_many_elements_a_while_run_holds(
		tmp_path: Path) -> None:
	"""`situ_walk_count` answers for a `while` run now, and the number is
	pinned to the generated backend rather than to the other walker.

	It refused, saying the count "is a walk this build does not have", and
	`while_walk` is four hundred lines above it in the same file returning
	exactly that count -- used by `size_bits_deep` since a run of records
	needed measuring. The sentence was true when written; nothing brought
	it back together with the function that falsified it, so it read as a
	design limit rather than a stale note.

	`python_elements` mirrored the refusal, which is why the pair
	differential was green throughout: the two walkers agreed about a
	question neither of them answered. Agreement without a case that would
	disagree is one witness twice.

    Measured against `situ_name_labels_count` in the C `example/dnsname`:

        00                          1   the root label alone
        02 'hi' 00                  2
        03 'www' 07 'example' 03 'com' 00   4

	A `while` run is never empty -- the predicate is asked about the
	element just read -- so the root label alone is one and not zero.
	"""
	schema = ROOT / "example" / "dnsname" / "dnsname.situ"
	blob   = image_for(schema)
	shape  = shape_named(schema, "name")

	def name(*labels: bytes) -> bytes:
		return b"".join(bytes([len(one)]) + one for one in labels) + b"\x00"

	for label, message, expected in (
			("the root label alone", name(),                       "1"),
			("one label",            name(b"hi"),                  "2"),
			("three labels",         name(b"www", b"example",
			                              b"com"),                 "4")):
		# `N:` and then one entry per element: a `while` run's elements are
		# structs, so every read refuses on both sides and the count is what
		# the line is about.
		found = c_elements(tmp_path, blob, message, shape)
		assert found == python_elements(blob, message, shape), label
		assert found[0].split(":")[0] == expected, label


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_they_agree_about_the_corpus_being_well_formed(
		schema: Path, tmp_path: Path) -> None:
	"""`validate`, over the TREE's schemas rather than this file's.

	`test_they_agree_about_whether_a_message_is_well_formed` asks the two
	walkers about six schemas written for it, and nothing had ever asked
	them about the corpus. That is the same silence the `count=` probes
	were in: a comparison whose two sides never meet passes, and here they
	never met at all.

	It found two wrong answers, one on each side, which is why the
	arbiter below is the GENERATED BACKEND and not the other walker. The
	two walkers are one design in two languages; asking one whether it
	agrees with the other is one witness twice, and that is exactly how
	both of these survived:

	    edges.kv_block    backend 0, python walk 0, C walk 2
	    cpio.cpio_entry   backend 1, C walk 1, python walk 2

	`cannot-say` is not a disagreement. A walker that declines to answer
	is saying something true about itself, and the two differ in what they
	render. Those are counted and reported rather than asserted away, so
	the number moving is visible.

	What the C build declines has been measured rather than guessed at, by
	reporting `__LINE__` at each of its refusal sites over the corpus, one
	struct per run so the trace belongs to the struct that produced it.
	**One site is left**. A `native` MULTI-byte read is a deliberate refusal
	rather than a gap, because a capture and the machine reading it are
	different machines: netlink's four structs are there. An UNSTATED order
	was the second thing here, `tiff_header`, until the walker read a marker
	(26.906). Whether a walker should answer for `native` at all is a
	question about what a walker IS, and the two walkers currently answer
	it differently. See `project.md` 26.356.

	No check kind is among the refusals any more, and neither is the
	bytecode: the pinned run went first, then `arm_selected`, then `size`,
	`offset` and `count`. `arg_field` is still refused by name, and nothing
	in the corpus reaches it -- it reads the other message of a relation,
	which this build has no second view of.
	"""
	blob  = image_for(schema)
	image = load(blob)
	rng   = random.Random(20260913)
	drive = _build_driver(tmp_path, blob, VERDICT)

	handed = argued_by_index(schema)

	asked = declined = 0
	for which in range(len(image.structs)):
		for packet in (draw(rng), draw(rng)):
			pair = _verdict_pair(tmp_path, blob, packet, which, drive,
			                     handed[which] if which < len(handed)
			                     else ())
			if pair is None:
				continue	# no driver can acquire this shape
			c_said, p_said = pair

			if c_said == "cannot-say" or p_said == "cannot-say":
				declined += 1
				continue

			asked += 1
			assert c_said == p_said, (
				f"{schema.name} struct {which}: the walkers disagree -- "
				f"C {c_said}, python {p_said}, on {packet.hex()}")

	VERDICTS_ASKED[schema.name] = (asked, declined)


#: Structs whose refusals are not compared for their identity, because the
#: two walkers name a different check. Named by schema and struct rather
#: than by loosening the comparison, so an instance has to be added here.
#:
#: Empty since 26.945. It held four of one shape (26.689) -- a run whose
#: declared length overflows the C walk's `size_bits`, where C refused with
#: no check named and the Python walk reached `fits_frame`: `pickle_wstring`,
#: `png.chunk`, `edges.oob_inner` and `edges.varint_driver`. 2441fe89 made C
#: name `fits_frame` there, for riff, and so closed all four; measured at
#: its parent and at it, 40 packets per struct, 99 of 149 refusals named
#: differently before and none after. Nothing emptied this set, so it went
#: on holding out four structs that agreed.
IDENTITY_APART: frozenset[tuple[str, str]] = frozenset()



@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_the_two_walkers_agree_about_which_check_refused(
		schema: Path, tmp_path: Path) -> None:
	"""Not that they refused -- WHY (0051).

	The verdict comparison beside this one has been green for a while, and it
	cannot see two walkers that agree on `2` and disagree about which check
	produced it. That is the same silence the `count=` probes were in and the
	same silence the corpus verdict comparison was in before 26.349: a
	question nobody asked reads exactly like a question answered.

	Asked the moment the C walk could answer it. `report.failed_check` has
	named `(member, check)` since 26.231 and the generated C has named the
	member since 26.232; this walk answered neither until now, so there was
	nothing to compare it against.

	It paid on the first run. Fifty-five pairs disagreed, in two classes:
	five refusals in the C walk recorded no identity at all -- including the
	terminator check, whose assignment is a TERNARY that the completeness
	sweep's own regex could not see -- and one guard was wider than the
	Python walk's, refusing a message-sized run at a placement check where
	the other reaches `fits_frame`. Both are fixed, and so since 26.945 is
	the class `IDENTITY_APART` held out after them.
	"""
	blob  = image_for(schema)
	image = load(blob)
	rng   = random.Random(20260913)
	drive = _build_driver(tmp_path, blob, WHY)

	# `image_for` packs without metadata, so that blob carries no names --
	# which is what `shape_named` exists to work around. The held-out set is
	# keyed by name because an index moves when somebody adds a struct.
	named = [struct.name for struct in parse(
		Source(str(schema), schema.read_text(encoding="ascii"))).structs()]
	argued = argued_by_index(schema)

	asked = 0
	for which in range(len(image.structs)):
		if which < len(named) \
				and (schema.name, named[which]) in IDENTITY_APART:
			continue
		handed = argued[which] if which < len(argued) else []
		for packet in (draw(rng), draw(rng)):
			try:
				view = acquire(image, packet, which, handed)
			except (Refused, Unplaceable):
				continue
			except Unsupplied:
				# A struct that takes a `parameter` cannot be acquired
				# without being told it (0050), and neither walker can
				# guess: a view built on a guessed argument reads the
				# wrong bytes confidently. So there is no pair to compare
				# and this is a skip rather than a disagreement.
				#
				# Caught here and not folded into the line above, because
				# `Unsupplied` is deliberately NOT a `Refused`: everything
				# else in that module answers a question about BYTES and
				# this is the caller's omission. Letting it fall through
				# aborted the whole schema rather than skipping one
				# struct, and the population guard below is what noticed
				# -- 117 refusals compared where 197 were expected.
				#
				# Both walks are handed the drivers' arguments now
				# (26.1104), so this is reached only by a struct whose
				# invented arguments do not satisfy its own acquisition.
				continue
			try:
				p_said = report.failed_check(image, view, which)
			except (Refused, Unplaceable):
				continue
			if p_said in (report.CLEAN, report.CANNOT_SAY,
			              report.BY_MESSAGE):
				# `BY_MESSAGE` is a refusal with no member behind it: a
				# `when` is a predicate over the whole struct (0051). Both
				# walks make it and neither records an identity for it, so
				# there is nothing here to compare -- which is why it is
				# skipped rather than expected.
				continue

			try:
				c_said = c_why(tmp_path, blob, packet, which, drive,
				               args=handed)
			except (AssertionError, IndexError):
				continue	# no driver can acquire this shape
			if c_said in (report.CLEAN, report.CANNOT_SAY):
				continue

			asked += 1
			assert c_said == p_said, (
				f"{schema.name} struct {which}: the walkers agree that the "
				f"message is refused and disagree about which check did it "
				f"-- C {c_said}, python {p_said}, on {packet.hex()}")

	IDENTITY_ASKED[schema.name] = asked


#: The denominator for the identity comparison, over the corpus rather than
#: per schema -- `std/codecs.situ` and `std/kernels.situ` declare no message
#: struct, so nothing being asked of them is right.
IDENTITY_ASKED: dict[str, int] = {}


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_identity_comparison_asked_something() -> None:
	"""A comparison that quietly stopped having anything to compare would
	pass exactly as loudly as one that agreed. It has three ways to go
	vacuous: both walkers reporting `clean` for every draw, the C driver
	failing to build, and `IDENTITY_APART` growing until it covers the
	corpus."""
	assert IDENTITY_ASKED, "the parametrised cases did not run"

	asked = sum(IDENTITY_ASKED.values())
	assert asked >= 120, (
		f"only {asked} refusals were compared for their identity across "
		f"{len(IDENTITY_ASKED)} schemas; it was 197 when written")
	assert not IDENTITY_APART, (
		f"{len(IDENTITY_APART)} schemas are held out of the identity "
		"comparison; each one is a divergence nobody is looking at")


#: What each schema contributed, so the corpus total can be asserted once
#: rather than a per-schema denominator that is wrong for a library.
#:
#: `std/codecs.situ` and `std/kernels.situ` declare codecs and kernels and no
#: message struct, so "nothing was asked" is the right answer for them and an
#: assertion per schema said they had failed. The floor belongs over the whole
#: corpus, where it still catches the thing a denominator is for.
VERDICTS_ASKED: dict[str, tuple[int, int]] = {}


def argued_by_index(schema: Path) -> list[list[int]]:
	"""Each struct's `parameter` arguments, by its index in the image: the
	values the backends' drivers hand it (26.1051), empty for a struct that
	takes none -- so both walks are handed the same ones (26.1104)."""
	from situc.codegen.differ import argued as argued_values
	parsed   = parse(Source(str(schema), schema.read_text(encoding="ascii")))
	resolved = resolve(parsed, solve(parsed))
	return [[value for _, value in argued_values(struct)]
	        for struct in resolved.structs.values()]


def _verdict_pair(tmp_path: Path, blob: bytes, message: bytes,
		shape: int, drive: Path | None = None,
		args: Sequence[int] = ()) -> tuple[str, str] | None:
	"""Both walkers' verdicts, or None where the drivers cannot be asked.

	The C driver walks a struct's members and exits non-zero for one with
	none, and prints nothing where the member loop never runs -- its
	contract is one answer per struct, and a struct with no members has
	nothing to walk. Neither is a disagreement, and treating them as one
	made this test red for five schemas over its own plumbing.
	"""
	try:
		c_said = c_verdict(tmp_path, blob, message, shape, drive, args)
		p_said = python_verdict(blob, message, shape, args)
	except (AssertionError, IndexError, Refused, Unplaceable):
		return None
	except Unsupplied:
		# A struct that takes a `parameter` cannot be acquired without
		# being told it (0050), and neither walker may guess -- a view
		# built on a guessed argument reads the wrong bytes confidently.
		# So there is no pair, which is what None means here.
		#
		# Its own clause because `Unsupplied` is deliberately not a
		# `Refused`: the others on that line are answers about BYTES and
		# this is the caller's omission. Folded in, it would read as the
		# same thing; left out, it escaped and took the whole schema's
		# comparison with it.
		return None
	return c_said, p_said


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_corpus_verdict_comparison_asked_something() -> None:
	"""The denominator, over the corpus rather than per schema.

	A comparison that quietly stopped having anything to compare would pass
	exactly as loudly as one that agreed -- the vacuous pass, and this one
	has three ways to become vacuous: a driver that stops building, a walker
	that starts declining everything, and a corpus whose structs stop being
	acquirable.

	Per schema it is the wrong assertion: `std/codecs.situ` and
	`std/kernels.situ` declare codecs and kernels and no message struct, so
	nothing being asked of them is right. Over the corpus it is the check it
	was meant to be.
	"""
	assert VERDICTS_ASKED, "the parametrised cases did not run"

	asked    = sum(one for one, _ in VERDICTS_ASKED.values())
	declined = sum(one for _, one in VERDICTS_ASKED.values())

	assert asked >= 100, (
		f"only {asked} verdict pairs were compared across "
		f"{len(VERDICTS_ASKED)} schemas ({declined} declined)")


# ---------------------------------------------------------------------------
# `parameter`: an argument the caller supplies (decision 0050)
# ---------------------------------------------------------------------------

#: One argument, one run sized by it, and one member AFTER the run. The last
#: is what makes the schema a test: everything before it is right whether or
#: not the parameter is spent, because everything before it starts at the
#: front of the frame.
PARAMETERISED = (
	"target buffer;\n"
	"endian big;\n"
	"bit_order msb_first;\n"
	"struct frame {\n"
	"\tparameter u8 n [stream];\n"
	"\tu8        body[n];\n"
	"\tu8        tail;\n"
	"}\n")

#: The C walker's `acquire` has no view to hang the arguments on, so the
#: driver has to call it -- which is the half of the C side `DRIVER` above
#: cannot reach, every probe there walking a schema that takes none.
#:
#: The argument arrives on the command line so that one compile answers all
#: three values, and the refusals are asked FIRST, before anything is bound:
#: a read that answered a number where no argument had been supplied is the
#: defaulting this construct exists to refuse, and it would be invisible
#: afterwards.
ARG_DRIVER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "situ_walk.h"

int main(int argc, char **argv)
{
	static uint8_t img[65536];
	uint8_t       *msg;

	if (argc < 4) {
		return 2;
	}
	FILE *f = fopen(argv[1], "rb");
	if (!f) {
		return 2;
	}
	const size_t n = fread(img, 1, sizeof img, f);
	fclose(f);

	situ_walk_image image;
	memset(&image, 0xAA, sizeof image);
	if (situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK) {
		printf("malformed\\n");
		return 1;
	}

	/* Exactly the message, which is the differ's driver's answer to the
	 * same question (26.317): a fixed buffer with the message at the front
	 * hands an accessor a tail of slack, and a read past the frame that
	 * lands there is a valid read of a valid object.
	 *
	 * Here it was worse than blind. `msg` was a 512-byte static with
	 * `img` 32 bytes behind it, the draw this file's corpus tests deal
	 * reaches 1196 bytes, and the loop had no bound -- so a long draw
	 * wrote over the IMAGE the walk was about to read, and the twelfth
	 * packet of the identity deal is 1019 bytes (26.718). */
	uint32_t len = (uint32_t)(strlen(argv[2]) / 2u);

	msg = (uint8_t *)malloc(len != 0u ? len : 1u);
	if (msg == NULL) {
		return 2;
	}
	len = 0;
	for (const char *p = argv[2]; p[0] && p[1]; p += 2) {
		char pair[3];
		pair[0] = p[0];
		pair[1] = p[1];
		pair[2] = 0;
		msg[len++] = (uint8_t)strtoul(pair, NULL, 16);
	}

	uint32_t first = 0;
	uint32_t count = 0;
	if (situ_walk_members(&image, 0u, &first, &count) != SITU_WALK_OK) {
		free(msg);
		return 1;
	}

	/* Before any argument is bound. */
	uint64_t bare = 0;
	uint32_t where = 0;
	printf("unacquired-value %d\\n",
	       (int)situ_walk_read(&image, msg, len, 0u, first, &bare));
	printf("unacquired-offset %d\\n",
	       (int)situ_walk_offset_bits(&image, msg, len, 0u, first + count - 1u,
	                                  &where));

	const int64_t arg  = (int64_t)strtol(argv[3], NULL, 10);
	const int64_t two[2] = {arg, arg};
	printf("none %d\\n", (int)situ_walk_acquire(&image, 0u, NULL, 0u));
	printf("toomany %d\\n", (int)situ_walk_acquire(&image, 0u, two, 2u));
	printf("acquire %d\\n", (int)situ_walk_acquire(&image, 0u, &arg, 1u));

	for (uint32_t i = 0; i < count; i++) {
		const uint32_t index = first + i;
		uint32_t off = 0;
		uint32_t bits = 0;
		uint64_t value = 0;

		const situ_walk_err eo = situ_walk_offset_bits(&image, msg, len, 0u,
		                                               index, &off);
		const situ_walk_err es = situ_walk_size_bits(&image, msg, len, 0u,
		                                             index, &bits);

		printf("member %u", i);
		if (eo == SITU_WALK_OK) {
			printf(" offset %u", off / 8u);
		} else {
			printf(" offset refused");
		}
		if (es == SITU_WALK_OK) {
			printf(" span %u", bits / 8u);
		} else {
			printf(" span refused");
		}
		if (situ_walk_read(&image, msg, len, 0u, index, &value)
		                == SITU_WALK_OK) {
			printf(" value %llu", (unsigned long long)value);
		} else {
			printf(" value refused");
		}

		const uint8_t *at = NULL;
		uint32_t       held = 0;
		if (situ_walk_bytes(&image, msg, len, 0u, index, &at, &held)
		                == SITU_WALK_OK) {
			printf(" bytes ");
			for (uint32_t k = 0; k < held; k++) {
				printf("%02x", at[k]);
			}
			if (held == 0u) {
				printf("-");
			}
		} else {
			printf(" bytes refused");
		}
		printf("\\n");
	}
	free(msg);
	return 0;
}
"""

#: Five distinct bytes, so a member read one byte early or late is a
#: different number rather than the same one twice.
ARG_MESSAGE = bytes.fromhex("1122334455")

#: Three arguments with no two consecutive, because a wrong offset chain is
#: right at some arguments by coincidence: a parameter that spent its own
#: byte would put `tail` at 2 for `n = 1`, which holds 0x33 and looks like
#: an answer. 26.393 met the same thing from the generated side and says two
#: of three can look plausible.
ARG_VALUES = (0, 2, 4)


def _python_parameter_walk(blob: bytes, message: bytes,
		argument: int) -> list[str]:
	"""The Python walker's answers, in the driver's own spelling."""
	image = load(blob)
	view  = acquire(image, message, 0, (argument,))
	found = []
	for ordinal, index in enumerate(image.members(image.structs[0])):
		line = f"member {ordinal}"
		for label, ask in (("offset", offset_bits), ("span", size_bits)):
			try:
				line += f" {label} {ask(view, index) // 8}"
			except (Refused, Unplaceable):
				line += f" {label} refused"
		try:
			line += f" value {read_scalar(view, index)}"
		except (Refused, Unplaceable):
			line += " value refused"
		try:
			line += f" bytes {read_bytes(view, index).hex() or '-'}"
		except (Refused, Unplaceable):
			line += " bytes refused"
		found.append(line)
	return found


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_place_a_run_by_its_argument(tmp_path: Path) -> None:
	"""0050's construct, in both walkers, over the same five bytes.

	A `parameter` occupies nothing and its row still says `offset_bits` and
	`size_bits` -- the offset of the member AFTER it, and the width of the
	argument. So there are two ways to be wrong and each looks like an
	answer: spend the byte and everything past the run is one late, or read
	the buffer at that offset and the argument comes back as the next
	member's first byte. Neither refuses anything.

	Held to the Python walker rather than to a table, which is what this
	file is for -- two independent readers of one image. The table is here
	as well, in `expected`, because two walkers that made the same mistake
	would agree: agreement is evidence only where something could disagree,
	and a value written down before either walker ran is that something.

	Three arguments, and `tail` at each is the whole control. At `n = 0` a
	walk that spends the parameter's byte reads `tail` as 0x22 rather than
	0x11 -- one byte, no error, and the sort of wrong answer 26.32 rates
	worst.
	"""
	schema = parse(Source("frame.situ", PARAMETERISED))
	blob   = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	(tmp_path / "img").write_bytes(blob)
	(tmp_path / "drive.c").write_text(ARG_DRIVER, encoding="ascii")

	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, *WARNINGS, f"-I{WALKER}", str(tmp_path / "drive.c"),
		 str(_walker_object(tuple(WARNINGS))), "-o", str(tmp_path / "drive")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	#: What the schema says, written down before either walker ran.
	expected = {
		0: ["member 0 offset 0 span 0 value 0 bytes refused",
		    "member 1 offset 0 span 0 value refused bytes -",
		    "member 2 offset 0 span 1 value 17 bytes 11"],
		2: ["member 0 offset 0 span 0 value 2 bytes refused",
		    "member 1 offset 0 span 2 value refused bytes 1122",
		    "member 2 offset 2 span 1 value 51 bytes 33"],
		4: ["member 0 offset 0 span 0 value 4 bytes refused",
		    "member 1 offset 0 span 4 value refused bytes 11223344",
		    "member 2 offset 4 span 1 value 85 bytes 55"],
	}

	for argument in ARG_VALUES:
		ran = subprocess.run(
			[str(tmp_path / "drive"), str(tmp_path / "img"),
			 ARG_MESSAGE.hex(), str(argument)],
			capture_output=True, text=True)
		assert ran.returncode == 0, ran.stdout + ran.stderr
		lines = ran.stdout.splitlines()

		# The refusals, asked before anything was bound. SITU_WALK_ARGUMENT
		# is 10, and it is its own code because it is a statement about the
		# CALL: nothing has read a byte, so reporting it as BOUNDS or
		# CONSTRAINT would be a verdict on a message nobody looked at.
		assert lines[:5] == [
			"unacquired-value 10", "unacquired-offset 10",
			"none 10", "toomany 10", "acquire 0",
		], f"the refusals, at n={argument}:\n" + ran.stdout

		walked = _python_parameter_walk(blob, ARG_MESSAGE, argument)
		assert lines[5:] == expected[argument], \
			f"the C walk, at n={argument}"
		assert walked == expected[argument], \
			f"the Python walk, at n={argument}"


#: Two structs, each taking one argument, so a walker keying its arguments
#: positionally has something to get wrong. Neither is nested in the other:
#: they are two top-level messages of one schema, which is the ordinary
#: shape and not a contrived one.
TWO_PARAMETERISED = (
	"target buffer;\n"
	"endian big;\n"
	"bit_order msb_first;\n"
	"struct one {\n"
	"\tparameter u8 n [stream];\n"
	"\tu8        body[n];\n"
	"\tu8        tail;\n"
	"}\n"
	"struct two {\n"
	"\tparameter u8 m [stream];\n"
	"\tu8        body[m];\n"
	"\tu8        tail;\n"
	"}\n")

#: Acquire for `one` and then ask `two` for its argument. The answer must be
#: a refusal in both walkers; `4` is what a walker that took `one`'s
#: argument would say.
CROSS_DRIVER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "situ_walk.h"

int main(int argc, char **argv)
{
	static uint8_t img[65536];
	const uint8_t msg[5] = {0x11, 0x22, 0x33, 0x44, 0x55};

	if (argc < 2) {
		return 2;
	}
	FILE *f = fopen(argv[1], "rb");
	if (!f) {
		return 2;
	}
	const size_t n = fread(img, 1, sizeof img, f);
	fclose(f);

	situ_walk_image image;
	memset(&image, 0xAA, sizeof image);
	if (situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK) {
		return 1;
	}

	const int64_t four = 4;
	uint32_t first = 0;
	uint32_t count = 0;
	uint64_t value = 0;

	printf("acquire-one %d\\n",
	       (int)situ_walk_acquire(&image, 0u, &four, 1u));
	if (situ_walk_members(&image, 0u, &first, &count) != SITU_WALK_OK) {
		return 1;
	}
	/* The read in its own statement, not inside the `printf` call: the
	 * order arguments are evaluated in is unspecified, so `value` there is
	 * read before the call that fills it as readily as after. */
	situ_walk_err err = situ_walk_read(&image, msg, 5u, 0u, first, &value);
	printf("one %d %llu\\n", (int)err, (unsigned long long)value);

	value = 0;
	if (situ_walk_members(&image, 1u, &first, &count) != SITU_WALK_OK) {
		return 1;
	}
	err = situ_walk_read(&image, msg, 5u, 1u, first, &value);
	printf("two %d %llu\\n", (int)err, (unsigned long long)value);
	return 0;
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_an_argument_belongs_to_the_struct_it_was_supplied_for(
		tmp_path: Path) -> None:
	"""One struct's argument is not another's.

	The Python walker gets this free: its arguments live on a `View` under
	the placement indices of the struct that view is over, so a placement
	belonging to a different struct is simply not in the map. The C walker
	has no view, binds the arguments to the image binding, and keys them by
	ORDINAL -- so without the shape recorded beside them, `two`'s first
	parameter reads `one`'s first argument. A number, not an error, and the
	right number often enough to survive a corpus where the two structs
	happen to want the same one.

	The control is `one` in the same run: the binding it was made for still
	answers 4, so this is a refusal that discriminates rather than a walker
	that has stopped answering.
	"""
	schema = parse(Source("two.situ", TWO_PARAMETERISED))
	blob   = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	(tmp_path / "img").write_bytes(blob)
	(tmp_path / "drive.c").write_text(CROSS_DRIVER, encoding="ascii")

	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, *WARNINGS, f"-I{WALKER}", str(tmp_path / "drive.c"),
		 str(_walker_object(tuple(WARNINGS))), "-o", str(tmp_path / "drive")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	ran = subprocess.run([str(tmp_path / "drive"), str(tmp_path / "img")],
	                     capture_output=True, text=True)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert ran.stdout.splitlines() == [
		"acquire-one 0", "one 0 4", "two 10 0",
	], ran.stdout

	# And the Python walker, over the same image and the same two structs.
	image = load(blob)
	view  = acquire(image, bytes.fromhex("1122334455"), 0, (4,))
	mine  = next(iter(image.members(image.structs[0])))
	other = next(iter(image.members(image.structs[1])))

	assert read_scalar(view, mine) == 4
	with pytest.raises(Unsupplied):
		read_scalar(view, other)


# -- the arms, between the two walkers ---------------------------------------

#: Schemas whose structs hold an arm the differ asks a content question
#: about, and the shape to enter each by. Named rather than swept, because
#: entering the wrong struct gets a refusal that reads like agreement.
ARM_SCHEMAS = [
	("example/icmp/icmp.situ",       "icmp_message"),
	("example/dnsname/dnsname.situ", "label"),
	("test/schema/edges.situ",       "delimited_arm"),
	("test/schema/edges.situ",       "separated_arm"),
	("test/schema/edges.situ",       "wide_delim_arm"),
	("test/schema/edges.situ",       "arm_run"),
	("test/schema/edges.situ",       "equalized"),
	("test/schema/edges.situ",       "signed_kind"),
	("test/schema/edges.situ",       "spanned_arm"),
]

#: Tails that differ in where each delimiter falls, so `until "\n"`,
#: `before ","` and `until " "` give three different lengths for one
#: message. The DISCRIMINANT is not here: it is searched for below, because
#: `edges` spells its case values `0x11`, `0x22` and `0x33` and a range of
#: small integers written here selects nothing at all -- which a comparison
#: would report as perfect agreement about `ok=0`.
ARM_TAILS = [b"AB\nXYZW", b"AB,XYZW", b"404 XYZW", b"ABCDEFGH",
             b"\nABCDEFG", bytes(range(8)), b"\xff" * 8]


def _selecting_messages(blob: bytes, shape: int) -> list[bytes]:
	"""Messages that between them select every arm, found rather than listed.

	A list of discriminant values copied out of the schema is a second copy
	of the schema, and it goes stale in the direction that looks like a
	pass: an arm whose case value moves stops being selected and the
	comparison agrees about `ok=0` forever.

	So the first byte is SEARCHED. The Python walk is one of the two things
	under test and using it to build the fixture would be circular if it
	decided the answer -- it does not. It decides which INPUTS are
	interesting, and every assertion afterwards is C against Python on those
	inputs, `ok=` included. A Python walk that picked the wrong arm would
	make this search choose odd messages and then fail on them.

	Padded to the struct's own minimum frame, which is derived here for the
	reason the values are: `edges` holds structs wanting 6 and 11 bytes.
	"""
	image = load(blob)
	held  = image.structs[shape]
	need  = ((held.size_bits + 7) // 8) if held.fixed else 0

	wanted = {chosen
	          for index in image.members(held)
	          if index in image.arms
	          for _, chosen, flags in image.arms[index][1]
	          if not flags and chosen != NONE}

	found: list[bytes] = []
	reached: set[str] = set()
	for tail in ARM_TAILS:
		for first in range(256):
			message = (bytes([first]) + tail).ljust(need, b"Z")
			try:
				said = python_arms(blob, message, shape)
			except (Refused, Unplaceable, Unsupplied):
				continue
			picked = {one.split(" ", 1)[0] for one in said if " ok=1" in one}
			if picked - reached:
				reached |= picked
				found.append(message)
			if len(reached) == len(wanted):
				break

	# Two messages that reach nothing, kept on purpose: an unselected arm is
	# `ok=0` on both sides and that is an answer to compare too -- it is the
	# arm-selection logic, which is the half the two walkers already agreed
	# about and which must not break while the contents half is added.
	found.append((bytes([0x00]) + ARM_TAILS[0]).ljust(need, b"Z"))
	found.append((bytes([0xFE]) + ARM_TAILS[3]).ljust(need, b"Z"))
	return found


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("path,struct", ARM_SCHEMAS,
                         ids=[f"{Path(p).stem}.{s}" for p, s in ARM_SCHEMAS])
def test_they_agree_about_an_arm_s_contents(path: str, struct: str,
		tmp_path: Path) -> None:
	"""The half the two walkers had never compared.

	They have agreed about which arm a discriminant selects since the C
	build learned variants, through `validate`'s verdict. What neither
	could ask the other was what the selected arm HOLDS -- a length, a
	count, an element, a scan -- because `situ_walk_bytes` and its
	siblings take an arm's placement happily and nothing could learn the
	placement. `situ_walk_arms` and `situ_walk_arm_at` are the accessors
	that were missing, and this is what they are for.

	Six questions per arm in a line of fixed shape, each printing its own
	answer or `-`. Not one question chosen per arm from its kind: that
	would put a dispatch on each side and compare those before comparing
	an answer, and a disagreement about which question an arm deserves is
	exactly the kind this is meant to catch.
	"""
	schema = ROOT / path
	blob   = image_for(schema)
	shape  = shape_named(schema, struct)

	messages = _selecting_messages(blob, shape)
	drive    = _build_driver(tmp_path, blob, ARMS)

	compared = 0
	selected = 0
	for message in messages:
		c_said  = _run_driver(drive, tmp_path, message, shape, by_line=True)
		py_said = python_arms(blob, message, shape)

		assert c_said == py_said, (
			f"{path} {struct}, message {message.hex()}:\n"
			f"  C:      {c_said}\n  python: {py_said}")
		compared += len(py_said)
		selected += sum(1 for one in py_said if " ok=1" in one)

	# Not vacuous in two separate ways, and both have to hold. A struct
	# whose arms never enumerate compares empty lists forever; a struct
	# whose arms never get SELECTED compares `ok=0` forever, which is the
	# answer both walkers give for an arm that is not there and says
	# nothing at all about its contents.
	assert compared > 0, f"{path} {struct}: no arm enumerated"
	assert selected > 0, f"{path} {struct}: no message selected an arm"


def test_every_arm_field_both_answers_and_refuses() -> None:
	"""No field of the arm line is a constant.

	`A control that passes everywhere is not evidence; it is a constant.`
	Five accessors print into one line and each can answer `-`, so a field
	that reads `-` on both sides for every message in the fixture agrees
	perfectly and compares nothing -- `scan=` would, on any corpus with no
	delimited arm in it, and `elem0=` on one with no run of wide elements.

	Asserted across the whole schema set rather than per struct, because
	no single struct has all five: `icmp` has no delimiter and the
	delimited structs have no wide element. Python-only, and fast: this is
	about the fixture's reach, and the C comparison is the test above.
	"""
	answered: set[str] = set()
	refused:  set[str] = set()

	for path, struct in ARM_SCHEMAS:
		schema = ROOT / path
		blob   = image_for(schema)
		shape  = shape_named(schema, struct)
		for message in _selecting_messages(blob, shape):
			for line in python_arms(blob, message, shape):
				for field in line.split()[2:]:
					name, _, value = field.partition("=")
					(refused if value == "-" else answered).add(name)

	want = {"read", "bytes", "count", "elem0", "scan"}
	assert answered >= want, f"never answered: {sorted(want - answered)}"
	assert refused >= want, f"never refused: {sorted(want - refused)}"


def _offset_pair(tmp_path: Path, blob: bytes, message: bytes,
		shape: int, drive: Path | None = None) -> tuple[list[str], list[str]] | None:
	"""Both walkers' offsets, or None where the drivers cannot be asked.

	`_verdict_pair`'s body, for `_verdict_pair`'s reason, and its
	docstring is the one that should have been read first: "the C driver
	walks a struct's members and exits non-zero for one with none ...
	treating them as one made this test red for five schemas over its own
	plumbing". This test was written without that guard and went red for
	twenty-two, over the same plumbing and with the answer already in the
	file (26.538).
	"""
	try:
		theirs = c_offsets(tmp_path, blob, message, shape, drive)
		mine   = python_offsets(blob, message, shape)
	except (AssertionError, IndexError, Refused, Unplaceable, Unsupplied):
		return None
	if not theirs and not mine:
		return None
	return theirs, mine


#: Per schema, how many (struct, message) offset comparisons were made and
#: how many were skipped because no driver could acquire the shape. Reported
#: for `VERDICTS_ASKED`' reason: a comparison whose two sides never meet
#: passes, and the count is what separates that from a real agreement.
OFFSETS_ASKED: dict[str, tuple[int, int]] = {}


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_the_two_walkers_agree_about_every_offset(
		schema: Path, tmp_path: Path) -> None:
	"""Where each member BEGINS, over the corpus.

	The verdict comparisons beside this one ask whether a message is
	well formed and which check refused; neither can see two walkers
	that place a member differently and agree about the answer. Offsets
	were compared in exactly two assertions, both on one schema written
	for this file, and nothing asked the corpus.

	That silence had a defect in it. `example/json`'s `value` is the
	worked example decision 0057 names -- `peek u8 kind` followed by a
	variant at the same cursor -- and the C walker had no spelling for
	the flag, so it answered:

	    python  value.kind 0   value.body 0
	    C       value.kind 0   value.body 1

	The arm began after the byte that selected it, which is the whole of
	what 0057 exists to remove. `edges.situ` uses `peek` too and could
	not have caught it: both its members are at STATIC offsets, so the
	C walk reads them from the row and never sums the chain. json and
	sexpr are the two schemas where the member after a peek is placed
	dynamically, and they are the two this test reaches (26.538).

	A `refused` from either side is an answer, not a disagreement, and
	is compared as one: the two differ in what they render, and a walker
	declining to place a member is saying something true about itself.
	"""
	blob  = image_for(schema)
	image = load(blob)
	rng   = random.Random(20260930)
	drive = _build_driver(tmp_path, blob, OFFSETS)

	asked = declined = 0
	for which in range(len(image.structs)):
		for packet in (draw(rng), draw(rng)):
			pair = _offset_pair(tmp_path, blob, packet, which, drive)
			if pair is None:
				declined += 1
				continue	# no driver can acquire this shape
			theirs, mine = pair

			assert len(theirs) == len(mine), (
				f"{schema.name} struct {which}: the walkers report a "
				f"different NUMBER of members -- C {theirs}, python {mine}")

			# Position by position, and a `refused` from either side is a
			# decline rather than a disagreement. That is this file's
			# settled treatment -- the verdict comparison says "a walker
			# that declines to answer is saying something true about
			# itself, and the two differ in what they render" -- and it
			# still catches the fault this test was written for, because
			# there BOTH walkers answered and the numbers differed.
			for ordinal, (c_at, p_at) in enumerate(zip(theirs, mine)):
				if c_at == "refused" or p_at == "refused":
					declined += 1
					continue
				asked += 1
				assert c_at == p_at, (
					f"{schema.name} struct {which} "
					f"({image.struct_name(which)}) member {ordinal}: "
					f"the walkers place it differently -- C {c_at}, "
					f"python {p_at}, on {packet.hex()}")

	OFFSETS_ASKED[schema.name] = (asked, declined)


#: Per schema, how many (struct, message) value comparisons were made and
#: how many either walker declined, for the non-vacuity assertion below.
VALUES_ASKED: dict[str, tuple[int, int]] = {}

#: Structs whose VALUES are not compared, because the two walkers answer a
#: member differently. Named by schema and struct rather than by loosening
#: the comparison, so an instance has to be added here (26.721).
#:
#: Empty since 26.944. It held three, all a NESTED STRUCT whose extent the
#: data decides -- `http.request_head.start`, `dnsname.question.qname`,
#: `edges.kv_block.entries` -- where C read the row's `size_bits` and the
#: Python walk the extent it measured. a6313f02 (26.837) moved C to the
#: measured extent for a reason of its own, a read past the member, and the
#: three have agreed since; nothing emptied this set, so it went on holding
#: out structs that no longer diverged. The copyright holder settled the
#: question it was waiting on: C is right, and C's answer is the measured
#: extent, read as an integer where it is at most 64 bits.
VALUES_APART: frozenset[tuple[str, str]] = frozenset()


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_the_two_walkers_agree_about_every_value(
		schema: Path, tmp_path: Path) -> None:
	"""What each member READS, over the corpus.

	The three comparisons above ask whether a message is well formed,
	which check refused it and where each member begins. None of them can
	see two walkers that place a member identically, agree that the
	message is fine, and read different numbers out of it -- which is the
	question a caller actually asks a member.

	It was asked on `example/udp` with one message, and on the schemas
	this file writes inline. Nowhere else. `test_walker.py` holds the
	PYTHON walker to the four compiled backends on values over the whole
	corpus, so what escaped was the C walker's half specifically: a wrong
	value there had to be caught by a hand-written case naming the
	construct, and 26.444 is the precedent for how that fails -- "a
	one-byte span slip shows as a wrong value in a later member while
	every verdict stays 0".

	Affordable only since 26.720. Asking it the way the sweeps beside it
	ask theirs cost 15 minutes while each answer carried a 2.61-second
	compile, and costs about 70 seconds now.

	A `refused` from either side is an answer rather than a disagreement,
	counted and not asserted on, which is this file's settled treatment:
	the two walkers differ in what they render, and one declining to read
	a member is saying something true about itself.
	"""
	blob  = image_for(schema)
	image = load(blob)
	rng   = random.Random(20261028)
	drive = _build_driver(tmp_path, blob, VALUES)
	named = [struct.name for struct in parse(
		Source(str(schema), schema.read_text(encoding="ascii"))).structs()]

	asked = declined = 0
	for which in range(len(image.structs)):
		if which < len(named) and (schema.name, named[which]) in VALUES_APART:
			continue
		for packet in [draw(rng) for _ in range(8)]:
			try:
				theirs = c_answers(tmp_path, blob, packet, which, drive)
				mine   = python_answers(blob, packet, which)
			except (AssertionError, IndexError, Refused, Unplaceable,
			        Unsupplied):
				# The same four reasons the sweeps above skip on: a
				# struct the driver cannot walk, a struct with no
				# members, a message the Python walk cannot acquire, and
				# a `parameter` neither walker may guess (0050).
				declined += 1
				continue
			if not theirs and not mine:
				continue

			assert len(theirs) == len(mine), (
				f"{schema.name} struct {which}: the walkers report a "
				f"different NUMBER of members -- C {theirs}, python {mine}")

			for ordinal, (c_read, p_read) in enumerate(zip(theirs, mine)):
				if c_read == "refused" or p_read == "refused":
					declined += 1
					continue
				asked += 1
				assert c_read == p_read, (
					f"{schema.name} struct {which} "
					f"({image.struct_name(which)}) member {ordinal}: the "
					f"walkers read it differently -- C {c_read}, python "
					f"{p_read}, on {packet.hex()}")

	VALUES_ASKED[schema.name] = (asked, declined)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_value_comparison_asked_something() -> None:
	"""The denominator, over the corpus rather than per schema.

	`std/codecs.situ` and `std/kernels.situ` declare no message struct, so
	nothing being asked of them is the right answer -- which is why the
	floor belongs over the whole corpus, as it does for the three sweeps
	beside this one.

	It has the same three ways to go vacuous they have: every draw
	refusing on one side, the driver failing to build, and `VALUES_APART`
	growing until it covers the corpus.
	"""
	assert VALUES_ASKED, "the parametrised cases did not run"

	asked    = sum(one for one, _ in VALUES_ASKED.values())
	declined = sum(two for _, two in VALUES_ASKED.values())
	assert asked >= 800, (
		f"only {asked} values were compared across "
		f"{len(VALUES_ASKED)} schemas, with {declined} declined; it was "
		f"1145 compared and 689 declined over 46 schemas when written")
	assert not VALUES_APART, (
		f"{len(VALUES_APART)} structs are held out of the value "
		"comparison; each one is a divergence nobody is looking at")


#: A control for `remaining`'s laziness, read from the other side. `body`'s
#: program IS the op, so the thunk must be called and must answer from the
#: member's own offset: seven bytes of ten, where measuring from the frame
#: start would say ten.
_MEASURED_FROM_HERE = """struct measured_from_here {
	u8  head[3];
	u8  body[remaining];
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_sealed_member_is_measured_without_recursing(tmp_path: Path) -> None:
	"""keystore over a frame too short for its sealed region, in both walkers.

	The C walker died here -- a stack overflow, not a refusal, on a ZERO-BYTE
	input, which is as reachable as an input gets. `chain_bits` for the
	sealed `plaintext` summed the parent's members, reached the region,
	needed the region's size, and needed `plaintext` again; the cycle ran 48
	frames and repeated until the stack was gone.

	26.585 fixed exactly that in `walk.py` on 2026-10-08 and named this
	schema as the case. This walker never got the port, so for three weeks
	the two readers situ holds up as independent witnesses disagreed about
	whether a keystore can be read at all -- one answering, one dying. That
	is the expensive shape of the disagreement, because a traceback is not a
	verdict anybody compares.

	The fix is Python's: `remaining` is asked for through a thunk, so
	`plaintext`'s size program -- which never names the word -- no longer
	pays for the offset it would be measured from. The offset was computed
	for nothing and the recursion was the whole of what it bought.

	Three frames, because the interesting one is not the empty buffer. The
	short ones refuse the region and answer everything around it; the whole
	one answers it, which is what says the laziness did not simply break the
	member it was protecting.
	"""
	path  = ROOT / "example" / "keystore" / "keystore.situ"
	blob  = image_for(path)
	shape = shape_named(path, "keystore")
	whole = b"KSTR" + bytes([0]) + b"\x00" * 28 + b"\x10\x00"

	for message in (b"", b"KSTR", whole):
		theirs = c_widths(tmp_path, blob, message, shape)
		mine   = python_widths(blob, message, shape)

		assert theirs == mine, (f"on {message.hex()!r}: C {theirs}, "
		                        f"python {mine}")

	# And the region is answered rather than refused once the frame holds
	# it, so the test above is not two walkers agreeing on a refusal.
	assert "refused" not in python_widths(blob, whole, shape)
	assert "refused" in python_widths(blob, b"", shape)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_program_that_names_remaining_still_measures_from_the_member(
		tmp_path: Path) -> None:
	"""The control the laziness needs, and it pins the laziness not the bug.

	Making `remaining` a thunk is only correct if the one op that wants it
	still gets the right figure. A thunk nobody called would make every
	`[remaining]` run measure zero, and the test above would not notice --
	it asserts that two walkers agree, and they would agree on nothing.

	So: three bytes of head, `body[remaining]`, ten bytes of message. Seven
	is the answer measured from `body`'s own offset and ten is the answer
	measured from the frame start, which is the mistake `walk.py` records
	sqlite and ipv6ext catching (44 against 37, 38 against 46) and which
	this walker made once from a clean start.
	"""
	blob    = _inline_image(_MEASURED_FROM_HERE)
	message = bytes(range(10))

	theirs = c_widths(tmp_path, blob, message)
	mine   = python_widths(blob, message)

	assert theirs == mine, f"C {theirs}, python {mine}"
	assert theirs == ["3", "7"], (
		f"`body[remaining]` measures {theirs[1]} where 7 is from the "
		f"member and 10 would be from the frame start")


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_long_packet_is_compared_rather_than_dropped(
		tmp_path: Path) -> None:
	"""The driver's own buffer, which decided what the corpus tests saw.

	`msg` was a 512-byte static with `img` thirty-two bytes behind it and
	the decode loop had no bound, so a packet past about 544 bytes wrote
	over the image `situ_walk_open` had already taken pointers into. The
	driver then exited 1, `_run_driver`'s assertion fired, and all three
	corpus comparisons catch that and `continue` under a comment reading
	"no driver can acquire this shape".

	`fourway.draw` reaches 1200 bytes and takes that branch one draw in
	four -- 14.7 per cent of 4000 draws, the twelfth packet of the
	identity deal being 1019 -- so about one case in seven was discarded
	as an unsupported shape while the harness was corrupting its own
	image (26.718).

	1200 bytes rather than a figure of this test's own, because that is
	`LONGEST`: the thing to pin is that the longest packet the corpus
	tests can deal is one this driver reads whole.
	"""
	blob    = image_for(ROOT / "example" / "udp" / "udp.situ")
	message = bytes((i * 7) % 256 for i in range(LONGEST))

	assert len(message) > 512, "the buffer this pins was 512 bytes"
	assert c_answers(tmp_path, blob, message) == python_answers(blob, message)


#: The program, as against the library. `main.c` had no test of any kind
#: until 26.719: nothing in `test/` compiled it, so the one thing a person
#: runs to see that the embedded walker works was the one thing nothing
#: asked. That is how a silent truncation lives for eleven weeks.
PROGRAM = WALKER / "main.c"

#: `MESSAGE_MAX` in `main.c`, read from the source rather than copied, so a
#: build that raises the ceiling does not leave this test asserting about a
#: number nobody uses any more.
def _stated_max(which: str) -> int:
	"""A ceiling `main.c` states, read from the source rather than copied.

	So a build that raises one does not leave this file asserting about a
	number nobody uses. `MESSAGE_MAX` is a literal and `IMAGE_MAX` is a
	shift, which are the two spellings there; anything else should fail
	here rather than be guessed at.
	"""
	for line in PROGRAM.read_text(encoding="ascii").split("\n"):
		if not line.startswith(f"#define {which}"):
			continue
		figure = line.split(maxsplit=2)[2].strip().strip("()").replace("u", "")
		if "<<" in figure:
			high, low = figure.split("<<")
			return int(high) << int(low)
		return int(figure)
	raise AssertionError(f"main.c states no {which}")


@pytest.fixture(scope="module")
def program(tmp_path_factory: pytest.TempPathFactory) -> Path:
	"""`situ-walk-c` itself, built once for this file's program tests."""
	if COMPILER is None:
		pytest.skip("no C compiler")
	where = tmp_path_factory.mktemp("program")
	built = subprocess.run(
		[COMPILER, *WARNINGS, f"-I{WALKER}", str(WALKER / "situ_walk.c"),
		 str(PROGRAM), "-o", str(where / "situ-walk-c")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	return where / "situ-walk-c"


def _program_answers(program: Path, image: Path, message: bytes,
		shape: int = 0) -> subprocess.CompletedProcess[str]:
	return subprocess.run([str(program), str(image), message.hex(),
	                       str(shape)], capture_output=True, text=True)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_program_refuses_a_message_it_cannot_read_whole(
		program: Path, tmp_path: Path) -> None:
	"""Three ways it walked a message other than the one it was given.

	`from_hex` took a cap and honoured it silently, so a capture longer
	than `MESSAGE_MAX` was truncated and every answer after the cut was
	about bytes the caller had not sent -- while `bin/situ-walk` reads the
	whole of its argument. Measured at 5000 bytes against `example/udp`:
	the Python tool read a `length` of 5000 that fits its frame, and this
	one read the same 5000 in a frame of 4096.

	The other two are `strtoul` on a pair it cannot lex. An odd digit
	count dropped the last nibble and `zz` read as `00`, where
	`bytes.fromhex` raises on both. All three are the same fault: a reader
	that answers about a frame the caller did not describe (26.719).
	"""
	blob = image_for(ROOT / "example" / "udp" / "udp.situ")
	image = tmp_path / "img"
	image.write_bytes(blob)
	cap = _stated_max("MESSAGE_MAX")

	over = _program_answers(program, image, b"\xab" * (cap + 1))
	assert over.returncode != 0, over.stdout
	assert str(cap) in over.stderr, over.stderr

	# The control, and it is the one that makes the refusal a boundary
	# rather than a ban: exactly the cap is read, and the frame it reports
	# is the message it was handed.
	at_cap = _program_answers(program, image, b"\xab" * cap)
	assert at_cap.returncode == 0, at_cap.stderr
	assert f"over {cap} bytes" in at_cap.stdout, at_cap.stdout

	for bad in ("1f902382138800000", "1f90zz82", "1f90 2382"):
		ran = subprocess.run([str(program), str(image), bad, "0"],
		                     capture_output=True, text=True)
		assert ran.returncode != 0, f"{bad!r} was read: {ran.stdout}"
		assert "hex digit pairs" in ran.stderr, ran.stderr

	# The image has the same fault with the other operand, and it is the
	# quieter one: a truncated image is not a malformed one, because the
	# tables `situ_walk_open` finds are the ones the header points at and a
	# header near the front still points at them (26.722).
	big = tmp_path / "big"
	big.write_bytes(blob + bytes(_stated_max("IMAGE_MAX") + 1 - len(blob)))
	over_image = _program_answers(program, big, b"\x11" * 8)
	assert over_image.returncode != 0, over_image.stdout
	assert "image is larger" in over_image.stderr, over_image.stderr


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_program_reads_what_the_python_walker_reads(
		program: Path, tmp_path: Path) -> None:
	"""The program held to the other walker, not just the library.

	Every other test in this file drives `situ_walk.c` through a driver
	this file writes, so a fault in `main.c` -- which is what a person
	runs -- was outside all of them. The program's own rendering is
	mapped to the driver's here rather than compared as text: a line
	carrying `= value` is an answer and a line carrying `-- ` is a
	refusal, which is the same two outcomes `python_answers` renders.
	"""
	blob  = image_for(ROOT / "example" / "udp" / "udp.situ")
	image = tmp_path / "img"
	image.write_bytes(blob)

	for message in (bytes.fromhex("1f90238200105f2a"),
	                b"", bytes(range(32))):
		ran = _program_answers(program, image, message)
		assert ran.returncode == 0, ran.stderr

		said = []
		for line in ran.stdout.split("\n"):
			one = line.strip()
			if not one.startswith("["):
				continue
			said.append(one.split(" = ")[1] if " = " in one else "refused")

		assert said == python_answers(blob, message), (
			f"on {message.hex()!r} the program says {said} and the python "
			f"walker says {python_answers(blob, message)}")


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_program_prints_a_sum_and_a_named_value(
		program: Path, tmp_path: Path) -> None:
	"""What the library computes reaches the command line (26.1058,
	26.1059): PNG's IEND CRC as published, and `edges`' `assembled` worked
	by hand -- the 48-bit offset, `-3 - 200` read signed, a zero divisor."""
	png = ROOT / "example" / "png" / "png.situ"
	(tmp_path / "png.img").write_bytes(image_for(png))
	ran = _program_answers(program, tmp_path / "png.img",
	                       bytes.fromhex("0000000049454E44AE426082"),
	                       shape_named(png, "chunk"))
	assert ran.returncode == 0, ran.stderr
	assert f"sum = {0xAE426082}" in ran.stdout, ran.stdout

	edges = ROOT / "test" / "schema" / "edges.situ"
	(tmp_path / "edges.img").write_bytes(image_for(edges))
	ran = _program_answers(program, tmp_path / "edges.img",
	                       bytes.fromhex("123489ABCDEFFDC800460102"),
	                       shape_named(edges, "assembled"))
	assert ran.returncode == 0, ran.stderr
	said = [line.strip() for line in ran.stdout.splitlines()
	        if line.strip().startswith("let ")]
	assert said[:3] == [f"let 0 = {0x123489ABCDEF}", "let 1 = -203",
	                    "let 2 = 0"], ran.stdout

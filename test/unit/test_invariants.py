"""Cross-field invariants, held to the same meaning in all four backends.

Section 16.1's construct is small, and every one of its bugs so far has been a
disagreement rather than a crash: two backends numbering the same dirty bit
differently, one emitting a plain setter where the others refused, one
evaluating an expression the rest declined. None of those show up while a
backend is read on its own, which is why the tests that matter here compare
them.

`situc.invariant` holds the walk and each backend supplies the leaves, so the
question "which expressions are evaluable" has one answer by construction. The
tests below are what stops that from quietly becoming four answers again.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Callable, Protocol

import pytest

from every_schema import ROOT, SCHEMAS, ids, load_schema
from situc.codegen.c.emit import generate as generate_c
from situc.codegen.cpp.emit import generate as generate_cpp
from situc.codegen.python.emit import generate as generate_py
from situc.codegen.rust.emit import generate as generate_rs
from situc.layout import Placement, solve
from situc.parser import parse, parse_text
from situc import ast
from situc.capability import Axis
from situc.resolve import ResolvedSchema, resolve
from situc.diagnostics import Source, SituError
from situc.invariant import BUILTINS, OPERATORS, paths_in
from situc.traverse import (arm_members, classify_check, Check,
                            obligations, own_members)

PREAMBLE = "target buffer;\nendian big;\nbit_order msb_first;\n"

#: A tag and an invariant in one struct: the only shape where the two dirty-bit
#: numberings can disagree, and the shape nothing in the tree had.
BOTH = """struct s {
	u16 total;
	u8  a;
	u32 b;
	authenticated inner { u16 seq; }
	tag u8[4] covers(inner);
}
invariant s.total == size(s.a) + size(s.b);
"""

class Emitted(Protocol):
	"""What every backend's `generate` returns: files, whatever else it holds.

	Spelled out because the four return four different `Generated` types, and
	a bare dict of them infers as `object` -- which typechecks nothing.
	"""

	def files(self) -> dict[str, str]: ...


Emit = Callable[[ast.Schema, ResolvedSchema, str], Emitted]

#: What each backend calls the recompute for `s.total`, and how it spells the
#: bit. Four surfaces over one construct.
BACKENDS: dict[str, tuple[Emit, str]] = {
	"c":      (generate_c,   "void situ_s_total_recompute("),
	"cpp":    (generate_cpp, "void recompute_total("),
	"python": (generate_py,  "def recompute_total(self)"),
	"rust":   (generate_rs,  "pub fn recompute_total(&mut self"),
}


def sources(body: str) -> dict[str, str]:
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	return {name: "\n".join(emit(schema, resolved, "unit").files().values())
	        for name, (emit, _) in BACKENDS.items()}


def from_disk(relative: str) -> dict[str, str]:
	"""Every backend's output for a committed schema.

	`sources` builds one from a fragment; these two tests need `example/mqtt`
	and `example/netlink` as they stand, because the arms they are about are
	what those protocols actually declare.
	"""
	path     = ROOT / relative
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	return {name: "\n".join(emit(schema, resolved, "unit").files().values())
	        for name, (emit, _) in BACKENDS.items()}



#: An arm no backend can measure. The corpus has none left: MQTT's four were
#: the population until a struct ending in its frame got a view (26.907), and
#: a run of those until 26.1413, so this is written out: a region whose codec
#: says only how much it may add.
UNMEASURED_ARM = """target buffer;
endian big;
codec apart { expansion = ratio_bounded(2, 1); }
impl apart extern "my_apart";
struct many { u8 n; coded inside(apart) { u8 q[n]; } }
struct holder {
	u8 kind;
	variant body switch (kind) {
		case 0:  many  several;
		default: error;
	}
}
"""


def test_every_backend_offers_an_unmeasurable_arms_offset(
		tmp_path: Path) -> None:
	"""The offset is not the extent, and the four used to disagree about it.

	C emitted the offset and the other three emitted nothing; 26.190 recorded
	that as a divergence it could not resolve. The capability map answers it:
	such an arm is `offset=Dynamic`, so it has an offset the message decides,
	and a caller holding the offset can reach the interior.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(UNMEASURED_ARM, encoding="ascii")
	# C says no sub-view here and names no offset, and did before 26.907.
	for target, name in (("cpp", "unit.hpp"), ("rust", "unit.rs"),
	                     ("python", "unit.py")):
		subprocess.run([sys.executable, "-m", "situc", "build", "--target",
		                target, "--out", str(tmp_path), str(schema)],
		               check=True, cwd=ROOT, capture_output=True)
		assert "body_several_offset" in (tmp_path / name).read_text(), target


def test_an_opaque_arm_is_declined_by_all_four() -> None:
	"""The other half of the same question, and the one that stops the fix
	above from trading one divergence for another.

	`netlink`'s default arm is `opaque rest[nlmsg_len - 16]` at a *static*
	offset, and C emits nothing for it -- not the offset, not the bytes.
	26.190's exemption said C emitted an offset accessor for this member as
	it does for mqtt's four; it does not, and that half of the reason was
	wrong. All four decline it together, which is agreement and needs no
	exemption at all.
	"""
	for backend, text in sorted(
			from_disk("example/netlink/netlink.situ").items()):
		assert "body_rest_offset" not in text, (
			f"{backend} offers an offset for an opaque arm that C does not")


#: Every variant-arm member in the corpus, by the two facts the four backends
#: branch on: whether the member has a scalar type, and whether its type name
#: resolves to a struct. Counted on 2026-09-03 over the committed schemas,
#: and the fixed cell re-counted 2026-09-12 when `edges.kinded` added two
#: arms to it -- 0057's corpus struct, whose `kinded_a` and `kinded_b` are
#: fixed structs like the forty-five already there. An EXISTING cell moving
#: is the benign half of what this test distinguishes; a new one would not
#: have been a number to update.
#:
#: Both moved by one on 2026-09-18, when `edges.negotiated` gained a variant
#: behind its argument -- one struct arm and one scalar arm, which is why
#: two cells moved by exactly one each and no cell appeared.
#:
#: And the two struct cells moved by one each on 2026-10-07, when
#: `example/id3` arrived: ID3's extended header is present only when a flag
#: says so, which is mqtt's idiom -- a variant over one bit whose arms are
#: `id3_extended_header`, a struct of 6..15 bytes, and `nothing`, which is
#: fixed at zero. One arm into each struct cell, no cell appearing, which
#: is this guard reporting a schema addition to whoever made it rather than
#: absorbing it.
#:
#: A byte-run enum arm will land in the first cell when one arrives, and so
#: will a constrained scalar arm: the cell asks whether the PLACEMENT
#: carries a scalar, and a byte-run enum's does -- it is `u8` with a count.
#: "scalar" here means the placement has one, not that the member is a
#: single value. `edges` has no such arm yet; 26.417 says what it waits on.
#:
#: `edges.negotiated` is 0050's corpus entry, and the variant was added to
#: it to reach a member read that needs an argument tail; it went on to
#: find a crash in three of the four backends' arm emitters (26.412),
#: which is the same thing this guard is for one level down.
#:
#: The fourth cell is the one this exists for. See the test below.
#:
#: And the first cell moved by one on 2026-11-03, when `edges.arm_holder`
#: arrived for 26.839: a variant whose `case 1` member is an ANONYMOUS
#: reserved field. Its `default: u8 other` is the arm this cell counts, an
#: ordinary scalar arm like the thirty already there -- a moved count and
#: no new cell, which is the benign half.
#:
#: **And it gained one more the same day, when that was fixed** -- which
#: is this annotation's own prediction coming true and the reason it was
#: written as a prediction. The layout had recorded the arm as
#: `arm_holder.body.arm` while the placement it made was
#: `arm_holder.body.<reserved0>`, so no lookup matched and this census did
#: not see the arm at all; the layout names it from the placement now
#: (26.848), `enclosing_arm` finds it, and it lands in this cell as the
#: ordinary scalar arm it always was.
#:
#: Three consumers were wrong about that mismatch and each differently:
#: `gen-checks` emitted a check for bytes nobody had selected, this census
#: counted the arm nowhere, and a refusal message named a member the
#: struct does not have. 31 -> 32 is the third of them closing.
#: And 80 -> 86 when `example/matroska` read Clusters of unknown size
#: (26.930): `segment_child`, `cluster` and `wide_cluster` choose between
#: two structs each, by a peeked byte or eight, and none of the six arms has
#: a size of its own. A moved count in an existing cell.
#: And 80 -> 82 in the scalar cell when `example/tiff` described its first
#: directory (26.969, 26.970): an entry's value is `u16 shorts[2]` for a
#: SHORT and `u32 long` otherwise, two ordinary scalar arms at a constant
#: offset, read 2026-11-12.
#: And 82 -> 87 on 2026-11-18, five scalar arms in `edges`: `raw` in
#: `opaque_arm_section` (26.1096), and `one` and `rest` in each of
#: `deep_switch` and `off_switch` (26.1097) -- ordinary arms whose
#: discriminant is the new part, not the arm.
#: And 87 -> 90 on 2026-11-19, `classed_arm`'s three byte-run arms
#: (26.1105): the class is new, the arms are the ordinary shape.
#: And 126 -> 128 fixed, 86 -> 88 unmeasurable, on 2026-11-26, when
#: `example/json`'s `object` and `array` learned to be empty: each chooses
#: by a peeked byte between `closed`, one fixed byte, and the run it held
#: before, now its own struct. Struct arms, so the declining branch below
#: is unchanged.
#: And 90 -> 92 scalar, 88 -> 89 unmeasurable, 128 -> 130 fixed on
#: 2026-11-27: ISO-BMFF's box (26.1180) has two byte-run arms and a
#: `large_body`, WebSocket's frame (26.1181) a masking key and `nothing`.
#: Ordinary shapes, read that day.
#: And 92 -> 95 scalar, 89 -> 97 unmeasurable, the same day, when HTTP/2's
#: frame joined (26.1182): its five payload arms, the padded and
#: prioritized ones each a struct of its own, and three byte runs.
#: And 95 -> 96, 130 -> 134, 97 -> 100 when gzip's member joined (26.1183):
#: four flag-chosen parts, each beside a `nothing`, and the header CRC.
#: And 96 -> 97, 100 -> 101 with pcapng's block (26.1184): an Enhanced
#: Packet Block, and every other block's bytes.
#: And 97 -> 98, 134 -> 135, 101 -> 102 with MPEG-TS's packet (26.1186):
#: a payload run, a fixed adaptation-only arm and one sized by its field.
#: And 135 -> 137 with `edges.linked_list` (26.1254): a `link_end` sentinel
#: and the next element placed `at` its offset, both fixed struct arms.
#: And 137 -> 139 with HTTP's chunk (26.1401): `nothing` after the last one
#: and the line end after any other, both fixed struct arms.
#: And 102 -> 104 with dnsname's SOA and NAPTR record data (26.1466's
#: example): two more `*_data(size = rdlength)` arms beside MX's, the shape
#: the record arms already had. Read 2026-12-14.
#: And 98 -> 99 scalar, 104 -> 106 unmeasurable with TLS's server
#: handshake: ServerHello and an ECDHE ServerKeyExchange, each a struct of
#: no one size, and every other message's bytes. HTTP/2's shapes, read the
#: same day.
#: And 99 -> 100 scalar, 139 -> 141 fixed, 106 -> 113 unmeasurable with
#: PNG's typed chunk bodies (26.1468, 26.1483): IHDR and tIME fixed, the
#: seven bodies `remaining` ends (PLTE, tEXt, zTXt, tRNS, sBIT, hIST,
#: sCAL), and every other chunk's bytes. No new cell; read 2026-12-14.
#: And 113 -> 114 with ZIP's local file (26.1500): the `deflated` arm, a
#: struct taking the central entry's sizes; `opaque` beside it is no member.
#: And 114 -> 115 with PNG's iCCP (26.1503), its zlib stream to the chunk's
#: end; zTXt's arm changed struct and not shape. And 115 -> 117, 100 -> 101
#: with iTXt (26.1504): its chunk arm and the `inflated` arm its flag picks,
#: and the `plain` text beside it.
#: And 101 -> 125, 147 -> 170, 117 -> 160, no new cell, read 2026-12-17:
#: MQTT 5's packets and properties (19, 12, 30), PNG's ten more chunks and the
#: arms in them (2, 9, 4), DTLS's handshake (2, 2, 4), SSH's (1, 0, 4) and
#: HTTP/2's ALTSVC (0, 0, 1).
#: And 125 -> 127, 160 -> 163, no new cell, read 2026-12-18: TLS's two
#: extension variants (26.1562, 26.1565), each a `data` byte run beside
#: struct arms to its end -- supported groups and signature algorithms in
#: the client's, the key share in the server's.
#: And 181 -> 196, no new cell, read 2026-12-22: TIFF's values (26.1606),
#: `far`'s twelve types and its default, and `where`'s value placed by
#: `at` and nothing beside it -- each a struct arm of no bytes in the frame.
#: And 171 -> 176, 214 -> 217, 232 -> 233, read 2026-12-28: what a version
#: brings to `edges.dated` and `edges.late_count`, each the one arm of a
#: variant of its own (26.1792). Its varint is the second arm of the last
#: cell, and at its variant's place like any other. And 176 -> 177, 217 -> 218
#: with `edges.dated_part`, whose version is handed down (26.1793). And
#: 177 -> 180 with `bit_runs` (26.1837): two nibbles, a run of them that the
#: message counts, and a byte, each at its variant's place, on a byte.
#: And 180 -> 181, 218 -> 220 with `flagged_lengths` (26.1896): a length, a
#: struct with one in it and a struct of nothing, each at its variant's place.
#: And 181 -> 185, 220 -> 251 and 233 -> 276 with OpenType and TZif (26.1923):
#: its lookup subtables, coverage tables and `cmap` formats, a struct each.
#: And 194, 258 and 277 with `example/classfile`'s constants (26.1979): nine
#: that are one number, six pairs of indices with a method handle, and the
#: string, which says its own length.
#: And 196 with `edges.sized_number` (26.1983), a number of as many bytes as
#: its struct says and a byte; and 203, 262 and 284 with `example/cff`
#: (26.1984): seven that are a number or a run of them, three that are
#: `nothing` and a run of ranges, and seven that something else sizes.
#: And 264 and 289 with `example/xz` (26.1994): a chunk that is the last and
#: padding between streams; a header's facts, three chunks and a stream.
#: And 204, 286 and 299 with `example/dex` (26.2000): an annotation's bytes;
#: the steps of a method's lines and what is not there; what is somewhere
#: else, and a value's array or annotation.
#: And 205 and 300 with `example/kafka` (26.2007): a batch's packed bytes and
#: its records.
#: And 217, 293 and 306 with `example/stun` (26.2021): an
#: attribute's numbers and bytes; its addresses' kinds and what has no value;
#: and the addresses, an error and a list of attributes.
#: And 219, 306 and 311 with `example/squashfs` (26.2022): a
#: value and a place; the inodes that are always as long and a table that is not
#: there, and five that are not.
#: And 223, 310 and 312 with `example/tga` (26.2026): a map,
#: plain pixels and a packet's one or many; then what each has where it has
#: none, and the run-length packets.
#: And 230, 317 and 312 with `example/gitdelta` (26.2028): a copy's
#: seven bytes, and what stands where one is not.
#: And 243, 320 and 329 with `example/msgpack` (26.2031): a
#: number at each width and a short text; what its first byte is the whole
#: of; and bytes, arrays, maps and extensions by a length at each width.
#: And 248, 327 and 329 with `example/mpa` (26.2042): an MPEG audio file's tags
#: and headers.
#: And 252, 340 and 335 with `example/pci` (26.2060): the headers and the
#: capabilities of a PCI function.
#: And 265, 342 and 345 with `example/sctp` (26.2062): a packet's
#: chunks, parameters and causes, one of which holds a chunk as `opaque`.
#: And 266, 351 and 350 with `example/ubx` (26.2067): the messages of a
#: u-blox receiver.
#: And 281, 353 and 364 with `example/smbios` (26.2071): what
#: a structure of each kind holds.
#: And 283, 358 and 385 with `example/postgres` (26.2094): a salt and a
#: transaction's state; what is NULL or has no body; and the bodies.
#: And 293, 362 and 398 with `example/openpgp` (26.2104): a length's bytes
#: and a detail's number; no more of a length, and RSA's key; and the packets.
#: And 294, 362 and 400 with `example/h264` (26.2117): a payload as it is, and
#: the two that are somebody's own, by country and by UUID.
#: And 300, 368 and 406 with `example/lz4` (26.2118): bytes as they are and a
#: header's numbers; what a flag says is not there; and the sequences.
#: And 301, 373 and 418 with `example/dbus` (26.2119): a byte; the numbers;
#: and names, strings and the list they stand in.
ARM_SHAPES = {
	("scalar", "not-struct", ""):                301,
	("no-scalar", "struct", "fixed"):            373,
	("no-scalar", "struct", "unmeasurable"):     418,
	("no-scalar", "not-struct", ""):              3,
}

#: `example/fat` added 1 scalar arm, its table's sixteen-bit run, 4 fixed,
#: the two extended BPBs and a directory entry's two tails, and 1
#: unmeasurable, the twelve-bit table (26.1703).
#: `example/bgp` added 14 scalar arms, attribute values that are one number
#: or a run of them, an AS number at each width and the bytes of what has no
#: type here; 8 fixed, addresses, a capability's family, ROUTE-REFRESH and
#: the `nothing` of a flag that is clear; and 18 unmeasurable, the message
#: bodies, the lists and the two kinds of routes (26.1772).
#: `example/zstd` added 8 scalar arms, a number at each width, a raw and a
#: repeated block, one stream and the checksum; 6 fixed, the window and five
#: of `nothing`; and 26 unmeasurable, the sixteen forms of literals and what
#: they and the frames hold (26.1773).
#: `example/opentype`, `example/tzif` and `example/gettext` added 4 scalar
#: arms, 31 fixed and 43 unmeasurable: a font's tables, cmap's and the
#: layout tables' subtables by format, and the `nothing` of an offset of
#: nought and of a catalogue's or a zone's first version (26.1923).

#: `example/dhcp`'s option values, typed by the option's code inside the
#: length that frames them, added 13 scalar arms, 6 fixed structs and 4
#: unmeasurable; `example/gif`'s blocks and extensions 2 fixed and 6
#: unmeasurable (26.1575, 26.1577); `example/icmpv6`'s messages and options
#: 4 scalar, 2 fixed and 7 unmeasurable (26.1578); `example/jpeg`'s
#: segments and tables 4 scalar, 1 fixed and 7 unmeasurable (26.1580). None
#: is the opaque cell.
#:
#: `example/pe`'s unwind tail, six arms its flags choose between, added 6
#: fixed ones (26.1516).
#:
#: `example/wasm`, `example/matroska`, `example/flac` and `example/git`, with
#: `example/cbor`'s four forms that go without a length, added 18 and 19.
#:
#: `example/cbor` added 8 variable struct arms, and `example/hpack` 12 of them
#: and 3 fixed, the arms a first byte's top bits choose between (26.922).
#:
#: `edges`' recursion with arguments (26.904) and the frame's end (26.905)
#: added 3, 1 and 4; `unmeasurable` here counts variable struct arms.
#: `example/radiotap` added 76: sixteen scalar arms, 26 pads of its twelve
#: `[align]` variants and their absent arms counted with them, 33 fixed struct
#: arms, most of them `nothing`, and `more_words`, whose run the data sizes.
#:
#: `example/ntp` added three fixed struct arms, its authenticator's -- none,
#: MD5 and SHA-1 -- which the datagram's length selects (26.1125).
#:
#: `example/pes` added thirteen: twelve fixed struct arms, six of them `nothing`
#: and the rest its optional groups, and `trick_present`, a scalar.
#:
#: Both middle cells moved by three when `example/json` arrived: a JSON value
#: is a variant with six arms, three of them variable structs -- object,
#: array and string -- and three of them fixed, the tails of `true`, `false`
#: and `null`. The unmeasurable cell moved again by one when `before` let
#: that variant describe a NUMBER, whose `default` arm had been
#: `default: error` and is now a seventh arm holding a variable struct.
#: The counts are numbers and the cells are the population; a schema that
#: adds a cell still fails here, which is what this is for.
#:
#: Two cells moved by ONE each when `edges.situ` gained `nest_item`/
#: `nest_group` for 26.680 -- one variant, with a variable-struct arm and a
#: scalar arm, which is one of each existing shape and no new cell.
#:
#: By one and not two, and the difference is worth keeping: this census
#: walks SCHEMAS, so a struct that arrives by `import` is counted in the
#: importing file as well as the defining one. The same pair put in
#: `shared.situ` briefly moved these cells by two for that reason. An
#: imported variant's arms are counted twice and that is the census being
#: right, since both schemas generate them.
#:
#: The first cell moved by TWO when `edges.situ` gained `padded_arm` for
#: 26.853 -- a `pad_to(4)` arm and a `u8 other` default -- and looking at
#: it rather than updating it is what this test asks for, so: **both
#: belong in that cell and neither is a new shape.** A pad's placement
#: carries the element's scalar (`u8`) and is not a struct, which is the
#: cell's definition, and `other` is the plainest member of it there is.
#:
#: The pad is the interesting half and the reason to say so here: it has a
#: scalar and a THREE-BYTE span, which is exactly the mismatch that let an
#: accessor read one byte of it for as long as nothing in the corpus could
#: pose the construct. The cell cannot tell a pad from a plain `u8` -- the
#: same blindness `delimited_arm` and `separated_arm` have to each other --
#: so what distinguishes them is a test about the span, not this count.

#: The whole of the last cell, by path. Two an author wrote, and the condition
#: that declines it is written about the *other* fact. The varint beside it is
#: read before that branch is asked (26.1792).
DECLINED_ARMS = ("cause.detail.chunk", "dated.size.<since:size>",
                 "nl_message.body.rest")


def _arm_shapes() -> tuple[dict[tuple[str, str, str], int], list[str]]:
	"""The census, recomputed from the resolved schemas."""
	from collections import Counter

	from every_schema import SCHEMAS
	from situc.cli import analyse

	cells: Counter[tuple[str, str, str]] = Counter()
	declined: list[str] = []
	for path in SCHEMAS:
		_source, resolved, _ = analyse(path)
		for _name, struct in sorted(resolved.structs.items()):
			for variant in own_members(struct):
				if variant.kind != "variant":
					continue
				for _arm, member in arm_members(struct, variant):
					if member is None:
						continue
					nested = resolved.structs.get(member.type_name or "")
					cell = (
						"scalar" if member.scalar is not None else "no-scalar",
						"struct" if nested is not None else "not-struct",
						"" if nested is None else "fixed"
						if nested.layout.is_fixed_size else "unmeasurable")
					cells[cell] += 1
					if cell == ("no-scalar", "not-struct", ""):
						declined.append(member.path)
	return dict(cells), sorted(declined)


#: The attributes that state something about a member's VALUE or BYTES, as
#: opposed to its shape. A placement carrying one of these has had a claim
#: made about it that some description is supposed to enforce.
STATED = frozenset({
	"max", "min", "must_eq", "must_be_zero", "must_be_one",
	"nul_terminated", "encoding",
})


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_no_schema_states_a_constraint_the_classifier_silences(
		path: Path) -> None:
	"""A declared constraint must reach at least one description (26.426).

	`traverse.classify_check` is the shared decision layer: every backend
	and the packer ask it what a member needs checked, so a member it calls
	`Check.NOTHING` is checked by NOBODY -- not the four generated
	backends, not the packed image, and therefore not either walker. A
	schema that declares a constraint on such a member says something no
	description enforces, which section 14.5 calls worse than saying
	nothing.

	**Every instrument this project has is blind to it**, which is why this
	is asserted rather than left to them. The four-way differential
	compares backends against each other and the two-walker sweep compares
	walkers; a decision taken before any of them run makes all six agree,
	and agreement is what those gates are looking for. Only the classifier
	itself can be asked.

	Found by a varint: `vl n [max = 100]` is accepted by the compiler, and
	the literal appears in none of the five generated files, because a
	varint has no `scalar` and its type name is not a struct's, so
	`classify_check` falls out at `Check.NOTHING`. The generated header
	meanwhile promises "Check every constraint this schema states".

	Asserted over the whole corpus rather than over varints, because what
	is wrong is the STATE -- a claim with no enforcer -- and any type that
	falls to `NOTHING` while carrying an attribute is in it. It starts
	green: swept 2026-09-18, no corpus schema has one. That is the point.
	A population guard over an empty cell is the failure `evidence.md`
	warns about, so this asserts the population -- classify every
	placement, and let a member that acquires a silenced constraint arrive
	as a failure addressed to whoever added it.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	names    = set(resolved.structs)

	# `[max]` on a coded region bounds what decoding gives, and the decode
	# enforces it -- three backends, refusing past it -- where no
	# `validate` could, the bytes not existing until decoded (26.1503).
	# And a parameter's bound is the solver's, which reads it, and no
	# description's to check: `validate` reads the message, which does not
	# carry the argument (26.805, 26.1584).
	def stated(placement: Placement) -> set[str]:
		if placement.parameter:
			return set()
		said = {a.name for a in placement.attrs} & STATED
		return said - {"max"} if placement.kind == "coded" else said

	silenced = [
		(placement.path, sorted(stated(placement)))
		for struct in resolved.structs.values()
		for placement in (entry.placement for entry in struct.entries)
		if classify_check(struct, placement, names) is Check.NOTHING
		and stated(placement)
	]

	assert not silenced, (
		f"{path.name} states constraints that reach no description at all "
		f"-- `classify_check` answers NOTHING for these, so no backend, no "
		f"packed image and neither walker enforces them: {silenced}")


def test_the_arm_shapes_are_the_ones_the_condition_was_written_for() -> None:
	"""The population behind the two tests above, named so it cannot change
	in silence.

	`_arm_member` declines an arm with `if structs.get(type_name) is None`,
	and 26.209 restricted the offset accessor to a *struct* arm on the
	strength of that reading. The condition's text names **30** of the
	corpus's 108 arm members -- every one whose type is not a struct. What
	it means is the last cell alone, and it behaves correctly on the other
	29 only because three scalar branches return before control reaches it.

	Those counts are the kind that rot, and they have TEN times across
	five weeks -- 12 of 70, 13 of 81, 15 of 83, 17 of 85, 20 of 88, 22 of
	90, 24 of 95, 26 of 97, 28 of 99, 28 of 101, 29 of 105, now 30 of 108
	-- as `edges` gained a
	parameterised variant, `signed_kind`'s constrained arms, `typed_kind`'s
	enum-typed one, `spanned_arm`'s three span-constrained ones,
	`versioned_arm`'s two, `delimited_arm`'s two, `wide_delim_arm`'s two and
	`separated_arm`'s two, `example/sexpr` arrived with three unmeasurable
	struct arms, `example/id3` with one of those and one fixed, and
	`unwalkable_arm` came back with a run of records and a scalar (26.779),
	and `hands_on_arms` brought an argued struct, an argued run and a
	scalar (0068 step 4). Twelve rots is the whole
	argument for asserting the census rather than for writing better prose:
	the numbers are re-derivable from `_arm_shapes()` in one call, which is
	why the assertion below is on the census rather than on the prose --
	and why correcting them here is bookkeeping rather than a finding.

	The eighth is the one worth reading, because the cell did not move for
	free: `wide_delim_arm` could not be added to the corpus at all until
	the differ learned to probe a delimited arm, so the census stood still
	for a shape the tree could not express (26.431).

	The ninth is `separated_arm`, added to hold 26.444 -- a `before`
	delimiter inside an arm, where all four backends were spelling the
	separator as a terminator. It is the same two cells `delimited_arm`
	moved, which is the point of the pair: the two structs differ in one
	keyword and the census cannot tell them apart, so what distinguishes
	them has to be a test about the delimiter rather than a count.

	So the text and the meaning are not the same set, and beside a varint
	that arms read as themselves (26.1792) the corpus holds exactly one witness to the difference: `nl_message.body.rest`, which is
	`opaque` and therefore has no scalar either. Every conclusion drawn about
	that branch -- including "all four decline it together", which is true --
	rests on a sample of one.

	This does not assert the empty cell, because a gate over an empty set
	reports success exactly as loudly as a real pass. It asserts the
	*population*, so that a schema introducing a scalar arm that falls past
	all three scalar branches arrives as a failure here, addressed to whoever
	added it, rather than being absorbed by a condition that happens to
	catch it for the wrong reason.

	The four cells are also why `("scalar", "struct", ...)` is absent rather
	than zero: a struct-typed member has no scalar, so that cell cannot be
	reached at all.
	"""
	cells, declined = _arm_shapes()

	assert cells == ARM_SHAPES, (
		"the corpus's variant arms are no longer the shapes the arm-offset "
		"condition was written against; a new cell, or a moved count, is a "
		"case somebody has to look at rather than a number to update")
	assert tuple(declined) == DECLINED_ARMS, (
		"the members reaching the declining branch have changed; it is "
		"written as \"not a struct\" and means \"no scalar and not a "
		f"struct\", and {DECLINED_ARMS} was the whole of the evidence that "
		"the two agree")


#: One schema per builtin an invariant may use, keyed by the builtin. The keys
#: are checked against `BUILTINS` below rather than trusted: the list that
#: decides what is admissible and the list that exercises it are one list, or
#: a builtin arrives with no test and nothing says so (invariant 34).
#:
#: Before this existed the whole corpus held **one** invariant, using `size`
#: and `+`. `offset` and `count` were implemented four times each and
#: evaluated by nothing (26.213).
BUILTIN_CASES = {
	"offset": ("where", "struct s {\n\tu16 where;\n\tu8 a;\n\tu8 b[4];\n}\n"
	           "invariant s.where == offset(s.b);\n"),
	"size":   ("total", "struct s {\n\tu16 total;\n\tu8 a;\n\tu32 b;\n}\n"
	           "invariant s.total == size(s.a) + size(s.b);\n"),
	"count":  ("n", "struct s {\n\tu16 n;\n\tu8 m;\n\tu8 items[m];\n}\n"
	           "invariant s.n == count(s.items);\n"),
}

#: The same for the arithmetic. `-` takes the operands in the order that
#: cannot go negative, which is the whole subject of the refusal tested below --
#: and of `%`, whose absence from `OPERATORS` was an omission rather than a
#: decision. This assertion is what caught the addition arriving without a
#: case, which is the population rule working: a set stated in one place and
#: walked from another cannot grow on one side alone.
OPERATOR_CASES = {
	"+": "invariant s.total == size(s.b) + size(s.a);\n",
	"-": "invariant s.total == size(s.b) - size(s.a);\n",
	"*": "invariant s.total == size(s.b) * size(s.a);\n",
	"/": "invariant s.total == size(s.b) / size(s.a);\n",
	"%": "invariant s.total == size(s.b) % size(s.a);\n",
}

ARITHMETIC = "struct s {\n\tu16 total;\n\tu8 a;\n\tu32 b;\n}\n"


def recomputes(text: str, backend: str, field: str) -> bool:
	"""Whether `backend` emitted the recompute for `field`.

	Four spellings of one thing, which is the reason this is a function: a
	substring that happens to be common to all four would be met by a comment
	mentioning the name, and every backend writes the field's name in prose
	above the accessor.
	"""
	if backend == "c":
		return f"situ_s_{field}_recompute(situ_msg_t" in text
	if backend == "cpp":
		return f"void recompute_{field}(" in text
	if backend == "python":
		return f"def recompute_{field}(self)" in text
	return f"pub fn recompute_{field}(&mut self" in text


def test_the_builtin_cases_are_the_builtins() -> None:
	"""One list, so a fourth builtin cannot arrive without a case."""
	assert set(BUILTIN_CASES) == set(BUILTINS)
	assert set(OPERATOR_CASES) == set(OPERATORS)


@pytest.mark.parametrize("builtin", sorted(BUILTIN_CASES))
def test_every_invariant_builtin_is_evaluated_by_all_four(builtin: str) -> None:
	"""`invariant.py` exists so the four agree about what is evaluable.

	Its docstring says why: "a schema that derives a field in one of them and
	refuses in another is a schema that means two things". The walk is shared
	so the *decision* cannot differ -- but each backend supplies its own
	leaves, and until this test the leaves for `offset` and `count` had never
	run in any of the four.
	"""
	field, body = BUILTIN_CASES[builtin]
	emitted = sources(body)
	for backend in sorted(BACKENDS):
		assert recomputes(emitted[backend], backend, field), (
			f"{backend} emits no recompute for an invariant using "
			f"`{builtin}`, which the other backends do")


@pytest.mark.parametrize("op", sorted(OPERATOR_CASES))
def test_every_invariant_operator_is_evaluated_by_all_four(op: str) -> None:
	"""The same for `OPERATORS`, of which the corpus exercised `+` alone."""
	emitted = sources(ARITHMETIC + OPERATOR_CASES[op])
	for backend in sorted(BACKENDS):
		assert recomputes(emitted[backend], backend, "total"), (
			f"{backend} emits no recompute for an invariant using `{op}`")


def test_python_floors_the_division_the_others_truncate() -> None:
	"""`/` is integer division in all four, which Python's `/` is not.

	Every operand an invariant may use is non-negative -- the refusal below
	is what keeps it so -- and over non-negative values flooring and
	truncating agree, so `//` is the right spelling rather than merely a
	safe one.
	"""
	emitted = sources(ARITHMETIC + OPERATOR_CASES["/"])
	assert "(4 // 1)" in emitted["python"]
	assert "(4 / 1)" not in emitted["python"]


def test_an_invariant_that_can_go_negative_is_refused() -> None:
	"""One schema, three meanings, and two of them silent.

	`size(s.a) - size(s.b)` with a one-byte `a` and a four-byte `b` is -3.
	Measured by running the generated code rather than by reading it: C
	writes **65533**, Python raises `OverflowError` from `_write`, and Rust
	does not compile at all -- rustc denies `1_usize - 4_usize` as an
	overflow by default.

	So refusing takes nothing away. situ was accepting a schema for which it
	cannot emit valid Rust, and the strictest of the four already refused it;
	the compiler now says so before three different programs are written.

	Nothing found this for as long as it existed because the corpus holds one
	invariant, using `size` and `+` (26.213).
	"""
	with pytest.raises(SituError) as caught:
		sources("struct s {\n\tu16 total;\n\tu8 a;\n\tu32 b;\n}\n"
		        "invariant s.total == size(s.a) - size(s.b);\n")

	rendered = caught.value.diagnostic.render()
	assert "can evaluate to a negative value" in rendered
	assert "can be as low as -3" in rendered
	assert "Rust refuses to compile" in rendered


def test_a_count_that_may_be_zero_cannot_have_one_taken_off_it() -> None:
	"""The dynamic half, which no static folding can rescue.

	`count(s.items)` is whatever the message says, so its low bound is zero
	and `count(s.items) - 1` is -1 on an empty run. The refusal reports the
	bound it computed rather than the operands, which is what distinguishes
	this from the static case above.
	"""
	with pytest.raises(SituError) as caught:
		sources("struct s {\n\tu16 last;\n\tu8 m;\n\tu8 items[m];\n}\n"
		        "invariant s.last == count(s.items) - 1;\n")

	assert "can be as low as -1" in caught.value.diagnostic.render()


# -- what every backend must do ---------------------------------------------


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_every_backend_emits_a_recompute(target: str) -> None:
	"""Without it a schema can state a relationship and never satisfy it.

	C++, Python and Rust inherited only the *refusal* to write the field --
	`mutate = Immutable`, which the lattice hands them for free -- so for a
	while three of the four had a derived field nothing could set.
	"""
	assert BACKENDS[target][1] in sources(BOTH)[target]


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_emits_a_plain_setter_for_a_derived_field(target: str) -> None:
	"""An invariant decides the value; writing it directly would make the
	schema's own statement false."""
	source = sources(BOTH)[target]

	assert "situ_s_total_set" not in source
	assert "def total(self, value" not in source		# no property setter
	assert "void set_total(" not in source
	assert "pub fn set_total(" not in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_covered_write_is_not_a_plain_assignment(target: str) -> None:
	"""It leaves something stale, so it takes whatever holds the dirty word.

	C++ emitted `set_a(value)` and marked nothing, which made the map's
	`auth = Covered(...)` untrue in that language alone. Rust refused the
	setter outright, which is sound and too narrow -- the same schema then
	meant something smaller there than in C.
	"""
	source = sources(BOTH)[target]

	assert "void set_a(std::uint8_t value)" not in source
	assert "pub fn set_a(&mut self, value:" not in source
	assert "No set_a()" not in source


# -- the numbering ----------------------------------------------------------


def test_the_dirty_bits_are_the_same_in_every_backend() -> None:
	"""A caller reading a bit out of one language's generated code and checking
	it against another's must find the same answer. C numbered invariants after
	its own list of tags; Python numbered from a list of tags alone and fell
	back to bit 0, which is the first tag's."""
	source = sources(BOTH)

	# The tag is bit 0 and the invariant is bit 1, spelled four ways.
	assert "#define SITU_S_TAG_DIRTY 0x1u"   in source["c"]
	assert "#define SITU_S_TOTAL_STALE 0x2u" in source["c"]
	assert "dirty_tag = 0x1u"                in source["cpp"]
	assert "dirty_total = 0x2u"              in source["cpp"]
	assert "DIRTY_TAG: u32 = 0x1"            in source["rust"]
	assert "DIRTY_TOTAL: u32 = 0x2"          in source["rust"]
	assert "DIRTY_TAG = 0x1"                 in source["python"]
	assert "DIRTY_TOTAL = 0x2"               in source["python"]
	# Named at the call sites too. Python wrote the literal there, so a reader
	# comparing `mark_dirty(2)` here against `DIRTY_TOTAL` elsewhere had to
	# work out that they were the same bit.
	assert "mark_dirty(self.DIRTY_TOTAL)"  in source["python"]
	assert "clear_dirty(self.DIRTY_TOTAL)" in source["python"]


def test_tags_keep_their_bits_when_an_invariant_is_added() -> None:
	"""Renumbering them would change what an already-generated header means to
	a caller who stored one, and there is no version of this worth that."""
	without = sources("""struct s {
		u16 total;
		u8  a;
		authenticated inner { u16 seq; }
		tag u8[4] covers(inner);
	}
	""")
	with_it = sources(BOTH)

	assert "#define SITU_S_TAG_DIRTY 0x1u" in without["c"]
	assert "#define SITU_S_TAG_DIRTY 0x1u" in with_it["c"]


# -- what every backend must refuse -----------------------------------------

#: Right-hand sides no backend may evaluate. Each is refused for a reason the
#: language gives, not because it is awkward to emit -- so a backend that got
#: clever about one of these would be the one making the schema mean two
#: things.
REFUSED = [
	# Not arithmetic. An invariant says a field *equals* something; the moment
	# the right side can be a predicate it is a second `require`.
	"invariant s.total == size(s.a) > 1;",
	# Not a member. `size(a + b)` is nobody's size, and guessing which half was
	# meant would put a number in generated code that nobody wrote.
	"invariant s.total == size(s.a + s.b);",
	# `checksum(...)` is not on this list: it is refused by the front end
	# rather than declined by each backend, because "this build cannot
	# evaluate it" is a true thing to say about a dynamic offset and a
	# misleading thing to say about a question that does not exist.
]


@pytest.mark.parametrize("line", REFUSED)
@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_evaluates_what_the_others_refuse(target: str,
		line: str) -> None:
	body = "struct s {\n\tu16 total;\n\tu8 a;\n\tu32 b;\n}\n" + line + "\n"

	source = sources(body)[target]

	assert BACKENDS[target][1] not in source, (
		f"{target} evaluated `{line}`, which the others decline")


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_an_unevaluable_right_side_says_so(target: str) -> None:
	"""The refusal to write the field still stands, so the invariant cannot be
	broken -- only left unsatisfiable. Generated code says which, rather than
	leaving a reader to notice a function that is not there."""
	body = ("struct s {\n\tu16 total;\n\tu8 a;\n\tu32 b;\n}\n"
	        "invariant s.total == size(s.a + s.b);\n")

	source = sources(body)[target]

	assert "cannot be broken -- only left unsatisfiable" in source


# -- the obligation model ---------------------------------------------------


def test_an_invariant_covers_what_its_right_side_reads() -> None:
	"""Which is what makes a write to `a` leave `total` stale. The coverage
	machinery was already there for tags; question 3's answer was that this
	needed no more than to reuse it."""
	schema   = parse_text(PREAMBLE + BOTH)
	resolved = resolve(schema, solve(schema))
	struct   = resolved.structs["s"]

	covered = {entry.placement.path: entry.placement.covered_by
	           for entry in struct.entries}

	assert covered["s.a"] == ("invariant total",)
	assert covered["s.b"] == ("invariant total",)
	assert obligations(schema, struct)[1].kind == "invariant"


def test_the_derived_field_is_immutable_and_says_which_invariant_decided() -> None:
	schema   = parse_text(PREAMBLE + BOTH)
	resolved = resolve(schema, solve(schema))
	struct   = resolved.structs["s"]

	total = next(entry for entry in struct.entries
	             if entry.placement.path == "s.total")

	assert total.vector.get(Axis.MUTATE).base == "Immutable"
	assert total.placement.derived_by == "invariant total"


# -- delimited members, where a backend does not have them yet ---------------


DELIMITED = 'struct s { u8 line[] until "\\r\\n"; u16 count; }'


@pytest.mark.parametrize("target,marker", [
	("c", "situ_s_line_span"),
	("cpp", "line_span()"),
	("python", "def line_span(self)"),
	("rust", "pub fn line_span(&self)"),
])
def test_every_backend_has_delimited_members(target: str, marker: str) -> None:
	"""All four, which is what closes section 8.6.

	This replaces a pair of tests that said three did not: one asserting the
	refusal and one asserting C did have it, written together so that the
	first failed the day a backend caught up. It did, three times, which is
	the whole reason to write the second half."""
	schema   = parse_text(PREAMBLE + DELIMITED)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	assert marker in "\n".join(emit(schema, resolved, "unit").files().values())


# -- one spelling per value (section 8.6.2) ---------------------------------

MINIMAL = 'struct s { decimal u16 n until "\\r\\n" [minimal]; u8 r[remaining]; }'
LOOSE   = 'struct s { decimal u16 n until "\\r\\n"; u8 r[remaining]; }'


def test_a_text_number_is_non_canonical_by_default() -> None:
	"""`007` and `7` are one value written two ways. Decision 0020 argued the
	`canonical` axis has more to say about text than about binary, and then the
	first text construct shipped without using it."""
	schema   = parse_text(PREAMBLE + LOOSE)
	resolved = resolve(schema, solve(schema))
	entry    = next(e for e in resolved.structs["s"].entries
	                if e.placement.path == "s.n")

	assert entry.vector.get(Axis.CANONICAL).base == "NonCanonical"


def test_minimal_buys_the_single_spelling_back() -> None:
	schema   = parse_text(PREAMBLE + MINIMAL)
	resolved = resolve(schema, solve(schema))
	entry    = next(e for e in resolved.structs["s"].entries
	                if e.placement.path == "s.n")

	assert entry.vector.get(Axis.CANONICAL).base == "Canonical"


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_every_backend_enforces_minimal(target: str) -> None:
	"""A capability claim nothing backs is worse than no claim. `Canonical`
	here is a promise that the bytes follow from the value, and only the
	generated check makes it true."""
	schema   = parse_text(PREAMBLE + MINIMAL)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "digits_minimal" in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_enforces_it_uninvited(target: str) -> None:
	"""Most formats do permit `007`, so refusing it unasked would reject valid
	data. The map reports NonCanonical instead, which is the honest default."""
	schema   = parse_text(PREAMBLE + LOOSE)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "digits_minimal" not in source


# -- optional whitespace and case-insensitive tokens (section 8.6.4) --------

MESSY = (
	'struct hdr {\n'
	'\tu8 name[]  until ":"    [case_insensitive];\n'
	'\tu8 value[] until "\\r\\n" [trim];\n'
	'}\n'
	'struct req { hdr fields[] until "\\r\\n"; u8 body[remaining]; }\n'
)


@pytest.mark.parametrize("field", ["hdr.name", "hdr.value"])
def test_both_cost_canonicity(field: str) -> None:
	"""`Content-Length` and `content-length` are one token with two spellings;
	` 5` and `5` are one value with two. That is what the axis is for, and both
	attributes are ways of saying the bytes do not follow from the value."""
	schema   = parse_text(PREAMBLE + MESSY)
	resolved = resolve(schema, solve(schema))
	entry    = next(e for s in resolved.structs.values() for e in s.entries
	                if e.placement.path == field)

	assert entry.vector.get(Axis.CANONICAL).base == "NonCanonical"


def test_trimming_does_not_move_the_next_member() -> None:
	"""`[trim]` changes what the value *is*, not where the member ends. The
	whitespace is still this member's bytes -- members partition their struct
	exactly -- so the framing is untouched and only the value is narrower."""
	schema   = parse_text(PREAMBLE + MESSY)
	resolved = resolve(schema, solve(schema))

	value = next(e for s in resolved.structs.values() for e in s.entries
	             if e.placement.path == "hdr.value")

	assert value.placement.trimmed
	# The span the layout solver computed is the delimiter run, not the
	# trimmed content: trimming is an accessor-level fact.
	assert value.placement.size_bits == 2 * 8


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_every_backend_trims_and_folds(target: str) -> None:
	schema   = parse_text(PREAMBLE + MESSY)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "trim" in source
	assert "ci_eq" in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_plain_token_compares_byte_for_byte(target: str) -> None:
	"""The comparison is generated either way, because "is this field
	`Content-Length`" is what a caller of a text format actually asks. What
	changes is whether case is folded, and the schema decides that -- not each
	caller separately."""
	plain    = 'struct s { u8 name[] until ":"; u8 rest[remaining]; }'
	schema   = parse_text(PREAMBLE + plain)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "name_eq" in source
	assert "ci_eq" not in source


# -- versioned members (section 19.4) ---------------------------------------

VERSIONED = ("struct s [version = v] { u8 v; u16 a; u32 b [since = 2]; }")


#: How each backend spells the refusal. Written out rather than matched
#: loosely: a substring search for "version" passes on the doc comment that
#: says which version a member arrives in, which is exactly the text an
#: ungated getter would still carry.
VERSION_REFUSAL = {
	"c":      "return SITU_ERR_VERSION;",
	"cpp":    "return ::situ::rt::err::version;",
	"python": "raise VersionError(",
	"rust":   "return Err(Error::Version);",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_reads_a_versioned_field_unguarded(target: str) -> None:
	"""The three that were not C emitted a plain getter and built in silence,
	which is worse than crashing: a caller reading `b` from a v1 message got
	whatever followed in the buffer, with nothing to check."""
	schema   = parse_text(PREAMBLE + VERSIONED)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert VERSION_REFUSAL[target] in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_writes_one_unguarded_either(target: str) -> None:
	"""The asymmetry every backend had, C included: the getter refused from
	the start and the setter did not. Reading the wrong bytes is a wrong
	answer; writing them is somebody else's data."""
	schema   = parse_text(PREAMBLE + VERSIONED)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "void situ_s_b_set(situ_view_t view" not in source
	assert "void set_b(std::uint32_t value)" not in source
	assert "pub fn set_b(&mut self, value: u32) {" not in source


# -- a nested struct with no single size ------------------------------------

NESTED = (
	"struct inner { u8 n; u8 body[n]; }\n"
	"struct outer { inner a; u16 tail; }\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_every_backend_sizes_a_nested_variable_struct(target: str) -> None:
	"""Each got this wrong in its own way, and the flavours are instructive.

	C and C++ named a `SIZE_FIXED`/`size_bytes` constant that is emitted only
	where a struct has one size, so neither compiled. Python named
	`SIZE_BYTES` and raised `AttributeError` at the point of use, which is the
	worst place for it to arrive. Rust handed the member everything to the end
	of the buffer -- which its own accessors survive -- and then dropped the
	member *after* it from the module entirely, because there was no extent to
	add to its offset.
	"""
	schema   = parse_text(PREAMBLE + NESTED)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	# The generated helper by name, not the word: "extent" also appears in the
	# acquisition docstring every backend emits, so a bare substring passes on
	# a schema that has none of this (invariant 26).
	assert "a_extent" in source
	for absent in (
		"SITU_INNER_SIZE_FIXED", "inner::size_bytes", "inner.SIZE_BYTES",
	):
		assert absent not in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_the_member_after_one_is_still_placed(target: str) -> None:
	"""The half that is silent rather than loud. A nested variable struct
	contributed nothing to the offset sum, so whatever followed it was placed
	on top of it -- or, in Rust, left out."""
	schema   = parse_text(PREAMBLE + NESTED)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "tail" in source
	assert "cannot be resolved" not in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_nested_fixed_struct_still_uses_its_constant(target: str) -> None:
	"""The common case, and the one that would be a pointless cost to lose."""
	schema   = parse_text(PREAMBLE + "struct inner { u16 x; }\n"
	                      "struct outer { inner a; u16 tail; }\n")
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "a_extent" not in source


# -- runs ending on a condition (section 8.6.6) -----------------------------

WHILE_RUN = (
	"struct e { u8 next; u8 len; u8 d[(len + 1) * 8 - 2]; }\n"
	"struct s { e chain[] while (next == 43 || next == 44); u8 rest[remaining]; }\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_every_backend_walks_a_while_run(target: str) -> None:
	schema   = parse_text(PREAMBLE + WHILE_RUN)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "chain_count" in source
	assert "has not caught up" not in source


#: A predicate situ and two of its four host languages read differently when
#: it is written flat. situ's precedence is C's, so `&` binds looser than
#: `==` and this is `kind & (3 == 2)` -- which is `kind & 0`, and false for
#: every `kind`. Python and Rust bind `&` tighter, so the same characters are
#: `(kind & 3) == 2` there, which is true whenever the low two bits are 2.
#: Both text-carrying fields, because they are separate code paths: a `while`
#: predicate and a computed size. `n | 1 == 1` is `n | (1 == 1)` here and
#: `(n | 1) == 1` in Python, and both readings are lengths a schema may have.
#:
#: Written in situ's reading, in parentheses: the flat spelling is refused
#: since 26.1501, so a schema says which it meant. The parentheses leave no
#: node, so what is asked below is unchanged -- that every backend puts
#: them back where a host would regroup the text.
REGROUPABLE = ("struct e { u8 kind; u8 len [max = 8]; u8 body[len]; }\n"
               "struct s { u8 n [max = 32]; u8 pad[n | (1 == 1)];"
               " e items[] while (kind & (3 == 2)) max 6; }\n")


def test_a_hosts_precedence_cannot_regroup_an_expression() -> None:
	"""A `while` predicate and a computed size reach a host compiler as
	*text*, and the host reparses it under its own table.

	situ's table is C's. Python's and Rust's are not, where a bitwise
	operator meets a comparison; Python adds a second divergence by chaining
	comparisons, so `a > b < c` is `(a > b) and (b < c)` and not
	`(a > b) < c`. Comparing situ's grouping against Python's reading of the
	same flat text finds 39 operator pairs that disagree.

	No committed schema writes one, which is why nothing had noticed -- the
	same sample-size argument 26.37 made about this language's operators, one
	level down. The expression is parenthesised at every nested operator now,
	which is correct in any language that has brackets and costs a few
	characters in generated code nobody edits.
	"""
	# The premise, proved here rather than asserted: the flat text means
	# something else in Python. If this ever stops being true the test below
	# is checking nothing, and it should be deleted rather than kept green.
	assert eval("2 & 3 == 2") != eval("2 & (3 == 2)")

	schema   = parse_text(PREAMBLE + REGROUPABLE)
	resolved = resolve(schema, solve(schema))

	for target, (emit, _) in sorted(BACKENDS.items()):
		source = "\n".join(emit(schema, resolved, "unit").files().values())
		assert "(3 == 2)" in source, (
			f"{target}: the predicate's comparison is not grouped, so the "
			f"host decides what `kind & 3 == 2` means")
		assert "& 3 == 2" not in source, (
			f"{target}: emitted the flat predicate, which Python and Rust "
			f"read as `(kind & 3) == 2` and situ reads as `kind & (3 == 2)`")
		assert "(1 == 1)" in source, (
			f"{target}: the *size* expression is not grouped; it is a second "
			f"path and reverting it alone left this test green")
		assert "| 1 == 1" not in source, f"{target}: flat size expression"


#: How each backend spells reading `len` inside `(len + 1) * 8 - 2`. Written
#: out rather than matched loosely, because the loose version passed on Rust
#: while Rust emitted a one-byte scalar (invariant 26, again).
#:
#: Parenthesised at every nested operator: the expression reaches a host
#: compiler as text, and Python's and Rust's precedence tables are not situ's
#: where a bitwise operator meets a comparison. The grouping written here is
#: the one situ always meant; the brackets are what stop it depending on who
#: reads it. The outermost pair is absent because Rust's `-D unused-parens`
#: refuses it.
SIZED_BY_EXPRESSION = {
	"c":      "((situ_leaf_u64(situ_e_len_get(view)) + 1) * 8) - 2",
	"cpp":    "((::situ::rt::leaf_u(this->len()) + 1) * 8) - 2",
	"python": "((leaf(self.len) + 1) * 8) - 2",
	"rust":   "((situ_rt::leaf_u(self.len() as u64) + 1) * 8) - 2",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_reads_an_expression_sized_member_as_a_scalar(
		target: str) -> None:
	"""`sized_by` holds a field path and holds nothing for arithmetic over
	one, so `traverse.classify` called `d[(len + 1) * 8 - 2]` a SCALAR and
	three backends handed back one byte and called it the field. C escaped
	only because it does not use the classifier -- invariant 20 pointing the
	other way for once."""
	schema   = parse_text(PREAMBLE + WHILE_RUN)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert SIZED_BY_EXPRESSION[target] in source


#: The same question asked of an `opaque` region: how many bytes is it, when
#: its size is arithmetic rather than a bare field?
SIZED_OPAQUE = "struct s { u8 n; opaque body[n + 1]; u16 tail; }\n"

SIZED_OPAQUE_LENGTH = {
	"c":      "situ_nonneg_u32(situ_leaf_u64(situ_s_n_get(view)) + 1)",
	"cpp":    "::situ::rt::nonneg(::situ::rt::leaf_u(this->n()) + 1)",
	"python": "advance(1, nonneg(leaf(self.n) + 1), self._len)",
	"rust":   "situ_rt::nonneg(situ_rt::leaf_u(self.n() as u64) + 1)",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_no_backend_reads_a_sized_opaque_region_as_nothing(target: str) -> None:
	"""An `opaque` region records `sized_by`, which holds a path and holds
	nothing for `[n + 1]`. `size_expr` is the field that answers this for an
	array and `place_opaque` never set it, so all four backends computed the
	region's length as zero and placed `tail` one byte in -- reading the
	region's own bytes and calling them the field.

	The same defect as `d[(len + 1) * 8 - 2]` above, found and fixed for
	arrays and never asked of the construct beside them (invariant 1)."""
	schema   = parse_text(PREAMBLE + SIZED_OPAQUE)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	# Python may hold `n` in a local first (26.1214): the length is the
	# same, spelled through the name it was given.
	held = re.search(r"\t\t(at_once_\d+) = self\.n\n", source)
	assert SIZED_OPAQUE_LENGTH[target] in source or (
		target == "python" and held is not None
		and SIZED_OPAQUE_LENGTH[target].replace("self.n", held.group(1))
		in source)


#: `u32 d[n + 1]`: an arithmetic count over elements wider than a byte, which
#: is the case that separates "how many" from "how far".
WIDE_ARITHMETIC = "struct s { u8 n; u32 d[n + 1]; u16 tail; }\n"

WIDE_ARITHMETIC_LENGTH = {
	"c":      "situ_nonneg_u32((situ_leaf_u64(situ_s_n_get(view)) + 1) * 4)",
	"cpp":    "::situ::rt::nonneg((::situ::rt::leaf_u(this->n()) + 1) * 4)",
	"python": "nonneg((leaf(self.n) + 1) * 4)",
	"rust":   "situ_rt::nonneg((situ_rt::leaf_u(self.n() as u64) + 1) * 4)",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_every_backend_counts_elements_in_an_arithmetic_bracket(
		target: str) -> None:
	"""The bracket counts elements. `sized_by` renders as `count * width` in
	all four backends and `size_expr` rendered as bare bytes in all four, so
	the accessors disagreed with the solver -- which sizes `u32 d[n + 1]` at
	`(n + 1) * 4` -- by a factor of the element width.

	The shape that found `size_expr` was `u8 d[(len + 1) * 8 - 2]`, where that
	factor is one, so the bug arrived with its own reason for staying hidden.
	"""
	schema   = parse_text(PREAMBLE + WIDE_ARITHMETIC)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert WIDE_ARITHMETIC_LENGTH[target] in source


def test_the_solver_and_the_accessors_size_an_array_alike() -> None:
	"""The fact the four spellings are checked against: 256 elements of four
	bytes, which is where the disagreement was."""
	schema   = parse_text(PREAMBLE + WIDE_ARITHMETIC)
	resolved = resolve(schema, solve(schema))
	held     = {entry.placement.path: entry.placement
	            for entry in resolved.structs["s"].entries}

	assert held["s.d"].size_max_bits == 256 * 32
	assert held["s.d"].element_bits == 32


#: A packed pair before a member the data sizes. `u4` and `u4` are one byte
#: together and zero apart, which is the arithmetic `extent_parts` states in
#: its own docstring -- and which the offset accumulation beside it did per
#: member, in all four backends.
PACKED_BEFORE_DYNAMIC = (
	"struct s { u4 hi; u4 n; u32 d[n]; u16 tail; }\n"
)

PACKED_BASE = {
	"c":      "uint32_t offset = 1u;",
	"cpp":    "situ_advance_u32(1, ",
	"python": "advance(1, ",
	"rust":   "situ_rt::advance(1, ",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_packed_pair_before_a_dynamic_member_is_one_byte(target: str) -> None:
	"""`tail` sits after `d`, whose offset is the sum of what precedes it.
	That sum divided each member by eight and added the quotients, so two
	nibbles contributed nothing and every accessor after the run read one byte
	early -- the last byte of the array and the first of `tail`.

	`extent_parts` says this in its docstring, having been fixed for the
	*extent*; the offset sum next to it was left as it was (invariant 65)."""
	schema   = parse_text(PREAMBLE + PACKED_BEFORE_DYNAMIC)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert PACKED_BASE[target] in source
	assert "advance(0, " not in source and "offset = 0u;" not in source


#: A varint driving a size written as arithmetic. The count form `d[n]` has
#: known about varint drivers since they were added; the form beside it left
#: the name as a bare identifier.
VARINT_ARITHMETIC = (
	"varint_type v { encoding = be128; max_bits = 64; max_bytes = 9; }\n"
	"struct s { v n; u16 d[n + 1]; u16 tail; }\n"
)

VARINT_ARITHMETIC_READ = {
	"c":      "situ_leaf_u64(situ_s_n_value(view)) + 1",
	"cpp":    "::situ::rt::leaf_u(this->n_value()) + 1",
	"python": "leaf(self.n_value) + 1",
	"rust":   "situ_rt::leaf_u(self.n_value() as u64) + 1",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_an_expression_may_name_a_varint(target: str) -> None:
	"""`readable_names` is the one list of what an expression may name, and it
	asked for a scalar -- which a varint has not. So `n` reached the generated
	code verbatim: an undefined identifier in C, C++ and Rust, and a
	`NameError` in Python.

	`_value` rather than the plain getter, because an offset sum cannot report
	a truncated encoding -- which is the same choice the count form made."""
	schema   = parse_text(PREAMBLE + VARINT_ARITHMETIC)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert VARINT_ARITHMETIC_READ[target] in source


#: A `while` run whose element is a *fixed-size* struct. Every run in this
#: repository walks a variable one, which is the case `extent_parts` was
#: written for.
FIXED_ELEMENT_RUN = (
	"struct e { u8 k; u8 pad; }\n"
	"struct s { e c[] while (k == 1) max 4; u16 tail; }\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_run_may_walk_a_fixed_size_element(target: str) -> None:
	"""`extent_parts` returns None for a fixed struct, which is right --
	its extent is its size and callers have that already. Three backends read
	the None as "cannot measure" and emitted no walk at all, then went on
	emitting the members after the run, whose offsets call the span function
	that was not written. Rust and C++ do not compile; Python raises.

	C computes it from the size directly and was the only one that built such
	a schema, which is invariant 20 pointing the other way again."""
	schema   = parse_text(PREAMBLE + FIXED_ELEMENT_RUN)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "c_span" in source
	assert "has no extent" not in source


COUNTED_RECORD_RUN = (
	"struct e { u8 k; u8 body[k]; }\n"
	"struct s { u8 c; e recs[c]; u16 tail; }\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_counted_run_of_variable_records_has_a_span(target: str) -> None:
	"""`T x[n]` where `T` has no single size: there is no stride to multiply,
	so the run is walked and how far it reaches is the sum of the walk.

	Three backends emitted the indexing walk and no span, and declined every
	member after the run for want of one. C emitted neither and fell through
	to the counted-array branch, which multiplies the count by an element
	width -- so a run of `n` variable records measured `n` bytes and whatever
	followed it read the middle of the run."""
	schema   = parse_text(PREAMBLE + COUNTED_RECORD_RUN)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS[target]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "recs_span" in source
	assert "No accessor for `tail`" not in source


def test_a_sized_opaque_region_moves_what_follows_it() -> None:
	"""And the fact under the four spellings: `tail` is not at a constant
	offset, and its offset is the region's size rather than zero."""
	schema   = parse_text(PREAMBLE + SIZED_OPAQUE)
	resolved = resolve(schema, solve(schema))
	held     = {entry.placement.path: entry.placement
	            for entry in resolved.structs["s"].entries}

	assert held["s.body"].size_expr == "n + 1"
	assert held["s.tail"].offset_bits is None		# the data decides it


def test_the_python_condition_is_python() -> None:
	"""The schema's operators are C's. Python spells three of them in words,
	and emitting `||` produced a module that did not parse."""
	schema   = parse_text(PREAMBLE + WHILE_RUN)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS["python"]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	# The condition as *code*. `||` legitimately survives in the docstring
	# that quotes the schema, which is what a looser assertion caught.
	assert "if not ((self.next == 43) or (self.next == 44))" not in source
	# `_element`, not `element`: the walk's local carries an underscore now,
	# because a schema is free to name a struct `element` and
	# `element = element(...)` shadows the class before it is called
	# (26.289). The assertion is about the OPERATORS either way.
	assert "if not ((_element.next == 43) or (_element.next == 44)):" in source


def test_the_rust_reads_are_widened() -> None:
	"""`(len + 1) * 8` in u8 arithmetic is 255 + 1 = 0, then zero. C computes
	it correctly only because integer promotion widens to `int` first, which
	is a rule Rust does not have -- and a guarantee C stops giving above 16
	bits.

	`as u64` rather than `as usize` in a *size* expression, and the domain is
	the point rather than the width (14.2b): the leaf is bounded in the domain
	it was read in, because `as i64` on a `u64` above 2^63 makes a huge length
	indistinguishable from a negative one -- which then clamps to zero and
	puts the member after it inside the frame instead of past it.
	"""
	schema   = parse_text(PREAMBLE + WHILE_RUN)
	resolved = resolve(schema, solve(schema))
	emit, _  = BACKENDS["rust"]

	source = "\n".join(emit(schema, resolved, "unit").files().values())

	assert "as u64) + 1" in source
	# Still widened, which is what this test has always been about: the read
	# must not stay in the field's own narrow type.
	assert "self.len() + 1" not in source


# -- a covered field of a nested struct (26.35) -----------------------------

NESTED_COVERED = """struct inner { u8 a; u16 b; }
struct s {
	u8  outside;
	authenticated { u8 direct; inner nested; }
	tag u8[16];
}
"""

#: What each backend calls the covered write for `s.nested.a`. The setter is
#: on the *parent*, because marking the bit needs the message and a nested
#: type cannot know a tag covers it: `inner` may sit where nothing does.
NESTED_SETTERS = {
	"c":      "situ_s_nested_a_set(situ_msg_t *msg",
	"cpp":    "void set_nested_a(::situ::rt::message &owner",
	"python": "def set_nested_a(self, msg: Message",
	"rust":   "pub fn set_nested_a(&mut self, dirty: &mut Dirty",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_covered_field_of_a_nested_struct_can_be_written(target: str) -> None:
	"""C flattened these onto the parent from the start; the other three
	emitted nothing, because `own_entries` drops a dotted path and a nested
	struct's fields have one.

	What that left was worse than a missing accessor: the nested type's own
	setter still writes the byte and marks nothing, so a caller could write a
	tag-covered field and have the message go on reporting itself
	transmittable -- while the map said `auth = Covered(tag)` about it. Found
	by making the differential drivers write (26.35)."""
	assert NESTED_SETTERS[target] in sources(NESTED_COVERED)[target]


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_that_write_marks_the_tag(target: str) -> None:
	"""The claim itself: 14.2 says a covered write leaves the tag stale, and
	a setter that writes without marking is the map lying."""
	source = sources(NESTED_COVERED)[target]
	marked = {
		"c":      "situ_msg_mark_dirty(msg, SITU_S_TAG_DIRTY)",
		"cpp":    "owner.mark_dirty(dirty_tag)",
		"python": "msg.mark_dirty(self.DIRTY_TAG)",
		"rust":   "dirty.mark(Self::DIRTY_TAG)",
	}[target]

	body = source[source.index(NESTED_SETTERS[target]):]
	assert marked in body[:400]


#: A run of values the message counts, whose elements are wider than a byte.
#: `u16 x[4]` is the same array with its count in the schema, and every backend
#: refuses to hand back its bytes -- the element is ValueConverted, so the bytes
#: are not the values. With the count in the message all four answered
#: differently.
WIDE_RUN = "struct s { u8 n; u16 a[n]; i32 b[n + 1]; u16 tail; }\n"

#: What indexing one looks like in each language. Spelled out rather than
#: grepped for a substring, because the shape that was wrong -- a span of the
#: raw bytes -- contains the member's name too (invariant 26).
WIDE_RUN_INDEXED = {
	"c":      "situ_s_a_get(situ_view_t view, uint32_t index)",
	"cpp":    "std::uint16_t a(std::uint32_t index) const noexcept",
	"python": "def a(self, index: int) -> int:",
	"rust":   "pub fn a(&self, index: usize) -> Result<u16> {",
}

#: And the byte spellings each of them used to emit instead.
WIDE_RUN_AS_BYTES = {
	"c":      "situ_s_a_ptr(",
	"cpp":    "::situ::rt::bytes a() const noexcept",
	"python": "def a(self) -> memoryview:",
	"rust":   "pub fn a(&self) -> &[u8] {",
}


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_run_the_message_counts_is_read_by_index(target: str) -> None:
	"""Three backends handed back the raw bytes of a `u16 x[n]`, each of them
	three lines under a comment saying why the constant-count form does not:
	the element is ValueConverted, so a caller casting the span reads host
	byte order for a schema that names its own."""
	source = sources(WIDE_RUN)[target]

	assert WIDE_RUN_INDEXED[target] in source
	assert WIDE_RUN_AS_BYTES[target] not in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_an_arithmetic_count_of_wide_elements_is_an_array(target: str) -> None:
	"""The same array, its count written as arithmetic. In C that spelling
	reached the *scalar* branch and got a getter taking no index -- so the
	array had one element as far as any caller could tell -- and the other
	three handed back bytes as they did for the count form."""
	source = sources(WIDE_RUN)[target]
	indexed = {
		"c":      "situ_s_b_get(situ_view_t view, uint32_t index)",
		"cpp":    "std::int32_t b(std::uint32_t index) const noexcept",
		"python": "def b(self, index: int) -> int:",
		"rust":   "pub fn b(&self, index: usize) -> Result<i32> {",
	}[target]

	assert indexed in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_an_element_of_a_counted_run_is_bounded(target: str) -> None:
	"""Invariant 41, for the accessor that had it wrong: the count is the
	message's, so a caller looping to it is not making the mistake a fixed
	array's index would be. C read element 99 of an `n` of 200 from four
	hundred bytes past an eight-byte frame."""
	source = sources(WIDE_RUN)[target]
	bounded = {
		"c":      "situ_in_bounds(view, situ_element_u32(1u, index, 2u), 2u)",
		"cpp":    "index < a_count() ?",
		"python": "if not 0 <= index < self.a_count:",
		"rust":   "if index >= self.a_count() {",
	}[target]

	assert bounded in source


#: A member whose byte order the message decides, behind a member whose length
#: it decides. `example/tiff` is the only marker in the tree and its fields
#: are all at constant offsets, so the marker-conditional load had never been
#: asked for a dynamic one.
MARKED_DYNAMIC = (
	"endian_marker mark : u16 { little = 0x4949, big = 0x4D4D }\n"
	"struct s [endian = from(mark)] {\n"
	"\tendian_marker  mark;\n"
	"\tu8             n;\n"
	"\tu8             pad[n];\n"
	"\tu16            after;\n"
	"}\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_marker_governs_a_member_at_a_dynamic_offset(target: str) -> None:
	"""C asked the placement for a constant offset while every other load on
	that path takes one from the caller, and crashed inside `offset_bytes` --
	an internal error where section 17 asks for a diagnostic.

	Rust emitted `self.as_ref().as_ref()` in the setter: the rewrite that
	moves a read onto the immutable view rewrote an `as_ref()` the store had
	already put on the marker predicate (invariant 53)."""
	source = sources(MARKED_DYNAMIC)[target]
	reads  = {
		"c":      "situ_s_mark_is_little(view) ? situ_get_le16",
		"cpp":    "mark_is_little() ? situ_get_le16",
		"python": "big=not self.mark_is_little",
		"rust":   "if self.mark_is_little() { situ_rt::read_le",
	}[target]

	assert reads in source
	assert "as_ref().as_ref()" not in source


#: A variant arm that is a run of values wider than a byte, counted by the
#: message and by the schema. An arm may be a scalar, a byte run or a struct,
#: and this was none of those in any backend.
ARM_RUN = (
	"enum k : u8 { one = 0x11, two = 0x22, default = error }\n"
	"struct s {\n"
	"\tk   which;\n"
	"\tu8  n;\n"
	"\tvariant body switch (which) {\n"
	"\t\tcase k.one: u16  wide[n];\n"
	"\t\tcase k.two: i16  pinned[3];\n"
	"\t}\n"
	"}\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_an_arm_may_be_a_run_of_wide_values(target: str) -> None:
	"""All four declined it: C and C++ said so in the generated file, Python
	and Rust said nothing at all. The count and the indexed getter are what an
	ordinary run gets, and the arm test goes in front of the count, which the
	getter reaches through."""
	source = sources(ARM_RUN)[target]
	indexed = {
		"c":      "situ_s_body_wide_get(situ_view_t view, uint32_t index,"
		          " uint16_t *out)",
		"cpp":    "err body_wide(std::uint32_t index, std::uint16_t &out)",
		"python": "def body_wide(self, index: int) -> int:",
		"rust":   "pub fn body_wide(&self, index: usize) -> Result<u16> {",
	}[target]

	assert indexed in source
	assert "not a shape this backend reaches into" not in source


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_an_arm_of_wide_values_counts_what_is_there(target: str) -> None:
	"""The count is the arm's own, clamped to the frame like every other one
	the message decides -- and the schema-counted spelling beside it was as
	unreachable as the message-counted one, an arm's base being dynamic
	whatever its count says."""
	source = sources(ARM_RUN)[target]
	counts = {
		"c":      "situ_s_body_pinned_count(situ_view_t view, uint32_t *out)",
		"cpp":    "err body_pinned_count(std::uint32_t &out)",
		"python": "def body_pinned_count(self) -> int:",
		"rust":   "pub fn body_pinned_count(&self) -> Result<usize> {",
	}[target]

	assert counts in source


#: A nested struct behind a variable-length member: a header, a variable-length
#: field, and another header. C emitted it from the start and the other three
#: asked the placement for a constant offset.
NESTED_DYNAMIC = (
	"struct inner { u16 seq; u8 flags; }\n"
	"struct s { u8 n; u8 pad[n]; inner head; u16 tail; }\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_nested_struct_may_sit_at_a_dynamic_offset(target: str) -> None:
	"""Three backends crashed the compiler on the assertion inside
	`offset_bytes` for this, which is as ordinary a shape as a protocol has.
	An internal error is where section 17 asks for a diagnostic -- and the
	shape is not one situ refuses, so there was nothing to diagnose."""
	source = sources(NESTED_DYNAMIC)[target]
	reaches = {
		"c":      "situ_s_head_view(situ_view_t view, situ_view_t *out)",
		"cpp":    "err head(::situ::inner &out)",
		"python": "def head(self) -> inner:",
		"rust":   "pub fn head(&self) -> Result<Inner<'_>> {",
	}[target]

	assert reaches in source
	assert "cannot resolve where it starts" not in source


#: The same nested struct, covered by a tag. Its fields get the flattened
#: setter that marks the bit, and that setter wrote at the parent's base plus a
#: *frame-relative* offset -- `head.seq` over the top of `n`.
COVERED_DYNAMIC = (
	"struct inner { u16 seq; u8 flags; }\n"
	"struct s {\n"
	"\tu8 n; u8 pad[n];\n"
	"\tauthenticated body { inner head; }\n"
	"\ttag u8 mac[4] covers(body);\n"
	"}\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_covered_nested_setter_finds_its_own_frame(target: str) -> None:
	"""`s.head.seq` is at offset 0 *of `head`*, and `head` is wherever `pad`
	leaves it. Every backend added the frame-relative offset to the parent's
	base: C wrote over `n`, and the other three crashed before they got far
	enough to write anything."""
	source = sources(COVERED_DYNAMIC)[target]
	composed = {
		"c":      "situ_base(view) + situ_s_head_offset(view)",
		"cpp":    "situ_base(raw_) + (situ_advance_u32(1,",
		"python": "self._write((advance(1,",
		"rust":   "situ_rt::write_be(self.bytes, situ_rt::advance(1,",
	}[target]

	# The offset may be held in a local first (26.1211): the composition is
	# the same, spelled through the name it was given.
	held = re.search(r"const uint32_t (at_once_\d+) = situ_s_head_offset\(view\);",
	                 source)
	assert composed in source or (target == "c" and held is not None and
	                              f"situ_base(view) + {held.group(1)}" in source)


def test_a_tag_covering_a_dynamic_region_names_no_missing_function() -> None:
	"""An `authenticated` region is not a member -- it owns no bytes -- so it
	gets no offset function, and two callers named one anyway: the covered
	span a tag hands its algorithm, and `validate`'s bounds check. The
	generated C did not compile, for a tag over a region behind a
	variable-length member.

	Its start is its first member's, which is the rule `_region_end` already
	states for its end."""
	source = sources(COVERED_DYNAMIC)["c"]

	assert "situ_s_body_offset" not in source
	held = re.search(r"const uint32_t (at_once_\d+) = situ_s_head_offset\(view\);",
	                 source)
	assert "uint32_t start = situ_s_head_offset(view);" in source or (
		held is not None and f"uint32_t start = {held.group(1)};" in source)


#: A sealed region whose interior the data sizes: a run of wide values, then a
#: scalar behind it.
SEALED_RUN = (
	"codec seal { length_preserving; seekable; authenticated;"
	" invertible; deterministic; }\n"
	"impl seal extern \"my_seal\";\n"
	"struct s {\n"
	"\tu8 n;\n"
	"\tsealed body(seal) { u16 vals[n]; u16 trailer; }\n"
	"\ttag u8 mac[16] covers(body);\n"
	"}\n"
)


@pytest.mark.parametrize("target", sorted(BACKENDS))
def test_a_sealed_run_is_reached_through_the_gate(target: str) -> None:
	"""Section 14.3's claim is that the interior cannot be had without a
	verification token, and the indexed accessor family was the one written
	without one: every element of a `u16 x[4]` inside a sealed region was
	readable in C through a plain view, while the scalar beside it demanded
	the gate. The other three emitted nothing at all for it."""
	source = sources(SEALED_RUN)[target]
	gated = {
		"c":      "situ_s_body_vals_get(situ_s_body_t gate, uint32_t index)",
		"cpp":    "std::uint16_t vals(std::uint32_t index) const noexcept",
		"python": "def vals(self, index: int) -> int:",
		"rust":   "pub fn vals(&self, index: usize) -> Result<u16> {",
	}[target]

	assert gated in source
	if target == "c":
		# The one that had it wrong says so exactly: no accessor for a sealed
		# member takes a bare view.
		assert "situ_s_body_vals_get(situ_view_t" not in source


def test_a_member_inside_a_region_is_placed_from_the_region() -> None:
	"""What precedes `body.trailer` is what precedes `body`, and then `body`'s
	own earlier members. The walk was over the struct's own members and never
	met a dotted one, so it never stopped: it summed the whole struct, the
	region itself and the *tag after it*, and C -- the only backend that
	emitted an accessor for such a member -- read it seventeen bytes past
	where it is."""
	schema   = parse_text(PREAMBLE + SEALED_RUN)
	resolved = resolve(schema, solve(schema))
	source   = "\n".join(generate_c(schema, resolved, "unit").files().values())

	assert "uint32_t offset = 1u;" in source
	assert "offset = 17u;" not in source


# -- a subscript is part of the path (26.497) -------------------------------


def test_paths_in_reports_a_subscript_as_it_was_written() -> None:
	"""`a[-1].v` names `a`, and this answered `v`.

	`Access(Index(NameRef('a'), -1), 'v')` met no `Index` case, so the base
	fell through to the empty list and the `Access` branch -- which builds its
	answer from `base[0]` -- had nothing to build from. The base was not
	reported as unreachable; it was not reported at all, and sixteen call
	sites decided what an expression may name from the shortened list.

	A `require` is the position a subscript is FOR -- `ast.Index` documents
	itself as an element reference inside a capability path -- so the two
	forms are asked there, where they are legal and where two committed
	schemas already use them.
	"""
	schema = parse_text(PREAMBLE + "struct rec { u8 value; }\n"
	                    "struct message { u8 n; rec recs[2]; }\n"
	                    "require in_place(message.recs[].value);\n"
	                    "require frame_static(message.recs[1]);\n")
	held   = [decl.expr for decl in schema.decls
	          if isinstance(decl, ast.Requirement)]

	assert [paths_in(expr) for expr in held] == [
		["message.recs[].value"], ["message.recs[1]"]]


def test_every_expression_kind_is_classified_by_paths_in() -> None:
	"""The partition, not the cell.

	`paths_in` answers `[]` for any node it has no case for, so a kind added
	to `ast.py` contributes no paths and nothing says so -- which is exactly
	how a subscript walked past the guard written to refuse it. Three groups,
	and every `ast.Expr` subclass belongs to one. A new kind fails here rather
	than quietly costing sixteen callers their sight.

	`unparse._expr` raises `TypeError` for a kind it does not know and is the
	only expression walker in the tree that cannot have this defect."""
	names_no_field = {"IntLiteral", "StringLiteral", "CharLiteral", "Remaining"}
	recurses       = {"Access", "NameRef", "Call", "Binary", "Unary",
	                  # A rule over a run's elements: the run, and each
	                  # element member as `run[].member` (26.1170).
	                  "Quantified"}
	names_its_base = {"Index"}

	every = {kind.__name__ for kind in ast.Expr.__subclasses__()}

	assert every == names_no_field | recurses | names_its_base

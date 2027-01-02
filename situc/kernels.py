"""Derive a property signature from a kernel description (section 13.4).

The difference between the two codec tiers, stated exactly: a tier-1 signature
is *declared* and trusted, and a tier-2 signature is *computed* from a
description the compiler could also generate the implementation from. A codec
whose properties the compiler can work out is one whose properties it need not
take on faith.

Nothing here touches the lattice. Section 26.12 is explicit that no propagation
rule changes in this phase, and it holds because the property signature is the
only interface (13.1): the lattice reads the same nine properties whether a
human wrote them or this module worked them out.

The survey behind 13.4 is what makes this bounded. Essentially every line code,
FEC, scrambler and framing code in practical use is one of seven families or a
pipeline of them, so deriving properties is six functions rather than an open
problem.

Where a schema declares a property *and* a kernel, the two must agree. A
disagreement is an error rather than a precedence rule: one of them is wrong,
and quietly preferring either would hide which.
"""

from __future__ import annotations

import difflib

from math import lcm

from dataclasses import dataclass, replace

from situc import ast
from situc.types import BITS_PER_BYTE
from situc.diagnostics import error

# Properties a derived signature sets. Anything absent from a family's result
# keeps the conservative default a declaration would have had.
DERIVED_PROPERTIES = (
	"expansion", "expansion_add", "ratio", "seekable", "seekable_size",
	"granularity", "granularity_size", "systematic", "invertible", "deterministic",
	"error_propagating", "authenticated",
)


@dataclass(frozen=True)
class Derived:
	"""What a kernel implies, in the vocabulary of 13.2."""

	expansion: ast.Expansion        = ast.Expansion.PRESERVING
	expansion_add: int              = 0	# BITS, per 0046
	ratio: tuple[int, int] | None   = None
	seekable: ast.Seekable          = ast.Seekable.NONE
	seekable_size: int | None       = None	# `blockwise(N)`'s N
	granularity: ast.Granularity    = ast.Granularity.STREAM
	granularity_size: int | None    = None
	systematic: bool                = False
	invertible: bool                = False
	deterministic: bool             = True
	error_propagating: bool         = False
	# NOT AUTHENTICATED, FOR ALL SEVEN FAMILIES (26.491). None of them is
	# a MAC or an AEAD: a table, a polynomial, a shift register, an
	# arithmetic kernel -- there is no key in any of them and nothing in
	# the output but the code. So this is a sentence `Derived` can carry,
	# and until it did, `authenticated` was the one declarable property no
	# kernel could contradict.
	#
	# What the omission cost is the refusal that protects what `verified`
	# MEANS. A Manchester line code declaring `authenticated` was accepted,
	# `situc map` printed `stage=VerifyGated auth=Covered(tag)` over it,
	# and the generated prose said parsing before authenticating "does not
	# compile". Nothing is forged -- situ reads no tag for a real AEAD
	# either, `verified` being the caller's parameter, and the generated
	# `_open` is byte-identical between the two -- but an assertion was
	# made that nothing is positioned to keep.
	#
	# `tag_bytes` and `nonce_bytes` are deliberately NOT here. No kernel
	# family could contradict them either, none being a MAC, so `Derived`
	# has no left-hand side for a tag width; that is a gap with nothing
	# behind it, where this was a gap with a fact behind it.
	authenticated: bool             = False


def zero_means_none(schema: ast.Schema, codec: str | None) -> bool:
	"""Whether a stored zero says the sender computed no sum (26.754).

	RFC 768: a UDP checksum field of zero means "no checksum", so a sum that
	COMPUTES to zero is transmitted as all ones, and a receiver accepts a
	stored zero rather than checking it. `ones_complement(..., zero_means_none)`
	says so, and both halves ask this: the derived kernel writes 0xFFFF for a
	zero, and every backend's `verify` lets a stored zero through. TCP's
	field has no such meaning and does not carry the flag.
	"""
	decl = next((one for one in schema.codecs() if one.name == codec), None)
	return (decl is not None and decl.kernel is not None
	        and decl.kernel.family is ast.KernelFamily.ONES_COMPLEMENT
	        and decl.kernel.flag("zero_means_none"))


def derive(decl: ast.CodecDecl) -> Derived:
	"""The signature a kernel implies."""
	kernel = decl.kernel
	assert kernel is not None, "callers check for a kernel first"

	_known_arguments(decl, kernel)
	return _FAMILIES[kernel.family](decl, kernel)


def _known_arguments(decl: ast.CodecDecl, kernel: ast.Kernel) -> None:
	"""Refuse an argument the family does not read.

	Every family took what it recognised and ignored the rest, so a misspelled
	name was accepted and the value it carried silently replaced by a default.
	That is cheap for most of them -- `input_bits` has no default and a missing
	one is already an error -- and it is not cheap for `seed`:

	    shift_register(taps = 0xB400, width = 16, sed = 0xACE1, feedback = input)

	compiled, and generated a scrambler starting at 0xFFFF rather than 0xACE1.
	A different keystream, one character apart, with nothing downstream able to
	say so. `std/kernels.situ` states the reason it cannot be caught later, in
	the comment above the codecs it would hit: a mistyped tap "almost always
	shows up as a short period", and the seed "is not checkable the same way --
	a wrong one produces a wrong keystream with no property to catch it". The
	period test measures the taps. Nothing measures the seed, so the argument
	name is the only place this is catchable at all.

	The vocabulary is closed per family, which is what `wellformed`'s attribute
	table already does one construct over. A near miss is named, because a
	refusal that lists twelve valid names and does not point at the one you
	meant makes the reader do the diff.
	"""
	known = KERNEL_ARGUMENTS[kernel.family]
	for arg in kernel.args:
		if arg.name in known:
			continue

		near = difflib.get_close_matches(arg.name, sorted(known), n = 1)
		notes = [f"`{kernel.family.value}` reads "
		         f"{', '.join(f'`{name}`' for name in sorted(known))}"]
		if near:
			notes.insert(0, f"did you mean `{near[0]}`?")
		notes.append("an argument this family does not read was ignored, and "
		             "whatever it carried was replaced by a default")
		raise error(
			f"`{decl.name}` passes `{arg.name}` to a "
			f"`{kernel.family.value}` kernel",
			kernel.span,
			label = "not an argument of this family",
			notes = notes,
		)


#: What each family reads, taken from the derivations here and the generators
#: in `codegen/c/derived.py` together -- an argument only the emitter reads is
#: still one the schema may legitimately write, and leaving those out would
#: refuse `poly` and `seed`, which no derivation touches.
KERNEL_ARGUMENTS: dict[ast.KernelFamily, frozenset[str]] = {
	ast.KernelFamily.TABLE:       frozenset({
		"input_bits", "output_bits", "pad", "code",
		# `symbol` is repeated once per input symbol and gives the map
		# outright rather than by name -- `_symbol_map` reads it as
		# `arg.name == "symbol"`, which is a *form* the sweep that built
		# this set did not look for. It searched `argument("x")`,
		# `flag("x")` and the `_number`/`_positive` helpers, all of which
		# take a literal name, and missed the one place a family filters
		# `kernel.args` itself. Nothing caught the omission: no committed
		# schema gives a map outright and no test did either, so an
		# implemented and documented input form had no coverage at all.
		"symbol"}),
	ast.KernelFamily.POLYNOMIAL:  frozenset({
		"width", "poly", "init", "xorout", "reflect",
		# How `init` enters: `crc_init` is what reads it (26.890).
		"augmented",
		# Reed-Solomon and BCH: `field` is what selects them.
		"field", "n", "k", "first_root", "primitive"}),
	ast.KernelFamily.LINEAR:      frozenset({
		"n", "k", "standard_form", "code",
		# One `parity` per check row, giving the matrix outright rather
		# than by name -- the same form `table` takes for `symbol`, and
		# read the same way, by filtering `kernel.args` rather than by
		# `argument("parity")`. A matrix IS numbers, the way a CRC's
		# polynomial is, so a code nobody has written down generates as
		# well as Hamming does (26.144 item 11).
		"parity"}),
	ast.KernelFamily.SHIFT:       frozenset({
		"taps", "width", "seed", "feedback", "complement_feedback"}),
	ast.KernelFamily.ONES_COMPLEMENT: frozenset({"width", "complement",
	                                             "zero_means_none"}),
	ast.KernelFamily.BYTE_SUM: frozenset({"width", "negate"}),
	ast.KernelFamily.FLETCHER: frozenset({"width", "modulus", "init"}),
	ast.KernelFamily.PERMUTATION: frozenset({"rows", "columns", "span"}),
	ast.KernelFamily.STUFFING:    frozenset({
		"worst_case", "per", "unit", "code"}),
	ast.KernelFamily.LZ77:        frozenset({"code"}),
}


def apply_to(decl: ast.CodecDecl) -> ast.CodecDecl:
	"""Fill a codec's signature in from its kernel, checking what was declared.

	A property the author also wrote has to match. Preferring the declaration
	would let a wrong one through unchallenged, and preferring the kernel would
	silently ignore what somebody took the trouble to state -- so a
	disagreement is an error that names both.
	"""
	if decl.kernel is None:
		return decl

	derived  = derive(decl)
	declared = _explicit(decl)

	for name in sorted(declared):
		mine  = getattr(derived, name)
		yours = getattr(decl, name)
		if mine == yours:
			continue

		raise error(
			f"`{decl.name}` declares `{_render(name, yours)}` but its kernel "
			f"implies `{_render(name, mine)}`",
			decl.kernel.span,
			label = f"the {decl.kernel.family.value} kernel implies "
			        f"{_render(name, mine)}",
			notes = [
				"a derived codec's properties are computed from its kernel, so a "
				"declaration that disagrees is one of the two being wrong",
				"drop the declared property to take the derived one, or fix the "
				"kernel if the declaration is what you meant",
			],
		)

	return replace(decl, **{name: getattr(derived, name)
	                        for name in DERIVED_PROPERTIES})


def _explicit(decl: ast.CodecDecl) -> set[str]:
	"""Properties the author wrote, as opposed to ones that defaulted.

	**Asked of the parser now, which records them** (26.493). It used to be
	recovered by comparing against a bare signature, on the reasoning that
	"a property equal to its own default was not worth arguing about
	anyway" -- and that is true only when the DERIVED value also equals
	that default. Where the two defaults differ, a declaration equal to the
	decl's default is indistinguishable from silence, so it was dropped:

	    not deterministic      decl default False, derived True
	    seekable = none        decl default NONE, kernel derives LINEAR
	    granularity = stream   decl default STREAM, kernel derives bit(1)
	    length_preserving      decl default PRESERVING, kernel adds 32 bits

	all accepted with the declaration discarded, against seven live
	controls on the same axes. The last is the one that cost most: it is a
	load-bearing claim about offsets, silently replaced by a CRC kernel's
	expansion.

	The parser was always the only place that could answer this -- it
	already tracked the words for its own "given twice" refusal -- and the
	check below REPLACES these fields with the derived values, so by the
	time anybody else holds the decl the author's text is gone.
	"""
	return set(decl.written) & set(DERIVED_PROPERTIES)


def _render(name: str, value: object) -> str:
	if isinstance(value, (ast.Expansion, ast.Seekable, ast.Granularity)):
		return f"{name} = {value.value}"
	if isinstance(value, bool):
		return name if value else f"not {name}"
	return f"{name} = {value}"


# ---------------------------------------------------------------------------
# The families
# ---------------------------------------------------------------------------


def _table(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""An input symbol maps to an output symbol.

	Manchester, 4b5b, base16/32/64. The ratio is
	exact because every symbol is the same width, which is what keeps an
	interior position a linear function of an input position -- and the reason
	these keep static addressing where a stuffing code does not.

	**Three things were listed here that are not table codes.** NRZI is
	differential -- the output bit is the input bit exclusive-ored with the
	previous *output* bit -- which no stateless symbol map expresses; it is a
	one-bit multiplicative shift register and `std/kernels.situ` carries it as
	one. Gray and BCD are field encodings rather than codecs: BCD is already a
	field type here, with `situ_bcd_encode` in the runtime and `bcd2` in
	`example/rtc`, and putting either in this family would have been a second
	spelling of something the language already has.

	**8b10b is not one of these, and was listed here as though it were.** Its
	ratio is table-like -- 10:8, exact -- but its encoder carries running
	disparity, so one input byte has two valid output symbols and which one is
	emitted depends on everything encoded before it. A table kernel derives
	`deterministic` unconditionally, and by this project's own definition --
	"repeated encoding of identical input is byte-identical" -- 8b10b is not,
	which propagates a false `canonical` through the lattice. Nothing hits it
	today because no 8b10b table is implemented; the classification was the
	error, and closing it is a language question rather than a table entry.

	Not systematic: the input symbols do not appear verbatim in the output, so
	nothing can be read without decoding.
	"""
	inputs  = _positive(kernel, "input_bits", decl)
	outputs = _positive(kernel, "output_bits", decl)

	_unambiguous(decl, kernel)

	# `pad` says the code emits whole groups: a group is the smallest run of
	# input that is both a whole number of bytes and a whole number of symbols,
	# so a partial one at the end is filled out rather than truncated. That is
	# what base32 and base64 do and what base16 never has to, because four bits
	# divide a byte exactly.
	padded = kernel.argument("pad") is not None

	# A single-bit input is a bit code; anything wider is a symbol code. That
	# is the distinction the hand-written library draws -- Manchester is
	# `bit(1)` and 4b5b is `symbol(4)` -- and it is the useful one: a symbol is
	# a unit somebody has to align to. A padded code is coarser still: the unit
	# somebody has to align to is the group, not the symbol.
	group = lcm(BITS_PER_SYMBOL, inputs)

	return Derived(
		expansion        = (ast.Expansion.RATIO_PADDED if padded
		                    else ast.Expansion.RATIO_EXACT),
		ratio            = (outputs, inputs),
		seekable         = ast.Seekable.LINEAR,
		granularity      = (ast.Granularity.BLOCK if padded
		                    else ast.Granularity.BIT if inputs == 1
		                    else ast.Granularity.SYMBOL),
		granularity_size = group // BITS_PER_SYMBOL if padded else inputs,
		systematic       = False,
		invertible       = True,
		deterministic    = True,
	)


#: Code names that are two codes. `manchester` is the instance and the reason
#: this exists: IEEE 802.3 and G.E. Thomas both call themselves Manchester and
#: are bit-inverses of each other, so a receiver built on one reads a sender
#: built on the other as the complement of what was sent -- plausible bytes,
#: no error, and nothing at run time can tell. rflab, a radio project written
#: against real hardware, makes the same choice a compile-time option, which is
#: the evidence that a practitioner has to make it.
#:
#: Invariant 9: situ never takes a silent default where the wrong choice is
#: undetectable at run time. The remedy is to say which.
AMBIGUOUS_CODES: dict[str, tuple[str, ...]] = {
	"manchester": ("manchester_802_3", "manchester_thomas"),
}


def _unambiguous(decl: ast.CodecDecl, kernel: ast.Kernel) -> None:
	"""Refuse a code name that names more than one code."""
	named = kernel.argument("code")
	if not isinstance(named, ast.NameRef):
		return

	choices = AMBIGUOUS_CODES.get(named.name)
	if choices is None:
		return

	raise error(
		f"`{named.name}` names {len(choices)} codes, not one",
		kernel.span,
		f"`{decl.name}` does not say which",
		[f"the candidates are {', '.join(f'`{one}`' for one in choices)}, and "
		 "they are bit-inverses of each other",
		 "a decoder built on the wrong one returns the complement of what was "
		 "sent: plausible bytes, no error, and nothing at run time to notice",
		 f"say `code = {choices[0]}` or `code = {choices[1]}`"],
	)


def _polynomial(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""A generator polynomial over GF(2), plus init, reflection and xorout.

	Every CRC variant. The parity is appended and the data is left verbatim, so
	the form is systematic and the expansion is a fixed number of bytes -- which
	is what lets a field under one be read with no decode at all.
	"""
	# A polynomial over an extension field is a Reed-Solomon or BCH code, not
	# a CRC: the parity is symbols rather than a digest, and it comes back --
	# so the code is invertible where a CRC is not, and it corrects rather than
	# merely detecting, which is what makes a burst beyond its capacity
	# propagate.
	if kernel.argument("field") is not None:
		return _reed_solomon(decl, kernel)

	width = _positive(kernel, "width", decl)
	# Any width up to 64, not only a multiple of eight (0046). USB's token
	# packets carry a five-bit CRC, CAN 2.0 a fifteen-bit one, and MMC and
	# SD seven bits in every command; none of the three was describable
	# here. The register is held in the next word up and masked after every
	# shift, which is what the generated code already does for the widths
	# between the C word sizes -- 24 for BLE and 40 for GSM.
	#
	# The refusal this replaces said "a checksum is appended as bytes", and
	# that is true of a code applied to a REGION rather than of the
	# algorithm: `traverse.region_extent` is where it now lives, because a
	# region's size program is byte-valued and a five-bit growth has no
	# closed form in one. The arithmetic and the appending are different
	# questions and only the second has a bytes rule.
	if width > 64:
		raise error(
			f"`{decl.name}` has a {width}-bit polynomial kernel",
			kernel.span,
			label = "wider than 64 bits",
			notes = ["the register is held in a machine word, so a width "
			         "past 64 has nothing to hold it",
			         "every polynomial code in use is 64 bits or narrower"],
		)

	return Derived(
		expansion        = ast.Expansion.FIXED_ADD,
		expansion_add    = width,	# BITS (0046)
		seekable         = ast.Seekable.LINEAR,
		granularity      = ast.Granularity.BLOCK,
		granularity_size = None,
		systematic       = True,
		invertible       = False,		# a digest cannot be undone
		deterministic    = True,
	)


def _byte_sum(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""The bytes added and truncated, for a format that sums to zero (26.893).

	A digest like a CRC's: the data is left verbatim and the sum cannot be
	undone. `negate` is the two's complement, so the covered bytes and the
	field together add up to zero, which is how ACPI and Intel HEX state it.
	"""
	width = _positive(kernel, "width", decl)
	if width not in (8, 16, 32, 64):
		raise error(
			f"`{decl.name}` has a {width}-bit sum",
			kernel.span,
			label = "not 8, 16, 32 or 64 bits",
			notes = ["the sum is stored as a field, and every format using "
			         "one stores a whole word"],
		)
	return Derived(
		expansion        = ast.Expansion.FIXED_ADD,
		expansion_add    = width,	# BITS (0046)
		seekable         = ast.Seekable.LINEAR,
		granularity      = ast.Granularity.BLOCK,
		granularity_size = None,
		systematic       = True,
		invertible       = False,
		deterministic    = True,
	)


def _fletcher(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""Two running sums modulo one number, the second over the first (26.2067).

	`width` is of both, the second in the high half: 16 for Fletcher-16 and
	u-blox's, 32 for Adler-32. The modulus is stated because it is the whole
	difference between them -- 255, 256 and 65521 -- and a guess at it would
	agree over a short message of small bytes."""
	width = _positive(kernel, "width", decl)
	if width not in (16, 32):
		raise error(
			f"`{decl.name}` has a {width}-bit pair of sums",
			kernel.span,
			label = "not 16 or 32 bits",
			notes = ["`width` is of the two sums together, each half of it, "
			         "and every format using one stores 16 or 32 bits"],
		)
	half    = width // 2
	modulus = (_positive(kernel, "modulus", decl)
	           if kernel.argument("modulus") is not None else None)
	if modulus is not None and not 2 <= modulus <= 1 << half:
		raise error(
			f"`{decl.name}` adds modulo {modulus}",
			kernel.span,
			label = f"not from 2 to {1 << half}",
			notes = [f"each sum is kept in {half} bits, half of `width`"],
		)
	started = kernel.argument("init")
	if started is not None and modulus is not None and not (
			isinstance(started, ast.IntLiteral)
			and 0 <= started.value < modulus):
		raise error(
			f"`{decl.name}` starts its first sum past its modulus",
			kernel.span,
			label = f"`init` is a number below {modulus}",
		)
	return Derived(
		expansion        = ast.Expansion.FIXED_ADD,
		expansion_add    = width,	# BITS (0046)
		seekable         = ast.Seekable.LINEAR,
		granularity      = ast.Granularity.BLOCK,
		granularity_size = None,
		systematic       = True,
		invertible       = False,
		deterministic    = True,
	)


def _ones_complement(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""RFC 1071's checksum: one's-complement addition, end-around carry.

	Not a polynomial. There is no generator and no division -- the data is
	read as a sequence of big-endian words and added, the carries are folded
	back in, and the result is complemented. That is why it had no family
	here for so long: every CRC fitted `polynomial`, and the sum on almost
	every packet on the internet fitted nothing.

	The signature is a CRC's, and for the same reasons: the data is left
	verbatim with a digest appended, so it is systematic, the digest cannot
	be undone, and a field under it is read with no decode at all.
	"""
	width = _positive(kernel, "width", decl)
	if width % 8:
		raise error(
			f"`{decl.name}` has a {width}-bit checksum kernel",
			kernel.span,
			label = "not a whole number of bytes",
			notes = ["the sum is stored as bytes; a width that is not a "
			         "multiple of eight has no byte string to store"],
		)

	# 16 is RFC 1071 and is what every protocol using this carries. Wider is
	# arithmetically fine and has no deployed user, so it is refused rather
	# than generated untested -- 17.0 prefers a refusal to a surprise.
	if width != 16:
		raise error(
			f"`{decl.name}` is a {width}-bit one's-complement sum",
			kernel.span,
			label = "only 16 is implemented",
			notes = ["RFC 1071 defines the 16-bit sum, and it is what IPv4, "
			         "ICMP, UDP and TCP all carry",
			         "a wider one is arithmetically sound and has no user "
			         "here, so it is refused rather than generated and never "
			         "run against anything"],
		)

	return Derived(
		expansion        = ast.Expansion.FIXED_ADD,
		expansion_add    = width,	# BITS (0046)
		seekable         = ast.Seekable.LINEAR,
		granularity      = ast.Granularity.BLOCK,
		granularity_size = None,
		systematic       = True,
		invertible       = False,		# a digest cannot be undone
		deterministic    = True,
	)


def _reed_solomon(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""A polynomial code over GF(2^m): Reed-Solomon, and BCH by the same route.

	Systematic, so the message symbols sit verbatim ahead of the parity and a
	reader that trusts the block takes them with no decode at all -- which is
	the property section 13.2 calls the highest-value one and the reason these
	are worth describing rather than treating as opaque.
	"""
	field = _positive(kernel, "field", decl)
	n     = _positive(kernel, "n", decl)
	k     = _positive(kernel, "k", decl)

	# `field = 2` is the one value both halves disagree about: it IS a power
	# of two, and GF(2) is a bit rather than a symbol field, so a label
	# reading "not a power of two" is false for exactly the value somebody
	# reasoning "binary code" reaches for first (26.366).
	if field & (field - 1) or field < 4:
		raise error(
			f"`{decl.name}` has a field of {field} elements",
			kernel.span,
			label = ("not a power of two" if field & (field - 1)
			         else "a power of two, but GF(2) is a bit, not a symbol"),
			notes = ["GF(2^m) has 2^m elements; `field = 256` is the byte-wide "
			         "field every practical code uses"],
		)

	if k >= n:
		raise error(
			f"`{decl.name}` encodes {k} symbols into {n}",
			kernel.span,
			label = "a code with no parity corrects nothing",
			notes = [f"`n` is the block length and `k` the message length; "
			         f"n - k = {n - k} parity symbols correct {(n - k) // 2} "
			         "errors"],
		)

	if n > field - 1:
		raise error(
			f"`{decl.name}` has a block of {n} symbols over GF({field})",
			kernel.span,
			label = f"the field has only {field - 1} non-zero elements",
			notes = ["each symbol position needs a distinct field element, so "
			         f"a block cannot exceed {field - 1}"],
		)

	symbol_bits = field.bit_length() - 1

	return Derived(
		expansion        = ast.Expansion.FIXED_ADD,
		expansion_add    = (n - k) * symbol_bits,	# BITS (0046)
		seekable         = ast.Seekable.LINEAR,
		granularity      = ast.Granularity.BLOCK,
		granularity_size = n,
		systematic       = True,
		invertible       = True,	# the message comes back; a digest does not
		deterministic    = True,
		error_propagating = True,	# a burst past the capacity spoils the block
	)


BITS_PER_SYMBOL = 8


def _linear_block(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""A generator matrix over GF(2): Hamming, extended Hamming, LDPC.

	Systematic exactly when the matrix is in standard form, which is the
	property worth deriving rather than trusting: it decides whether the data
	bits sit verbatim at computable positions, and a signature that claimed it
	wrongly would promise reads that decode nothing.
	"""
	n = _positive(kernel, "n", decl)
	k = _positive(kernel, "k", decl)

	if k > n:
		raise error(
			f"`{decl.name}` encodes {k} bits into {n}",
			kernel.span,
			label = "a block code cannot shrink",
			notes = ["`n` is the codeword length and `k` the message length"],
		)

	# Given outright, the matrix decides `systematic` rather than the flag
	# doing it: `parity` rows are the P of a standard-form generator
	# [I | P], so the data bits sit verbatim at computable positions by
	# construction. That is the property the docstring above calls worth
	# deriving rather than trusting, and a schema that states the matrix is
	# a schema that need not be trusted about it.
	rows = parity_rows(kernel, n, k, decl)

	# The unit is the message block, `k` bits, since that is the smallest
	# amount that can be encoded independently. Not error-propagating: damage
	# is contained to the codeword it lands in, which is what a block code is
	# for -- unlike a scrambler, where it runs on.
	return Derived(
		expansion        = ast.Expansion.RATIO_EXACT,
		ratio            = (n, k),
		seekable         = ast.Seekable.LINEAR,
		granularity      = (ast.Granularity.BIT if k < 8
		                    else ast.Granularity.SYMBOL),
		granularity_size = k,
		systematic       = rows is not None or kernel.flag("standard_form"),
		invertible       = True,
		deterministic    = True,
	)


def parity_rows(kernel: ast.Kernel, n: int, k: int,
		decl: ast.CodecDecl) -> tuple[int, ...] | None:
	"""The check rows a schema gave outright, or `None` where it gave none.

	`(n - k)` of them, each a mask over the `k` data bits saying which of
	them that row covers. Read by filtering `kernel.args`, because the form
	repeats one argument rather than taking a list -- `table`'s `symbol` is
	the same shape, and the sweep that built `KERNEL_ARGUMENTS` once missed
	it for exactly that reason.

	Wrong is an error rather than a silent `None`, which is the whole of
	26.161: a `shift_register` with no `taps` generated nothing and named no
	missing argument, and half a matrix is the same mistake with a count in
	front of it. An author who wrote one `parity` row meant to write them
	all.
	"""
	rows = [arg for arg in kernel.args if arg.name == "parity"]
	if not rows:
		return None

	def refuse(what: str, label: str, notes: list[str]) -> None:
		raise error(f"`{decl.name}` {what}", kernel.span,
		            label = label, notes = notes)

	values = [arg.value.value for arg in rows
	          if isinstance(arg.value, ast.IntLiteral)]
	if len(values) != len(rows):
		refuse("gives a `parity` row that is not a literal",
		       "expected `parity = N`",
		       ["a check row is a mask over the data bits, so it is a "
		        "number rather than an expression"])

	if len(values) != n - k:
		refuse(f"gives {len(values)} `parity` row(s) for {n - k} check bits",
		       f"expected {n - k} of them",
		       [f"a ({n}, {k}) code has {n} - {k} check bits, and each one "
		        f"is a row saying which data bits it covers"])

	for value, arg in zip(values, rows):
		if value <= 0 or value >> k:
			refuse(f"gives `parity = {value}`, which is not a row over "
			       f"{k} data bits",
			       f"expected 1 .. {(1 << k) - 1}",
			       ["zero covers nothing, so the check bit it computes is "
			        "always zero and the codeword carries a bit that says "
			        "nothing"] if value <= 0 else
			       [f"a row is a mask over the {k} data bits, so it cannot "
			        f"name a bit the message does not have"])

	if len(set(values)) != len(values):
		refuse("gives the same `parity` row twice",
		       "expected distinct rows",
		       ["two check bits over the same data bits are the same check "
		        "twice, so the second corrects nothing the first did not"])

	return tuple(values)


def _shift_register(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""Taps, a feedback source, and an initial state.

	The feedback source is the whole derivation. Feedback from the input is an
	additive scrambler: the keystream at position N does not depend on what came
	out, so the encoder can be started anywhere and a corrupt bit spoils only
	itself. Feedback from the output is multiplicative: neither is true, and the
	signature has to say so.
	"""
	source = _name_of(kernel.argument("feedback"))
	if source not in ("input", "output"):
		raise error(
			f"`{decl.name}` does not say where its feedback comes from",
			kernel.span,
			label = "expected `feedback = input` or `feedback = output`",
			notes = ["it is the property the rest are derived from: feedback "
			         "from the input is seekable and self-synchronising, and "
			         "feedback from the output is neither"],
		)

	from_input = source == "input"

	# `complement_feedback` inverts the bit the register hands to the data, and
	# it exists because a differential code has two conventions rather than
	# one. Fed from the output at width 1 it is the whole difference between
	# NRZI transitioning on a one -- NRZ-M, magnetic recording's -- and on a
	# zero, NRZ-S, which is HDLC's and USB's. Neither is a variant of the other at the surface:
	# a receiver built on the wrong one returns the complement of what was sent.
	#
	# It says nothing about any of the nine derived properties. Complementing
	# one XOR term changes which bits come out and none of where they can be
	# read from, so seekability, error propagation, invertibility and the rest
	# are the feedback source's answer exactly as before.
	if kernel.flag("complement_feedback") and from_input:
		raise error(
			f"`{decl.name}` complements the feedback of an additive scrambler",
			kernel.span,
			label = "`complement_feedback` goes with `feedback = output`",
			notes = ["an additive scrambler xors the data with the register's "
			         "own bits, so complementing them inverts every output bit "
			         "and leaves the code additive -- it does not make it "
			         "differential",
			         "what the flag is for is the differential convention: "
			         "`feedback = output` with `complement_feedback` "
			         "transitions on a zero, which is USB's NRZI, against a "
			         "one without it, which is HDLC's",
			         "an inverted keystream is a real construct and no "
			         "protocol here names one; it would generate code nothing "
			         "in this repository runs"],
		)

	return Derived(
		expansion        = ast.Expansion.PRESERVING,
		seekable         = ast.Seekable.LINEAR if from_input else ast.Seekable.NONE,
		granularity      = ast.Granularity.BIT,
		granularity_size = 1,
		systematic       = False,
		invertible       = True,
		deterministic    = True,
		error_propagating = not from_input,
	)


def _permutation(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""An index mapping: block and convolutional interleavers.

	A bijection over positions, so nothing is added or lost and every byte is
	still reachable -- but not in order, which is exactly what
	`seekable = permuted` exists to say. Random access survives; sequential
	prefetch does not.
	"""
	# `rows` and `columns` describe a block interleaver, which is the form the
	# implementation can be generated from; a bare `span` describes the extent
	# of some permutation without saying which, which is enough for the
	# properties and not enough for the code.
	block: int | None = None
	if kernel.argument("rows") is not None:
		rows = _positive(kernel, "rows", decl)
		block = rows * _positive(kernel, "columns", decl)
		if rows < 2:
			raise error(
				f"`{decl.name}` interleaves over one row",
				kernel.span,
				label = "an interleaver of one row is the identity",
				notes = ["the point of interleaving is to spread a burst across "
				         "codewords; one row spreads it across one"],
			)
	else:
		_positive(kernel, "span", decl)

	# Rows by columns permutes each block of `rows * columns` bytes on its
	# own, so every position stays inside its block: `blockwise`, which
	# says how far a byte moves, and not merely `permuted` (26.1065). A
	# bare `span` names the extent of some permutation without saying it
	# repeats, so it stays `permuted`.
	return Derived(
		expansion     = ast.Expansion.PRESERVING,
		seekable      = (ast.Seekable.BLOCKWISE if block is not None
		                 else ast.Seekable.PERMUTED),
		seekable_size = block,
		granularity   = ast.Granularity.BYTE,
		systematic    = False,
		invertible    = True,
		deterministic = True,
	)


def _stuffing(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""A trigger predicate and an insertion rule: HDLC, COBS, SLIP.

	How many bytes an encoded region takes depends on its content, so interior
	addressing is gone entirely. This is why real protocols apply stuffing only
	at the outermost layer, and why the advisor should say so when it sees one
	applied inward.
	"""
	worst = _positive(kernel, "worst_case", decl)
	over  = _positive(kernel, "per", decl)

	# A named code's overhead is the code's, not the schema's to state.
	#
	# `worst_case` and `per` become the codec's signature -- `ratio_bounded`,
	# which is what every consumer sizes a buffer from -- while the generated
	# implementation is the one this build has for that name, with its
	# constants fixed. Nothing held the two together:
	# `stuffing(worst_case = 7, per = 6, unit = bit, code = hdlc)` derived
	# `ratio_bounded(7,6)` and generated a stuffer that inserts after five,
	# with its own comment saying five and a buffer bound of `len + len / 5`.
	#
	# That is a signature lying about the object file, which is the one thing
	# a derived codec exists to rule out: both are supposed to come from one
	# description. Found while checking a claim in a schema comment rather
	# than by anything in the suite, because every committed schema happens
	# to declare the right numbers.
	#
	# So a code this build generates is refused any bound but its own. A code
	# it does not generate keeps the declared one, because there the signature
	# is all there is and nothing can disagree with it.
	named = _name_of(kernel.argument("code"))
	actual = STUFFING_BOUNDS.get(named or "")
	if actual is not None and (worst, over) != actual[:2]:
		raise error(
			f"`{decl.name}` declares an overhead `{named}` does not have",
			kernel.span,
			label = f"`{named}` is {actual[0]} for {actual[1]}, "
			        f"not {worst} for {over}",
			notes = ["the declared pair becomes `ratio_bounded` in the "
			         "signature, which is what a consumer sizes its buffer "
			         "from, and the generated implementation has its own "
			         "constants -- so a pair the code does not match is a "
			         "signature that lies about the object file",
			         f"write `worst_case = {actual[0]}, per = {actual[1]}`, "
			         "or name a code whose overhead is the one you mean"],
		)

	# What the trigger examines. HDLC counts bits and COBS scans a stream of
	# bytes, and the difference is real: it decides the smallest amount a
	# decoder has to take in before it can act.
	unit = _name_of(kernel.argument("unit")) or "stream"
	if unit not in STUFFING_UNITS:
		raise error(
			f"`{decl.name}` stuffs over an unknown unit `{unit}`",
			kernel.span,
			label = "expected `bit`, `byte` or `stream`",
			notes = ["it is what the trigger examines: HDLC counts bits, COBS "
			         "scans a stream of bytes"],
		)

	granularity, size = STUFFING_UNITS[unit]

	# The addend is the code's, so it comes from the table rather than from
	# the schema -- which is the same rule the ratio follows one line down,
	# and the reason `worst_case` and `per` are checked against it above. A
	# code this build does not generate has no row and no addend, because
	# there the signature is all there is.
	return Derived(
		expansion        = ast.Expansion.RATIO_BOUNDED,
		expansion_add    = ((actual[2] if actual is not None else 0)
		                    * BITS_PER_BYTE),
		ratio            = (worst, over),
		seekable         = ast.Seekable.NONE,
		granularity      = granularity,
		granularity_size = size,
		systematic       = False,
		invertible       = True,
		deterministic    = True,
	)


#: The LZ77 codes this build decodes, and whether two correct encoders write
#: the same bytes: LZ4's block has one spelling of a given set of copies, but
#: deflate's Huffman codes are the encoder's to choose.
LZ77_CODES: dict[str, bool] = {
	"deflate":   False,
	"lz4_block": True,
	"zlib":      False,
}


def _lz77(decl: ast.CodecDecl, kernel: ast.Kernel) -> Derived:
	"""A copy from the output so far: deflate, zlib, LZ4 (26.1532).

	What comes out says nothing of what went in, so nothing behind such a
	region can be placed from it: the region states its size, and either its
	interior or `[max]` how much it decodes to (26.1498, 26.1503).
	"""
	named = _name_of(kernel.argument("code"))
	if named not in LZ77_CODES:
		known = ", ".join(f"`{one}`" for one in sorted(LZ77_CODES))
		raise error(
			f"`{decl.name}` names no LZ77 code this build decodes",
			kernel.span,
			label = f"`{named}` is not one" if named else "expected `code = ...`",
			notes = [f"the codes are {known}",
			         "a codec whose signature is enough declares "
			         "`expansion = unbounded` and no kernel, and binds the "
			         "caller's decoder with `impl ... extern`"],
		)
	return Derived(
		expansion     = ast.Expansion.UNBOUNDED,
		invertible    = True,
		deterministic = LZ77_CODES[named],
	)


#: What each generated stuffing code costs, as `(worst_case, per, added)`.
#:
#: One entry per code this build implements, and `traverse.DERIVED_STUFFING`
#: is its key set rather than a second list -- that list has already been
#: duplicated twice, and the second copy left three codes behind while the
#: first had five, so every backend declined an accessor for SLIP that it
#: could have emitted.
#:
#: The numbers are the generators': COBS replaces a run of up to 254 bytes
#: with 255, the two bit stuffings insert a zero after five ones and after
#: six, SMTP sends a `.CRLF` line as four bytes for three, and both
#: escape-stuffed byte codes can double a payload that is nothing but the
#: delimiter. Adding a code means adding its implementation and its row
#: together.
#:
#: The third term is the constant the encoder appends after expanding, which
#: for COBS, SLIP and PPP is the frame delimiter (0048). It was missing from
#: this table and from the signature for as long as the codes have existed,
#: so a consumer sizing a buffer from `ratio_bounded` alone overran by one on
#: every encode -- and nothing could catch it from the declaration side,
#: because every schema declared the ratio this table declared and both
#: disagreed with the object file. It took measuring the encoder.
#:
#: It is the CODE's rather than the schema's, exactly as the ratio is: a
#: schema names a code and the overhead comes with it.
STUFFING_BOUNDS: dict[str, tuple[int, int, int]] = {
	"cobs":      (255, 254, 2),
	"emulation": (3, 2, 0),
	"hdlc":      (6, 5, 0),
	"json_string": (6, 1, 0),
	"ppp_async": (2, 1, 1),
	"slip":      (2, 1, 1),
	"smtp_dot":  (3, 2, 0),
	"usb":       (7, 6, 0),
}


#: Arguments a *generated* implementation needs that the signature does not.
#:
#: Every other family's needs are already required where the signature is
#: derived: `_table` calls `_positive` for `input_bits`, `_linear_block` for
#: `n` and `k`, `_stuffing` for `worst_case` and `per`. `shift_register`
#: derives everything it reports from one word, `feedback`, and reads taps,
#: width and seed nowhere but the emitter -- which defaulted two of them and
#: fell silent on the third:
#:
#:     no seed   -> generated with 0xFFFF, a different keystream
#:     no width  -> generated a 16-bit register; `taps = 0x1` is NRZI at
#:                  width 1 and something else entirely at 16
#:     no taps   -> no implementation, and nothing saying which argument
#:                  was missing
#:
#: No committed schema omits any of them, so the defaults existed only to be
#: wrong. Checked against a `derived` binding rather than at derivation,
#: because 13.1 makes a signature with no implementation the normal case for
#: a protocol under design, and such a codec needs none of this.
KERNEL_REQUIRED_FOR_DERIVED: dict[ast.KernelFamily, tuple[str, ...]] = {
	ast.KernelFamily.SHIFT: ("taps", "width", "seed"),
	ast.KernelFamily.ONES_COMPLEMENT: ("width",),
	ast.KernelFamily.BYTE_SUM: ("width",),
	ast.KernelFamily.FLETCHER: ("width", "modulus"),
}


STUFFING_UNITS: dict[str, tuple[ast.Granularity, int | None]] = {
	"bit":    (ast.Granularity.BIT, 1),
	"byte":   (ast.Granularity.BYTE, None),
	"stream": (ast.Granularity.STREAM, None),
}


_FAMILIES = {
	ast.KernelFamily.TABLE:       _table,
	ast.KernelFamily.POLYNOMIAL:  _polynomial,
	ast.KernelFamily.LINEAR:      _linear_block,
	ast.KernelFamily.SHIFT:       _shift_register,
	ast.KernelFamily.ONES_COMPLEMENT: _ones_complement,
	ast.KernelFamily.BYTE_SUM: _byte_sum,
	ast.KernelFamily.FLETCHER: _fletcher,
	ast.KernelFamily.PERMUTATION: _permutation,
	ast.KernelFamily.STUFFING:    _stuffing,
	ast.KernelFamily.LZ77:        _lz77,
}


# ---------------------------------------------------------------------------
# Pipelines
# ---------------------------------------------------------------------------


def compose(decl: ast.CodecDecl, stages: list[ast.CodecDecl]) -> ast.CodecDecl:
	"""`rs |> interleave |> manchester`: pointwise and conservative (13.4).

	Conservative in every direction. The pipeline is seekable only if every
	stage is, systematic only if every stage is, deterministic only if every
	stage is, and error-propagating if any stage is. The expansion is the
	product of the stages'.

	A pipeline claiming more than its weakest stage would be a signature that
	lies, and the lattice believes signatures.
	"""
	if not stages:
		raise error(f"`{decl.name}` is an empty pipeline", decl.span,
		            label="no stages")

	expansion, ratio, add = _compose_expansion(decl, stages)
	seekable, seekable_size = _weakest_seekable(stages)

	return replace(
		decl,
		expansion         = expansion,
		expansion_add     = add,
		ratio             = ratio,
		seekable          = seekable,
		seekable_size     = seekable_size,
		granularity       = _coarsest_granularity(stages),
		granularity_size  = None,
		systematic        = all(stage.systematic for stage in stages),
		invertible        = all(stage.invertible for stage in stages),
		deterministic     = all(stage.deterministic for stage in stages),
		error_propagating = any(stage.error_propagating for stage in stages),
		authenticated     = any(stage.authenticated for stage in stages),
	)


def _compose_expansion(decl: ast.CodecDecl, stages: list[ast.CodecDecl]
		) -> tuple[ast.Expansion, tuple[int, int] | None, int]:
	"""The product of the stages', with the weakest form winning.

	Unbounded anywhere is unbounded overall. A bounded ratio anywhere makes the
	product bounded rather than exact, because a later exact stage multiplies a
	range and gets a range. Two exact ratios multiply.
	"""
	forms = [stage.expansion for stage in stages]

	if ast.Expansion.UNBOUNDED in forms:
		return ast.Expansion.UNBOUNDED, None, 0

	numerator   = 1
	denominator = 1
	added       = 0
	bounded     = False
	exact       = False

	for stage in stages:
		if stage.expansion is ast.Expansion.FIXED_ADD:
			# Parity a later stage will expand along with everything else.
			# `rs |> manchester` appends 32 bytes and then doubles all of it,
			# so the addend has to be carried forward and scaled by whatever
			# follows rather than added at the end.
			added += stage.expansion_add
			continue
		if stage.ratio is None:
			continue

		exact   = exact or stage.expansion is ast.Expansion.RATIO_EXACT
		bounded = bounded or stage.expansion is ast.Expansion.RATIO_BOUNDED
		numerator   *= stage.ratio[0]
		denominator *= stage.ratio[1]
		# Everything appended so far goes through this stage too.
		added = -(-added * stage.ratio[0] // stage.ratio[1])

	if not exact and not bounded:
		if added:
			return ast.Expansion.FIXED_ADD, None, added
		return ast.Expansion.PRESERVING, None, 0

	# The form stays the ratio even where an addend rides along: the form is
	# what decides whether interior positions stay computable, and appended
	# parity does not move the data in front of it
	# (doc/decision/0016-composed-expansion.md).
	form = (ast.Expansion.RATIO_BOUNDED if bounded
	        else ast.Expansion.RATIO_EXACT)
	return form, _reduce(numerator, denominator), added


def _reduce(numerator: int, denominator: int) -> tuple[int, int]:
	from math import gcd
	divisor = gcd(numerator, denominator) or 1
	return (numerator // divisor, denominator // divisor)


def _weakest_seekable(stages: list[ast.CodecDecl]
		) -> tuple[ast.Seekable, int | None]:
	"""The pipeline's position map, and `blockwise`'s block (26.1065).

	`blockwise(N)` is a bijection that keeps every position inside its own
	N-byte block: a `permuted` map that is local. So it ranks between
	`linear` and `permuted`, and two of them compose to `blockwise` over the
	least common multiple, whose blocks are unions of both stages' blocks.

	Only while every stage keeps its length. Across a stage that changes
	it, a block in no longer lines up with a block out, and the honest
	claim left is `permuted`'s -- what the pipeline `rs |> interleave`
	already composes to. 26.492 found this ranking crashing on `blockwise`
	and 26.494 refused it rather than decide what it meant; this is the
	decision.
	"""
	kinds = {stage.seekable for stage in stages}
	if ast.Seekable.NONE in kinds:
		return ast.Seekable.NONE, None
	if ast.Seekable.PERMUTED in kinds:
		return ast.Seekable.PERMUTED, None
	blocks = [stage for stage in stages
	          if stage.seekable is ast.Seekable.BLOCKWISE]
	if not blocks:
		return ast.Seekable.LINEAR, None
	if any(stage.expansion is not ast.Expansion.PRESERVING
	       for stage in stages):
		return ast.Seekable.PERMUTED, None
	if any(stage.seekable_size is None for stage in blocks):
		return ast.Seekable.BLOCKWISE, None
	return (ast.Seekable.BLOCKWISE,
	        lcm(*(stage.seekable_size or 1 for stage in blocks)))


def _coarsest_granularity(stages: list[ast.CodecDecl]) -> ast.Granularity:
	order = (ast.Granularity.BIT, ast.Granularity.SYMBOL, ast.Granularity.BYTE,
	         ast.Granularity.BLOCK, ast.Granularity.STREAM)
	return max((stage.granularity for stage in stages), key=order.index)


# ---------------------------------------------------------------------------
# Reading a kernel's arguments
# ---------------------------------------------------------------------------


def _positive(kernel: ast.Kernel, name: str, decl: ast.CodecDecl) -> int:
	value = kernel.argument(name)
	number = value.value if isinstance(value, ast.IntLiteral) else None

	if number is None or number <= 0:
		raise error(
			f"`{decl.name}` needs `{name}` in its "
			f"{kernel.family.value} kernel",
			kernel.span,
			label = f"expected `{name} = N` with a positive literal",
			notes = [f"a {kernel.family.value} kernel derives its properties "
			         f"from its arguments, and `{name}` is one of them"],
		)

	return number


def _name_of(expr: ast.Expr | None) -> str | None:
	return expr.name if isinstance(expr, ast.NameRef) else None


# ---------------------------------------------------------------------------
# Resolving a whole schema
# ---------------------------------------------------------------------------


def resolve_signatures(schema: ast.Schema) -> None:
	"""Fill in every derived and composed signature, in dependency order.

	Run once after parsing, before anything reads a signature. From that point
	on a tier-2 codec is indistinguishable from a tier-1 one, which is what
	section 26.12 means by no propagation rule changing: the lattice reads nine
	properties and never asks where they came from.
	"""
	by_name = {decl.name: decl for decl in schema.codecs()}

	for index, decl in enumerate(schema.decls):
		if not isinstance(decl, ast.CodecDecl) or decl.kernel is None:
			continue
		filled = apply_to(decl)
		schema.decls[index] = filled
		by_name[filled.name] = filled

	for index, decl in enumerate(schema.decls):
		if not isinstance(decl, ast.CodecDecl) or not decl.pipeline:
			continue
		stages = [_stage(decl, name, by_name) for name in decl.pipeline]
		composed = compose(decl, stages)
		schema.decls[index] = composed
		by_name[composed.name] = composed

	# CONSUMED, SO CLEARED -- every codec, kernel or not. `written` answers
	# one question, did the author write this, and `_explicit` above is the
	# only thing that asks it. The docstring already says what must be true
	# from here on: *the lattice reads nine properties and never asks where
	# they came from*. Clearing makes that an enforced fact rather than a
	# convention, and a test asserts it.
	#
	# Done here and not in `apply_to`, because `apply_to` sees only the
	# kernel-bearing ones: `std/codecs.situ`'s AEADs have no kernel, keep
	# whatever they were parsed with, and that is what broke the round trip
	# when the clear was in the wrong place.
	#
	# Which keeps `test_examples._without_spans` whole, and that matters
	# more than the convenience. That comparator walks EVERY dataclass field
	# on purpose -- ten AST fields were once dropped on the round trip and
	# it saw none of them -- so excluding provenance from it would weaken
	# the property those ten paid for. With the set cleared there is nothing
	# to exclude.
	for index, decl in enumerate(schema.decls):
		if isinstance(decl, ast.CodecDecl) and decl.written:
			schema.decls[index] = replace(decl, written=frozenset())


def _stage(decl: ast.CodecDecl, name: str,
		by_name: dict[str, ast.CodecDecl]) -> ast.CodecDecl:
	stage = by_name.get(name)
	if stage is None:
		known = ", ".join(f"`{other}`" for other in sorted(by_name)) or "none"
		raise error(
			f"`{decl.name}` names an unknown stage `{name}`",
			decl.span,
			label = "not a declared codec",
			notes = [f"codecs in this schema: {known}"],
		)

	if stage.pipeline:
		raise error(
			f"`{decl.name}` names the pipeline `{name}` as a stage",
			decl.span,
			label = "a stage must be a codec, not another pipeline",
			notes = ["nesting one pipeline in another composes the same "
			         "properties twice; write the stages out"],
		)

	return stage

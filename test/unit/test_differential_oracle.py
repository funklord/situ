"""situ's accessors against somebody else's implementation of the same format.

Every other test of the generated code compares situ against situ: four
backends against each other (which finds disagreement but not shared error),
the accessors against the capability map, the accessors against arbitrary
bytes. All of them are downstream of one schema written by one person reading
one specification.

This is the one that is not. `oracles.py` has the argument in full; the short
version is that a hand-authored vector and a misread specification fail in the
same direction and agree forever, and an independent implementation does not.

Skips loudly when a tool is absent -- a differential test that quietly becomes
a no-op is worth less than no test, because the suite still reports green.
`test_the_report_names_what_did_not_run` is what makes the skip visible.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import importlib
import importlib.util
import itertools
import math
import random
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS
from oracles import DRIVERS, LIES, ORACLES, Oracle, have

from situc import ast
from situc.codegen import c as generate_c
from situc.codegen import python as generate_py
from situc.codegen.c import derived as generate_derived
from situc.codegen.python import derived as generate_py_derived
from situc.codegen.rust import derived as generate_rs_derived
from situc.codegen.c.derived import _C_SHARED
from situc.codegen.kernel_math import (gf_tables,
                                      rs_generator_coefficients)
from situc.codegen.kernel_program import (Array, Assign, Binary,
                                          Declare, Expr, Gf, If,
                                          Index, Loop, Return, Stmt,
                                          XorAssign,
                                          rs_decoder_program,
                                          rs_encoder_program)
from situc.codegen.python.derived import _PY_SHARED
from situc.diagnostics import Source
from situc.kernels import STUFFING_BOUNDS
from situc.layout import solve
from situc.parser import parse
from situc.resolve import resolve


#: Each built module gets a directory of its own, counted rather than named
#: after the schema.
_BUILDS = itertools.count()


def build_module(schema: Path, tmp: Path) -> object:
	"""The Python accessors for one schema, importable.

	Every build lands in a fresh directory and is imported under a fresh
	name. Two versions of one schema in one process is exactly what the
	honest/lying pair below is, and sharing a directory means the second
	import can be served from the first's cached bytecode -- the module
	stays stale, the comparison agrees, and the test that exists to prove a
	mutation is noticed reports that it was not. That cost an hour of
	believing a false alarm, which is cheaper than believing a false green.
	"""
	source   = Source(str(schema), schema.read_text(encoding="ascii"))
	parsed   = parse(source)
	resolved = resolve(parsed, solve(parsed))
	emitted  = generate_py.generate(parsed, resolved, schema.stem)

	where = tmp / f"build{next(_BUILDS)}"
	where.mkdir()
	(where / f"{schema.stem}.py").write_text(emitted.module, encoding="ascii")
	runtime = ROOT / "runtime" / "python" / "situ_runtime.py"
	(where / "situ_runtime.py").write_text(runtime.read_text(encoding="ascii"),
	                                       encoding="ascii")

	# Loaded under a name of this harness's own, not the schema's. A schema
	# is free to be called `json`, and importing the generated module under
	# that name replaces the STDLIB `json` in `sys.modules` for the rest of
	# the session -- which is what happened: twelve oracles that had nothing
	# to do with JSON failed with `module 'json' has no attribute 'loads'`,
	# because the module they were reading their own corpus with had been
	# swapped underneath them.
	#
	# `situ_runtime` still comes off the path, because the generated module
	# imports it by name.
	loaded = f"situ_generated_{next(_BUILDS)}"
	sys.path.insert(0, str(where))
	try:
		importlib.invalidate_caches()
		sys.modules.pop("situ_runtime", None)
		spec = importlib.util.spec_from_file_location(
			loaded, where / f"{schema.stem}.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module
	finally:
		sys.path.remove(str(where))
		# `situ_runtime` stays in `sys.modules` on purpose: the driver
		# functions import it when they run, which is after this returns and
		# after the path is gone. Popping it here made every oracle fail on
		# a missing runtime, which is this loader's own hazard met from the
		# other side.


@pytest.mark.parametrize("oracle", ORACLES, ids=[o.name for o in ORACLES])
def test_situ_agrees_with_an_independent_implementation(
		oracle: Oracle, tmp_path: Path) -> None:
	if not have(oracle.tool):
		pytest.skip(f"no `{oracle.tool}` on PATH; "
		            f"the {oracle.name} oracle did not run")

	corpus, independently, through_situ = DRIVERS[oracle.name]

	bytes_ = corpus(tmp_path)
	assert bytes_, f"{oracle.name}: the oracle produced an empty corpus"

	theirs = independently(bytes_, tmp_path)
	ours   = through_situ(build_module(oracle.schema, tmp_path), bytes_)

	# An empty comparison passes and means nothing. It is reachable here: the
	# network oracles drop frames tshark could not fully dissect, and randpkt
	# truncates, so a bad `-b` could filter every frame away.
	assert theirs, f"{oracle.name}: `{oracle.tool}` reported nothing to compare"
	assert ours, f"{oracle.name}: situ read nothing to compare"

	assert ours == theirs, (
		f"{oracle.name}: situ and `{oracle.tool}` disagree about bytes "
		f"`{oracle.tool}` wrote.\n"
		f"  situ:            {ours}\n"
		f"  {oracle.tool}:   {theirs}\n"
		f"\n{oracle.why}")


@pytest.mark.parametrize(
	"oracle", [o for o in ORACLES if o.name in LIES],
	ids=[o.name for o in ORACLES if o.name in LIES])
def test_each_oracle_notices_a_schema_that_lies(
		oracle: Oracle, tmp_path: Path) -> None:
	"""Every oracle, not just one: break its schema and require a red result.

	Two adjacent members are swapped, so the fields all still exist and only
	their offsets move. Anything genuinely reading bytes notices; anything
	that had quietly stopped comparing does not.
	"""
	if not have(oracle.tool):
		pytest.skip(f"no `{oracle.tool}` on PATH")

	corpus, independently, through_situ = DRIVERS[oracle.name]
	honest_text, lying_text = LIES[oracle.name]

	honest = oracle.schema.read_text(encoding="ascii")
	assert honest_text in honest, (
		f"{oracle.name}: the schema no longer contains the members this "
		f"test swaps; the mutation in LIES needs updating")

	broken = tmp_path / oracle.schema.name
	broken.write_text(honest.replace(honest_text, lying_text), encoding="ascii")

	bytes_ = corpus(tmp_path)
	theirs = independently(bytes_, tmp_path)

	# Refusing to read at all counts as noticing: a swap can move a member
	# past the frame, and an accessor that reports that is doing its job.
	# What must not happen is agreement.
	try:
		ours = through_situ(build_module(broken, tmp_path), bytes_)
	except Exception:                                  # noqa: BLE001
		return

	assert ours != theirs, (
		f"{oracle.name}: the oracle agreed with a schema whose members are "
		f"swapped, so it is not comparing what it claims to compare")


# -- generated computation, not generated layout ------------------------------
#
# Every oracle above checks where the bytes are. This one checks what situ
# *computes* from them: `gen-derived` emits CRC implementations from a kernel
# description -- a 256-entry table it calculates rather than copies -- and
# situ's own property tests read that same description, so a table built from
# a mistranscribed polynomial would agree with them forever.
#
# This existed and was deleted on 2026-08-04 by 17724a0, a commit about network
# oracles whose message never mentions it. The imports it used stayed behind,
# so nothing went red: an unused import is not a failure, and the only outside
# check on any derived codec vanished under a green suite. That is what
# `test_every_polynomial_codec_is_checked_or_excused` exists to prevent a
# second time.
#
# Two kinds of evidence here, and they are not equally strong.
#
# `zlib.crc32` and `binascii.crc_hqx` are independent *implementations* that
# ship with Python, both old enough and used enough that disagreement means
# situ is wrong. That is the real oracle, and it reaches two codecs.
#
# A published check value -- what a CRC produces for "123456789" -- is weaker,
# and saying so matters: it comes from the same catalogue the kernel
# parameters were transcribed from, so it is not a second implementation and
# must not be counted as one. What it does catch is the transcription, which
# is the failure that actually happens: a wrong poly, init, xorout or reflect
# gives a different check value. It is the only outside evidence available for
# the five CRCs the standard library does not implement.
#
# Measured, so that the strength of both is known rather than assumed:
# flipping one bit of crc32's polynomial disagrees with zlib at 8 of the 9
# lengths below. The exception is the empty input, where the result is
# init ^ xorout and the table never runs.

CRC_CASES = (
	("crc32", "situ_crc32", ctypes.c_uint32,
	 lambda data: zlib.crc32(data)),
	("crc16_ccitt", "situ_crc16_ccitt", ctypes.c_uint16,
	 lambda data: binascii.crc_hqx(data, 0xFFFF)),
)

#: Each CRC's published check value: its output over the nine bytes
#: "123456789", which is how the catalogue identifies a parameter set.
CRC_CHECK_VALUES = {
	"crc8_smbus":   (ctypes.c_uint8,  0xF4),
	"crc16_ccitt":  (ctypes.c_uint16, 0x29B1),
	"crc16_modbus": (ctypes.c_uint16, 0x4B37),
	"crc24_ble":    (ctypes.c_uint32, 0xC25A56),
	"crc32":        (ctypes.c_uint32, 0xCBF43926),
	"crc32c":       (ctypes.c_uint32, 0xE3069283),
	"crc40_gsm":    (ctypes.c_uint64, 0xD4164FC646),
	"crc8_maxim":   (ctypes.c_uint8,  0xA1),
	"crc16_xmodem": (ctypes.c_uint16, 0x31C3),
	"crc16_kermit": (ctypes.c_uint16, 0x2189),
	"crc16_usb":    (ctypes.c_uint16, 0xB4C8),
	"crc32_bzip2":  (ctypes.c_uint32, 0xFC891918),
	"crc64_xz":     (ctypes.c_uint64, 0x995DC9BBDF1939FA),
	# Narrower than a byte, which the compiler refused until 0046. The
	# catalogue classes these differently and it is worth carrying: CRC-5/USB
	# is `confirmed`, the other two `academic`. A check value catches a wrong
	# poly, init, xorout or reflect either way -- that is all it is for -- but
	# two of these have less behind them than the rest of this table.
	"crc5_usb":     (ctypes.c_uint8,  0x19),
	"crc15_can":    (ctypes.c_uint16, 0x059E),
	# The left-aligned one, and the last of the three (26.369). Its entry
	# in CRC_UNCHECKED said the check value was "recorded in 26.360 against
	# the day it is generated"; this is that day.
	"crc7_mmc":     (ctypes.c_uint8,  0x75),
}

#: A polynomial codec neither oracle reaches, and why. Being named here is a
#: decision a reader can see and argue with; being in none of the four is the
#: silence the guard below refuses.
#:
#: EMPTY, and it held the two Reed-Solomon codecs until 26.458. The reason
#: recorded there -- "a block code rather than a CRC -- it has no check
#: value and its own encode/decode shape" -- was true about check values
#: and wrong about oracles: `reedsolo` implements exactly these parameters
#: and is a `pip` away. An exemption whose reason is falsifiable is one
#: nobody re-examines, because it reads as settled.
CRC_UNCHECKED: dict[str, str] = {}

#: Reed-Solomon, against the `reedsolo` package. Its defaults are situ's
#: parameters exactly -- `prim` 0x11D, `fcr` 0, `generator` 2 -- which is
#: why the pairing is worth anything: a mismatch in any of the three would
#: make the comparison meaningless rather than failing.
#:
#: `n` and `k` come from the schema; nroots is n - k. Both codecs share a
#: field and a primitive, so one `init_tables` serves both.
RS_CASES = (("reed_solomon_255_223", 255, 223), ("reed_solomon_64_56", 64, 56))


# The base-N codecs, against Python's own implementation of the same RFC.
#
# `base64` ships with CPython and is old enough and used enough that
# disagreement means situ is wrong -- the same strength as `zlib.crc32`
# above, and stronger than a check value, which comes from the catalogue the
# parameters were transcribed from.
#
# The table family had none of the three. Fifteen polynomial codecs are
# oracled or excused by name and a guard refuses the silence; eight table
# codecs had no oracle, no published value and no guard, and four of them
# encode an RFC 4648 alphabet that the standard library implements two lines
# from here.
#
# `units` is the ABI's, not a convenience: a padded codec takes whole input
# *bytes* and returns bytes, an exact one takes *bits* and returns bits. A
# reader who gets that backwards sees a codec that looks wrong and is not,
# which is what happened while this was being written.
BASE_CASES = (
	("base64",       "bytes", lambda data: base64.b64encode(data)),
	("base64url",    "bytes", lambda data: base64.urlsafe_b64encode(data)),
	("base32",       "bytes", lambda data: base64.b32encode(data)),
	("base16",       "bits",  lambda data: binascii.hexlify(data).upper()),
	("base16_lower", "bits",  lambda data: binascii.hexlify(data)),
)

#: A table codec no independent implementation reaches, and why. Named rather
#: than absent, for `CRC_UNCHECKED`'s reason.
TABLE_UNCHECKED = {
	"manchester_802_3": "a line code, not a data encoding: nothing in the "
	                    "standard library speaks it, and a hand-written "
	                    "vector would be this schema read twice",
	"manchester_thomas": "as manchester_802_3, with the transitions inverted",
	"code_4b5b":        "as manchester_802_3; FDDI's 4b/5b table has no "
	                    "implementation to hand",
}


@pytest.mark.parametrize("codec,unit,oracle", BASE_CASES,
                         ids=[name for name, _, _ in BASE_CASES])
def test_a_base_codec_agrees_with_pythons(
	codec: str, unit: str, oracle: object, kernel_library: ctypes.CDLL,
) -> None:
	"""RFC 4648, encoded by situ and by CPython, over the RFC's own inputs.

	The vectors are the ones RFC 4648 section 10 publishes -- "f", "fo",
	"foo", "foob", "fooba", "foobar" -- because they are chosen to walk every
	padding case, and a run of eight bytes after them so the unpadded path
	gets more than one group.

	And then every byte there is, which the RFC's own vectors do not reach
	and this test needs: `base64` and `base64url` differ in exactly two
	symbols, 62 and 63, and none of "foobar" encodes to either. Giving
	`base64url` the standard alphabet passed all seven published vectors --
	a sabotage the first version of this test survived, which is the whole
	reason to run one. `bytes(range(256))` covers all 64 symbols.
	"""
	encode = getattr(kernel_library, f"situ_{codec}_encode")
	encode.restype  = ctypes.c_uint32
	encode.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
	                   ctypes.POINTER(ctypes.c_uint8)]

	for data in (b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar",
	             bytes(range(8)), bytes(range(256))):
		buf   = (ctypes.c_uint8 * len(data))(*data)
		out   = (ctypes.c_uint8 * 512)()
		units = len(data) if unit == "bytes" else len(data) * 8
		count = int(encode(buf, units, out))
		got   = bytes(out[:count // 8 if unit == "bits" else count])

		assert got == oracle(data), (           # type: ignore[operator]
			f"{codec}({data!r}): situ says {got!r}, Python says "
			f"{oracle(data)!r}")                # type: ignore[operator]


def test_every_table_codec_is_checked_or_excused() -> None:
	"""The guard the polynomial family already has, for the other family.

	`test_every_polynomial_codec_is_checked_or_excused` exists because a CRC
	arriving with no oracle is silence that reads like coverage. A table
	codec is no different, and had no such guard: four of the eight encode an
	RFC the standard library implements, and none of the eight was compared
	against anything but situ's own derivation of the same description --
	which is one hand writing both sides.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	tables = {decl.name for decl in parsed.codecs()
	          if decl.kernel is not None
	          and decl.kernel.family is ast.KernelFamily.TABLE}
	assert tables, "no table codecs found; this guard is reading the wrong thing"

	oracled = {name for name, _, _ in BASE_CASES}
	assert oracled <= tables, (
		f"BASE_CASES names codecs std/kernels.situ does not declare: "
		f"{sorted(oracled - tables)}")

	silent = sorted(tables - oracled - set(TABLE_UNCHECKED))
	assert not silent, (
		f"{silent} are compared against nothing outside situ; oracle them or "
		f"say in TABLE_UNCHECKED why they cannot be")


@pytest.fixture(scope="module")
def kernel_library(tmp_path_factory: pytest.TempPathFactory) -> ctypes.CDLL:
	"""Build the derived codecs of `std/kernels.situ` into a shared object.

	Built once for the module rather than once per case: the nine checks
	below all read the same standard kernels, and a compile each was most
	of what they cost.

	Skips loudly without a compiler rather than passing: a differential
	test that quietly becomes a no-op is worth less than no test at all.
	"""
	compiler = shutil.which("cc") or shutil.which("gcc")
	if compiler is None:
		pytest.skip("no C compiler; the CRC oracle did not run")

	tmp = tmp_path_factory.mktemp("kernels")

	kernels = ROOT / "std" / "kernels.situ"
	source  = Source(str(kernels), kernels.read_text(encoding="ascii"))
	parsed  = parse(source)
	solved  = resolve(parsed, solve(parsed))

	(tmp / "kernels.h").write_text(
		generate_c.generate(parsed, solved, "kernels").header, encoding="ascii")
	(tmp / "derived.c").write_text(
		generate_derived.generate(parsed, "kernels"), encoding="ascii")

	shared = tmp / "kernels.so"
	built  = subprocess.run(
		[compiler, "-O2", "-shared", "-fPIC",
		 "-I", str(ROOT / "runtime" / "c"), "-I", str(tmp),
		 str(tmp / "derived.c"), "-o", str(shared)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	return ctypes.CDLL(str(shared))


def _crc(lib: ctypes.CDLL, name: str, ctype: type) -> object:
	"""One generated CRC, bound with its real signature."""
	fn = getattr(lib, f"situ_{name}")
	fn.restype  = ctype
	fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32]
	return fn


@pytest.mark.parametrize(
	"name,symbol,ctype,independently", CRC_CASES,
	ids=[case[0] for case in CRC_CASES])
def test_a_generated_crc_matches_an_independent_implementation(
		name: str, symbol: str, ctype: type, independently: object,
		kernel_library: ctypes.CDLL) -> None:
	"""What situ computes, against what the standard library computes.

	The kernel description says width, polynomial, initial value and whether
	the input is reflected; situ turns that into a 256-entry table and a loop.
	A table generated from a wrong polynomial is wrong consistently, so situ's
	own tests -- which read the same description -- would agree with it.
	"""
	fn = _crc(kernel_library, name, ctype)

	# Lengths around the boundaries a table-driven CRC gets wrong: empty, a
	# single byte, and either side of a 256-byte table wrap.
	random.seed(20260804)
	for length in (0, 1, 2, 15, 64, 255, 256, 257, 1024):
		data = bytes(random.randrange(256) for _ in range(length))
		buf  = (ctypes.c_uint8 * max(1, length))(*data)

		assert fn(buf, length) == independently(data), (  # type: ignore[operator]
			f"{name}: situ and the standard library disagree at {length} bytes")


def _reed_solomon(lib: ctypes.CDLL, name: str) -> tuple[object, object]:
	"""situ's two Reed-Solomon entry points.

	A different shape from a CRC's: encode writes PARITY to a separate
	buffer and returns the number of roots, and decode corrects a whole
	block IN PLACE and returns the number of symbols it fixed, 0 for a
	clean block or -1 for one it cannot.
	"""
	encode = getattr(lib, f"situ_{name}_encode")
	encode.restype  = ctypes.c_uint32
	encode.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
	                   ctypes.POINTER(ctypes.c_uint8)]

	decode = getattr(lib, f"situ_{name}_decode")
	decode.restype  = ctypes.c_int
	decode.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32]
	return encode, decode


def _reedsolo() -> object:
	"""The oracle module, imported here rather than at the top.

	It is an optional dependency and the skip above is what reports its
	absence; importing it at module scope would make a machine without it
	fail to collect rather than skip. One import site, so the ignore is
	not duplicated -- `reedsolo` ships no `py.typed`, and widening
	`ignore_missing_imports` in the config would silence the next untyped
	dependency too.
	"""
	import reedsolo  # type: ignore[import-untyped]

	# Global to the module, and both codecs share a field and a
	# primitive, so setting it per call costs nothing and removes any
	# question about which state a test ran under.
	reedsolo.init_tables(prim=0x11D)
	return reedsolo


def _reedsolo_parity(data: bytes, nroots: int) -> bytes:
	"""The same parity from `reedsolo`, at situ's parameters."""
	oracle = _reedsolo()

	return bytes(oracle.rs_encode_msg(  # type: ignore[attr-defined]
		data, nroots, fcr=0, generator=2)[len(data):])


@pytest.mark.skipif(not have("reedsolo"),
                    reason="no reedsolo; the Reed-Solomon oracle did not run")
@pytest.mark.parametrize("name,n,k", RS_CASES, ids=[case[0] for case in RS_CASES])
def test_a_generated_reed_solomon_matches_reedsolo(
		name: str, n: int, k: int, kernel_library: ctypes.CDLL) -> None:
	"""situ's parity against somebody else's, symbol for symbol.

	This file's whole argument applies here with more force than
	anywhere else in it. A CRC has a published check value to fall back
	on; Reed-Solomon has none, so until this existed the ONLY things
	checking situ's RS were situ's own property tests -- systematic,
	corrects up to t errors, refuses a wrong length. Every one of those
	passes against a self-consistent implementation of the wrong code:
	a generator polynomial built from the wrong primitive is wrong
	consistently, encodes and decodes with itself perfectly, and
	satisfies every property.

	`reedsolo`'s defaults are situ's parameters -- prim 0x11D, fcr 0,
	generator 2 -- which is the one thing that makes the comparison
	meaningful. If either side moved, this would fail rather than
	quietly compare two different codes.
	"""
	encode, _decode = _reed_solomon(kernel_library, name)
	nroots = n - k

	random.seed(20260920)
	for trial in range(4):
		data = (bytes((i * 7 + 1) & 0xFF for i in range(k)) if trial == 0
		        else bytes(random.randrange(256) for _ in range(k)))

		buffer = (ctypes.c_uint8 * k)(*data)
		parity = (ctypes.c_uint8 * nroots)()

		assert encode(buffer, k, parity) == nroots, (  # type: ignore[operator]
			f"{name}: encode did not write {nroots} parity symbols")

		assert bytes(parity) == _reedsolo_parity(data, nroots), (
			f"{name}: situ and reedsolo disagree about the parity of "
			f"trial {trial}")


@pytest.mark.skipif(not have("reedsolo"),
                    reason="no reedsolo; the Reed-Solomon oracle did not run")
@pytest.mark.parametrize("name,n,k", RS_CASES, ids=[case[0] for case in RS_CASES])
def test_reed_solomon_corrects_what_reedsolo_corrects(
		name: str, n: int, k: int, kernel_library: ctypes.CDLL) -> None:
	"""The decoder, held to the same outside implementation.

	Encoding agreeing does not make decoding right -- the encoder is a
	polynomial division and the decoder is Berlekamp-Massey, a Chien
	search and Forney's formula, which share no code with it. So the
	block is damaged in exactly `t` places and both sides are asked to
	repair it, and they must return the same message.

	`t` is nroots // 2, the most the code can correct. Damaging one more
	is a different question and is not asked here: past `t` the standard
	answer is "undefined", and situ and reedsolo are entitled to differ.
	"""
	encode, decode = _reed_solomon(kernel_library, name)
	nroots = n - k
	limit  = nroots // 2

	random.seed(20260921)
	data   = bytes(random.randrange(256) for _ in range(k))
	buffer = (ctypes.c_uint8 * k)(*data)
	parity = (ctypes.c_uint8 * nroots)()
	encode(buffer, k, parity)  # type: ignore[operator]

	whole = bytearray(data + bytes(parity))
	spots = random.sample(range(n), limit)
	for spot in spots:
		whole[spot] ^= 0xFF

	block = (ctypes.c_uint8 * n)(*whole)
	fixed = decode(block, n)  # type: ignore[operator]

	assert fixed == limit, (
		f"{name}: situ corrected {fixed} of {limit} damaged symbols")
	assert bytes(block)[:k] == data, f"{name}: situ recovered wrong data"

	repaired, _parity, _errata = _reedsolo().rs_correct_msg(  # type: ignore[attr-defined]
		bytearray(whole), nroots, fcr=0, generator=2)

	assert bytes(repaired) == data, (
		f"{name}: reedsolo recovered something else, so the two decoders "
		f"disagree about the same damaged block")


def _crc_bits(lib: ctypes.CDLL, name: str, ctype: type) -> object:
	"""The same CRC over a span of bits rather than of bytes."""
	fn = getattr(lib, f"situ_{name}_bits")
	fn.restype  = ctype
	fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
	               ctypes.c_uint32]
	return fn


@pytest.mark.parametrize("name", sorted(CRC_CHECK_VALUES))
def test_the_bit_span_form_agrees_with_the_table(
		name: str, kernel_library: ctypes.CDLL) -> None:
	"""A span that is not a whole number of bytes has no byte length, so
	USB's eleven-bit token needs an entry point that counts bits -- and one
	bit at a time is a second implementation of the same code (0046).

	The table-driven one is checked against the catalogue above; this holds
	the bit loop to it at every whole-byte length, which is where the two
	are required to agree. Both directions and every width in the library
	go through here, so a reflected code fed most-significant-first, or a
	register shifted the wrong way, disagrees at one byte (26.373).
	"""
	ctype, _ = CRC_CHECK_VALUES[name]
	whole    = _crc(kernel_library, name, ctype)
	bits     = _crc_bits(kernel_library, name, ctype)

	data = b"123456789"
	for length in range(len(data) + 1):
		buf = (ctypes.c_uint8 * max(1, length))(*data[:length] or b"\0")
		assert whole(buf, length) == bits(buf, 0, length * 8), (    # type: ignore[operator]
			f"{name}: the bit span and the table disagree at {length} bytes")


#: The value a code leaves in its register after a correct codeword, which
#: the catalogue publishes beside the check value. It is the one property
#: that can be asked of a SUB-BYTE span: the check value is nine bytes, and
#: a span of eleven bits has no byte length to compute it over.
CRC_RESIDUES = {
	"crc5_usb": (5, 11, 0x06),
	"crc7_mmc": (7, 40, 0x00),
}


@pytest.mark.parametrize("name", sorted(CRC_RESIDUES))
def test_a_sub_byte_span_leaves_the_published_residue(
		name: str, kernel_library: ctypes.CDLL) -> None:
	"""Run the code over a message and its own check bits, and what comes
	out is the residue whatever the message was.

	`std/kernels.situ` records both numbers beside each codec. This is the
	only outside evidence available for a span the check value cannot
	reach, and it is a different question from "does the arithmetic agree
	with itself": a reversed polynomial or a mis-ordered final xor lands on
	some other constant (26.373).
	"""
	ctype, width, expected = (CRC_CHECK_VALUES[name][0], *CRC_RESIDUES[name][1:])
	bits    = _crc_bits(kernel_library, name, ctype)
	reflect = name == "crc5_usb"
	xorout  = 0x1F if reflect else 0x00
	span    = CRC_RESIDUES[name][1]
	code    = CRC_RESIDUES[name][0]

	for message in (0x715, 0x000, 0x7FF, 0x2A3):
		frame = bytearray((span + code + 7) // 8)
		for index in range(span):
			if (message >> (index % 32)) & 1:
				if reflect:
					frame[index >> 3] |= 1 << (index & 7)
				else:
					frame[index >> 3] |= 1 << (7 - (index & 7))

		buf = (ctypes.c_uint8 * len(frame))(*frame)
		sum_ = bits(buf, 0, span)                                  # type: ignore[operator]
		for index in range(code):
			bit = (sum_ >> index) & 1 if reflect \
				else (sum_ >> (code - 1 - index)) & 1
			if bit:
				at = span + index
				frame[at >> 3] |= (1 << (at & 7)) if reflect \
					else (1 << (7 - (at & 7)))

		buf = (ctypes.c_uint8 * len(frame))(*frame)
		left = bits(buf, 0, span + code) ^ xorout                  # type: ignore[operator]
		assert left == expected, (
			f"{name}: a correct codeword left {left:#x} where the catalogue "
			f"publishes a residue of {expected:#x}")


@pytest.mark.parametrize("name", sorted(CRC_CHECK_VALUES))
def test_a_generated_crc_produces_its_published_check_value(
		name: str, kernel_library: ctypes.CDLL) -> None:
	"""Every CRC here against the value its catalogue entry publishes.

	This is the transcription check, and it is the only outside evidence for
	the five the standard library does not implement. A parameter copied
	wrongly out of the catalogue -- the polynomial, the initial value, the
	final xor, the reflection -- lands on a different check value.
	"""
	ctype, expected = CRC_CHECK_VALUES[name]
	fn = _crc(kernel_library, name, ctype)

	data = b"123456789"
	buf  = (ctypes.c_uint8 * len(data))(*data)
	got  = fn(buf, len(data))                             # type: ignore[operator]

	assert got == expected, (
		f"{name}: situ computes {got:#x} over \"123456789\" where the "
		f"catalogue publishes {expected:#x}, so a kernel parameter in "
		f"std/kernels.situ does not say what it was meant to say")


#: An additive scrambler whose polynomial is not primitive, and why that is
#: not a defect. A multiplicative register is fed from the ciphertext rather
#: than running free, so its cycle length is not a property of the taps alone
#: and the check below does not apply to it.
NON_MAXIMAL = {
	"scrambler_multiplicative": "multiplicative: the register is fed from the "
	                            "output, so it does not run free",
}

#: Registers too wide to walk two periods of inside a unit test. Named rather
#: than skipped by a width comparison alone, so that adding a wide scrambler
#: is a decision somebody sees: a cap that drops work silently reads exactly
#: like coverage.
TOO_WIDE = {"prbs23"}


def test_every_additive_scrambler_has_maximal_period(
		kernel_library: ctypes.CDLL) -> None:
	"""A primitive polynomial visits every non-zero state, and a typo does not.

	This is the scrambler equivalent of a CRC's published check value, and it
	is better evidence: the period is a mathematical property of the taps
	rather than a number somebody wrote down, so nothing here was copied from
	the same place the parameters were.

	It is measured from the generated C -- stepping the emitted encoder over a
	run of zero bytes recovers the keystream, and the keystream of an additive
	scrambler is the register's own sequence. A period short of 2^n - 1 means
	the polynomial is reducible, which for a mistyped tap is the usual
	outcome: of the four protocol polynomials added with this test, every one
	was confirmed maximal before it was written down, and the encoding rule
	itself was checked against `scrambler_additive`, whose 0xB400 was already
	here.

	`scrambler_multiplicative` is excluded with its reason. Its taps are the
	Galois form of x^16 + x^12 + x^5 + 1 -- the CRC-CCITT polynomial, which is
	not primitive and gives 32767 rather than 65535. That is correct for a
	self-synchronising scrambler and would be a defect in a free-running one,
	which is the whole distinction this test is keyed on.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	additive: dict[str, int] = {}
	for codec in parsed.codecs():
		if codec.kernel is None:
			continue
		if codec.kernel.family is not ast.KernelFamily.SHIFT:
			continue
		source = codec.kernel.argument("feedback")
		if not isinstance(source, ast.NameRef) or source.name != "input":
			continue
		# 16 is the family's own default, and a `width` that is not a literal
		# would be a schema this test cannot size rather than one it may
		# guess at.
		declared = codec.kernel.argument("width")
		if declared is None:
			additive[codec.name] = 16
			continue
		assert isinstance(declared, ast.IntLiteral), (
			f"{codec.name}: `width` is not a literal, so the period this "
			f"test would check is not one it can compute")
		additive[codec.name] = declared.value

	assert additive, (
		"no additive shift-register codec found in std/kernels.situ -- this "
		"is reading the wrong thing, and an empty set passes as loudly as a "
		"real one")

	for name, width in sorted(additive.items()):
		if name in NON_MAXIMAL:
			continue

		fn = getattr(kernel_library, f"situ_{name}_encode")
		fn.restype  = ctypes.c_uint32
		fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		               ctypes.POINTER(ctypes.c_uint8)]

		# A run of zeroes through an additive scrambler is the keystream, and
		# the keystream repeats exactly when the register does. Two periods'
		# worth of bits, capped so a wide register does not run the suite.
		full  = (1 << width) - 1
		if name in TOO_WIDE:
			continue
		assert full <= (1 << 17), (
			f"{name} is {width} bits, so walking two periods here would run "
			f"the suite for {full * 2} bits. Add it to TOO_WIDE, which is a "
			f"visible gap rather than a silent one")
		bytes_needed = (full * 2 + 7) // 8 + 1
		zeroes = (ctypes.c_uint8 * bytes_needed)()
		out    = (ctypes.c_uint8 * bytes_needed)()
		fn(zeroes, bytes_needed, out)

		stream = "".join(f"{out[i]:08b}"[::-1] for i in range(bytes_needed))
		head   = stream[:full]
		assert stream[full:full * 2] == head, (
			f"{name}: the keystream does not repeat with period {full}, so "
			f"the taps are not the primitive polynomial they were meant to be")
		assert head != "0" * full, f"{name}: the keystream is all zeroes"
		assert len(set(head)) == 2, f"{name}: the keystream is constant"

	unchecked = sorted(TOO_WIDE - set(additive))
	assert not unchecked, (
		f"{unchecked}: named too wide to walk, and not an additive scrambler "
		f"in std/kernels.situ at all -- the exclusion outlived what it was for")


def test_nrzi_transitions_on_a_one_and_holds_on_a_zero(
		kernel_library: ctypes.CDLL) -> None:
	"""NRZI's defining behaviour, asked of it without restating its algorithm.

	`nrzi_transition_on_one` is a one-bit multiplicative register: the output
	bit is the input bit exclusive-ored with the previous output bit. Nothing
	implements it specially, which is the interesting part -- it is the
	scrambler family with the width turned down as far as it goes, and the
	documentation had it filed under table codes, where a stateless symbol
	map cannot express a differential rule at all.

	The assertions are the two facts a standard states rather than the rule a
	generator would be written from: all ones transitions on every bit, and
	all zeroes holds. A generator that had accidentally emitted the identity,
	or the inversion, or a stateless table, fails both.
	"""
	fn = getattr(kernel_library, "situ_nrzi_transition_on_one_encode")
	fn.restype  = ctypes.c_uint32
	fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
	               ctypes.POINTER(ctypes.c_uint8)]

	def encode(data: bytes) -> bytes:
		buf = (ctypes.c_uint8 * len(data))(*data)
		out = (ctypes.c_uint8 * len(data))()
		fn(buf, len(data), out)
		return bytes(out)

	# Every input bit a one, so the level flips on every bit: 0101...
	# from a zero seed, which is 0x55 per byte with bit 0 sent first.
	assert encode(b"\xff" * 4) == b"\x55" * 4, encode(b"\xff" * 4).hex()

	# Every input bit a zero, so the level never moves and stays at the seed.
	assert encode(b"\x00" * 4) == b"\x00" * 4, encode(b"\x00" * 4).hex()

	# And the round trip, which is the weakest of the three and included
	# because a decoder shifting in what it made rather than what it received
	# passes the two above and fails this.
	back = getattr(kernel_library, "situ_nrzi_transition_on_one_decode")
	back.restype  = ctypes.c_uint32
	back.argtypes = fn.argtypes
	data = bytes(range(64))
	coded = encode(data)
	buf = (ctypes.c_uint8 * len(coded))(*coded)
	out = (ctypes.c_uint8 * len(coded))()
	back(buf, len(coded), out)
	assert bytes(out) == data


def test_usb_nrzi_transitions_on_a_zero_and_holds_on_a_one(
		kernel_library: ctypes.CDLL) -> None:
	"""The other convention, which is the one on every USB cable.

	USB 2.0 section 7.1.8: a one is sent as no change in the level and a zero
	as a change. That is the exact opposite of the codec above, and the
	assertions here are the same two facts with the inputs swapped -- all
	zeroes now flips on every bit, all ones now holds.

	The pair is the point. Each codec passes its own two assertions and fails
	the other's, which is what a name has to distinguish: a receiver built on
	the wrong convention returns the complement of what was sent, with
	nothing at run time to notice. Checking either alone would not show that
	`complement_feedback` reaches the generated code at all -- an emitter
	that dropped the flag produces the transition-on-one codec twice, and
	only the cross-check below can see it.
	"""
	def run(codec: str, direction: str, data: bytes) -> bytes:
		fn = getattr(kernel_library, f"situ_{codec}_{direction}")
		fn.restype  = ctypes.c_uint32
		fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		               ctypes.POINTER(ctypes.c_uint8)]

		buf = (ctypes.c_uint8 * len(data))(*data)
		out = (ctypes.c_uint8 * len(data))()
		fn(buf, len(data), out)
		return bytes(out)

	usb = "nrzi_transition_on_zero"

	# Every input bit a zero, so the level flips on every bit: 0101... from a
	# zero seed, which is 0x55 per byte with bit 0 sent first.
	assert run(usb, "encode", b"\x00" * 4) == b"\x55" * 4

	# Every input bit a one, so the level never moves and stays at the seed.
	assert run(usb, "encode", b"\xff" * 4) == b"\x00" * 4

	# The two codecs are opposites rather than the same generator emitted
	# twice, and the relation between them is not the complement it looks
	# like. Writing o for transition-on-one and u for transition-on-zero:
	# u(0) = o(0) ^ 1, and thereafter each extra inversion cancels the one
	# before it, so u(n) = o(n) ^ 1 for even n and u(n) = o(n) for odd. The
	# state carries across bytes and a byte starts on an even bit, so every
	# byte differs by 0x55 with bit 0 sent first -- which is also what the
	# two assertions above say, read against each other.
	hdlc = "nrzi_transition_on_one"
	data = bytes(range(64))
	ours   = run(usb, "encode", data)
	theirs = run(hdlc, "encode", data)
	assert ours == bytes(byte ^ 0x55 for byte in theirs), ours.hex()

	# And the round trip, which a decoder that dropped the complement passes
	# nothing else here would catch: it would decode its own encoder happily.
	assert run(usb, "decode", ours) == data


#: What each generated stuffing encoder does, measured rather than declared.
#:
#: Per code: an input that makes it expand as far as it can and the count of
#: units that is -- bits for HDLC, whose lengths are in bits, and bytes for
#: the rest -- then the ratio it follows and the constant it adds on top.
#: Each input is the case its own comment in `std/kernels.situ` names: a
#: payload of nothing but the delimiter, a run with no zero to point past, a
#: body of nothing but dot lines.
STUFFING_MEASURED: dict[str, tuple[bytes, int, tuple[int, int], int]] = {
	# 253, not 254: a block that fills exactly needs no further code byte,
	# so 254 sits one under the bound and could not tell `+ 1` from `+ 2`.
	"cobs":      (b"\x01" * 253, 253, (255, 254), 2),
	"emulation": (bytes(32),      32, (3, 2),     0),
	"hdlc":      (b"\xff" * 5,    40, (6, 5),     0),
	"ppp_async": (b"\x7e" * 16,   16, (2, 1),     1),
	"slip":      (b"\xc0" * 16,   16, (2, 1),     1),
	"smtp_dot":  (b".\n" * 16,    32, (3, 2),     0),
	"json_string": (b"\x01" * 16,  16, (6, 1),     0),
	"usb":       (b"\xff" * 3,    24, (7, 6),     0),
}

#: The codes whose generated encoder appends a frame delimiter after
#: expanding, so that its output is one byte longer than its ratio predicts.
#:
#: This was once a list of an unrepaired defect, kept because the repair was
#: a fork this guard could not settle: either the signature gains the
#: constant, or the delimiter is framing and three encoders stop writing it.
#: 0048 took the first -- the encoder must emit what its own decoder
#: consumes, so a COBS encoder that omitted the delimiter would produce
#: output its decoder cannot bound.
#:
#: So the list is now a *claim about which codes carry a constant*, checked
#: against the table and against the object file below. It is the same three
#: and it means the opposite thing.
DELIMITER_IN_THE_SIGNATURE = frozenset({"cobs", "ppp_async", "slip"})


def test_every_stuffing_code_expands_by_the_amount_it_is_measured_at(
		kernel_library: ctypes.CDLL) -> None:
	"""`ratio_bounded(w, p)` is a promise, so it is measured, not trusted.

	The declared pair is the codec's signature and is what a consumer sizes a
	receive buffer from; the generated implementation has its own constants.
	Nothing held the two together until `kernels.STUFFING_BOUNDS` did, and
	that table is itself a written-down claim -- so it is checked here against
	what the emitted encoder does, by feeding each code the input its own
	schema comment calls the worst case and measuring what comes back.

	It found the delimiter immediately. Three of the five write one byte more
	than their ratio predicts, which is a consumer's buffer overrunning by one
	on every encode, and every committed schema declares the ratio the table
	does -- so nothing in the suite could have caught it from the declaration
	side. That is why this measures the object file instead.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	# code name -> codec name, from the schema, so a sixth stuffing code is
	# covered the day it is declared rather than the day somebody adds a row.
	codecs: dict[str, str] = {}
	for codec in parsed.codecs():
		if codec.kernel is None:
			continue
		if codec.kernel.family is not ast.KernelFamily.STUFFING:
			continue
		named = codec.kernel.argument("code")
		code  = getattr(named, "name", None)
		# A stuffing kernel naming no code would drop out of the population
		# silently, and a guard over a short population passes as loudly as
		# one over a whole one.
		assert isinstance(code, str), f"{codec.name} names no stuffing code"
		codecs[code] = codec.name

	assert set(codecs) == set(STUFFING_MEASURED) == set(STUFFING_BOUNDS), (
		f"std/kernels.situ declares {sorted(codecs)}, the bounds table holds "
		f"{sorted(STUFFING_BOUNDS)} and this file measures "
		f"{sorted(STUFFING_MEASURED)}; one of the three has moved")

	for code, name in codecs.items():
		data, units, ratio, adds = STUFFING_MEASURED[code]
		worst, per = ratio

		# Ratio AND addend, which is what a consumer sizes from (0048).
		# Comparing the ratio alone is what let three codes publish a bound
		# one byte short of what their encoder writes.
		assert STUFFING_BOUNDS[code] == (worst, per, adds), (
			f"{code}: the bounds table says {STUFFING_BOUNDS[code]} and the "
			f"generated encoder follows {ratio} plus {adds}")

		fn = getattr(kernel_library, f"situ_{name}_encode")
		fn.restype  = ctypes.c_uint32
		fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		               ctypes.POINTER(ctypes.c_uint8)]

		buf = (ctypes.c_uint8 * len(data))(*data)
		out = (ctypes.c_uint8 * (len(data) * worst // per + 8))()
		written = fn(buf, units, out)

		assert written == units * worst // per + adds, (
			f"{name}: measured {written} out for {units} in, and "
			f"{worst} for {per} plus {adds} predicts "
			f"{units * worst // per + adds}")

		# Which codes carry a constant is asserted rather than merely
		# recorded: a sixth code that appends a delimiter must join the list
		# and the table together, or its signature is short by the addend
		# and nothing says so.
		assert (adds > 0) == (code in DELIMITER_IN_THE_SIGNATURE), (
			f"{code}: adds {adds} bytes beyond its ratio and is "
			f"{'not ' if code not in DELIMITER_IN_THE_SIGNATURE else ''}"
			f"listed as one that does")


def test_the_two_bit_stuffings_differ_at_the_run_that_names_them(
		kernel_library: ctypes.CDLL) -> None:
	"""Five ones is HDLC's trigger and not USB's, which is the whole of it.

	One algorithm and one constant, so a generator that ignored the constant
	emits the same function twice and each copy passes its own round trip.
	The discriminating input is a run of exactly five: HDLC must insert a
	zero after it and USB must not, and the outputs differ in length as well
	as content, so neither a length check nor a content check alone is being
	relied on.

	Bits are read back MSB first, which is the order `situ_bits_set_msb`
	writes them and the order both codes count runs in.
	"""
	def stuff(codec: str, bits: str) -> str:
		data = bits.ljust((len(bits) + 7) // 8 * 8, "0")
		buf  = (ctypes.c_uint8 * (len(data) // 8))(
			*(int(data[at:at + 8], 2) for at in range(0, len(data), 8)))
		out  = (ctypes.c_uint8 * (len(data) // 8 + 4))()

		fn = getattr(kernel_library, f"situ_{codec}_encode")
		fn.restype  = ctypes.c_uint32
		fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		               ctypes.POINTER(ctypes.c_uint8)]
		written = fn(buf, len(bits), out)

		whole = "".join(f"{byte:08b}" for byte in out)
		return whole[:written]

	hdlc = "hdlc_bit_stuffing"
	usb  = "usb_bit_stuffing"

	# Five ones and then a zero. HDLC has already stuffed by the time the
	# zero arrives; USB has not, and never will on this input.
	assert stuff(hdlc, "11111000") == "111110000"
	assert stuff(usb,  "11111000") == "11111000"

	# Six ones, which is where USB acts and where HDLC has acted once
	# already. Both grow by one bit and they put the bit in different places.
	assert stuff(hdlc, "11111111") == "111110111"
	assert stuff(usb,  "11111111") == "111111011"

	# And the round trip, per code, over a run long enough to stuff twice.
	for codec in (hdlc, usb):
		bits = "1" * 24
		coded = stuff(codec, bits)
		buf = (ctypes.c_uint8 * ((len(coded) + 7) // 8))(
			*(int(coded.ljust((len(coded) + 7) // 8 * 8, "0")[at:at + 8], 2)
			  for at in range(0, (len(coded) + 7) // 8 * 8, 8)))
		out = (ctypes.c_uint8 * 8)()

		back = getattr(kernel_library, f"situ_{codec}_decode")
		back.restype  = ctypes.c_uint32
		back.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		                 ctypes.POINTER(ctypes.c_uint8)]
		written = back(buf, len(coded), out)

		whole = "".join(f"{byte:08b}" for byte in out)
		assert whole[:written] == bits, f"{codec}: {whole[:written]}"


def test_every_table_codec_encodes_by_the_ratio_it_declares(
		kernel_library: ctypes.CDLL) -> None:
	"""The declared ratio measured against the generated encoder, and the
	partial symbol nobody was refusing.

	A `table` kernel comes in two shapes and they count in different units:
	an exact-ratio code walks bits, and a padded one walks whole input bytes
	into whole output groups. `traverse.decode_counts_bits` exists because
	getting that wrong was a buffer overrun (26.35); what nothing measured is
	whether the ratio itself is what comes out.

	It is, in every case, for a length that is a whole number of units. What
	was not is a length that is not. `base16` handed seven bits encoded four
	of them and returned 8 -- a successful-looking answer, three bits gone,
	and a generated comment promising `bits * 8 / 4` which for seven bits is
	14. Manchester's decoder dropped an odd trailing bit the same way. Both
	refuse now, as `interleave_16` already did for a partial block, and the
	generated comment says so.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	def call(codec: str, direction: str, data: bytes, units: int) -> int:
		fn = getattr(kernel_library, f"situ_{codec}_{direction}")
		fn.restype  = ctypes.c_uint32
		fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		               ctypes.POINTER(ctypes.c_uint8)]
		buf = (ctypes.c_uint8 * max(len(data), 1))(*data)
		out = (ctypes.c_uint8 * 512)()
		return int(fn(buf, units, out))

	tables = [decl for decl in parsed.codecs()
	          if decl.kernel is not None
	          and decl.kernel.family is ast.KernelFamily.TABLE]
	assert len(tables) >= 8, (
		f"{len(tables)} table codecs found in std/kernels.situ; this guard is "
		f"reading the wrong thing, and a short population passes as loudly "
		f"as a whole one")

	for decl in tables:
		kernel = decl.kernel
		assert kernel is not None
		inputs  = getattr(kernel.argument("input_bits"), "value", 0)
		outputs = getattr(kernel.argument("output_bits"), "value", 0)
		assert inputs and outputs, decl.name

		if kernel.argument("pad") is not None:
			# Padded: whole input *bytes* into whole output groups, where a
			# group is the shortest run that is both a whole number of bytes
			# and a whole number of symbols. The declaration says
			# `ratio_padded`, and this is what that has to mean.
			group  = math.lcm(inputs, 8) // 8
			result = group * 8 // inputs
			for length in (1, group - 1, group, group + 1, group * 3):
				if length < 1:
					continue
				expected = -(-length // group) * result
				assert call(decl.name, "encode", b"\x5a" * length,
				            length) == expected, (
					f"{decl.name}: {length} bytes in should pad to "
					f"{expected} out")
			continue

		# Exact: bits in, bits out, and the ratio holds exactly.
		bits = inputs * 4
		coded = call(decl.name, "encode", b"\x5a" * 8, bits)
		assert coded == bits * outputs // inputs, (
			f"{decl.name}: {bits} bits in gave {coded} out, and the declared "
			f"{outputs}:{inputs} predicts {bits * outputs // inputs}")

		# A length that is not a whole number of symbols has no encoding, and
		# encoding part of it and reporting success is the shape this test
		# was written to close.
		if inputs > 1:
			assert call(decl.name, "encode", b"\x5a" * 8, bits + 1) == 0, (
				f"{decl.name}: encoded {bits + 1} bits, which is "
				f"{bits + 1} % {inputs} = {(bits + 1) % inputs} short of a "
				f"whole symbol")

		# The same in the other direction, over the encoder's own output so
		# that a refusal cannot be an undefined symbol instead.
		buf = (ctypes.c_uint8 * 8)(*(b"\x5a" * 8))
		out = (ctypes.c_uint8 * 512)()
		enc = getattr(kernel_library, f"situ_{decl.name}_encode")
		enc.restype  = ctypes.c_uint32
		enc.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		                ctypes.POINTER(ctypes.c_uint8)]
		enc(buf, bits, out)

		dec = getattr(kernel_library, f"situ_{decl.name}_decode")
		dec.restype  = ctypes.c_uint32
		dec.argtypes = enc.argtypes
		back = (ctypes.c_uint8 * 512)()
		assert int(dec(out, coded, back)) == bits, decl.name
		assert int(dec(out, coded - 1, back)) == 0, (
			f"{decl.name}: decoded {coded - 1} bits, which is a truncated "
			f"final symbol")


def test_the_error_propagation_axis_is_measured_not_declared(
		kernel_library: ctypes.CDLL) -> None:
	"""Flip one bit of the coded stream and count what the decode gets wrong.

	`error_propagating` is a lattice axis and a real promise: it says a
	corrupt bit spoils more than itself, which is what makes a
	self-synchronising code cost something. The derivation computes it from
	one word of the kernel description -- feedback from the input is
	additive and does not propagate, from the output is multiplicative and
	does -- and until now nothing had asked the generated code whether that
	was true.

	It is, in all eight cases, and the pair `std/kernels.situ` was built to
	demonstrate comes out exactly as the schema comment claims: the same
	family and the same taps, opposite answers. Measured, one flipped
	ciphertext bit gives

	    scrambler_additive          1 bit wrong
	    scrambler_multiplicative    4 bits wrong
	    nrzi_transition_on_one      2 bits wrong

	-- one for the additive codes, more for the multiplicative ones, where
	how many more is the tap count and not the point.

	The population is the length-preserving codecs with the
	`(in, len, out) -> count` shape whose decoder does not refuse a corrupted
	stream outright. That excludes the symbol maps: Manchester's decoder
	answers 0 for a code the table does not define, which is a *visible*
	failure rather than a propagated one, and asking this question of it
	measures the refusal instead of the axis.

	Round trip and determinism ride along because they are the other two
	axes every one of these declares and nothing was checking either. The
	determinism check is vacuous against today's tree -- these are pure
	functions of their input -- and it is here for 26.139's case: a table
	code carrying running disparity, which 8b10b does, would declare
	`deterministic` from the family and fail this.

	**What this cannot catch, deliberately.** It holds the declaration and
	the object file to each other, and both come from the same kernel
	description -- so changing `feedback = output` to `feedback = input` on
	NRZI moves both together and passes here. That is the right division:
	whether the description matches the standard is the dedicated tests'
	question, and the same sabotage fails two of them,
	`test_nrzi_transitions_on_a_one_and_holds_on_a_zero` on the standard's
	own two facts and `test_every_additive_scrambler_has_maximal_period` on
	a keystream that comes out all zeroes.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	families = (ast.KernelFamily.SHIFT, ast.KernelFamily.PERMUTATION)
	population = [decl for decl in parsed.codecs()
	              if decl.kernel is not None
	              and decl.kernel.family in families
	              and decl.expansion is ast.Expansion.PRESERVING]

	assert len(population) >= 8, (
		f"{len(population)} length-preserving codecs found; this guard is "
		f"reading the wrong thing, and a short population passes as loudly "
		f"as a whole one")
	assert any(decl.error_propagating for decl in population), (
		"no codec here declares error propagation, so the interesting half "
		"of the assertion below could not fail")

	def run(codec: str, direction: str, data: bytes) -> bytes:
		fn = getattr(kernel_library, f"situ_{codec}_{direction}")
		fn.restype  = ctypes.c_uint32
		fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32,
		               ctypes.POINTER(ctypes.c_uint8)]
		buf = (ctypes.c_uint8 * len(data))(*data)
		out = (ctypes.c_uint8 * len(data))()
		fn(buf, len(data), out)
		return bytes(out)

	data = bytes(range(16))
	for decl in population:
		coded = run(decl.name, "encode", data)

		# `invertible`, and it is declared by every one of these.
		assert decl.invertible, decl.name
		assert run(decl.name, "decode", coded) == data, (
			f"{decl.name}: declares `invertible` and does not round trip")

		# `deterministic`: the same input twice, the same bytes twice.
		assert decl.deterministic, decl.name
		assert run(decl.name, "encode", data) == coded, (
			f"{decl.name}: declares `deterministic` and encoded the same "
			f"input two different ways")

		# `error_propagating`: one flipped bit in the middle of the coded
		# stream, and how much of the decode it takes with it.
		damaged = bytearray(coded)
		damaged[len(damaged) // 2] ^= 0x10
		wrong = sum(bin(was ^ now).count("1") for was, now
		            in zip(data, run(decl.name, "decode", bytes(damaged))))

		if decl.error_propagating:
			assert wrong > 1, (
				f"{decl.name}: declares `error_propagating` and one flipped "
				f"bit spoiled {wrong}, which is only itself")
		else:
			assert wrong == 1, (
				f"{decl.name}: declares no error propagation and one flipped "
				f"bit spoiled {wrong} bits")


def test_every_polynomial_codec_is_checked_or_excused() -> None:
	"""No generated CRC joins the standard kernels unchecked and unremarked.

	The section above was deleted once without anybody noticing, because
	nothing asserted that it was still there. This reads the schema rather
	than a list of its own, so a tenth polynomial codec is covered the moment
	it is added -- and deleting the cases fails here rather than quietly.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	polynomial = {codec.name for codec in parsed.codecs()
	              if codec.kernel is not None
	              and codec.kernel.family is ast.KernelFamily.POLYNOMIAL}
	assert polynomial, (
		"no polynomial codec found in std/kernels.situ -- this guard is "
		"reading the wrong thing, and an empty set passes exactly as loudly "
		"as a real one")
	assert CRC_CASES, "CRC_CASES is empty, so no generated CRC is checked"

	covered = ({case[0] for case in CRC_CASES} | set(CRC_CHECK_VALUES)
	           | {case[0] for case in RS_CASES} | set(CRC_UNCHECKED))
	missing = polynomial - covered
	assert not missing, (
		f"{sorted(missing)}: a generated CRC that nothing outside this "
		f"project checks. Add it to CRC_CASES if the standard library "
		f"implements it, to CRC_CHECK_VALUES with its published check value, "
		f"to RS_CASES if `reedsolo` reaches it, or to CRC_UNCHECKED with the "
		f"reason it can have none of the three")


#: A schema this file compares against nothing, and why. Grouped by the kind
#: of reason, because the three kinds are not equally final: the first can
#: never change, the second changes the day a corpus appears, and the third is
#: a property of the medium.
#:
#: Being named here is a decision a reader can see and argue with. Being in
#: neither this nor `ORACLES` is the silence the guard below refuses -- and
#: that silence is what left `tiff` uncompared while both tools it needed were
#: already dependencies of this file (26.205).
UNORACLED = {
	# Designed here rather than described from elsewhere. There is no
	# independent implementation, because there is no independent anything.
	"message":   "project.md example 5.2, written for this repository",
	"packet":    "project.md example 5.3, written for this repository",
	"telemetry": "'designed rather than described', in its own first line",
	"keystore":  "a private record; its own header says every other example "
	             "directory is a public format and this one is not",
	"edges":     "carries the constructs no worked example has (26.27)",
	# Each holds real bytes from outside this tree in its own test, over one
	# message rather than a corpus: nothing here writes more of them.
	"quic":      "no QUIC stack here; RFC 9000's and 9001's numbers are in "
	             "test_quic_reads_its_own_integer",
	"x509":      "`openssl asn1parse` is asked of one certificate in "
	             "test_a_marked_integer_says_its_own_width",
	"cbor":      "no CBOR library here; RFC 8949's appendix is read in "
	             "test_an_integer_can_start_inside_a_byte",
	"hpack":     "no HPACK library here; RFC 7541's appendix is read in "
	             "test_an_integer_can_start_inside_a_byte",
	"wasm":      "llvm-objdump's reading is pinned in "
	             "test_a_number_can_say_its_own_form",
	"matroska":  "ffprobe's reading is pinned in "
	             "test_a_number_can_say_its_own_form",
	"flac":      "flac -a's reading is pinned in "
	             "test_a_number_can_say_its_own_form",
	"git":       "git verify-pack's reading is pinned in "
	             "test_a_number_can_say_its_own_form",
	"riff":      "Python's `wave` reads the same file in "
	             "test_a_pad_is_part_of_an_element",
	"http2":     "tshark's reading of curl's frames is pinned in "
	             "test_http2_frames_read_as_tshark_reads",
	"dhcp":      "tshark reads udhcpc's and dhclient's exchange with "
	             "dnsmasq, option by option, in "
	             "test_dhcp_reads_as_tshark_reads_it",
	"gpt":       "sfdisk and sgdisk write the vectors again and sfdisk "
	             "--json reads them in test_gpt_reads_as_sfdisk_reads_it",
	"gif":       "identify places every frame of Pillow's and "
	             "ImageMagick's files in test_gif_reads_as_identify_reads_it",
	"xz":        "xz --list gives each block its place, sizes and filters in "
	             "test_xz_reads_as_xz_lists",
	"cff":       "fontTools gives each operand its value and each glyph its "
	             "name in test_cff_reads_as_fonttools_reads_it",
	"dex":       "dexdump prints each class, method, handler, line and "
	             "annotation in test_dex_reads_as_dexdump_prints_it",
	"kafka":     "tshark gives each batch and record its numbers in "
	             "test_kafka_batches_read_as_tshark_reads",
	"stun":      "RFC 5769 gives three messages and every value in them, and "
	             "tshark reads others in test_stun_reads_as_the_rfc_says",
	"tga":       "Pillow reads the pixels of its own images and of "
	             "ImageMagick's in test_tga_reads_as_pillow_does",
	"pci":       "lspci decodes what test_pci_reads_as_lspci_does draws",
	"sctp":      "tshark decodes what test_sctp_reads_as_tshark_does draws",
	"smbios":    "dmidecode decodes what test_smbios_reads_as_dmidecode_does "
	             "draws",
	"ubx":       "tshark decodes what test_ubx_reads_as_tshark_does draws",
	"postgres":  "libpq reads the server's side and writes the client's in "
	             "test_postgres_is_read_as_libpq_reads_it",
	"dbus":      "GLib writes and reads, and libdbus refuses, what "
	             "test_dbus_is_read_as_glib_reads_it reads",
	"h264":      "x264 writes and ffmpeg's trace_headers reads what "
	             "test_h264_is_read_as_ffmpeg_reads_it reads",
	"lz4":       "liblz4 writes what test_lz4_is_read_as_liblz4_reads_it puts "
	             "together again",
	"openpgp":   "gpg writes, and lists what "
	             "test_openpgp_is_read_as_gpg_reads_it reads",
	"mpa":       "ffmpeg writes and ffprobe reads what "
	             "test_mpa_reads_frames_where_ffprobe_does reads",
	"msgpack":   "the msgpack library writes and reads what "
	             "test_msgpack_reads_as_its_library_does reads",
	"gitdelta":  "git packs what test_gitdelta_reads_as_git_does applies, "
	             "and refuses what it refuses",
	"squashfs":  "unsquashfs lists every path of four images in "
	             "test_squashfs_reads_as_unsquashfs_lists",
	"classfile": "javap gives each constant of this machine's classes its "
	             "index in test_class_files_read_as_javap_reads_them",
	"icmpv6":    "tshark reads Linux's and dnsmasq's neighbour discovery "
	             "in test_icmpv6_reads_as_tshark_reads_it",
	"jpeg":      "identify and Pillow's libjpeg read Pillow's and "
	             "ImageMagick's files in test_jpeg_reads_as_libjpeg_reads_it",
	"ext4":      "mke2fs writes the vectors again and dumpe2fs reads the "
	             "images in test_ext4_reads_as_dumpe2fs_reads_it",
	"fat":       "mtools writes the vectors again and minfo, mdir and "
	             "mshowfat read the images in "
	             "test_fat_reads_as_mtools_reads_it",
	"bgp":       "tshark reads every vector to the same values in "
	             "test_bgp_reads_as_tshark_reads_it",
	"zstd":      "libzstd and `zstd -lv` read the frames zstd wrote in "
	             "test_zstd_reads_as_libzstd_reads_it",
	"bitcoin":   "no node here; the genesis coinbase's hash is recomputed in "
	             "test_a_marked_integer_says_its_own_width",
	# As edges, and for a construct rather than a format: `import` had no
	# corpus schema at all, so the sweeps had never read an imported type
	# (26.568). The pair describes nothing anybody else has implemented.
	"shared":    "as edges: a type library for `importer` to import",
	"importer":  "as edges: the only corpus schema that imports",
	"header":    "as edges: a schema written to exercise this compiler",
	"lenient":   "as edges",
	"padded":    "as edges",
	"bit_runs":  "as edges: runs of values of no whole byte (26.1837)",
	"native":    "as edges, and doubly so: `endian native` means the byte "
	             "order of the machine reading it, so there is no wire "
	             "format for anybody else to have implemented",
	"image":     "situ's own packed image (0026). The only second reader is "
	             "walker/c, which is also ours -- so it finds disagreement "
	             "and not shared error, which is the distinction this file "
	             "exists to make",
	# A bus transaction rather than bytes off a network, which is
	# `register`'s reason in a second shape: the host tooling that exists
	# reads usbmon URBs -- what a HOST controller hands the kernel -- and a
	# token PID never reaches that layer. `tshark`'s USB dissectors start
	# above it. What CAN be oracled is oracled: the CRC-5 against the
	# catalogue's check value and its residue (26.373), and every constant
	# cited from a header in the tree rather than recalled.
	"usb":       "wire-level bus packets; host tooling reads URBs, not PIDs",
	# THE FORMAT HAS NO SPECIFICATION TO ORACLE AGAINST, which is a
	# different excuse from every other entry here and is why it is spelled
	# out. Textual s-expressions are not standardised: every Lisp defines
	# its own reader, and Scheme, Common Lisp, Emacs Lisp and Clojure
	# disagree about `#`-syntax, about whether `[` delimits, about which
	# characters a symbol may hold and about string escapes. The one
	# STANDARDISED s-expression -- Rivest's canonical form, RFC 9804 -- is
	# a length-prefixed binary encoding and a different format entirely.
	#
	# So an oracle would compare against one dialect's reader and call that
	# agreement, which is picking an implementation rather than checking a
	# specification. The schema says which subset it describes -- the core
	# grammar the dialects share -- and a reader that implements more would
	# disagree about every comment and every reader macro, none of which is
	# a fault in either.
	#
	# If this tree ever takes a dependency on a specific reader, oracling
	# the SUBSET against it is worth doing and the schema's header says
	# exactly which inputs would be fair.
	"sexpr":     "textual s-expressions are per-dialect; the standardised "
	             "one (RFC 9804) is a different, binary format",
	"codecs":    "codec property signatures, not a message format",
	"kernels":   "as codecs -- and the codecs it derives are exactly what the "
	             "CRC and base-N oracles above compare against zlib, "
	             "binascii and base64",
	"grammars":  "grammars, not a message format -- and each DFA is held to "
	             "Python's re.fullmatch in test_grammar_dfa and to its "
	             "standard's own examples in test_std_grammars",

	# A third-party implementation exists and nothing on this machine can
	# produce a corpus for it. `randpkt` writes eighteen packet types and none
	# of these is one; a hand-written vector would be the schema read twice,
	# which `test_the_corpus_is_not_this_project_s_opinion` refuses.
	# Measured rather than assumed, which the entries below this one are
	# not: `tshark -V` was run over every committed vector and agrees about
	# every field, option numbers included -- Type 11 Uri-Path and Type 15
	# Uri-Query for a message whose second delta is 4, which is the
	# accumulated number (0066) read back by somebody else's dissector.
	#
	# It is still not a corpus. The bytes were hand-built from RFC 7252 in
	# this repository, so comparing two readings of them checks this
	# project's reading and not its opinion about what CoAP looks like --
	# which is the distinction this file exists to hold. If a generator
	# ever appears, the dissector is already there and the oracle is a
	# small function.
	"coap":      "tshark dissects CoAP and agrees about every committed "
	             "vector; nothing here can WRITE one, so the bytes are "
	             "ours",
	"ntp":       "tshark dissects NTP; randpkt cannot write one",
	"rtp":       "tshark dissects RTP and its payload and padding agree "
	             "with situ's for every committed vector; randpkt cannot "
	             "write one",
	"tls":       "tshark dissects TLS and its extension lists agree with "
	             "situ's for all three OpenSSL hellos in the vectors; "
	             "randpkt cannot write one",
	"radiotap":  "tshark dissects it and randpkt cannot write one; the "
	             "vectors are laid out from the specification's table and "
	             "tshark read them back, which test_radiotap_is_one_builder"
	             "_and_aligns_from_its_header rebuilds byte for byte",
	"pes":       "nothing here can write one for a sweep: randpkt cannot, "
	             "and the vectors are ffmpeg's, which "
	             "test_a_real_pes_packet_is_one_builder_call rebuilds byte "
	             "for byte; tshark read `every_group` back by hand and is "
	             "no witness for es_rate, which it reads wrongly",
	"dtls":      "as ntp",
	"ble":       "as ntp",
	"netlink":   "as ntp",
	"http":      "as ntp",
	"smtp":      "as ntp",
	"ipv6ext":   "as ntp, and measured rather than assumed: `randpkt -t ipv6` "
	             "fills the next-header byte with noise, so tshark reports no "
	             "extension header at all and the comparison would be empty",
	"dnsname":   "name compression is a sub-format of dns, which is oracled; "
	             "tshark reads the compressed names there",
	"pickle":    "Chromium's base::Pickle, which ships no tool that reads one",

	# Not bytes on a wire, so no capture and no reader.
	"register":  "an MMIO register map: a bus transaction, not a message",
	"rtc":       "as register",
	"slip":      "RFC 1055 framing, which no tool implements on its own",
}


def test_every_schema_is_oracled_or_excused() -> None:
	"""The guard the two codec families have, for the corpus.

	`test_every_polynomial_codec_is_checked_or_excused` and its table twin
	refuse a codec that is compared against nothing. A schema was free to be,
	and `tiff` was: `endian_marker` is a first-class construct with one
	example, and the two tools needed to check it -- ImageMagick and `file`
	-- were already used by this file for `bmp`. Nothing said so, because
	nothing was counting.

	Named by stem, so that a schema arriving in `example/` fails here until
	somebody has asked the question once.
	"""
	oracled = {oracle.schema.stem for oracle in ORACLES}
	present = {path.stem for path in SCHEMAS}

	assert oracled <= present, (
		f"ORACLES names schemas the corpus does not hold: "
		f"{sorted(oracled - present)}")

	stale = sorted(set(UNORACLED) - present)
	assert not stale, (
		f"UNORACLED excuses schemas that are gone: {stale}")

	overlap = sorted(oracled & set(UNORACLED))
	assert not overlap, (
		f"{overlap} are both oracled and excused; the excuse is stale")

	silent = sorted(present - oracled - set(UNORACLED))
	assert not silent, (
		f"{silent} are compared against nothing outside situ. Oracle them, "
		f"or say in UNORACLED why they cannot be.")


def test_the_corpus_is_not_this_project_s_opinion() -> None:
	"""The point of the whole file, asserted rather than trusted.

	If a corpus function ever starts returning bytes written here instead of
	bytes the third-party tool wrote, the test above keeps passing and stops
	meaning anything -- it would be comparing a schema against a vector again,
	with extra steps.
	"""
	import inspect

	import oracles

	# The ways a corpus may legitimately be produced: run a tool, delegate to
	# a helper that runs one, or call a third-party library. Anything else is
	# bytes chosen in this file, which is the thing that must not happen.
	#
	# `_pymodbus(` is here because Modbus's independent implementation is a
	# library rather than a command. The rule is "not written here", not
	# "spawned a process".
	# `_tiff(` is here for `_pymodbus(`'s reason and the opposite one: it is
	# a helper that runs `convert`, and the two TIFF corpora differ only in
	# the byte order and the size they ask it for. The guard caught the
	# delegation when it was added, which is the guard working -- a corpus
	# function whose body shows no tool is exactly what it is watching for.
	# `_json_dumps(` for `_pymodbus(`'s reason: CPython's `json` is the
	# independent implementation and it is a library. The shapes are named
	# here and the BYTES are its -- every framing decision in a document,
	# which is the half a layout language is on trial for.
	# `_git(` for `_tiff(`'s reason: a helper that runs git with the names
	# and dates fixed, so the corpus is the same bytes on every run.
	# `FontBuilder(` for `_pymodbus(`'s reason: fontTools lays the font out.
	elsewhere = ("subprocess", "_run(", "_randpkt(", "_pymodbus(",
	             "_paho_packets(", "_paho5_packets(", "_tiff(", "_json_dumps(", "_git(",
	             "_websocket_frames(", "FontBuilder(")

	for oracle in ORACLES:
		corpus = DRIVERS[oracle.name][0]
		body   = inspect.getsource(corpus)
		assert any(mark in body for mark in elsewhere), (
			f"{oracle.name}: the corpus is not produced by `{oracle.tool}`")
	assert oracles.__doc__ is not None


def test_the_report_names_what_did_not_run(
		capsys: pytest.CaptureFixture[str]) -> None:
	"""A skipped oracle is a fact about this machine, and it is printed.

	`working-practice.md`: a passing check is not evidence until you know it
	checked something. A differential suite where every oracle skipped reports
	exactly as green as one where they all ran, so the count goes to stdout
	where `-s` and a CI log will carry it.
	"""
	ran     = [o.name for o in ORACLES if have(o.tool)]
	skipped = [f"{o.name} (no `{o.tool}`)" for o in ORACLES if not have(o.tool)]

	print(f"\ndifferential oracles: {len(ran)} ran"
	      f"{', ' + ', '.join(ran) if ran else ''}")
	if skipped:
		print(f"                      {len(skipped)} skipped: "
		      f"{', '.join(skipped)}")

	assert ran or skipped

	# The codec checks are the other half of this file and were not in this
	# report, which is the same shape as the fault it exists to prevent: they
	# all go through `kernel_library`, that fixture skips without a compiler,
	# and a machine with no `cc` reported a green suite in which nothing had
	# checked a single generated codec. Counted from the registries rather
	# than written down, so the number cannot go stale.
	kernels = ROOT / "std" / "kernels.situ"
	parsed  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))
	shifts  = sum(1 for codec in parsed.codecs()
	              if codec.kernel is not None
	              and codec.kernel.family is ast.KernelFamily.SHIFT)
	codec_checks = len(CRC_CASES) + len(CRC_CHECK_VALUES) + shifts

	if shutil.which("cc") or shutil.which("gcc"):
		print(f"codec checks:         {codec_checks} ran against the built "
		      f"kernel library")
	else:
		print(f"codec checks:         {codec_checks} SKIPPED -- no C "
		      f"compiler, so no generated codec was checked by anything")

	assert codec_checks > 0, (
		"the registries this counts are empty, so the report would announce "
		"coverage that does not exist")


def test_the_oracles_scratch_goes_away(tmp_path: Path) -> None:
	"""A run must leave no scratch directory behind, and the count is the
	assertion rather than the presence of a cleanup call.

	`oracles.py` used `tempfile.mkdtemp` with no `rmtree`, no `finally` and
	no `TemporaryDirectory`, and the three entry points that take no
	`tmp_path` to hand down leaked one directory each per run: 1591 of them
	accumulated over a fortnight, under a green suite. A cleanup that
	removes nothing looks exactly like one with nothing to remove, so what
	is checked here is what the run *left*, not what the source appears to
	do.

	A subprocess, because the directory goes when the interpreter does:
	inside one run the scratch is still legitimately present. The child
	prints the path it made and exits; a path that still exists after that
	is a leak.
	"""
	child = tmp_path / "child.py"
	child.write_text(
		"import sys\n"
		f"sys.path.insert(0, {str(Path(__file__).parent)!r})\n"
		"import oracles\n"
		"print(oracles._scratch('oracle-'))\n",
		encoding="ascii")

	ran = subprocess.run([sys.executable, str(child)],
	                     capture_output=True, text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr

	made = Path(ran.stdout.strip())
	assert made.name.startswith("oracle-"), ran.stdout
	assert not made.exists(), (
		f"{made} outlived the process that made it: the scratch leaks")


# -- the two renderings of one Reed-Solomon program (26.462) ----------------


@pytest.fixture(scope="module")
def kernel_python() -> dict[str, object]:
	"""`std/kernels.situ`'s derived codecs, as Python, executed.

	The module scope is the C fixture's reasoning: one generate and one
	compile serve every case below.

	`exec` rather than an import through a file, because what is under
	test is the text the backend produced -- writing it out and importing
	it would add a step that can fail for reasons the test is not about.
	"""
	kernels = ROOT / "std" / "kernels.situ"
	source  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	namespace: dict[str, object] = {}
	exec(compile(generate_py_derived.generate(source, "kernels"),
	             "kernels_derived.py", "exec"), namespace)
	return namespace


@pytest.mark.skipif(not have("reedsolo"),
                    reason="no reedsolo; the Reed-Solomon oracle did not run")
@pytest.mark.parametrize("name,n,k", RS_CASES, ids=[case[0] for case in RS_CASES])
def test_the_python_reed_solomon_matches_reedsolo(
		name: str, n: int, k: int,
		kernel_python: dict[str, object]) -> None:
	"""The second rendering, held to the same outside implementation.

	Not a repeat of the C case. C and Python render one program
	(`kernel_program`), so they agree with each other by construction and
	agreeing proves the renderers, not the code -- `evidence.md`'s two
	documents and one witness. What makes this worth running is that
	`reedsolo` shares nothing with either, so a program that is wrong is
	wrong here in both backends at once, which is the failure the shared
	program introduced and the reason it has to be checked from outside.
	"""
	encode = kernel_python[f"{name}_encode"]
	decode = kernel_python[f"{name}_decode"]
	nroots = n - k
	limit  = nroots // 2

	random.seed(20260921)
	for trial in range(4):
		data   = bytes(random.randrange(256) for _ in range(k))
		parity = bytearray(nroots)

		assert encode(data, parity) == nroots, (  # type: ignore[operator]
			f"{name}: encode did not write {nroots} parity symbols")
		assert bytes(parity) == _reedsolo_parity(data, nroots), (
			f"{name}: Python and reedsolo disagree about the parity of "
			f"trial {trial}")

		block = bytearray(data + parity)
		whole = bytes(block)
		for spot in random.sample(range(n), limit):
			block[spot] ^= 0xFF

		assert decode(block) == limit, (  # type: ignore[operator]
			f"{name}: Python did not correct {limit} damaged symbols")
		assert bytes(block) == whole, (
			f"{name}: Python recovered a different block")


@pytest.mark.parametrize("name,n,k", RS_CASES, ids=[case[0] for case in RS_CASES])
def test_c_and_python_render_the_same_reed_solomon(
		name: str, n: int, k: int, kernel_library: ctypes.CDLL,
		kernel_python: dict[str, object]) -> None:
	"""One program, two renderers, and the answer has to be the same one.

	The oracle above says the algorithm is right; this says the two
	spellings of it are. They fail for different reasons -- a wrong
	program fails there and passes here, a renderer that drops a cast or
	an inclusive bound fails here and cannot fail there, because
	`reedsolo` is only ever asked about one of the two.

	Damage past `t` is included deliberately and the oracle case excludes
	it for a good reason: past `t` the right answer is undefined, so
	`reedsolo` and situ are entitled to differ -- but situ's two
	renderings are not. A refusal is a verdict and both must reach it.
	"""
	c_encode, c_decode = _reed_solomon(kernel_library, name)
	py_encode = kernel_python[f"{name}_encode"]
	py_decode = kernel_python[f"{name}_decode"]
	nroots = n - k

	random.seed(20260922)
	for errors in range(0, nroots // 2 + 3):
		data   = bytes(random.randrange(256) for _ in range(k))
		buffer = (ctypes.c_uint8 * k)(*data)
		parity = (ctypes.c_uint8 * nroots)()
		c_encode(buffer, k, parity)  # type: ignore[operator]

		theirs = bytearray(nroots)
		py_encode(data, theirs)  # type: ignore[operator]
		assert bytes(parity) == bytes(theirs), (
			f"{name}: the two renderings disagree about the parity")

		whole = bytearray(data + bytes(parity))
		for spot in random.sample(range(n), errors):
			whole[spot] ^= 0xFF

		block = (ctypes.c_uint8 * n)(*whole)
		mine  = c_decode(block, n)  # type: ignore[operator]
		yours = py_decode(bytearray(whole))  # type: ignore[operator]

		assert mine == yours, (
			f"{name}: C returned {mine} and Python {yours} for {errors} "
			f"damaged symbols")


def test_a_reed_solomon_decoder_refuses_a_block_of_the_wrong_length(
		kernel_python: dict[str, object]) -> None:
	"""The one failure the length check exists for, in the rendering that
	cannot fall back on a compiler.

	C's decoder takes a pointer and a length and would read past the
	block without it; Python's takes a `bytearray` and would index a
	short list. Both refuse, and both refuse through the same statement
	of the program rather than through their own guard.
	"""
	decode = kernel_python["reed_solomon_64_56_decode"]

	for length in (0, 63, 65):
		assert decode(bytearray(length)) == -1, (  # type: ignore[operator]
			f"a {length}-byte block was accepted by a 64-byte code")


# -- the program's free names, which each renderer resolves (26.462) --------


def _program_arrays(body: tuple[Stmt, ...]) -> tuple[set[str], set[str]]:
	"""Every array the program indexes, and every one it declares."""
	indexed: set[str] = set()
	declared: set[str] = set()

	def read(node: Expr) -> None:
		if isinstance(node, Index):
			indexed.add(node.array)
			read(node.at)
		elif isinstance(node, Gf):
			for argument in node.args:
				read(argument)
		elif isinstance(node, Binary):
			read(node.left)
			read(node.right)

	def walk(statements: tuple[Stmt, ...]) -> None:
		for statement in statements:
			if isinstance(statement, Array):
				declared.add(statement.name)
			elif isinstance(statement, Loop):
				read(statement.start)
				read(statement.limit)
				walk(statement.body)
			elif isinstance(statement, If):
				read(statement.cond)
				walk(statement.body)
				walk(statement.orelse)
			elif isinstance(statement, Declare):
				read(statement.init)
			elif isinstance(statement, (Assign, XorAssign)):
				read(statement.target)
				read(statement.value)
			elif isinstance(statement, Return):
				read(statement.value)

	walk(body)
	return indexed, declared


def test_every_array_the_program_names_is_one_a_renderer_resolves() -> None:
	"""A free array is a parameter or a file-scope table, and nothing else.

	The renderers divide the names three ways: an `Array` statement is a
	local, a name in `_C_SHARED` carries the codec's prefix, and the rest
	are parameters of the function being rendered. Nothing in either
	renderer refuses a fourth kind -- a table added to the program and
	left out of both sets renders as a bare identifier that neither
	backend defines, which is a compile error in C and a `NameError` in
	Python, a long way from the line that caused it.

	So the partition is asserted rather than the membership: every array
	the program indexes is accounted for by one of the three, in both
	programs. `evidence.md` calls this asserting the population -- the
	fourth cell is empty today and this is what notices when something
	arrives in it.
	"""
	for label, program, parameters in (
			("decoder", rs_decoder_program(255, 32, 0, 255), {"block"}),
			("encoder", rs_encoder_program(32, 223), {"data", "parity"})):
		indexed, declared = _program_arrays(program)

		# Liveness on `indexed` rather than on `declared`: the encoder
		# writes into a parameter and declares no local array at all, so
		# an empty `declared` is a fact about it and an empty `indexed`
		# would be the walk having read nothing.
		assert indexed, f"{label}: no arrays found; this is reading nothing"
		assert indexed >= declared, (
			f"{label}: {sorted(declared - indexed)} are declared and never "
			f"indexed")

		loose = indexed - declared - parameters - _C_SHARED
		assert not loose, (
			f"{label}: {sorted(loose)} are neither a local, a parameter nor a "
			f"shared table, so both renderers would emit an undefined name")

		assert _C_SHARED == _PY_SHARED, (
			"the two renderers disagree about which arrays are file-scope "
			"tables, so one of them would emit an undefined name")


# -- the Berlekamp-Massey bound (26.465) ------------------------------------


def _shorter_codeword(message: bytes, roots: int) -> bytes:
	"""A block whose first `roots` syndromes vanish, by situ's own
	derivation rather than by a frozen array.

	Systematic encode against a generator built from `roots` roots, which
	is `rs_encoder_program` done in Python for a code situ does not
	declare. Derived rather than pinned because the point is the SHAPE --
	leading syndromes that vanish -- and a hard-coded block would stop
	having that shape the moment a parameter moved, while still passing.
	"""
	exp, log = gf_tables(256, 0x11D)
	generator = list(reversed(
		rs_generator_coefficients(roots, 0, exp, log, 255)))

	def mul(a: int, b: int) -> int:
		return 0 if a == 0 or b == 0 else exp[log[a] + log[b]]

	parity = [0] * roots
	for byte in message:
		feedback = byte ^ parity[0]
		for j in range(roots - 1):
			parity[j] = parity[j + 1] ^ mul(feedback, generator[roots - 1 - j])
		parity[roots - 1] = mul(feedback, generator[0])

	return bytes(message) + bytes(parity)


def test_a_block_whose_leading_syndromes_vanish_is_refused(
		kernel_python: dict[str, object]) -> None:
	"""The register length Berlekamp-Massey finds is bounded, or it reads
	off the end of the locator.

	`locator` is `half + 1` long and the inner loop reads `locator[j]` for
	`j` up to `degree`, while the refusal for `degree > half` came AFTER
	the loop -- so an iteration that raised the degree above `half` was
	followed by one that read past the array. Measured as a stack buffer
	over-read under AddressSanitizer in the generated C, from a 64-byte
	input, and present since the decoder was written.

	The blocks that reach it are not random: 0 of 4000 random 64-byte
	blocks trigger it and 300 of 300 codewords of RS(64,60) do, which is
	why fuzzing never found it and why it is trivial for somebody who
	knows the code to construct. A block whose leading syndromes vanish
	is exactly a codeword of a shorter Reed-Solomon code.

	The bound is checked where the degree changes now, so the read cannot
	happen rather than being detected afterwards. Every correctable block
	is unaffected: a word within `t` errors never drives the degree above
	`t`, which the oracle cases above assert from the other side.
	"""
	decode = kernel_python["reed_solomon_64_56_decode"]

	for roots in (4, 5, 6):
		message = bytes((i * 31 + roots) & 0xFF for i in range(64 - roots))
		block   = _shorter_codeword(message, roots)
		assert len(block) == 64

		assert decode(bytearray(block)) == -1, (  # type: ignore[operator]
			f"a codeword of RS(64,{64 - roots}) was accepted by the "
			f"RS(64,56) decoder rather than refused")


# -- the third rendering (26.462's third differential) ----------------------


#: Rust is compiled and run rather than read, for the reason C is: a
#: generated body that parses has demonstrated nothing about what it
#: computes. `-D warnings` is not tidiness here -- it is what holds the
#: renderer's spelling decisions in place, `unused_parens` and
#: `unused_mut` being the lints a wrong one trips -- and overflow checks
#: are what turn an index the program promised was in range into an
#: abort rather than into a wrong answer.
RUSTC = shutil.which("rustc")

#: One driver and one compile, reading a case per line and writing a
#: result per line. Every case below is chosen in Python beside the
#: oracle rather than duplicated in Rust: a second copy of the case
#: generation would have to agree with this one before either proved
#: anything, which is `evidence.md`'s two documents and one witness.
_RUST_DRIVER = """#[path = "unit.rs"] mod unit;
use unit::*;
use std::io::{{self, BufRead, Write}};

fn unhex(text: &str) -> Vec<u8> {{
\t(0..text.len() / 2)
\t\t.map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
\t\t.collect()
}}

fn hex(bytes: &[u8]) -> String {{
\tbytes.iter().map(|b| format!("{{:02x}}", b)).collect()
}}

fn main() {{
\tlet input = io::stdin();
\tlet mut output = io::stdout();

\tfor line in input.lock().lines() {{
\t\tlet line = line.unwrap();
\t\tlet mut field = line.split(' ');
\t\tlet operation = field.next().unwrap();
\t\tlet codec = field.next().unwrap();
\t\tlet mut bytes = unhex(field.next().unwrap());
\t\tlet room: usize = field.next().unwrap().parse().unwrap();

\t\tlet answer = match (operation, codec) {{
{arms}
\t\t\t_ => panic!("unknown case"),
\t\t}};
\t\twriteln!(output, "{{}}", answer).unwrap();
\t}}
}}
"""


def _rust_driver() -> str:
	"""The driver's match arms, built from `RS_CASES` so the codec names
	live in one place rather than in a Rust string as well."""
	arms = []
	for name, _n, _k in RS_CASES:
		arms.append(
			f'\t\t\t("E", "{name}") => {{\n'
			f"\t\t\t\tlet mut parity = vec![0u8; room];\n"
			f"\t\t\t\tlet wrote = {name}_encode(&bytes, &mut parity);\n"
			f'\t\t\t\tformat!("{{}} {{}}", wrote, hex(&parity))\n'
			f"\t\t\t}}")
		arms.append(
			f'\t\t\t("D", "{name}") => {{\n'
			f"\t\t\t\tlet result = {name}_decode(&mut bytes);\n"
			f'\t\t\t\tformat!("{{}} {{}}", result, hex(&bytes))\n'
			f"\t\t\t}}")
	return _RUST_DRIVER.format(arms="\n".join(arms))


@pytest.fixture(scope="module")
def kernel_rust(tmp_path_factory: pytest.TempPathFactory) -> Path:
	"""The generated Rust, compiled once, as a program that answers cases.

	Module-scoped because rustc over the whole generated module is slow
	enough that a compile per test would be this file's whole cost, and
	the answers are a function of the binary rather than of the test.
	"""
	if RUSTC is None:
		pytest.skip("no rustc; the Rust rendering was neither built nor run")

	kernels = ROOT / "std" / "kernels.situ"
	source  = parse(Source(str(kernels), kernels.read_text(encoding="ascii")))

	root = tmp_path_factory.mktemp("kernel-rust")
	(root / "unit.rs").write_text(
		generate_rs_derived.generate(source, "kernels"), encoding="ascii")
	# An `lz77` decoder answers the runtime's `Result` (26.1532).
	(root / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(root / "main.rs").write_text(
		"#[allow(dead_code)]\nmod situ_rt;\n" + _rust_driver(),
		encoding="ascii")

	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings",
		 "-C", "opt-level=s", "-C", "overflow-checks=yes",
		 "-o", str(root / "run"), str(root / "main.rs")],
		capture_output=True, text=True)
	# The compiler's own words rather than the exit status: a generated
	# body that will not build says which line and why, where a bare
	# "exit 1" is what three runs of diagnosing this from a distance
	# cost (26.87).
	assert built.returncode == 0, built.stderr
	return root / "run"


def _ask_rust(driver: Path, cases: list[str]) -> list[str]:
	"""One process for the whole batch, one answer per case, in order."""
	ran = subprocess.run([str(driver)], input="\n".join(cases) + "\n",
	                     capture_output=True, text=True)
	assert ran.returncode == 0, ran.stderr
	answers = ran.stdout.splitlines()
	assert len(answers) == len(cases), (
		f"asked for {len(cases)} answers and got {len(answers)}")
	return answers


def _rust_encode(driver: Path, name: str, messages: list[bytes],
		nroots: int) -> list[tuple[int, bytes]]:
	"""What Rust returns and what it wrote, for each message."""
	answers = _ask_rust(driver,
	                    [f"E {name} {data.hex()} {nroots}" for data in messages])
	return [(int(answer.split(" ")[0]), bytes.fromhex(answer.split(" ")[1]))
	        for answer in answers]


def _rust_decode(driver: Path, name: str,
		blocks: list[bytes]) -> list[tuple[int, bytes]]:
	"""What Rust returns and what it left in the block, for each block."""
	answers = _ask_rust(driver,
	                    [f"D {name} {block.hex()} 0" for block in blocks])
	return [(int(answer.split(" ")[0]), bytes.fromhex(answer.split(" ")[1]))
	        for answer in answers]


@pytest.mark.skipif(not have("reedsolo"),
                    reason="no reedsolo; the Reed-Solomon oracle did not run")
@pytest.mark.parametrize("name,n,k", RS_CASES,
                         ids=[case[0] for case in RS_CASES])
def test_the_rust_reed_solomon_matches_reedsolo(
		name: str, n: int, k: int, kernel_rust: Path) -> None:
	"""The third rendering, held to the same outside implementation.

	The same argument as the Python case above, and it is the argument
	rather than a repeat: three backends render one program, so they
	agree with each other by construction and a program that is wrong is
	wrong in all three at once. `reedsolo` shares nothing with any of
	them.
	"""
	nroots = n - k
	limit  = nroots // 2

	random.seed(20260923)
	messages = [bytes(random.randrange(256) for _ in range(k))
	            for _trial in range(4)]

	blocks = []
	for data, (wrote, parity) in zip(messages,
	                                 _rust_encode(kernel_rust, name, messages,
	                                              nroots)):
		assert wrote == nroots, (
			f"{name}: Rust wrote {wrote} parity symbols, not {nroots}")
		assert parity == _reedsolo_parity(data, nroots), (
			f"{name}: Rust and reedsolo disagree about the parity")
		blocks.append(data + parity)

	damaged = []
	for block in blocks:
		copy = bytearray(block)
		for spot in random.sample(range(n), limit):
			copy[spot] ^= 0xFF
		damaged.append(bytes(copy))

	for whole, (result, got) in zip(blocks,
	                                _rust_decode(kernel_rust, name, damaged)):
		assert result == limit, (
			f"{name}: Rust corrected {result} of {limit} damaged symbols")
		assert got == whole, f"{name}: Rust recovered a different block"


@pytest.mark.parametrize("name,n,k", RS_CASES,
                         ids=[case[0] for case in RS_CASES])
def test_rust_and_python_render_the_same_reed_solomon(
		name: str, n: int, k: int, kernel_rust: Path,
		kernel_python: dict[str, object]) -> None:
	"""One program, a third renderer, and the answer has to be the same one.

	What this can see and the oracle above cannot is damage past `t`,
	where the right answer is undefined and `reedsolo` is entitled to
	differ -- but two renderings of one program are not. A refusal is a
	verdict, and both must reach it.

	It is also where the renderer's own decisions show. An inclusive
	bound rendered half-open, a step-2 loop rendered as step 1, or a
	subtraction that underflows are all correct-looking on a clean block
	and wrong here: rendering the Forney derivative loop as step 1
	miscorrects from two errors upward and leaves the clean case green,
	which is how this was seen to fail.
	"""
	py_encode = kernel_python[f"{name}_encode"]
	py_decode = kernel_python[f"{name}_decode"]
	nroots = n - k

	random.seed(20260924)
	counts   = list(range(0, nroots // 2 + 3))
	messages = [bytes(random.randrange(256) for _ in range(k))
	            for _ in counts]

	damaged: list[bytes] = []
	for data, errors, (wrote, parity) in zip(
			messages, counts,
			_rust_encode(kernel_rust, name, messages, nroots)):
		theirs = bytearray(nroots)
		assert wrote == py_encode(data, theirs), (  # type: ignore[operator]
			f"{name}: the two renderings disagree about what encode returns")
		assert parity == bytes(theirs), (
			f"{name}: the two renderings disagree about the parity")

		block = bytearray(data + bytes(theirs))
		for spot in random.sample(range(n), errors):
			block[spot] ^= 0xFF
		damaged.append(bytes(block))

	for errors, given, (result, got) in zip(
			counts, damaged, _rust_decode(kernel_rust, name, damaged)):
		theirs = bytearray(given)
		mine   = py_decode(theirs)  # type: ignore[operator]
		assert result == mine, (
			f"{name}: Rust returned {result} and Python {mine} for {errors} "
			f"damaged symbols")
		assert got == bytes(theirs), (
			f"{name}: the two renderings left different bytes in the block "
			f"after {errors} damaged symbols")


def test_the_rust_decoder_refuses_the_blocks_the_others_refuse(
		kernel_rust: Path, kernel_python: dict[str, object]) -> None:
	"""Two refusals the random cases above do not reach.

	A block of the wrong length is the one refusal the program states
	outright. A codeword of a shorter Reed-Solomon code is the one that
	drives the Berlekamp-Massey degree past `half` (26.465): 0 of 4000
	random 64-byte blocks reach it and 300 of 300 of these do, so it is
	constructed here rather than left to chance.

	Python is asked the same question in the same test rather than
	trusted to have been asked elsewhere -- a Rust refusal is only
	evidence of agreement if the other rendering still refuses too.
	"""
	decode = kernel_python["reed_solomon_64_56_decode"]

	lengths = [bytes(length) for length in (0, 63, 65)]
	shorter = [_shorter_codeword(
		bytes((i * 31 + roots) & 0xFF for i in range(64 - roots)), roots)
		for roots in (4, 5, 6)]

	answers = _rust_decode(kernel_rust, "reed_solomon_64_56",
	                       lengths + shorter)
	for block, (result, _got) in zip(lengths + shorter, answers):
		assert result == -1, (
			f"Rust accepted a {len(block)}-byte block every other rendering "
			f"refuses")

	for block in shorter:
		assert decode(bytearray(block)) == -1, (  # type: ignore[operator]
			"the Python rendering stopped refusing a shorter codeword, so "
			"the Rust cases above are no longer comparing two refusals")


def test_the_rust_encoder_refuses_a_parity_slice_too_short_to_hold_it(
		kernel_rust: Path) -> None:
	"""The one behaviour Rust has that C and Python cannot be asked for.

	C writes `nroots` bytes through a bare pointer, so a short buffer is
	an overflow nobody sees; Python indexes a `bytearray` and raises.
	Rust's slice is bounds-checked, which makes the same call a panic --
	an abort in `no_std` -- so the generated encoder refuses first and
	returns 0, which is already what it returns for a message of the
	wrong length.

	There is nothing to differential, so it is asserted from both sides.
	A guard checked only where it fires cannot be told from one that
	refuses everything.
	"""
	message = bytes(56)
	answers = _ask_rust(kernel_rust, [
		f"E reed_solomon_64_56 {message.hex()} {room}"
		for room in (0, 7, 8, 40)])
	wrote = [int(answer.split(" ")[0]) for answer in answers]

	assert wrote[:2] == [0, 0], (
		f"a parity slice shorter than 8 was accepted: {wrote[:2]}")
	assert wrote[2:] == [8, 8], (
		f"a parity slice long enough was refused: {wrote[2:]}")

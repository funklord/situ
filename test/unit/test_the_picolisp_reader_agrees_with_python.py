"""The PicoLisp backend's first slice reads what the Python backend reads
(26.1505).

Every corpus schema, every struct with a PicoLisp getter, random buffers:
each getter's value is compared with the generated Python's property, and
where PicoLisp emits a `validate` its verdict with Python's. PicoLisp is
the fifth reader, and the Python backend the witness it is held to here;
the four already agree among themselves (the differential).
"""
from __future__ import annotations

import importlib.util
import inspect
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway						# noqa: E402
from every_schema import load_schema				# noqa: E402
from situc.codegen import mangle				# noqa: E402
from situc.codegen.picolisp import generate			# noqa: E402
from situc.codegen.c.names import c_name				# noqa: E402
from situc.codegen.python.emit import py_name			# noqa: E402
from situc.codegen.c.vectors import parse_vectors		# noqa: E402
from situc.diagnostics import Source			# noqa: E402
from situc.traverse import argument_spelling, arguments, local_name	# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from situc.versions import described				# noqa: E402

PIL      = shutil.which("pil")
#: The corpus, and the schemas written to break readers: edges' shapes are
#: what a slice that reads the corpus has not yet been asked.
EXAMPLES = sorted((ROOT / "example").glob("*/*.situ")) \
	+ sorted((ROOT / "test" / "schema").glob("*.situ"))


def _python(schema: Path, out: Path) -> object:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(schema), "--out", str(out)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location(
		f"pl_witness_{schema.stem}", out / f"{schema.stem}.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _count_of(module: object, view: object, run: str) -> str:
	"""How many, or nothing of a message whose version has no such run."""
	try:
		return str(getattr(view, f"{py_name(run)}_count"))
	except getattr(module, "VersionError"):
		return ""


def _python_answers(module: object, struct: str, fields: list[str],
		validates: bool, data: bytes,
		arms: list[str] | None = None,
		runs: set[tuple[str, str]] | frozenset[tuple[str, str]] = frozenset(),
		counted: list[str] | None = None,
		values: list[str] | None = None,
		given: dict[str, int] | None = None,
		elsewhere: dict[str, bool] | None = None,
		says: bool = False) -> list[str] | None:
	cls = getattr(module, struct.replace("::", "_"))
	msg = getattr(module, "Message")(bytearray(data))
	try:
		if "length" in inspect.signature(cls.at).parameters:
			view = cls.at(msg, 0, len(data), **(given or {}))
		else:
			view = cls.at(msg, 0, **(given or {}))
	except Exception:					# noqa: BLE001
		return None			# no view: nothing for a getter to say
	said = []
	for field in fields:
		if (struct, field) in runs:
			try:
				held = " ".join(map(str, bytes(getattr(view, py_name(field)))))
			except getattr(module, "VersionError"):
				held = "NIL"
			except getattr(module, "BoundsError"):
				held = ""	# an arm longer than its variant's size (26.2092)
		else:
			try:
				read = getattr(view, py_name(field))
				# A `scaled` number is a pair, and its halves are asked
				# where nothing may fail (26.1645).
				held = (f"{read[0]} {read[1]}"
				        f" {getattr(view, py_name(field) + '_significand')}"
				        f" {getattr(view, py_name(field) + '_exponent')}"
				        if isinstance(read, tuple) else str(int(read)))
			except (getattr(module, "BoundsError"),
			        getattr(module, "ConstraintError"),
			        getattr(module, "VersionError")):
				# A varint cut short, or spelled longer than `minimal` lets;
				# an arm not selected, or not in the frame.
				held = "NIL"
		said.append(f"{field} {held}")
	for run in counted or []:
		# A count the schema states is no accessor in Python.
		if hasattr(cls, f"{py_name(run)}_count"):
			said.append(f"{run}:count {_count_of(module, view, run)}")
		for index in range(6):
			try:
				said.append(f"{run}:at {index}"
				            f" {getattr(view, py_name(run))(index)._at}")
			except Exception:				# noqa: BLE001
				# IndexError outside the count, BoundsError where the frame
				# does not hold the element: both are no element.
				said.append(f"{run}:at {index} -1")
	for run in values or []:
		if hasattr(cls, f"{py_name(run)}_count"):
			said.append(f"{run}:count {_count_of(module, view, run)}")
		# A run of varints is walked to an element, which may be cut short or
		# spelled too long where a number of one width is not (26.1998).
		walked = hasattr(cls, f"{run}_at")
		refuse = (IndexError, getattr(module, "VersionError"), *(
			(getattr(module, "BoundsError"), getattr(module, "ConstraintError"))
			if walked else ()))
		for index in range(6):
			try:
				value = getattr(view, f"{run}_at" if walked else py_name(run))
				said.append(f"{run}:value {index} {int(value(index))}")
			except refuse:
				said.append(f"{run}:value {index} NIL")
	for local in arms or []:
		try:
			said.append(f"{local} {getattr(view, py_name(local))._at}")
		except Exception:				# noqa: BLE001
			said.append(f"{local} -1")
	# Placed by `at`: Python hands out the bytes and says where beside them,
	# and raises where the message does not hold them (26.1586).
	for local, whole in (elsewhere or {}).items():
		try:
			# A struct is asked as one: its bytes alone are handed out where
			# they are fewer than it can be, and its view is not (26.1596).
			there = getattr(view, py_name(local) + ("_view" if whole else ""))
			said.append(f"{local} " + (
				str(getattr(view, f"{py_name(local)}_offset")) if whole
				else " ".join(map(str, bytes(there)))))
		except Exception:				# noqa: BLE001
			# A module imports the errors it raises, not their base.
			said.append(f"{local} -1")
	if validates:
		try:
			view.validate()
			said.append("validate 1")
		except Exception:				# noqa: BLE001
			said.append("validate 0")
	if says:
		named = {getattr(cls, one): one[4:].lower() for one in dir(cls)
		         if one.startswith("MSG_")}
		said.append("messages " + " ".join(named[one]
		                                   for one in view.messages()))
	return said


def _given(line: str, struct: str, values: list[int]) -> str:
	"""A line calling `struct`'s functions, with its parameters' values."""
	tail = "".join(f" {one}" for one in values) + ")"
	call = rf"\((situ_{struct}[_:][\w:]+) Msg"
	line = re.sub(call + r"\)", r"(\1 Msg 0" + tail, line)
	return re.sub(call + r" 0 (\d)\)", r"(\1 Msg 0 \2" + tail, line)


def _at_the_edge(module: object, struct: str, locals_: list[str],
		buffers: list[bytes]) -> list[bytes]:
	"""Each buffer whose arm Python hands out, cut to exactly where that
	arm ends and one byte short of it: an arm's extent decides only there,
	so a measure one byte long passed every buffer short of the edge."""
	cls = getattr(module, struct.replace("::", "_"))
	found: list[bytes] = []
	for data in buffers:
		try:
			if "length" in inspect.signature(cls.at).parameters:
				view = cls.at(getattr(module, "Message")(bytearray(data)), 0,
				              len(data))
			else:
				view = cls.at(getattr(module, "Message")(bytearray(data)), 0)
		except Exception:				# noqa: BLE001
			continue
		for local in locals_:
			try:
				held = getattr(view, py_name(local))
			except Exception:				# noqa: BLE001
				continue
			end = held._at + held._len
			found += [data[:end], data[:max(end - 1, 0)]]
	return found


def _planted(struct: object, rng: random.Random, least: int) -> list[bytes]:
	"""Buffers that select each arm: random bytes would almost never
	carry a case value where the discriminant sits, so an arm's selection,
	its floor and its frame were asked of nothing (26.1505). Every case of
	every variant whose discriminant is at a static offset, at lengths
	short of the arm, around it and past it."""
	found: list[bytes] = []
	layout = struct.layout					# type: ignore[attr-defined]
	by_name = {held.name: held for held in layout.placements}
	for variant in layout.placements:
		if variant.kind != "variant" or not variant.arm_cases:
			continue
		chooser = by_name.get(variant.discriminant or "")
		if chooser is None or chooser.offset_bits is None \
				or chooser.offset_bits % 8 or chooser.scalar is None \
				or chooser.scalar.bits % 8:
			continue
		at, width = chooser.offset_bits // 8, chooser.scalar.bits // 8
		little = str(getattr(chooser.endian, "value", chooser.endian)) \
			== "little"
		for arm in variant.arm_cases:
			if arm.value is None or not 0 <= arm.value < 1 << (8 * width):
				continue
			for size in (at + width, least, least + 3, least + 40):
				data = bytearray(rng.randrange(256)
				                 for _ in range(max(size, at + width)))
				data[at:at + width] = arm.value.to_bytes(
					width, "little" if little else "big")
				found.append(bytes(data))
	return found


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("schema", EXAMPLES, ids=lambda p: p.parent.name if p.parent.name != "schema" else p.stem)
def test_picolisp_reads_what_python_reads(schema: Path, tmp_path: Path) -> None:
	_reads_as_python(schema, tmp_path)


def _reads_as_python(schema: Path, tmp_path: Path) -> str:
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	# So that `py_name` spells a field called `at` as the module does.
	mangle.use(parsed, resolved)
	written  = generate(parsed, resolved, schema.stem).text
	# By the members its author declared, as it is written (26.1792).
	_, resolved = described(parsed, resolved)
	# What is there to ask, by name: a struct's parameters, which each of its
	# functions takes last, are given where it is called.
	text     = re.sub(r"(\(Msg At(?: I)?)(?: Arg_\w+)+\)", r"\1)", written)
	# A member whose name its struct's own function has, `size` beside
	# `situ_section_header_size`, takes a trailing `_` (26.1559).
	def pil(struct: str, member: str) -> str:
		moved = re.search(rf"(?m)^\(de situ_{struct}_{member}_[ :]", text)
		return f"situ_{struct}_{member}" + ("_" if moved else "")

	# By the schema's names, not by splitting the emitted ones: `ifd` and
	# `ifd_entry` are both structs, so `situ_ifd_entry_size` splits two ways.
	asked: dict[str, list[str]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			# A tlv region is a list of items, which
			# `test_picolisp_hands_out_a_regions_items` compares.
			if f"(de {pil(shape.name, placement.name)} (Msg At)" in text \
					and placement.kind != "tlv" \
					and placement.path == f"{shape.name}.{placement.name}" \
					and placement.type_name not in resolved.structs:
				asked.setdefault(shape.name, []).append(placement.name)
			# An arm that is one integer: its value where selected.
			local = c_name(local_name(shape, placement))
			if placement.path.count(".") == 2 and placement.kind == "field" \
					and placement.type_name not in resolved.structs \
					and f"(de {pil(shape.name, local)} (Msg At)" in text:
				asked.setdefault(shape.name, []).append(local)
	# A named value, which is computed (26.1986).
	for decl in parsed.structs():
		for let in decl.lets:
			if f"(de {pil(decl.name, let.name)} (Msg At)" in text:
				asked.setdefault(decl.name, []).append(let.name)
	# Placed by `at`: whether a struct, whose offset is asked, or bytes.
	elsewhere: dict[str, dict[str, bool]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			if f"(de {pil(shape.name, placement.name)}:place (Msg At)" in text \
					and placement.path == f"{shape.name}.{placement.name}":
				elsewhere.setdefault(shape.name, {})[placement.name] = \
					placement.type_name in resolved.structs
				if placement.name in asked.setdefault(shape.name, []):
					asked[shape.name].remove(placement.name)
	# Struct arms: an offset where selected, NIL where not.
	arms: dict[str, list[str]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			if placement.type_name not in resolved.structs \
					or placement.name in elsewhere.get(shape.name, {}):
				continue
			local = c_name(local_name(shape, placement))
			if f"(de {pil(shape.name, local)} (Msg At)" in text:
				arms.setdefault(shape.name, []).append(local)
				asked.setdefault(shape.name, [])
	# Byte runs, which carry a `_len` beside them: compared as bytes.
	# A run that is an arm is NIL where another is, and `:len` with it.
	armed = {(struct, field) for struct, fields in asked.items()
	         for field in fields
	         if f"(de {pil(struct, field)}:len (Msg At)" in text
	         and f"(de {pil(struct, field)}:read (Msg At)" not in text
	         and any((one.path.count(".") == 2 or one.since is not None)
	                 and c_name(local_name(resolved.structs[struct], one)) == field
	                 for one in resolved.structs[struct].layout.placements)}
	runs = {(struct, field) for struct, fields in asked.items()
	        for field in fields
	        if f"(de {pil(struct, field)}:len (Msg At)" in text
	        and f"(de {pil(struct, field)}:read (Msg At)" not in text}
	# Runs of structs: a count, and each element's offset or NIL.
	counted: dict[str, list[str]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			if f"(de {pil(shape.name, placement.name)}:at (Msg At I)" in text:
				counted.setdefault(shape.name, []).append(placement.name)
				asked.setdefault(shape.name, [])
	# Runs of integers wider than a byte: a count, and a value by index.
	values: dict[str, list[str]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			if f"(de {pil(shape.name, placement.name)}:value (Msg At I)" in text:
				values.setdefault(shape.name, []).append(placement.name)
				asked.setdefault(shape.name, [])
	# And a struct with a `validate` and no getter, a tlv region alone:
	# its verdict is asked, which protobuf's message was not (26.1672).
	for shape in resolved.structs.values():
		if f"(de situ_{shape.name}_validate (Msg At)" in text:
			asked.setdefault(shape.name, [])
	if not asked:
		pytest.skip("no member this slice reads")
	validates = {struct for struct in asked
	             if f"(de situ_{struct}_validate (Msg At)" in text}
	# And what each says of the message, by name (26.1631). A member of that
	# name has it where the struct has no rule.
	says = {struct for struct, names in asked.items()
	        if f"(de situ_{struct}_messages (Msg At)" in text
	        and "messages" not in names}
	(tmp_path / f"{schema.stem}.l").write_text(written, encoding="ascii")

	vectors: dict[str, list[bytes]] = {}
	listed = schema.with_suffix(".vectors")
	if listed.exists():
		for case in parse_vectors(Source(
				str(listed), listed.read_text(encoding="utf-8"))):
			if len(case.data) < 2000:
				vectors.setdefault(case.struct, []).append(bytes(case.data))
	rng     = random.Random(schema.stem)
	module  = _python(schema, tmp_path / "py")
	compared, landed = 0, 0
	drawn    = [one for one in fourway.cut_vectors(schema) if len(one) < 2000]
	for struct, fields in sorted(asked.items()):
		least = resolved.structs[struct].layout.size_bits // 8
		buffers = [bytes(rng.randrange(256) for _ in range(least + extra))
		           for extra in (0, 0, 1, 7, 33)]
		# Values a constraint pins are where `validate` turns, so plant
		# them: every buffer once with the pinned bytes the Python view
		# reads back as zero, as a closed check's edge.
		buffers += [bytes(least)]
		# Small numbers, so that a length lands inside the frame and what
		# stands behind its run is read: random ones overrun it, where every
		# reader answers zero and a wrong offset shows nothing.
		buffers += [bytes(rng.randrange(4) for _ in range(least + 12))
		            for _ in range(6)]
		buffers += _planted(resolved.structs[struct], rng, least)
		# And whole messages, each cut by a byte and with one changed: what
		# a run or a nested struct asks of its interior is asked of nothing
		# by bytes that fail before it.
		for whole in vectors.get(struct, []):
			at = rng.randrange(max(len(whole), 1))
			buffers += [whole, whole[:-1], whole + b"\0",
			            whole[:at] + bytes([rng.randrange(256)]) + whole[at + 1:]]
		# And what the four compiled readers and the walkers are asked: their
		# alphabets, and the schema's shortest vectors cut short.
		buffers += [fourway.draw(rng) for _ in range(12)] + drawn
		buffers += _at_the_edge(module, struct, arms.get(struct, []), buffers)
		lines = ["(load (opt))"]
		# A struct's parameters, small so that one counts what is there.
		wanted = arguments(resolved.structs[struct])
		handed = [[rng.randrange(6) for _ in wanted] for _ in buffers]
		for data, values_ in zip(buffers, handed):
			begun = len(lines)
			lines.append(f"(setq Msg '({' '.join(str(b) for b in data)}))")
			for field in fields:
				if (struct, field) in armed:
					lines.append(f'(prinl "{field} " (if ({pil(struct, field)}'
					             f':len Msg) (glue " " ({pil(struct, field)}'
					             ' Msg)) "NIL"))')
				elif (struct, field) in runs:
					lines.append(f'(prinl "{field} " (glue " "'
					             f' ({pil(struct, field)} Msg)))')
				elif f"(de {pil(struct, field)}:significand (Msg At)" in text:
					lines.append(f'(prinl "{field} " (if ({pil(struct, field)}'
					             f' Msg) (glue " " (append @ (list'
					             f' ({pil(struct, field)}:significand Msg)'
					             f' ({pil(struct, field)}:exponent Msg))))'
					             ' "NIL"))')
				else:
					lines.append(f'(prinl "{field} " (or ({pil(struct, field)}'
					             ' Msg) "NIL"))')
			for run in counted.get(struct, []):
				if hasattr(getattr(module, struct.replace("::", "_")), f"{py_name(run)}_count"):
					lines.append(f'(prinl "{run}:count " ({pil(struct, run)}'
					             ':count Msg))')
				for index in range(6):
					lines.append(f'(prinl "{run}:at {index} " (or'
					             f' ({pil(struct, run)}:at Msg 0 {index}) -1))')
			for run in values.get(struct, []):
				if hasattr(getattr(module, struct.replace("::", "_")), f"{py_name(run)}_count"):
					lines.append(f'(prinl "{run}:count " ({pil(struct, run)}'
					             ':count Msg))')
				for index in range(6):
					lines.append(f'(prinl "{run}:value {index} " (or'
					             f' ({pil(struct, run)}:value Msg 0 {index})'
					             ' "NIL"))')
			for local in arms.get(struct, []):
				lines.append(f'(prinl "{local} " (or ({pil(struct, local)}'
				             f' Msg) -1))')
			for local, placed in elsewhere.get(struct, {}).items():
				lines.append(f'(prinl "{local} " (if ({pil(struct, local)}'
				             + (f' Msg) ({pil(struct, local)} Msg) -1))' if placed else
				                f':len Msg) (glue " " ({pil(struct, local)}'
				                ' Msg)) -1))'))
			if struct in validates:
				lines.append(f'(prinl "validate " (if (situ_{struct}_validate'
				             f' Msg) 1 0))')
			if struct in says:
				lines.append(f'(prinl "messages " (glue " "'
				             f' (situ_{struct}_messages Msg)))')
			if wanted:
				lines[begun:] = [_given(line, struct, values_)
				                 for line in lines[begun:]]
			lines.append('(prinl "--")')
		lines.append("(bye)")
		(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
		                                  encoding="ascii")
		ran = subprocess.run([PIL or "pil", str(tmp_path / "drive.l"),
		                      str(tmp_path / f"{schema.stem}.l")],
		                     capture_output=True, text=True, timeout=120)
		assert ran.returncode == 0, ran.stderr[-2000:]
		blocks = ran.stdout.split("--\n")
		for data, values_, block in zip(buffers, handed, blocks):
			want = _python_answers(module, struct, fields, struct in validates,
			                       data, arms.get(struct, []), runs,
			                       counted.get(struct, []),
			                       values.get(struct, []),
			                       {argument_spelling(one.name, py_name): value
			                        for one, value in zip(wanted, values_)},
			                       elsewhere.get(struct), struct in says)
			if want is None:
				continue
			got  = [line.rstrip() for line in block.strip().split("\n")]
			want = [line.rstrip() for line in want]
			first = next((pair for pair in zip(got, want)
			              if pair[0] != pair[1]), (len(got), len(want)))
			assert got == want, (struct, data.hex(), first)
			compared += 1
			landed += any(line.startswith(f"{local} ") and line != f"{local} -1"
			              for local in elsewhere.get(struct, {}) for line in want)
	assert compared, "no buffer reached both readers"
	# A drawn schema lands one by chance: one counted from a holder, viewed
	# alone, is at an argument the buffers know nothing of (26.1618).
	assert not elsewhere or schema.stem in ("unit", "edges", "drawn") \
		or landed, "no buffer had a member where it was placed"
	return text


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_what_takes_no_bytes_moves_nothing(tmp_path: Path) -> None:
	"""A member `at` an offset and a `peek` take no bytes where they are
	written, and 1.03 read what follows one past a run that many bytes
	late. Nothing in the corpus has a peek at the end behind a run."""
	schema = tmp_path / "elsewhere.situ"
	schema.write_text("""target buffer;
endian big;
bit_order msb_first;
struct item { u16 a; }
struct bytes_at  { u8 n; u8 v[n]; u8 spot; u8   p[2] at spot; u8 tail; }
struct number_at { u8 n; u8 v[n]; u8 spot; u16  p    at spot; u8 tail; }
struct struct_at { u8 n; u8 v[n]; u8 spot; item p    at spot; u8 tail; }
struct two_given { parameter u8 wide [stream]; parameter u8 long [stream]; u8 v[long]; u16 w[wide]; u8 tail; }
struct gives     { u8 n; two_given(long = n, wide = 2) held; u8 k;
	variant b switch (k) { case 1: two_given(wide = k, long = n) one; default: u8 other; }
	u8 tail; }
struct sized     { u16 a; u8 b [max = 2]; }
struct measured  { u8 n; u8 v[n]; }
struct rest_sized    { u8 h; sized all[remaining]; }
struct rest_measured { u8 h; measured all[remaining]; }
struct holds_sized    { u8 k; rest_sized held; }
struct holds_measured { u8 k; variant b switch (k) { case 1: rest_measured one; case 2: rest_sized two; default: u8 other; } }
struct peeked    { u8 n; u8 v[n]; peek u8 last at end; u8 tail; }
struct ahead     { u8 n; u8 v[n]; peek u8 k;
	variant b switch (k) { case 1: u16 one; case 2: item two; default: u8 other; }
	u8 tail; }
struct ahead_bits { peek u3 major;
	variant b switch (major) { case 0: u8 one; case 1: item two; default: error; }
	u8 tail; }
""", encoding="ascii")
	_reads_as_python(schema, tmp_path)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_struct_that_holds_itself_is_bounded(tmp_path: Path) -> None:
	"""CBOR nests 64 deep by its schema. Each way down, at the bound and
	past it, is judged and measured as Python does -- and in time: a map
	whose key is a map measured the key twice a level, 2^64 times here."""
	schema = next(one for one in EXAMPLES if one.stem == "cbor")
	parsed = load_schema(schema)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "cbor").text
	(tmp_path / "cbor.l").write_text(text, encoding="ascii")
	module: Any = _python(schema, tmp_path / "py")
	runtime = sys.modules["situ_runtime"]
	ways = {"array": (b"\x81", b""), "tag": (b"\xc1", b""),
	        "key": (b"\xa1", b"\x00"), "open": (b"\x9f", b"\xff"),
	        "value": (b"\xa1\x00", b"")}
	cases = [open_ * deep + b"\x00" + close * deep
	         for open_, close in ways.values()
	         for deep in (1, 2, 14, 15, 16, 20, 21, 22, 30, 31, 32, 33, 34,
	                      62, 63, 64, 65, 66, 80)]
	cases += [case[:-1] for case in cases] + [case + b"\0" for case in cases]
	lines = [f"(prinl (if (situ_item_validate '({' '.join(map(str, case))})) 1 0)"
	         f' " " (situ_item:extent \'({" ".join(map(str, case))})))'
	         for case in cases]
	(tmp_path / "drive.l").write_text("\n".join([*lines, "(bye)"]) + "\n",
	                                  encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "cbor.l"),
	                      str(tmp_path / "drive.l")], capture_output=True,
	                     text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	want = []
	for case in cases:
		view = module.item.at(runtime.Message(bytearray(case)), 0, len(case))
		try:
			view.validate()
			held = 1
		except runtime.SituError:
			held = 0
		want.append(f"{held} {view._extent}")
	assert ran.stdout.split("\n")[:-1] == want
	assert {one[0] for one in want} == {"0", "1"}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_what_a_run_says_of_its_bytes_is_asked(tmp_path: Path) -> None:
	"""A class of bytes, and a struct the run holds, whose frame is the run:
	one that fills its frame ends there and not with the message. And a
	signature, which is bytes that have to be there."""
	schema = tmp_path / "said.situ"
	schema.write_text("""target buffer;
endian big;
struct pair   { u8 k [max = 2]; u8 v; }
struct pairs  { pair all[remaining]; }
struct named  { u8 n; u8 name[n] [chars = "\\x00-\\x01\\x03"]; u8 tail; }
struct ended  { u8 word[] until "\\x02" [chars = "\\x00\\x03"]; u8 tail; }
struct holder { u8 n; u8 body[n] [holds = pairs]; u8 tail; }
struct one    { u8 n; u8 body[n] [holds = pair]; u8 tail; }
struct signed { authenticated body { u8 n; u8 v[n]; }
	checksum u8 signature[4] covers(body); u8 tail [max = 2]; }
""", encoding="ascii")
	text = _reads_as_python(schema, tmp_path)
	for struct in ("named", "ended", "holder", "one", "signed"):
		assert f"(de situ_{struct}_validate" in text, struct


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_rule_is_asked_as_python_asks_it(tmp_path: Path) -> None:
	"""A `when ... refuse` is part of the verdict. Sums past 32 bits, a
	signed field, a remainder, two rules on one struct, one that only warns,
	and a rule over a field behind a run."""
	schema = tmp_path / "rules.situ"
	schema.write_text("""target buffer;
endian big;
bit_order msb_first;
enum kind : u8 { low = 1, high = 2, default = pass }
struct wide   { u32 a; u32 b; u32 total; }
struct signed { i8 d; u8 k; }
struct whole  { u8 n; u8 m; u3 x; u5 y; }
struct warned { u8 n; kind k; }
struct behind { u8 n; u8 v[n]; kind k; u8 last; }
struct outer  { u8 n; whole all[n]; behind held; }
when wide.a + wide.b > wide.total refuse over "past the total";
when signed.d * 2 - signed.k < 0 - 3 refuse below "below";
when whole.n % 3 != 0 refuse thirds "not in threes";
when !(whole.x == 0 || whole.y > 1) && (whole.m & 1) == 1 refuse odd "odd";
when warned.n > 1 warn many "many";
when behind.k == kind.low && behind.last != 0 refuse low "low with more";
""", encoding="ascii")
	text = _reads_as_python(schema, tmp_path)
	for struct in ("wide", "signed", "whole", "warned", "behind", "outer"):
		assert f"(de situ_{struct}_validate" in text, struct


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("order, entries", [
	(0x4D4D, ["0001 0003 00000002 1234 5678", "0001 0004 00000001 89abcdef"]),
	(0x4949, ["0100 0300 02000000 3412 7856", "0100 0400 01000000 efcdab89"]),
], ids=["big", "little"])
def test_an_arm_of_numbers_in_a_markers_order(tmp_path: Path, order: int,
		entries: list[str]) -> None:
	"""TIFF's entry holds `u16 shorts[2]` or `u32 long`, in the order the
	file's marker states; PicoLisp read no arm of numbers wider than a byte
	and no arm in a marker's order (26.1641); fuzznet's EXIF, whose entry
	is this and no more, had no `validate` for it. Each value as Python's."""
	from situc.codegen.picolisp import generate as pil_generate
	schema = ROOT / "example" / "tiff" / "tiff.situ"
	parsed = load_schema(schema)
	text = pil_generate(parsed, resolve(parsed, solve(parsed)), "tiff").text
	assert "(de situ_ifd_entry_value_shorts:value" in text
	(tmp_path / "tiff.l").write_text(text, encoding="ascii")
	module: Any = _python(schema, tmp_path / "py")
	messages = [bytes.fromhex(one) for one in entries]
	lines = ["(load (opt))"]
	for data in messages:
		lines.append(f"(setq Msg '({' '.join(map(str, data))}))")
		lines.append("(prinl (glue \" \" (list"
		             + "".join(f" (or (situ_ifd_entry_value_shorts:value Msg 0"
		                       f" {at} 0 {order}) \"-\")" for at in (0, 1))
		             + f" (or (situ_ifd_entry_value_long Msg 0 0 {order})"
		             " \"-\"))))")
	lines.append("(bye)")
	(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
	                                  encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "drive.l"),
	                      str(tmp_path / "tiff.l")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-1000:]
	for data, line in zip(messages, ran.stdout.splitlines(), strict=True):
		view = module.ifd_entry.at(module.Message(bytearray(data)), 0,
		                           arg_tiff_file_start=0, arg_order=order)
		def said(read: "Callable[[], Any]") -> str:
			try:
				return str(int(read()))
			except Exception:				# noqa: BLE001
				return "-"			# another arm, as PicoLisp's NIL
		want = [said(lambda: view.value_shorts(0)),
		        said(lambda: view.value_shorts(1)),
		        said(lambda: view.value_long)]
		assert line.split(" ") == want, (data.hex(), line, want)
		assert "-" in want and want != ["-"] * 3


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_size_sums_and_shifts_by_a_field(tmp_path: Path) -> None:
	"""A size that adds up a run, Ogg's `body[sum(lacing)]`, or shifts by
	a field, GIF's `local_table * (2 << table_size)` colours, was one
	PicoLisp could not state, and neither struct had a `validate`
	(26.1639). Read as Python reads them."""
	for name, struct in (("ogg", "page"), ("gif", "image")):
		where = tmp_path / name
		where.mkdir()
		text = _reads_as_python(ROOT / "example" / name / f"{name}.situ",
		                        where)
		assert f"(de situ_{struct}_validate (Msg At)" in text, name


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_size_masks_and_divides_a_whole_field(tmp_path: Path) -> None:
	"""Each member a size reads is held to 2^31 - 1, and a mask, a shift
	right, a quotient or a remainder of one was taken of the held value: bit
	31 of a `u32` was never set, and `w % 5` of 0xFFFFFFFF was 2, not 0
	(26.1913). Messages as long as the size says, and one byte short."""
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\nconst FIVE = 5;\n"
	                  "struct bit  { u32 w; u8 a[(w >> 31) * 3]; u8 z; }\n"
	                  "struct mask { u32 w; u8 a[(w & 0x80000001) >> 30]; u8 z; }\n"
	                  "struct rest { u32 w; u8 a[w % FIVE + 1]; u8 z; }\n"
	                  "struct part { u64 w; u8 a[w / 0x4000000000000000]; u8 z; }\n",
	                  encoding="ascii")
	top = bytes.fromhex("80000000")
	_verdicts_as_python(schema, tmp_path, {
		"bit":  [top + bytes(4), top + bytes(3), bytes(5)],
		"mask": [top + bytes(3), top + bytes(2), bytes(5)],
		"rest": [bytes.fromhex("ffffffff") + bytes(2),
		         bytes.fromhex("ffffffff") + bytes(1), top + bytes(5),
		         top + bytes(4)],
		"part": [bytes.fromhex("ffffffffffffffff") + bytes(4),
		         bytes.fromhex("ffffffffffffffff") + bytes(3)]})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_hands_its_elements_their_arguments(tmp_path: Path) -> None:
	"""pcap's records take the file's byte order, and each measures itself:
	the walk called `:extent` with the message alone, so the run was
	declined (26.1638). Measured with the order handed, and read as Python
	reads it."""
	text = _reads_as_python(ROOT / "example" / "pcap" / "pcap.situ",
	                        tmp_path)
	assert "(situ_record:extent M O " in text
	assert "(de situ_pcap_validate (Msg At)" in text


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_counted_run_of_nothing_is_whole(tmp_path: Path) -> None:
	"""An element whose size its argument makes nought: a font's kerning
	pairs carry as many numbers as their format has bits, and one with no
	bit was refused where every other reader takes it (26.1925)."""
	schema = tmp_path / "unit.situ"
	schema.write_text("""target buffer;
endian big;
struct value { parameter u16 format [stream]; i16 words[popcount(format)]; }
struct each { parameter u16 format [stream];
	u16 count; value(format = format) values[count]; u8 after; }
struct last { parameter u16 format [stream];
	u16 count; value(format = format) values[count]; }
""", encoding="ascii")
	_reads_as_python(schema, tmp_path)
	# And where the frame ends at the run, which every reader refuses.
	schema.write_text("""target buffer;
endian big;
struct rest { u8 all[remaining]; }
struct two  { rest runs[2]; }
""", encoding="ascii")
	(tmp_path / "again").mkdir()
	_reads_as_python(schema, tmp_path / "again")


CARRIED = {
	"beside":  "struct t { u8 k; each(f = k) e; u8 z; }",
	"a_run":   "struct t { u8 k; each(f = k) e[k]; u8 z; }",
	"fixed":   "struct t { alone e[2]; u8 z; }",
	"an_arm":  "struct t { u8 k; variant v switch (k) {"
	           " case 0: each(f = 0) a; case 1: alone b; default: error; }"
	           " u8 z; }",
	"placed":  "struct t { u8 k; u8 p; each(f = k) e at p; alone g at k; }",
	"windowed": "struct t { u8 k; u8 n; variant v[n] switch (k) {"
	           " case 0: each(f = 0) a; case 1: alone b; default: error; }"
	           " u8 z; }",
	"held":    "struct t { u8 n; u8 b[n] [holds = alone]; u8 z; }",
}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("name", CARRIED)
def test_a_run_of_nothing_in_a_carried_struct_ends_there(name: str,
		tmp_path: Path) -> None:
	"""An empty element is refused where its frame has ended, and a carried
	struct's frame is its own bytes: PicoLisp asked it of the whole message,
	and took what the others refuse (26.1925)."""
	schema = tmp_path / "unit.situ"
	schema.write_text("""target buffer;
endian big;
struct value { parameter u16 f [stream]; i16 w[popcount(f)]; }
struct each  { parameter u16 f [stream]; u8 count; value(f = f) values[count]; }
struct alone { u8 f; value(f = f) values[2]; }
""" + CARRIED[name] + "\n", encoding="ascii")
	rng    = random.Random(3)
	frames = ["00 01 00", "01 00 00", "00 00 00 00", "01 01 00 00 00",
	          "03 00 00 00 00", "02 00 00 00 00 00 00", "01 02 00 00"]
	frames += [" ".join(f"{rng.choice([0, 0, 0, 1, 2, 3]):02x}"
	                    for _ in range(rng.randrange(1, 9)))
	           for _ in range(60)]
	schema.with_suffix(".vectors").write_text("".join(
		f"t case{at} {frame}\n" for at, frame in enumerate(frames)),
		encoding="ascii")
	_reads_as_python(schema, tmp_path)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_switch_computes_with_a_comparison(tmp_path: Path) -> None:
	"""A comparison in a sum is 1 or 0, where it is T or NIL (26.1966)."""
	schema = tmp_path / "unit.situ"
	schema.write_text("""target buffer;
endian big;
struct none { }
struct t {
	u8 a;
	u8 b;
	let u64 one = a == 1;
	let u64 either = (one != 0) + ((b & 3) == 3) != 0;
	variant v switch (either) { case 0: none n; default: u16 x; }
	variant w switch ((a > 1) * 2 + (b > 1)) {
		case 0: none m;
		case 1: u8 c;
		case 2: u16 d;
		default: u8 e[3];
	}
	u8 z;
}
""", encoding="ascii")
	rng = random.Random(5)
	schema.with_suffix(".vectors").write_text("".join(
		f"t case{at} " + " ".join(f"{rng.choice([0, 1, 1, 2, 3, 7]):02x}"
		for _ in range(rng.randrange(2, 9))) + "\n" for at in range(80)),
		encoding="ascii")
	_reads_as_python(schema, tmp_path)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_kind_peeked_behind_whitespace_is_read(tmp_path: Path) -> None:
	"""A `skip` member was one PicoLisp could not place, so JSON's value
	and an s-expression, which peek their kind behind whitespace, had no
	arm, no extent and no `validate` (26.1643). The lead is counted where
	the member starts, a run ended by `)` looks past an element's lead,
	and an escaped quote is content: read as Python reads them."""
	where = tmp_path / "sexpr"
	where.mkdir()
	text = _reads_as_python(ROOT / "example" / "sexpr" / "sexpr.situ", where)
	for struct in ("sexpr", "list", "text", "symbol"):
		assert f"(de situ_{struct}_validate (Msg At)" in text, struct
	# What Python answers of each, and the lead is what decides them.
	module: Any = _python(ROOT / "example" / "sexpr" / "sexpr.situ",
	                      tmp_path / "py")
	cases = [b" (a )", b'(a "x\\"y")', b"\t(a(b))", b"( a", b"  "]
	lines = ["(load (opt))"]
	for data in cases:
		lines += [f"(setq Msg '({' '.join(map(str, data))}))",
		          '(prinl (situ_sexpr:extent Msg) " "'
		          ' (if (situ_sexpr_validate Msg) 1 0) " "'
		          ' (situ_list_items:count Msg (situ_lead Msg 0'
		          " '(32 9 13 10))))"]
	lines.append("(bye)")
	(where / "drive.l").write_text("\n".join(lines) + "\n", encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(where / "drive.l"),
	                      str(where / "sexpr.l")],
	                     capture_output=True, text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	want = []
	for data in cases:
		view = module.sexpr.at(module.Message(bytearray(data)), 0, len(data))
		try:
			view.validate()
			valid = 1
		except Exception:				# noqa: BLE001
			valid = 0
		lead = len(data) - len(data.lstrip(b" \t"))
		items = (module.list.at(module.Message(bytearray(data)), lead,
		                        len(data) - lead).items_count
		         if data[lead:lead + 1] == b"(" else 0)
		want.append(f"{view._extent} {valid} {items}")
	assert ran.stdout.split() == " ".join(want).split()
	# `(a )` is one item: the space is the lead of the `)`.
	assert want[:3] == [f"{len(cases[0])} 1 1", f"{len(cases[1])} 1 2",
	                    f"{len(cases[2])} 1 2"]
	where = tmp_path / "json"
	where.mkdir()
	text = _reads_as_python(ROOT / "example" / "json" / "json.situ", where)
	# The value is measured and validated, its number and its string too.
	assert "(de situ_value:extent (Msg At)" in text
	assert "(de situ_value_body_as_number (Msg At)" in text
	assert "(de situ_text_validate (Msg At)" in text


#: JSON numbers at the edges of what `parse_scaled` and `[leading_zeros =
#: refused]` take: the significand at i64's ends and one past, by digits
#: and by a fraction; the power of ten at 32 bits and one past, and the
#: exponent where its reading stops; the spellings the grammar refuses.
EDGE_NUMBERS = [
	b"0", b"-0", b"1e3", b"1E+3", b"1e-3", b"0e0", b"-0e3", b"0.1", b"-0.5",
	b"1.50", b"12.5", b"-3.25e2", b"01", b"00.5", b"-01", b"0.05",
	b"9223372036854775807", b"9223372036854775808",
	b"-9223372036854775808", b"-9223372036854775809",
	b"0.9223372036854775807", b"0.9223372036854775808",
	b"1e1000000000", b"1e10000000000", b"1e2147483647", b"1e2147483648",
	b"0.1e-2147483647", b"0.1e-2147483648",
	b"1.", b".5", b"-", b"", b"1e", b"1e+", b"+1", b"1x", b"1e+-3", b"--1",
	b" 12 ", b"\n-0.0e0\t", b"1 2", b"12,", b"7}", b"-1]",
]


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_json_number_reads_as_python_reads_it(tmp_path: Path) -> None:
	"""A `scaled` number was digits PicoLisp measured and did not read, so
	JSON's number and every struct holding one had no `validate` (26.1645).
	Its significand and power of ten, and the verdict, are Python's at
	each edge the grammar and the two ranges have."""
	schema = ROOT / "example" / "json" / "json.situ"
	parsed = load_schema(schema)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "json").text
	for struct in ("value", "object", "array", "members", "member",
	               "elements", "element", "number"):
		assert f"(de situ_{struct}_validate (Msg At)" in text, struct
	(tmp_path / "json.l").write_text(text, encoding="ascii")
	module: Any = _python(schema, tmp_path / "py")
	lines = ["(load (opt))"]
	for data in EDGE_NUMBERS:
		lines += [f"(setq Msg '({' '.join(map(str, data))}))",
		          '(prinl (if (situ_number_value Msg) (glue " " @) "NIL") " "'
		          ' (situ_number_value:significand Msg) " "'
		          ' (situ_number_value:exponent Msg) " "'
		          ' (if (situ_number_validate Msg) 1 0) " "'
		          ' (if (situ_value_validate Msg) 1 0))']
	lines.append("(bye)")
	(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
	                                  encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "drive.l"),
	                      str(tmp_path / "json.l")],
	                     capture_output=True, text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	want = []
	for data in EDGE_NUMBERS:
		view = module.number.at(module.Message(bytearray(data)), 0, len(data))
		try:
			pair = "{} {}".format(*view.value)
		except module.ConstraintError:
			pair = "NIL"
		said = [pair, str(view.value_significand), str(view.value_exponent)]
		for one in (view, module.value.at(module.Message(bytearray(data)),
		                                  0, len(data))):
			try:
				one.validate()
				said.append("1")
			except Exception:				# noqa: BLE001
				said.append("0")
		want.append(" ".join(said))
	got = ran.stdout.rstrip("\n").split("\n")
	assert len(got) == len(want)
	for data, mine, theirs in zip(EDGE_NUMBERS, got, want):
		assert mine == theirs, data
	# And Python is right where it is easy to say so, which keeps the two
	# from agreeing on nothing.
	answers = dict(zip(EDGE_NUMBERS, want))
	assert answers[b"0"] == "0 0 0 0 1 1"
	assert answers[b"-3.25e2"] == "-325 0 -325 0 1 1"
	assert answers[b"0.9223372036854775807"].startswith("9223372036854775807 -19")
	for refused in (b"01", b"9223372036854775808", b"0.9223372036854775808",
	                b"1e2147483648", b"1e10000000000", b"+1", b".5"):
		assert answers[refused].endswith(" 0 0"), refused


#: Integer text numbers at their edges (26.1647), a struct for each shape
#: Python's parsers take: every radix, the type's maximum and one past it,
#: leading zeros where they are refused and where not, both cases above
#: ten, the sign spellings, a `[padded]` field's, and no digits at all.
TEXT_NUMBERS = """\
target buffer;
endian big;
bit_order msb_first;

struct dec      { decimal u16  v until "," max 24; }
struct dec_min  { decimal u16  v until "," max 24 [minimal]; }
struct ranged   { decimal u8   v until "," max 24 [min = 10, max = 200]; }
struct hexed    { hex u32      v until "," max 24; }
struct upper    { hex u32      v until "," max 24 [hex_case = upper]; }
struct lower    { hex u32      v until "," max 24 [minimal]; }
struct no_zero  { hex u32      v until "," max 24 [leading_zeros = refused]; }
struct plus     { decimal u16  v until "," max 24 [plus_sign]; }
struct negative { decimal i16  v until "," max 24 [minimal]; }
struct signs    { decimal i16  v until "," max 24 [plus_sign, negative_zero]; }
struct wide     { hex u32      v[8]; }
struct padded   { octal u32    v[8] [padded]; }
struct narrow   { decimal u3   v[1]; }
struct counted  { u8 n; decimal u32 v[n] [minimal]; }
struct rest     { decimal u32  v[remaining] [minimal, max = 4000000000]; }
"""

DELIMITED = [
	b"0", b"00", b"007", b"7", b"65535", b"65536", b"200", b"201", b"9",
	b"10", b"255", b"256", b"ffffffff", b"FFFFFFFF", b"100000000", b"aB",
	b"Ab", b"ab", b"0a", b"0A", b"0x10", b"g", b"-0", b"-00", b"-1", b"-007",
	b"-32768", b"-32769", b"32767", b"32768", b"+5", b"+05", b"+-5", b"+",
	b"+0", b"-", b"--1", b"", b" 1", b"1 ", b"1_0", b"\xd9\xa3",
	b"99999999999999999999", b"18446744073709551616",
]
WIDE = [
	b"0000ffff", b"FFFFFFFF", b"ffffffff", b"00000000", b"0000000g",
	b"  0000ff", b"0000ff  ", b"-0000001", b"+0000001", b"0x00ffff",
]
PADDED = [
	b"0000644\0", b"0000644 ", b"000644\0 ", b"00006 4\0", b"\0" * 8,
	b" " * 8, b"77777777", b"00000008", b"0000000x", b"\x00000644\x00",
	b"7\0\0\0\0\0\0\0",
]


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_text_number_reads_as_python_reads_it(tmp_path: Path) -> None:
	"""An integer written in digits was measured here and never read, so
	no struct holding one had a `validate`, cpio's and ustar's headers
	among them (26.1647). The value, NIL where Python's property raises,
	and the verdict are Python's at each edge."""
	schema = tmp_path / "digits.situ"
	schema.write_text(TEXT_NUMBERS, encoding="ascii")
	parsed = load_schema(schema)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "digits").text
	cases: list[tuple[str, bytes]] = []
	for struct in ("dec", "dec_min", "ranged", "hexed", "upper", "lower",
	               "no_zero", "plus", "negative", "signs"):
		cases += [(struct, one + b",") for one in DELIMITED]
		# And one the frame ends, which `validate` refuses.
		cases.append((struct, b"12"))
	cases += [("wide", one) for one in WIDE]
	cases += [("padded", one) for one in PADDED]
	cases += [("narrow", bytes([one])) for one in b"0789aA-"]
	for one in (b"", b"0", b"7", b"07", b"4294967295", b"4294967296", b"1x"):
		cases += [("counted", bytes([len(one)]) + one),
		          ("counted", bytes([len(one) + 1]) + one)]
		cases.append(("rest", one))
	cases.append(("rest", b"4000000000"))
	cases.append(("rest", b"4000000001"))
	for struct in {struct for struct, _ in cases}:
		assert f"(de situ_{struct}_v (Msg At)" in text, struct
		assert f"(de situ_{struct}_validate (Msg At)" in text, struct
	(tmp_path / "digits.l").write_text(text, encoding="ascii")
	module: Any = _python(schema, tmp_path / "py")
	lines = ["(load (opt))"]
	for struct, data in cases:
		lines += [f"(setq Msg '({' '.join(map(str, data))}))",
		          f'(prinl (or (situ_{struct}_v Msg) "NIL") " "'
		          f' (if (situ_{struct}_validate Msg) 1 0))']
	lines.append("(bye)")
	(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
	                                  encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "drive.l"),
	                      str(tmp_path / "digits.l")],
	                     capture_output=True, text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	want = []
	for struct, data in cases:
		cls = getattr(module, struct)
		msg = module.Message(bytearray(data))
		view = (cls.at(msg, 0, len(data))
		        if "length" in inspect.signature(cls.at).parameters
		        else cls.at(msg, 0))
		try:
			value = str(view.v)
		except (module.ConstraintError, module.BoundsError):
			value = "NIL"
		try:
			view.validate()
			value += " 1"
		except Exception:				# noqa: BLE001
			value += " 0"
		want.append(value)
	got = ran.stdout.rstrip("\n").split("\n")
	assert len(got) == len(want)
	for case, mine, theirs in zip(cases, got, want):
		assert mine == theirs, case
	# And Python is right where it is easy to say so, which keeps the two
	# from agreeing on nothing.
	answers = dict(zip(cases, want))
	assert answers[("dec", b"65535,")] == "65535 1"
	assert answers[("dec", b"65536,")] == "NIL 0"
	assert answers[("dec", b"007,")] == "7 1"
	assert answers[("dec_min", b"007,")] == "7 0"
	assert answers[("ranged", b"201,")] == "201 0"
	assert answers[("hexed", b"FFFFFFFF,")] == "4294967295 1"
	assert answers[("upper", b"aB,")] == "171 0"
	assert answers[("lower", b"aB,")] == "171 0"
	assert answers[("lower", b"ab,")] == "171 1"
	assert answers[("negative", b"-32768,")] == "-32768 1"
	assert answers[("negative", b"-0,")] == "NIL 0"
	assert answers[("signs", b"-0,")] == "0 1"
	assert answers[("signs", b"+5,")] == "5 1"
	assert answers[("plus", b"+5,")] == "5 1"
	assert answers[("padded", b"0000644\0")] == "420 1"
	assert answers[("padded", b"\0" * 8)] == "0 1"
	assert answers[("padded", b"00006 4\0")] == "NIL 0"
	assert answers[("narrow", b"8")] == "NIL 0"
	assert answers[("counted", b"\x0207")] == "7 0"
	assert answers[("counted", b"\x031x")] == "NIL 0"


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_pad_is_measured_as_python_measures_it(tmp_path: Path) -> None:
	"""`pad_to(n)` had no spelling here, so a struct holding one had no
	extent and no `validate`, and RIFF's chunks were unread (26.1637). Its
	bytes are reserved and zero, and a pad the frame ends inside asks
	only for the bytes there are."""
	text = _reads_as_python(ROOT / "test" / "schema" / "padded.situ",
	                        tmp_path)
	for struct in ("aligned_header", "trailing_pad"):
		assert f"(de situ_{struct}_validate" in text, struct
	riff = tmp_path / "riff"
	riff.mkdir()
	text = _reads_as_python(ROOT / "example" / "riff" / "riff.situ", riff)
	assert "(de situ_chunk:extent" in text
	assert "(de situ_riff_validate" in text


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_rule_divides_what_cannot_be_negative(tmp_path: Path) -> None:
	"""`%` and `/` of a sum, and by a field that may be zero, where nothing
	read is signed (26.1633): SSH's `(packet_length + 4) % 8` had no
	`validate` here. A zero divisor answers 0, as every reader does."""
	schema = tmp_path / "divided.situ"
	schema.write_text("""target buffer;
endian big;
struct packet { u8 length; u8 pad; u8 step; u8 count; }
when (packet.length + 4) % 8 != 0 refuse blocks "whole blocks";
when packet.count / packet.step > packet.pad warn many "many";
when (packet.count + packet.pad) % packet.step == 1 note odd "odd";
""", encoding="ascii")
	text = _reads_as_python(schema, tmp_path)
	assert "(de situ_packet_validate" in text
	assert "(de situ_packet_messages" in text


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_rule_adds_up_a_run_of_bytes(tmp_path: Path) -> None:
	"""`sum(run)` of bytes, as fuzznet's records refuse a first record
	naming a predecessor (26.1632): the struct had no `validate` and no
	`messages` here. Held to Python's, warned and refused."""
	schema = tmp_path / "summed.situ"
	schema.write_text("""target buffer;
endian big;
struct record { u8 seq; u8 prev[4]; u8 n [max = 4]; u8 tail[n]; }
when record.seq == 1 && sum(record.prev) != 0 refuse named "a predecessor";
when sum(record.tail) > 300 warn heavy "heavy";
""", encoding="ascii")
	text = _reads_as_python(schema, tmp_path)
	assert "(de situ_record_validate" in text
	assert "(de situ_record_messages" in text


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_place_is_worked_out_once(tmp_path: Path) -> None:
	"""Where a member starts behind others is a sum over where the one before
	it starts, which each length asked for again: flog's record took 14 ms
	for 171 bytes, and twice as long for each member more. Twenty-four of
	them would not end."""
	many   = 24
	schema = tmp_path / "many.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct one { u8 n; u8 v[n]; }\nstruct many {\n" + "".join(
		f"\tu8 n{at}; u8 v{at}[n{at}]; one s{at};\n" for at in range(many))
		+ "\tu8 last [max = 9];\n}\n", encoding="ascii")
	parsed = load_schema(schema)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "many").text
	(tmp_path / "many.l").write_text(text, encoding="ascii")
	held = b"\2ab\1c" * many
	calls = [f"(prinl (if (situ_many_validate '({' '.join(map(str, data))})) 1 0)"
	         f' " " (situ_many_last \'({" ".join(map(str, data))})))'
	         for data in (held + b"\7", held + b"\12", held)]
	ran = subprocess.run([PIL or "pil", str(tmp_path / "many.l"), "-prog "
	                      + " ".join(calls), "-bye"], capture_output=True,
	                     text=True, timeout=60)
	assert ran.stdout.split("\n")[:3] == ["1 7", "0 10", "0 0"], ran.stdout


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_the_readme_example_prints_what_it_says(tmp_path: Path) -> None:
	"""README's *PicoLisp*: the schema, the program and its output, run."""
	section = (ROOT / "README.md").read_text(encoding="ascii") \
		.split("\n### PicoLisp\n")[1].split("\n## ")[0]
	# What follows them shows calls, and prints nothing.
	schema, program, output = re.findall(r"```\n(.*?)```", section, re.S)[:3]
	(tmp_path / "reading.situ").write_text(schema, encoding="ascii")
	(tmp_path / "use.l").write_text(program, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "picolisp", "--out", str(tmp_path),
	                str(tmp_path / "reading.situ")], check=True,
	               capture_output=True, timeout=120)
	ran = subprocess.run([PIL or "pil", "use.l", "-bye"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=60)
	assert ran.stdout == output, ran.stdout + ran.stderr



@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_member_named_as_its_structs_function_moves(tmp_path: Path) -> None:
	"""ELF's section header has a member `size`, and `situ_section_header_size`
	was defined twice, the struct's 64 and then the member's getter: PicoLisp
	took the later and said nothing, so the struct's size was the member's
	value. The member's function is `size_` now, as 0062 (amended) moves a
	member in the other backends (26.1559). No name is defined twice."""
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "picolisp", "--out", str(tmp_path),
	                str(ROOT / "example" / "elf" / "elf.situ")], check=True,
	               capture_output=True, timeout=120)
	text = (tmp_path / "elf.l").read_text(encoding="ascii")
	names = re.findall(r"(?m)^\(de (\S+)", text)
	assert len(names) == len(set(names))
	header = [0] * 64
	header[32:40] = [0x34, 0x12] + [0] * 6		# `size`, little-endian
	ran = subprocess.run(
		[PIL or "pil", str(tmp_path / "elf.l"), "-prog (println"
		 " (situ_section_header_size)"
		 f" (situ_section_header_size_ '({' '.join(map(str, header))})))",
		 "-bye"], capture_output=True, text=True, timeout=60)
	assert ran.stdout.split() == ["64", str(0x1234)], ran.stdout + ran.stderr


#: Named values over fields, a run, an argument and what stands behind one,
#: below zero, and called what the struct's own functions are.
NAMED = """target buffer; endian big;
struct inner { parameter u8 w [stream]; u8 a; let u16 m = a * w;
	u8 b[m & 3]; u8 l; let u32 z = l + m; }
struct held { u8 a; let u8 size = a + 1; let u8 fits = a & 1;
	let i8 low = a - 200; u8 l; let u64 far = l << 60 | a; }
struct behind { u8 n; u8 x[n & 7]; i8 y; let i16 t = y * n;
	let u64 c = x[0] + n; held q; let u8 r = q.l / 3; let u8 u = y > 0 && n; }
"""


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_named_value_reads_as_python_reads_it(tmp_path: Path) -> None:
	"""A rule and a size here read one, and nothing handed one out
	(26.1986)."""
	schema = tmp_path / "unit.situ"
	schema.write_text(NAMED, encoding="ascii")
	text   = _reads_as_python(schema, tmp_path)
	for name in ("inner_m", "inner_z", "held_size_", "held_fits_", "held_low",
	             "held_far", "behind_t", "behind_c", "behind_r", "behind_u"):
		assert f"(de situ_{name} (Msg At" in text, name


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_directory_placed_elsewhere_is_walked(tmp_path: Path) -> None:
	"""ZIP's directory from its end record, its entries counted by what the
	record hands it: the archive's names, as `zipfile` lists them (26.1586).
	And a directory said to stand past the archive is NIL."""
	import io
	import zipfile
	held = io.BytesIO()
	with zipfile.ZipFile(held, "w") as archive:
		for name in ("one.txt", "two/three.txt", "four"):
			archive.writestr(name, name * 3)
	whole = held.getvalue()
	end   = whole.rindex(b"PK\x05\x06")
	away  = whole[:end + 16] + b"\xff\xff\xff\x7f" + whole[end + 20:]
	path  = ROOT / "example" / "zip" / "zip.situ"
	parsed = load_schema(path)
	(tmp_path / "zip.l").write_text(generate(
		parsed, resolve(parsed, solve(parsed)), "zip").text, encoding="ascii")
	(tmp_path / "drive.l").write_text(
		'(load "zip.l")\n' + "".join(f"""
(setq Msg '({' '.join(map(str, data))}))
(ifn (situ_archive_directory Msg)
	(prinl "none")
	(let (O @  Args (situ_archive_directory:args Msg))
		(for I (car Args)
			(let E (apply situ_central_directory_entries:at
					(append (list Msg O (dec I)) Args) )
				(prinl (pack (mapcar char (situ_cd_entry_name Msg E)))) ) ) ) )
""" for data in (whole, away)) + "(bye)\n", encoding="ascii")
	ran = subprocess.run([PIL or "pil", "drive.l"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr
	assert ran.stdout.split() == ["one.txt", "two/three.txt", "four", "none"], \
		ran.stdout + ran.stderr


def test_the_rest_from_a_place_is_the_messages(tmp_path: Path) -> None:
	"""`u8 far[remaining] at off` is what the message has from `off`, and was
	measured from the struct's own start: nothing, wherever `off` is not 0
	(26.1596)."""
	schema = tmp_path / "rest.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct held { u8 off; u8 far[remaining] at off; }\n")
	_reads_as_python(schema, tmp_path)
	ran = subprocess.run([PIL or "pil", str(tmp_path / "rest.l"),
	                      "-prog (println (situ_held_far '(3 9 9 7 8)))"
	                      " (println (situ_held_far '(5 9 9 7 8)))"
	                      " (println (situ_held_far '(6 9 9 7 8)))", "-bye"],
	                     capture_output=True, text=True, timeout=60)
	assert ran.stdout.split("\n")[:3] == ["(7 8)", "NIL", "NIL"], ran.stdout


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_arm_longer_than_its_variant_is_not_read(tmp_path: Path) -> None:
	"""What the variant's size left of its bytes was handed out as the arm
	(26.2092); `validate` refused the message."""
	schema = tmp_path / "drawn.situ"
	schema.write_text("target buffer;\nendian big;\nstruct s {"
	                  " parameter u8 k [stream]; u8 n; variant v[n] switch (k)"
	                  " { case 1: u8 a; default: u8 b[k]; } u8 z; }\n"
	                  "struct t { u8 n; variant v[n] switch (n & 1)"
	                  " { case 1: u8 a; default: u8 b[3]; } u8 z; }\n",
	                  encoding="ascii")
	_reads_as_python(schema, tmp_path)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("seed", range(12))
def test_a_drawn_schema_reads_as_python(seed: int, tmp_path: Path) -> None:
	"""Schemas drawn with the constructs the corpus seldom puts together,
	read as Python reads them: PicoLisp's `[remaining]` run placed by `at`
	read nothing until such a draw (26.1596)."""
	import test_drawn_schemas_are_read_alike as drawn
	from situc.codegen.python import generate as generate_py
	from situc.diagnostics import SituError
	text = drawn.HEAD + drawn._schema(random.Random(seed))
	try:
		parsed = parse_text(text)
		# A label at a dynamic place is refused as the code is made (26.916).
		generate_py(*described(parsed, resolve(parsed, solve(parsed))), "drawn")
	except SituError:
		pytest.skip("not a schema: most of what is drawn says so by name")
	schema = tmp_path / "drawn.situ"
	schema.write_text(text, encoding="ascii")
	_reads_as_python(schema, tmp_path)


def test_a_placed_struct_shorter_than_it_can_be_is_not_there(
		tmp_path: Path) -> None:
	"""`s0` is at least four bytes, `m0 [min = 1]` asking one of `m1`, and
	measures three where `m0` is 0. PicoLisp held the rest of the message to
	the four and handed out the offset; Python refuses, as the others do: a
	struct placed by `at` is no shorter than it can be (26.1618). A drawn
	holder schema found it."""
	if PIL is None:
		pytest.skip("no PicoLisp")
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct s0 { u24 m0 [min = 1]; u8 m1[m0]; }\n"
	                  "struct s1 { u8 m0; s0 m2 at m0; }\n", encoding="ascii")
	_reads_as_python(schema, tmp_path)
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "picolisp", str(schema), "--out",
	                str(tmp_path / "pl")], check=True, capture_output=True)
	driver = tmp_path / "one.l"
	driver.write_text(f'(load "{tmp_path / "pl" / "unit.l"}")\n'
	                  "(prinl (or (situ_s1_m2 (list 2 0 0 0 0 0)) -1))\n"
	                  "(prinl (or (situ_s1_m2 (list 2 0 0 0 1 9)) -1))\n"
	                  "(bye)\n", encoding="ascii")
	said = subprocess.run([PIL or "pil", str(driver)], capture_output=True,
	                      text=True, timeout=60).stdout.split()
	assert said == ["-1", "2"], said


def test_a_placed_struct_with_arguments_is_held_to_its_least(
		tmp_path: Path) -> None:
	"""A struct taking an argument was held to `size_floor`, which is 0 for
	`u8 m0[] until ";"` beside a parameter, the terminator being no fixed
	member; every other reader's view takes the layout's least, one byte,
	and refused a place at the message's end that PicoLisp handed out
	(26.1618). Drawn, seed 1067."""
	if PIL is None:
		pytest.skip("no PicoLisp")
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct s0 { parameter u8 k [stream];"
	                  " u8 m0[] until \";\" max 5; }\n"
	                  "struct s1 { s0(k = 2) m0 at 2; u16 m1; }\n",
	                  encoding="ascii")
	_reads_as_python(schema, tmp_path)
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "picolisp", str(schema), "--out",
	                str(tmp_path / "pl")], check=True, capture_output=True)
	driver = tmp_path / "one.l"
	driver.write_text(f'(load "{tmp_path / "pl" / "unit.l"}")\n'
	                  "(prinl (or (situ_s1_m0 (list 255 52)) -1))\n"
	                  "(prinl (or (situ_s1_m0 (list 255 52 59)) -1))\n"
	                  "(bye)\n", encoding="ascii")
	said = subprocess.run([PIL or "pil", str(driver)], capture_output=True,
	                      text=True, timeout=60).stdout.split()
	assert said == ["-1", "2"], said


def _verdicts_as_python(schema: Path, tmp_path: Path,
		cases: dict[str, list[bytes]]) -> None:
	"""Read as Python reads it, and each struct's `validate` asked of
	`cases`, the edges a shape turns on, as Python's: both verdicts among
	them, so that a check asked of nothing cannot pass."""
	text = _reads_as_python(schema, tmp_path)
	module: Any = _python(schema, tmp_path / "edges")
	lines = []
	for struct, buffers in cases.items():
		assert f"(de situ_{struct}_validate (Msg At)" in text, struct
		lines += [f"(prinl (if (situ_{struct}_validate"
		          f" '({' '.join(map(str, data))})) 1 0))" for data in buffers]
	(tmp_path / "verdicts.l").write_text("\n".join([*lines, "(bye)"]) + "\n",
	                                     encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / f"{schema.stem}.l"),
	                      str(tmp_path / "verdicts.l")], capture_output=True,
	                     text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	got = iter(ran.stdout.split())
	for struct, buffers in cases.items():
		cls  = getattr(module, struct)
		want = []
		for data in buffers:
			msg = module.Message(bytearray(data))
			try:
				# A struct of one size is viewed without a length.
				view = (cls.at(msg, 0, len(data))
				        if "length" in inspect.signature(cls.at).parameters
				        else cls.at(msg, 0))
				view.validate()
				want.append("1")
			except Exception:				# noqa: BLE001
				want.append("0")
		said = [next(got) for _ in buffers]
		assert said == want, (struct, said, want)
		assert set(want) == {"0", "1"}, (struct, want)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_of_wide_elements_to_the_end_is_checked(tmp_path: Path) -> None:
	"""`u16 id[remaining]` is whole elements, and `max 3` caps it at three of
	them, six bytes: PicoLisp asked neither, and DTLS's cipher suites and
	PNG's hIST had no `validate` (26.1648)."""
	schema = tmp_path / "wide.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct suites { u16 id[remaining]; }\n"
	                  "struct capped { u8 k; u16 v[remaining] max 3; }\n"
	                  "struct trios  { u24 v[remaining]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"suites": [b"", b"\1", b"\1\2", b"\1\2\3", b"\1\2\3\4"],
		"capped": [b"\0", b"\0\1", b"\0" + bytes(6), b"\0" + bytes(7),
		           b"\0" + bytes(8)],
		"trios":  [b"", b"\1\2", b"\1\2\3", b"\1\2\3\4", bytes(6)],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_of_utf16_is_checked(tmp_path: Path) -> None:
	"""`[encoding = utf16le]` over a `u16` run is Python's strict decoder:
	whole units, a high surrogate followed by a low one and neither alone.
	PicoLisp asked no UTF-16, and pickle's wide string had no `validate`
	(26.1654)."""
	schema = tmp_path / "wide.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct le { u8 n; u16 s[n] [encoding = utf16le]; }\n"
	                  "struct be { u16 s[2] [encoding = utf16be]; u8 t; }\n",
	                  encoding="ascii")
	pair = "\ud83d\ude00"
	le, be = (pair.encode("utf-16-le", "surrogatepass"),
	          pair.encode("utf-16-be", "surrogatepass"))
	_verdicts_as_python(schema, tmp_path, {
		"le": [b"\0", b"\1a\0", b"\1\0\xd8", b"\1\0\xdc", b"\2" + le,
		       b"\2" + le[2:] + le[:2], b"\2" + le[:2] + b"a\0",
		       b"\2a\0\0\xd8", b"\1\xff\xdb", b"\1\0\xe0", b"\1\xff\xdf",
		       b"\2" + le[:3]],
		"be": [b"\0a\0b\0", be + b"\0", be[2:] + be[:2] + b"\0",
		       b"\xd8\0\0a\0", b"\0a\xdc\0\0", be[:3]],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_token_is_one_of_its_spellings(tmp_path: Path) -> None:
	"""A member a token set types is its bytes, and one of the set's
	spellings where unknown ones are an error: delimited, counted and to
	the frame's end, case folded where the set says so. PicoLisp read no
	token, and HTTP's request line and SMTP's command had no `validate`
	(26.1656)."""
	schema = tmp_path / "said.situ"
	schema.write_text("""target buffer;
endian big;
tokens word { on = "on", off = "off", one = "1", default = error, }
tokens verb [case_insensitive] { helo = "HELO", quit = "Quit", default = error, }
tokens open { get = "GET", default = pass, }
struct ended   { verb v until " " max 6 [encoding = ascii]; u8 tail; }
struct counted { u8 n [max = 4]; word w[n]; u8 rest[remaining]; }
struct rest    { word w[remaining]; }
struct passed  { open o until " " max 4; u8 tail; }
""", encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"ended":   [b"HELO x", b"helo x", b"HeLo x", b"quit x", b"QUIT x",
		            b"HELP x", b"HEL x", b"HELO", b"HELO\xc8 x", b"[uit x",
		            b"QUI@ x"],
		"counted": [b"\2on", b"\3off", b"\1" b"1", b"\0", b"\2of", b"\2ON",
		            b"\3on", b"\2o", b"\4offx"],
		"rest":    [b"on", b"off", b"", b"1", b"0", b"onn", b"of"],
		"passed":  [b"GET x", b"PUT x", b"x", b"TOOLONG x"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_walk_stops_where_its_terminator_has_no_room(tmp_path: Path) -> None:
	"""A run of records `until "\\r\\n"` looks for an element only where two
	bytes are left, as Python's walk does: PicoLisp counted a `\\r` the frame
	ends in as one more, which HTTP's head shows once its request line is
	read (26.1655)."""
	schema = tmp_path / "walk.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct field { u8 name[] until \":\"; }\n"
	                  "struct head  { u8 k; field fields[] until \"\\r\\n\"; }\n",
	                  encoding="ascii")
	_reads_as_python(schema, tmp_path)
	module: Any = _python(schema, tmp_path / "edges")
	cases = [b"\0:\r", b"\0\r\r", b"\0a:\r", b"\0a:b:\r", b"\0a:\r\n",
	         b"\0a:\r\nx", b"\0a:b", b"\0\r\n", b"\0ab"]
	lines = [f"(prinl (situ_head_fields:count '({' '.join(map(str, data))}))"
	         f' " " (situ_head_fields:span \'({" ".join(map(str, data))})))'
	         for data in cases]
	(tmp_path / "count.l").write_text("\n".join([*lines, "(bye)"]) + "\n",
	                                  encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "walk.l"),
	                      str(tmp_path / "count.l")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	want = []
	for data in cases:
		view = module.head.at(module.Message(bytearray(data)), 0, len(data))
		want.append(f"{view.fields_count} {view.fields_span}")
	assert ran.stdout.splitlines() == want, (ran.stdout, want)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_the_rest_short_of_a_tail_is_read(tmp_path: Path) -> None:
	"""`u8 body[remaining]` with members of one size behind it is the frame
	less them, `ciphertext | tag`, and what follows is read past it.
	PicoLisp read no such run, and edges' `sealed_leaf` and
	`holds_to_the_tail` had no `validate` (26.1657)."""
	schema = tmp_path / "tail.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct pair  { u8 k [max = 2]; u8 v; }\n"
	                  "struct pairs { pair all[remaining]; }\n"
	                  "struct leaf  { u8 n; u8 body[remaining]; u8 tag[2];"
	                  " u16 seq [max = 9]; }\n"
	                  "struct held  { u8 body[remaining] [holds = pairs];"
	                  " u8 crc [max = 1]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"leaf": [b"\0\1\2\0\0", b"\0\1\2\0\x09", b"\0\1\2\0\x0a",
		         b"\0\7\1\2\0\x09", b"\0\7\1\2\1\0", b"\0\1\2\0"],
		"held": [b"\0", b"\1", b"\2", b"\0\0\0", b"\0\0\1", b"\3\0\0",
		         b"\0\0\0\0\0", b"\0\0\2\0\0", b"\0\0\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_of_an_enum_holds_its_members(tmp_path: Path) -> None:
	"""A run of bytes an enum types is its bytes, each one of the enum's
	members where unknown values are an error and anything where they
	pass. PicoLisp read no such run, and fuzznet's `fzn_reconcile_held`
	had no `validate` (26.1658)."""
	schema = tmp_path / "said.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "enum has : u8 { no = 0, other = 1, same = 2, }\n"
	                  "enum open : u8 { a = 7, default = pass, }\n"
	                  "struct held { u8 n [max = 4]; has v[n]; u8 tail; }\n"
	                  "struct rest { open v[remaining]; }\n"
	                  "struct pair { has v[2]; open w[remaining]; }\n"
	                  "struct one  { has k; u8 n; has v[n]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"held": [b"\0\0", b"\1\0\0", b"\1\2\0", b"\1\3\0", b"\3\0\1\2\x09",
		         b"\3\0\1\xff\0", b"\2\0\0", b"\4\2\2\2\2\0"],
		"pair": [b"\0\0", b"\2\1\7\x08", b"\3\0", b"\0\4\x09", b"\0"],
		"one":  [b"\0\0", b"\3\0", b"\2\1\1", b"\2\1\3", b"\x89\1\1"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_secret_run_is_read_and_checked(tmp_path: Path) -> None:
	"""`[secret]` says a run is erased when done with, which reading and
	`validate` ask nothing of in any language; PicoLisp read no such run,
	and edges' `secret_run` had no `validate` (26.1659)."""
	schema = tmp_path / "said.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct held { u8 n; u8 key[n] [secret];"
	                  " u16 tail [max = 5]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"held": [b"\0\0\5", b"\0\0\6", b"\1\x09\0\5", b"\2\x09\0\5", b"\1\x09\0",
		         b"\3\1\2\3\0\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_holds_a_struct_declared_after_it(tmp_path: Path) -> None:
	"""A run of bytes that holds a struct declared after it asks that
	struct's `validate` of the run, as one declared before it is asked:
	DTLS's hello holds its cipher suites so, and had no `validate`. And one
	whose held struct has none is declined still (26.1660)."""
	schema = tmp_path / "ahead.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct holder { u8 n; u8 body[n] [holds = pairs]; u8 tail; }\n"
	                  "struct rest   { u8 body[remaining] [holds = pairs]; }\n"
	                  "struct pairs  { pair all[remaining]; }\n"
	                  "struct pair   { u8 k [max = 2]; u8 v; }\n"
	                  "struct lost   { u8 n; u8 body[n] [holds = loose]; }\n"
	                  "struct loose  { u8 k; f32 v; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"holder": [b"\0\0", b"\2\2\0\0", b"\2\3\0\0", b"\1\0\0", b"\3\0\0\0\0",
		           b"\4\0\0\1\1\0", b"\4\0\0\1\1"],
		"rest":   [b"", b"\0", b"\0\0", b"\3\0", b"\0\0\2\x09"],
	})
	text = (tmp_path / "ahead.l").read_text(encoding="ascii")
	assert "(de situ_loose_validate" not in text
	assert "(de situ_lost_validate" not in text


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_pinned_run_takes_its_pin(tmp_path: Path) -> None:
	"""`body[used] [size = 4]` occupies four bytes whatever `used` says,
	hands out `used` of them, and `validate` refuses a `used` past the
	pin. PicoLisp read no pinned run, and edges' `pinned` had no
	`validate` (26.1661)."""
	schema = tmp_path / "pin.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct fixed { u8 used; u8 body[used] [size = 4]; u8 tail [max = 1]; }\n"
	                  "struct rest  { u8 used; u8 body[used] [size = 2]; u8 more[remaining]; }\n"
	                  "struct after { u8 n; u8 lead[n]; u8 used; u8 body[used] [size = 2];"
	                  " u8 tail [max = 1]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"fixed": [b"\0\0\0\0\0\0", b"\4\1\2\3\4\1", b"\5\1\2\3\4\1",
		          b"\3\1\2\3\4\2", b"\2\1\2\0\0", b"\xff\0\0\0\0\0"],
		"rest":  [b"\0\0\0", b"\2\1\2", b"\3\1\2", b"\1\1\2\3", b"\1\1"],
		"after": [b"\0\0\0\0\1", b"\1\7\1\5\6\0", b"\1\7\1\5\6\2",
		          b"\1\7\1\5\1", b"\0\3\0\0\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_trimmed_value_is_what_its_class_is_asked_of(tmp_path: Path) -> None:
	"""A `[trim]` member's class and grammar are asked of the value its
	getter hands out, the whitespace taken off, and its encoding of the
	bytes as they stand, as Python asks them; and `[case_insensitive]`
	asks nothing. PicoLisp asked a grammar of the bytes, and declined HTTP's
	header field over its case-insensitive name (26.1662)."""
	schema = tmp_path / "trimmed.situ"
	schema.write_text("""target buffer;
endian big;
grammar word = "[ab]+";
struct field  { u8 name[] until ":" [case_insensitive, encoding = ascii];
	u8 value[] until "\\n" [trim, matches = word]; }
struct ranged { u8 v[] until ";" [trim, chars = "a-c", encoding = ascii]; u8 tail; }
""", encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"field":  [b"x:ab\n", b"x: ab \n", b"x: a b\n", b"x:\t\tb\n", b"x: \n",
		           b"\xc8:ab\n", b"x:ab", b"x: c\n", b"X: ba\t\n"],
		"ranged": [b"ab;\0", b" ab ;\0", b"a b;\0", b"\t;\0", b"abd;\0",
		           b" \xa0;\0", b"ab;"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_arguments_bounds_are_the_callers(tmp_path: Path) -> None:
	"""`parameter u8 k [stream, min = 1, max = 3]` states what its caller
	hands in, and Python's `validate` asks nothing of it: PicoLisp declined
	the struct, and GPT's partition table and PNG's interlaced data had no
	`validate`. Handed 0 to 5, its verdicts are Python's (26.1663)."""
	schema = tmp_path / "given.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct given { parameter u8 k [stream, min = 1, max = 3];"
	                  " u8 v[k]; u8 tail [max = 1]; }\n",
	                  encoding="ascii")
	text = _reads_as_python(schema, tmp_path)
	assert "(de situ_given_validate (Msg At)" in text
	module: Any = _python(schema, tmp_path / "edges")
	cases = [(k, bytes(n)) for k in range(6) for n in range(2, 8)]
	lines = [f"(prinl (if (situ_given_validate '({' '.join(map(str, data))}) 0 {k})"
	         " 1 0))" for k, data in cases]
	(tmp_path / "verdicts.l").write_text("\n".join([*lines, "(bye)"]) + "\n",
	                                     encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(tmp_path / "given.l"),
	                      str(tmp_path / "verdicts.l")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	want = []
	for k, data in cases:
		view = module.given.at(module.Message(bytearray(data)), 0, len(data),
		                       arg_k=k)
		try:
			view.validate()
			want.append("1")
		except module.SituError:
			want.append("0")
	assert ran.stdout.split() == want
	assert {"0", "1"} == set(want)
	assert "1" in {one for (k, _), one in zip(cases, want) if k > 3}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_capped_run_of_structs_holds_its_cap(tmp_path: Path) -> None:
	"""`entry entries[remaining] max 2` is whole elements to the frame's end,
	each validated, and no more than two of them, counted in bytes, as
	Python holds it: PicoLisp declined the cap, and PNG's palette had no
	`validate` (26.1664)."""
	schema = tmp_path / "capped.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct entry { u8 k [max = 2]; u8 v; }\n"
	                  "struct table { entry entries[remaining] max 2; }\n"
	                  "struct sized { u8 n [max = 2]; u8 b[n]; }\n"
	                  "struct walked { u8 h; sized all[remaining] max 2; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"table":  [b"", b"\0\0", b"\2\7\1\1", b"\2\7\1\1\0\0", b"\3\0",
		           b"\0", b"\0\0\0"],
		"walked": [b"\0", b"\0\0", b"\0\2ab\1c", b"\0\2ab\1c\0", b"\0\3abc",
		           b"\0\2a", b"\0\0\0\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_variant_with_no_default_refuses_what_no_case_names(
		tmp_path: Path) -> None:
	"""A variant with no `default` is one with `default: error`: a
	discriminant no `case` names is refused, as Python refuses it, though
	its enum lets the value pass. PicoLisp
	took a variant without a default to have no check, and ICMP's message
	had no `validate` (26.1665)."""
	schema = tmp_path / "bare.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "enum kinds : u8 { p = 1, raw = 2, w = 3, default = pass, }\n"
	                  "struct pair { u8 a [max = 3]; u8 b; }\n"
	                  "struct bare {\n\tkinds kind;\n\tvariant body switch (kind) {\n"
	                  "\t\tcase kinds.p: pair p;\n\t\tcase kinds.raw: u8 raw[2];\n"
	                  "\t\tcase kinds.w: u16 w [min = 5];\n\t}\n\tu8 after;\n}\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"bare": [b"", b"\1", b"\1\3\0\0", b"\1\4\0\0", b"\1\3\0",
		         b"\2ab\0", b"\2a", b"\3\0\5\0", b"\3\0\4\0", b"\0\0\0\0",
		         b"\4\0\0\0", b"\xff\0\0\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_arm_that_is_a_run_of_structs_is_walked(tmp_path: Path) -> None:
	"""An arm that is a run of structs -- to the end of the variant's
	window or of the frame, or as many as a count says, with arguments or
	without -- holds every element whole, each through its own validator,
	as Python walks it. PicoLisp declined such an arm, and DTLS's record and
	PNG's suggested palette had no `validate` (26.1666)."""
	schema = tmp_path / "walked.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct rec { u8 len [max = 3]; u8 body[len]; }\n"
		"struct trio { u8 a [max = 9]; u8 b; u8 c; }\n"
		"struct given { parameter u8 w [stream]; u8 k [max = 5]; u8 v[w]; }\n"
		"struct windowed {\n\tu8 kind;\n\tu8 length;\n"
		"\tvariant body[length] switch (kind) {\n"
		"\t\tcase 1: rec all[remaining];\n\t\tcase 2: trio t[remaining];\n"
		"\t\tdefault: u8 data[remaining];\n\t}\n\tu8 after;\n}\n"
		"struct ended {\n\tu8 kind;\n\tvariant body switch (kind) {\n"
		"\t\tcase 1: trio t[remaining];\n\t\tdefault: error;\n\t}\n}\n"
		"struct counted {\n\tu8 kind;\n\tu8 n [max = 3];\n\tu8 length;\n"
		"\tvariant body[length] switch (kind) {\n"
		"\t\tcase 1: rec recs[n];\n\t\tcase 2: given(w = 2) gs[n];\n"
		"\t\tdefault: u8 raw[remaining];\n\t}\n\tu8 after;\n}\n"
		"struct fixed {\n\tu8 kind;\n\tu8 n [max = 3];\n"
		"\tvariant body switch (kind) {\n"
		"\t\tcase 1: trio t[n];\n\t\tcase 2: trio two[2];\n"
		"\t\tdefault: u8 raw;\n\t}\n\tu16 after;\n}\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"windowed": [b"\1\0\0", b"\1\3\2ab\0", b"\1\3\4abc\0", b"\1\3\3ab\0",
		             b"\1\4\1a\0b\0", b"\1\4\1a\0b", b"\1\3\2ab",
		             b"\2\3\1\2\3\0", b"\2\3\x0a\2\3\0", b"\2\4\1\2\3\4\0",
		             b"\2\6\1\2\3\4\5\6\0", b"\3\2xy\0", b"\3\2xy"],
		"ended":    [b"\1", b"\1\1\2\3", b"\1\x0a\2\3", b"\1\1\2", b"\1\1\2\3\4",
		             b"\2\1\2\3", b"\1\1\2\3\2\2\2"],
		"counted":  [b"\1\0\0\0", b"\1\2\3\1a\0\0", b"\1\2\4\1a\0\0\0",
		             b"\1\2\2\1a\0", b"\1\2\6\1a\4bcd\0", b"\1\1\3\2a",
		             b"\2\2\6\1ab\2cd\0", b"\2\2\6\6ab\2cd\0",
		             b"\2\2\5\1ab\2c\0", b"\3\0\2xy\0", b"\3\0\2xy"],
		"fixed":    [b"\1\0\0\0", b"\1\1\1\2\3\0\0", b"\1\1\x0a\2\3\0\0",
		             b"\1\2\1\2\3\4\5\6\0\0", b"\1\2\1\2\3\4\5\6\0",
		             b"\1\4\0\0", b"\2\0\1\2\3\4\5\6\0\0",
		             b"\2\0\1\2\3\4\x0b\6\0\0", b"\2\0\1\2\3\4\5",
		             b"\3\0\7\0\0", b"\3\0\7\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_arm_the_message_holds_elsewhere_is_checked_there(
		tmp_path: Path) -> None:
	"""An arm that is one struct placed by `at` takes none of the variant's
	bytes, and where it is the arm it is in the message and valid there,
	as Python asks its view: an offset read beside it, or one from the
	struct holding the variant. PicoLisp declined such an arm, and TIFF's
	`value_at`, `ifd_entry`, `ifd` and `tiff_file` had no `validate`
	(26.1667)."""
	schema = tmp_path / "far.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct pair { u8 a [max = 3]; u8 b; }\n"
		"struct none_here { }\n"
		"struct holder {\n\tu8 kind;\n\tu8 where;\n"
		"\tvariant body switch (kind) {\n"
		"\t\tcase 1: pair far at where;\n\t\tdefault: u8 raw [max = 5];\n"
		"\t}\n\tu8 after;\n}\n"
		"struct sel {\n\tparameter u8 far [stream];\n"
		"\tvariant where switch (far) {\n"
		"\t\tcase 1: pair out at 3 from rec;\n\t\tdefault: none_here here;\n"
		"\t}\n}\n"
		"struct rec { u8 far; sel(far = far) s; u8 tail; }\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"holder": [b"\1\3\0", b"\1\3\0\1\2", b"\1\3\0\4\2", b"\1\3\0\1",
		           b"\1\4\0\1\2", b"\1\0\0", b"\1\2\0\0", b"\1\xff\0",
		           b"\2\0\5\0", b"\2\0\6\0", b"\2\0\5"],
		"rec":     [b"\1\0", b"\1\0\0\1\2", b"\1\0\0\4\2", b"\1\0\0\1",
		            b"\0\0", b"\0", b"\2\0\0\x09\x09"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_opaque_arm_is_its_window(tmp_path: Path) -> None:
	"""An `opaque` arm of a variant that states its size is the window,
	whatever is in it, as Python asks nothing of it but to fit the frame:
	what follows starts behind it. PicoLisp declined the variant, and
	edges' `opaque_arm_section` and the struct holding it had no
	`validate` (26.1668)."""
	schema = tmp_path / "opaque.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct pair { u8 a [max = 3]; u8 b; }\n"
		"struct section {\n\tu8 kind;\n\tu8 len;\n"
		"\tvariant payload[len] switch (kind) {\n"
		"\t\tcase 0: u8 raw[remaining];\n\t\tcase 1: pair p;\n"
		"\t\tcase 2: opaque;\n\t\tdefault: opaque;\n\t}\n"
		"\tu8 tail [must_eq = 0x7e];\n}\n"
		"struct holder { section one; u8 end [max = 1]; }\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"section": [b"\0\0\x7e", b"\0\2ab\x7e", b"\0\2ab", b"\0\2ab\0",
		            b"\1\2\1\0\x7e", b"\1\2\4\0\x7e", b"\2\3abc\x7e",
		            b"\2\3ab\x7e", b"\x09\1z\x7e", b"\x09\1z\0", b"\x09\5ab"],
		"holder":  [b"\2\1a\x7e\0", b"\2\1a\x7e\2", b"\2\1a\x7e",
		            b"\x05\0\x7e\1", b"\x05\2\x7e\0\x7e\1"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_opaque_run_is_a_run_of_bytes(tmp_path: Path) -> None:
	"""`opaque b[n]` reads as `u8 b[n]` does, as in every other language
	(26.1835): PicoLisp had no getter for it, for nothing behind it and no
	`validate` of the struct (26.1851)."""
	def _lisp(one: Path) -> str:
		parsed = parse_text(one.read_text(encoding="ascii"), path=str(one))
		return generate(parsed, resolve(parsed, solve(parsed)), "it").text

	schema = tmp_path / "opaque.situ"
	text = ("target buffer;\nendian big;\n"
	        "struct counted { u8 n [max = 3]; opaque b[n]; u8 z [max = 9];"
	        " opaque f[3]; u8 y; }\n"
	        "struct rest { u8 n; opaque b[remaining]; }\n"
	        "struct armed { u8 k; variant v switch (k) { case 1: opaque a[2];"
	        " default: opaque b[remaining]; } }\n"
	        "struct holder { counted one; u8 end [max = 1]; }\n")
	schema.write_text(text, encoding="ascii")
	bytes_ = tmp_path / "bytes.situ"
	bytes_.write_text(text.replace("opaque", "u8"), encoding="ascii")
	built = {one: "\n".join(line for line in _lisp(one).splitlines()
	                        if "Generated by" not in line)
	         for one in (schema, bytes_)}
	assert "No getter" not in built[schema]
	assert built[schema] == built[bytes_]
	_verdicts_as_python(schema, tmp_path, {
		"counted": [b"\2ab\x09cde\0", b"\2ab\x0acde\0", b"\0\1cde\0",
		            b"\2ab\1cd", b"\4abcd\1cde\0", b"\2a", b""],
		"rest":    [b"\1", b"\1abc", b""],
		"armed":   [b"\1ab", b"\1a", b"\2", b"\2abc", b""],
		"holder":  [b"\0\1cde\0\1", b"\0\1cde\0\2", b"\0\1cde\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_reserved_arm_is_held_to_its_policy(tmp_path: Path) -> None:
	"""A reserved arm, bytes or a pad, is in the frame where it is the arm
	selected and holds what its policy says, as Python asks of it: zero,
	all ones, or anything where it is preserved. PicoLisp asked nothing of
	it, and edges' `arm_holder` and `padded_arm` had no `validate`
	(26.1669)."""
	schema = tmp_path / "reserved.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct held {\n\tu8 kind;\n\tvariant body switch (kind) {\n"
		"\t\tcase 1: reserved u8 [must_be_zero];\n"
		"\t\tcase 2: reserved u16 [must_be_one];\n"
		"\t\tcase 3: reserved u8 [preserve];\n"
		"\t\tcase 4: pad_to(4);\n\t\tdefault: u8 other [max = 5];\n\t}\n"
		"\tu8 after;\n}\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"held": [b"\1\0\0", b"\1\1\0", b"\1\0", b"\2\xff\xff\0",
		         b"\2\xff\xfe\0", b"\2\xff\xff", b"\3\x5a\0", b"\3\x5a",
		         b"\4\0\0\0\0", b"\4\0\1\0\0", b"\4\0\0\0", b"\x09\5\0",
		         b"\x09\6\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_size_is_bitwise(tmp_path: Path) -> None:
	"""`|`, `&` and `^` in a size, over fields and bit fields, are Python's:
	PicoLisp asked no bitwise size, and ID3's frames, four 7-bit fields
	`(size_0 << 21) | ...`, had no `validate` (26.1670). The solver refuses
	an operand that may be negative, so the magnitudes PicoLisp's own take
	are Python's two's complement."""
	schema = tmp_path / "bitwise.situ"
	schema.write_text("target buffer;\nendian big;\nbit_order msb_first;\n"
	                  "struct ored  { u8 a; u8 b; u8 c[a | b]; }\n"
	                  "struct anded { u8 a; u8 b; u8 c[(a & b) + 1]; }\n"
	                  "struct xored { u8 a; u8 b; u8 c[a ^ b]; }\n"
	                  "struct id3   { reserved u1; u7 s0; reserved u1; u7 s1;"
	                  " u8 c[(s0 << 7) | s1]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		# 5 | 3 is 7, where their sum is 8.
		"ored":  [b"\5\3" + bytes(6), b"\5\3" + bytes(7), b"\5\3" + bytes(8),
		          b"\0\0", b"\4\1" + bytes(4)],
		# 6 & 3 is 2, and one more.
		"anded": [b"\6\3\0\0", b"\6\3\0\0\0", b"\6\3", b"\1\2\0"],
		# 6 ^ 3 is 5, where their difference is 3.
		"xored": [b"\6\3" + bytes(3), b"\6\3" + bytes(4), b"\6\3" + bytes(5),
		          b"\7\7"],
		"id3":   [b"\0\0", b"\0\2a", b"\0\2ab", b"\1\0" + bytes(127),
		          b"\1\0" + bytes(128), b"\x80\0", b"\0\x80"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_of_varints_is_walked(tmp_path: Path) -> None:
	"""`uleb v[n]` holds every element the count says, and `v[remaining]`
	whole ones to the frame's end, as Python's `validate` holds them; an
	element's spelling it does not ask, `minimal` or not. PicoLisp walked
	no run of varints, and WebAssembly's function section and HTTP/3's
	settings had no `validate` (26.1671). A count the schema states is
	`test_a_run_of_varints_a_count_states_is_whole`'s."""
	schema = tmp_path / "varints.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "varint_type v { encoding = leb128; max_bits = 32; }\n"
	                  "varint_type m { encoding = leb128; max_bits = 32;"
	                  " minimal; }\n"
	                  "varint_type q { encoding = quic; max_bits = 62; }\n"
	                  "struct counted { u8 n; v x[n]; u8 t; }\n"
	                  "struct rest    { u8 h; v x[remaining]; }\n"
	                  "struct canon   { u8 n; m x[n]; }\n"
	                  "struct settings { q x[remaining]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"counted":  [b"\0\0", b"\0", b"\2\x81\1\5\7", b"\2\x81\1\5",
		             b"\2\x81\1", b"\2\x81\x81", b"\1\xff\xff\xff\xff\x0f\0",
		             b"\1\xff\xff\xff\xff\xff\1\0", b"\3\1\2\3\4\5"],
		"rest":     [b"\0", b"\0\5\x81\1", b"\0\x81", b"\0\5\x80", b""],
		"canon":    [b"\1\x80\0", b"\1\x80", b"\2\0\0", b"\2\0"],
		"settings": [b"", b"\x40\1\5", b"\x40", b"\xc0" + bytes(7),
		             b"\xc0" + bytes(6), b"\x80\0\0\0\x25"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_of_varints_a_count_states_is_whole(tmp_path: Path) -> None:
	"""`v x[2]`, by a constant, and `v x[n]`, by a field, hold every
	element the count says, the last not cut short, and what follows is
	placed behind them, as Python's `validate` holds them since 26.1679;
	a `minimal` element in its one spelling, an element longer than its
	`max_bytes` refused, and a count of 0 is no element. PicoLisp declined
	a count the schema states, for want of Python's answer (26.1682)."""
	schema = tmp_path / "stated.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "varint_type v { encoding = leb128; max_bits = 32;"
	                  " max_bytes = 5; }\n"
	                  "varint_type m { encoding = leb128; max_bits = 32;"
	                  " minimal; }\n"
	                  "struct fixed  { u8 h; v x[2]; u8 t; }\n"
	                  "struct lead   { v x[3]; }\n"
	                  "struct canon  { u8 h; m x[2]; }\n"
	                  "struct by_field { u8 n; v x[n]; u8 t; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"fixed":    [b"\0\1\2\3", b"\0\x81\1\2\3", b"\0\1\x81\1\3",
		             b"\0\x81\x81\x81", b"\0\1\x81\x81", b"\0\1\x81\1",
		             b"\0\xff\xff\xff\xff\xff\1\2\3",
		             b"\0\xff\xff\xff\xff\x0f\2\3", b"\0\1\2"],
		"lead":     [b"\1\2\3", b"\x81\1\2\3", b"\1\2\x83",
		             b"\1\x82\x83", b"\1\2", b"\1\2\3\4"],
		"canon":    [b"\0\0\0", b"\0\x80\0\0", b"\0\0\x80\0",
		             b"\0\0\x80", b"\0\x81\1\x7f"],
		"by_field": [b"\0\5", b"\0", b"\2\1\x81", b"\2\1\x81\1",
		             b"\2\1\x81\1\x09", b"\1\x81\x81\x81\x81\x81\1\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_tlv_region_is_walked_whole(tmp_path: Path) -> None:
	"""A `tlv` region to the frame's end is every item whole and admitted,
	the last ending where the frame does, as Python's `_whole` walks it:
	scalar and varint tags, a `minimal` one in its one spelling, lengths
	prefixed or dispatched on a part, carried parts, `known` with
	`unknown = error`, a tag admitted once, `ordering = ascending`, and a
	`type` the value is held to. PicoLisp walked no region, and QUIC's
	transport parameters, X.509's items and protobuf's message had no
	`validate` (26.1672)."""
	schema = tmp_path / "tlv.situ"
	schema.write_text(
		"target buffer;\n"
		"endian big;\n"
		"varint_type m { encoding = leb128; max_bits = 32; minimal; }\n"
		"varint_type v { encoding = leb128; max_bits = 64; }\n"
		"struct pair { u8 a; u8 b [max = 9]; }\n"
		"struct plain {\n"
		"\tu8 h;\n"
		"\ttlv items (\n"
		"\t\ttag_type = u8, length_type = u8,\n"
		"\t\tknown = {\n"
		"\t\t\t1 : { name = one,   type = pair },\n"
		"\t\t\t2 : { name = two,   type = u16, form = number },\n"
		"\t\t\t3 : { name = three, type = u16, form = run },\n"
		"\t\t},\n"
		"\t\tunknown = error\n"
		"\t);\n"
		"}\n"
		"struct spelled {\n"
		"\ttlv items (\n"
		"\t\ttag_type = m,\n"
		"\t\ttag_decode = { id = tag },\n"
		"\t\ttag_identity = id,\n"
		"\t\tvalue_size = switch (id) { default: prefixed(m) },\n"
		"\t\tduplicate_tags = allowed,\n"
		"\t);\n"
		"}\n"
		"struct wired {\n"
		"\ttlv fields (\n"
		"\t\ttag_type = v,\n"
		"\t\ttag_decode = { field = tag >> 3, wire = tag & 0x7 },\n"
		"\t\ttag_identity = field,\n"
		"\t\tvalue_size = switch (wire) {\n"
		"\t\t\tcase 0: self_delimiting,\n"
		"\t\t\tcase 1: 8,\n"
		"\t\t\tcase 2: prefixed(v),\n"
		"\t\t\tcase 5: 4,\n"
		"\t\t\tdefault: error,\n"
		"\t\t},\n"
		"\t\tduplicate_tags = allowed,\n"
		"\t);\n"
		"}\n"
		"struct running {\n"
		"\tu8 h;\n"
		"\ttlv options (\n"
		"\t\ttag_type = u8,\n"
		"\t\ttag_decode = { delta = tag >> 4, length = tag & 0x0F },\n"
		"\t\ttag_running = { number = previous + delta },\n"
		"\t\ttag_identity = number,\n"
		"\t\tvalue_size = switch (delta) { default: length },\n"
		"\t\tknown = { 1 : { name = a, type = u8 }, 3 : { name = c, type = u8 } },\n"
		"\t);\n"
		"}\n"
		"struct ordered {\n"
		"\ttlv items (\n"
		"\t\ttag_type = u8, length_type = u8,\n"
		"\t\tduplicate_tags = allowed,\n"
		"\t\tordering = ascending,\n"
		"\t);\n"
		"}\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"plain":   [b"\0", b"\0\1\2\5\5", b"\0\1\2\5\x0a", b"\0\1\3\5\5\5",
		            b"\0\4\0", b"\0\2\2\0\1", b"\0\2\3\0\0\0",
		            b"\0\3\3\0\0\0", b"\0\3\2\0\0", b"\0\2\0\2\0",
		            b"\0\1\2\5", b"\0\1", b""],
		"spelled": [b"", b"\1\0", b"\x81\0\0", b"\1\x80\0", b"\1\2ab",
		            b"\1\3ab", b"\xff"],
		"wired":   [b"\x08\x96\1", b"\x08\x96", b"\x0d\0\0\0\0",
		            b"\x0d\0\0\0", b"\x0b", b"\x12\2ab", b"\x12\3ab",
		            b"\x09" + bytes(8), b"\x09" + bytes(7)],
		"running": [b"\0", b"\0\x10", b"\0\x10\x20", b"\0\x10\0", b"\0\x20",
		            b"\0\x11a\x21bc", b"\0\x11a\x21b", b"\0\x12a"],
		"ordered": [b"\1\0\2\0", b"\2\0\1\0", b"\1\0\1\0", b"\1\1"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_the_frame_may_end_is_walked(tmp_path: Path) -> None:
	"""`w ws[] while (n != 0) | end` ends where an element denies it or at
	exactly the frame's end, and `until "\\0" | end` is asked no end at all,
	each element held to its own checks and the frame to the struct's
	least, as Python's `validate` asks: PicoLisp declined both, and ID3's
	tag and edges' `to_the_end` had no `validate` (26.1673)."""
	schema = tmp_path / "ended.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct w { u8 n [max = 3]; u8 b[n]; }\n"
	                  "struct ender { u8 h; w ws[] while (n != 0) | end; }\n"
	                  "struct padded { u8 h; w ws[] until \"\\0\" | end; }\n",
	                  encoding="ascii")
	cases = [b"", b"\0", b"\0\0", b"\0\1a", b"\0\1a\0", b"\0\1a\0x",
	         b"\0\4abcd", b"\0\2a", b"\0\1a\1b", b"\0\1a\3"]
	_verdicts_as_python(schema, tmp_path, {"ender": cases, "padded": cases})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_byte_run_the_frame_may_end_is_read(tmp_path: Path) -> None:
	"""`u8 key[] until " " | end` is the bytes to the delimiter or to the
	frame's end, under its cap, and `validate` asks it to have found
	neither, as Python's asks nothing of it: what it says of its bytes and
	what follows it are asked. PicoLisp declined the scan, and fuzznet's
	grants and PNG's pCAL parameter had no `validate` (26.1674)."""
	schema = tmp_path / "ended.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "tokens w { r = \"r\", rw = \"rw\", default = error, }\n"
	                  "struct keyed { u8 k[] until \" \" | end max 4"
	                  " [chars = \"0-9\"]; }\n"
	                  "struct tail { u8 k[] until \";\" | end; u8 t [max = 5]; }\n"
	                  "struct granted { u8 s[2] [must_eq = \"u:\"];"
	                  " w rights until \" \" | end; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"keyed":   [b"", b"12", b"12 x", b"1a", b"1234", b"12345", b"1234 ",
		            b" "],
		"tail":    [b"ab;\1", b"ab;\6", b"ab;", b"ab", b";\0", b""],
		"granted": [b"u:r", b"u:rw", b"u:rx", b"u:r more", b"u:", b"x:r",
		            b"u:rw "],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_followed_pointer_is_walked_as_python_walks_it(
		tmp_path: Path) -> None:
	"""dnsname's `follow`: a name's last label a pointer strictly backward
	of it, the labels there each whole and ending, at most 127 pointers and
	255 bytes behind them, through the whole message -- past the frame a
	`[holds]` run cuts, where a pointer's labels run on past it. PicoLisp
	asked no `follow`, and the eleven structs holding a name had no
	`validate` (26.1690)."""
	schema = ROOT / "example" / "dnsname" / "dnsname.situ"
	head = b"\0\0\2\0\1\0\0\0\4\0\2"
	_verdicts_as_python(schema, tmp_path, {
		"name":     [b"\0", b"\3abc\0", b"\1\0\xc0\1", b"\1\0\xc0\2",
		             b"\xc0\0", b"\1a\xc0\0", b"\1\x40\xc0\1",
		             b"\1\5\xc0\1", b"\2\1\0\xc0\1", b"\2\0\1\xc0\1",
		             b"\1\0\xc0", b"\x40", b"\3ab"],
		"resource": [head + b"\xc0\x08\0", head + b"\xc0\x08",
		             head + b"\xc0\x0b\0", head + b"\xc0\x07\0"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_coded_region_is_its_window(tmp_path: Path) -> None:
	"""A `coded` or `sealed` region is asked as Python's `validate` asks it,
	without decoding: one of a fixed size is that size, one whose codec has
	a closed form is its interior put through the expansion -- `ratio`,
	`+N`, `ratio_padded` -- and has to fit the frame, one ended by a
	delimiter has to find it, one whose size the message states is that
	many bytes, and a tag behind a sealed one is its bytes.
	What follows is placed past it, and an interior run behind a length
	the message chose is measured all the same. PicoLisp read no region,
	and edges'
	codec structs and the corpus's sealed records had no `validate`
	(26.1691)."""
	schema = tmp_path / "regions.situ"
	codec = "granularity = byte; seekable = linear; invertible; deterministic;"
	schema.write_text(
		"target buffer;\nendian big;\n"
		f"codec doubling {{ expansion = ratio_exact(2, 1); {codec} }}\n"
		"impl doubling extern \"my_doubling\";\n"
		f"codec plus3 {{ expansion = +3; {codec} }}\n"
		"impl plus3 extern \"my_plus3\";\n"
		f"codec base64ish {{ expansion = ratio_padded(4, 3); {codec} }}\n"
		"impl base64ish extern \"my_base64ish\";\n"
		"codec stuffing { kernel = stuffing(worst_case = 2, per = 1,"
		" unit = byte, code = slip); }\n"
		"impl stuffing extern \"my_stuffing\";\n"
		"codec aead { length_preserving; seekable; authenticated;"
		" invertible; deterministic; }\n"
		"impl aead extern \"my_aead\";\n"
		"codec squeeze { kernel = lz77(code = zlib); }\n"
		"impl squeeze derived;\n"
		"struct doubled { u8 n; coded body(doubling) { u8 c[n]; }"
		" u8 t [max = 5]; }\n"
		"struct grown { u8 n; coded body(plus3) { u8 c[n]; } }\n"
		"struct padded { u8 n; coded body(base64ish) { u8 c[n]; } u8 t; }\n"
		"struct fixed_coded { u8 h [max = 9]; coded body(doubling)"
		" { u8 c[2]; } u8 t; }\n"
		"struct stuffed { u8 h; coded body(stuffing) until \"\\xC0\""
		" { u8 c[remaining]; } u16 after [max = 7]; }\n"
		"struct sealed_tail { u8 n; sealed body(aead) { u16 v[n]; u8 k; }"
		" tag u8 mac[4] covers(body); }\n"
		"struct behind { u8 n; u8 a[n]; u8 len [min = 2]; sealed body(aead)"
		" { u8 c[len - 2]; } tag u8 mac[2]; }\n"
		"struct stated { u8 n; u8 m; coded body(squeeze) [size = n]"
		" { u8 c[m]; } u8 t; }\n"
		"struct texty { u8 k[] until \"\\0\"; coded body(squeeze)"
		" [size = remaining, max = 9] { u8 c[remaining]; } }\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"doubled":     [b"\0\0", b"\0\6", b"\1ab\5", b"\1ab\6", b"\1ab",
		                b"\1a\5", b"\2abcd\0", b"\2abc\0", b"\xff\0"],
		"grown":       [b"\0abc", b"\0ab", b"\2abcde", b"\2abcd"],
		"padded":      [b"\0\0", b"\1abcd\0", b"\1abc\0", b"\3abcd\0",
		                b"\4abcdefgh\0", b"\4abcdefg\0"],
		"fixed_coded": [bytes(6), b"\x0a" + bytes(5), bytes(5)],
		"stuffed":     [b"\0\xc0\0\7", b"\0\xc0\0\x08", b"\0ab\xc0\0\1",
		                b"\0ab\0\1", b"\0ab\xc0\0", b"\0\xc0"],
		"sealed_tail": [b"\0\0" + bytes(4), b"\0\0" + bytes(3),
		                b"\1abc" + bytes(4), b"\1abc" + bytes(3),
		                b"\2abcde" + bytes(4), b"\2abcd" + bytes(4)],
		"behind":      [b"\0\2xy", b"\0\2x", b"\1a\4bcxy", b"\1a\4bcx",
		                b"\1a\0xy", b"\2ab\3cxy", b"\2ab\3xy"],
		"stated":      [b"\0\0\0", b"\2\7ab\0", b"\2\0ab", b"\3\0ab\0",
		                b"\0\5\0"],
		"texty":       [b"a\0", b"a\0bcd", b"a", b"\0" + bytes(12)],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_rest_capped_at_none_is_held_to_it(tmp_path: Path) -> None:
	"""`u8 trailing[remaining] max 0` is the bytes left, which have to be
	none, as Python's `validate` refuses `longer than its declared cap of
	0`. The solver counts it as no elements, and PicoLisp took that count
	for its length, so a byte past the last member passed: bbq-predictor's
	columns and bodies, which say trailing bytes are an error (26.1692)."""
	schema = tmp_path / "closed.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct closed { u8 n; u8 b[n]; u8 trailing[remaining] max 0; }\n"
	                  "struct wide { u8 h; u16 t[remaining] max 0; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"closed": [b"\0", b"\0x", b"\1a", b"\1ab", b"\2a", b""],
		"wide":   [b"\0", b"\0\0", b"\0\0\0", b""],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_arm_ended_by_a_delimiter_is_scanned(tmp_path: Path) -> None:
	"""An arm of bytes to a delimiter, `until` or `before`, capped or to
	the frame's end, or a token set's word ended by one, is scanned as a
	member is, and Python's `validate` asks of the arm selected that its
	own delimiter is there and what it states of its bytes; what follows
	is placed past it. PicoLisp declined the arm, and edges'
	`delimited_arm` and fuzznet's grants and permits had no `validate`
	(26.1693)."""
	schema = tmp_path / "armed.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"tokens w { r = \"r\", rw = \"rw\", default = error, }\n"
		"struct lined { u8 pick; variant held switch (pick) {"
		" case 1: u8 line[] until \"\\n\" [encoding = utf8];"
		" case 2: u8 fixed[3]; default: error; } u8 after [max = 5]; }\n"
		"struct separated { u8 pick; variant held switch (pick) {"
		" case 1: u8 line[] before \",\"; case 2: u8 fixed[3];"
		" default: error; } u8 after; }\n"
		"struct ended { u8 pick; variant held switch (pick) {"
		" case 1: w word until \" \" | end; default: error; } }\n"
		"struct capped { u8 pick; variant held switch (pick) {"
		" case 1: u8 k[] until \";\" max 3 [chars = \"a-z\"];"
		" default: error; } u8 t; }\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"lined":     [b"\1ab\n\5", b"\1ab\n\6", b"\1ab", b"\1\xff\n\0",
		              b"\2abc\0", b"\2ab", b"\3\0\0", b"\1\n", b"\1\n\0"],
		"separated": [b"\1ab,", b"\1ab", b"\1,", b"\2abcd", b"\2abc"],
		"ended":     [b"\1r", b"\1rw", b"\1rx", b"\1r ", b"\1rw more",
		              b"\1", b"\2r"],
		"capped":    [b"\1ab;\0", b"\1abc;\0", b"\1abcd;\0", b"\1a1;\0",
		              b"\1;\0", b"\1ab"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_run_ended_before_a_delimiter_is_walked(tmp_path: Path) -> None:
	"""`w ws[] before "\\xFD" | "\\xFF\\xFE" | end` is elements until one of
	the delimiters stands where the next would, which the run leaves for
	what follows, or the frame ends; each element held to its own checks,
	and nothing asked of whether a delimiter came, as Python's `validate`
	walks it. PicoLisp declined a run of structs `before` a delimiter, and
	matroska's open cluster, and the four structs holding one, had no
	`validate` (26.1694)."""
	schema = tmp_path / "before.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct w { u8 n [max = 3]; u8 b[n]; }\n"
	                  "struct cut { u8 h; w ws[] before \"\\xFD\" | \"\\xFF\\xFE\""
	                  " | end; }\n"
	                  "struct plain { u8 h; w ws[] before \"\\xFD\";"
	                  " u8 t [must_eq = 0xFD]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"cut":   [b"\0", b"\0\1a", b"\0\1a\xfd", b"\0\1a\xff\xfe",
		          b"\0\1a\xff", b"\0\4abcd", b"\0\1a\2bc", b"\0\xfd\4",
		          b"\0\1a\3b"],
		"plain": [b"\0\1a\xfd", b"\0\1a", b"\0\xfd", b"\0\1a\xfe",
		          b"\0\4abcd\xfd", b"\0\1a\2bc\xfd"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_bcd_number_reads_as_python_reads_it(tmp_path: Path) -> None:
	"""A packed BCD number is its digits' nibbles read as decimal, in its
	bits as they stand -- `bcd2 seconds [bits = 7]`, `bcd1 [bits = 3]`, a
	`bcd4` of two bytes -- and `validate` asks no nibble above nine and
	what it states of the value, as Python's `bcd_valid` and bounds ask.
	PicoLisp read no BCD, and the RTC's clock and frame and the firmware's
	build time had no `validate` (26.1695)."""
	schema = tmp_path / "bcd.situ"
	schema.write_text("target buffer;\nendian big;\nbit_order msb_first;\n"
	                  "struct clock { u1 halt; bcd2 seconds [bits = 7, max = 59];"
	                  " reserved u5 [must_be_zero]; bcd1 day [bits = 3, min = 1];"
	                  " bcd4 year; bcd2 month [max = 12]; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"clock": [b"\x59\x01\x20\x25\x12", b"\x5a\x01\x20\x25\x12",
		          b"\x60\x01\x20\x25\x12", b"\xd9\x01\x20\x25\x12",
		          b"\x00\x00\x20\x25\x12", b"\x00\x07\x20\x25\x12",
		          b"\x00\x01\x2a\x25\x12", b"\x00\x01\x20\x25\x13",
		          b"\x00\x01\x20\x25\x0a", b"\x00\x01\x99\x99\x00",
		          b"\x00\x01\x20\x25"],
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_fixed_point_number_is_its_stored_integer(tmp_path: Path) -> None:
	"""`q8_8` and `uq16_16` are handed out as the integer stored, the
	scale the header's, signed where the type is, as every backend reads
	them; `validate` asks nothing of one that states no bound. PicoLisp
	read no fixed-point number, and the RTC's calibration had no
	`validate` (26.1696)."""
	schema = tmp_path / "fixed.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct cal { q8_8 trim; uq16_16 hz; u8 tag [max = 3]; }\n"
	                  "struct small [endian = little] { q8_8 trim; uq8_8 gain; }\n",
	                  encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"cal":   [bytes(7), b"\xff\xff" + bytes(4) + b"\3",
		          b"\x80\0\xff\xff\xff\xff\4", bytes(6)],
		"small": [bytes(4), b"\xff\xff\xff\xff", bytes(3)],
	})


def _cut_and_mutated(seeds: list[bytes]) -> list[bytes]:
	"""Each seed cut at every length, a byte longer, and with each byte in
	turn one of the values an edge turns on."""
	made: dict[bytes, None] = {}
	for seed in seeds:
		made.update((seed[:end], None) for end in range(len(seed) + 1))
		made[seed + b"\0"] = None
		for at, byte in enumerate(seed):
			for value in {0, 1, 2, 3, 9, 10, 200, 255, byte ^ 1,
			              (byte + 1) & 255, (byte - 1) & 255}:
				made[seed[:at] + bytes([value]) + seed[at + 1:]] = None
	return list(made)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_recursion_with_a_limit_is_followed_to_it(tmp_path: Path) -> None:
	"""`[limit]`, alone or below a `[depth]`: a run of itself, two structs
	that hold each other, a chain linked by `at`, looping or not, and each
	entered from a struct outside the cycle (26.1750)."""
	schema = tmp_path / "limits.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct nest [limit = 2] { u8 n; nest kids[n / 200]; u8 end; }\n"
		"struct both [depth = 4, limit = 2] {\n"
		"\tu8 n; both kids[n & 3]; u8 end [max = 9]; }\n"
		"struct left [limit = 3] { u8 k; right rs[k & 1]; u8 e; }\n"
		"struct right [limit = 3] { u8 k; left ls[k & 1]; }\n"
		"struct chain_end { }\n"
		"struct chained [limit = 3] {\n"
		"\tu8 next;\n\tu8 value [max = 9];\n"
		"\tvariant rest switch (next) {\n"
		"\t\tcase 0: chain_end none;\n"
		"\t\tdefault: chained following at next;\n\t}\n}\n"
		"struct holder { u8 lead; left a; nest b; chained c; }\n",
		encoding="ascii")
	# A nesting a level at a time, from below the limit to past it.
	def deep(open_: bytes, close: bytes, levels: range) -> list[bytes]:
		return [open_ * one + b"\0" + close * (one + 1) for one in levels]
	_verdicts_as_python(schema, tmp_path, {
		"nest": _cut_and_mutated(deep(b"\xc8", b"\5", range(5))),
		"both": _cut_and_mutated([*deep(b"\1", b"\5", range(6)),
		                          bytes.fromhex("020001000101")]),
		"left": _cut_and_mutated([bytes.fromhex(one) for one in (
			"0000", "01000000", "0101000000", "010101000000",
			"0101010100000000", "010101010100000000")]),
		"chained": _cut_and_mutated([bytes.fromhex(one) for one in (
			"0005", "02010005", "020104010005", "0201040106010009",
			"02010401060108010009", "0200", "02010001", "0105")]),
		"holder": _cut_and_mutated([bytes.fromhex(one) for one in (
			"07" "0000" "0005" "0005", "07" "01000000" "c8000505" "0b010009",
			"07" "0101000000" "c8c800050505" "0005",
			"07" "0000" "c8c8c80005050505" "0005")]),
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_cycle_inside_another_counts_its_own_levels(tmp_path: Path) -> None:
	"""One counter served every cycle of a schema, so a struct held by its
	bytes in one began at the level of the struct holding it and was refused
	below its own bound (26.1750)."""
	schema = tmp_path / "cycles.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct inner [depth = 1] { u8 n; inner kids[n & 1]; u8 x [max = 7]; }\n"
		"struct holding [depth = 2] {\n"
		"\tu8 n;\n\tu8 body[n >> 4] [holds = inner];\n"
		"\tholding kids[n & 1];\n}\n"
		"struct owning [depth = 2] { u8 n; inner own; owning kids[n & 1]; }\n",
		encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"holding": _cut_and_mutated([bytes.fromhex(one) for one in (
			"00", "2000050100", "210005210005200005", "4101000505" "4001000505",
			"6101010005050500")]),
		"owning": _cut_and_mutated([bytes.fromhex(one) for one in (
			"000005", "00" "01000505", "01" "01000505" "00" "01000505",
			"01" "0005" "01" "0005" "00" "01000505", "00" "010100050505")]),
	})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("shape", ["runs", "arms"])
def test_what_stands_behind_a_nesting_is_read_where_python_reads_it(
		shape: str, tmp_path: Path) -> None:
	"""A member behind a nesting past its bound: the getter measured one
	level more than the struct's own extent does, and read it elsewhere
	(26.1750). Each stem draws other bytes."""
	held = {
		"runs": "struct v [depth = 2] { u8 k; v kids[k & 1]; u8 end; }\n",
		"arms": "struct v [depth = 2] {\n"
		        "\tu8 k;\n\tv first[k & 1];\n"
		        "\tvariant b switch (k) {\n"
		        "\t\tcase 1: v one;\n\t\tcase 2: pair two;\n"
		        "\t\tdefault: u8 x;\n\t}\n\tu8 end;\n}\n"
		        "struct pair [depth = 2] {\n"
		        "\tu8 a; v left; u8 c; v right; u8 z; }\n"}[shape]
	for stem in ("one", "two", "three", "four"):
		schema = tmp_path / f"{shape}_{stem}.situ"
		schema.write_text("target buffer;\nendian big;\n" + held,
		                  encoding="ascii")
		(tmp_path / stem).mkdir()
		_reads_as_python(schema, tmp_path / stem)


#: A `[since]` member behind a run, held to a bound, an enum and a sign;
#: two in one version and one much later; arms of a default and of an error;
#: and each held where the next member's place turns on its version.
VERSIONED = """target buffer;
endian big;
enum colour : u8 { red = 1, blue = 2, default = error, }
struct tail [version = ver] {
	u8      ver;
	u8      n;
	u8      d[n];
	u16     x  [since = 2, max = 300];
	colour  c  [since = 3];
	i8      s  [since = 3, min = -2];
}
struct wide [version = ver] {
	u16   ver;
	u24   a  [since = 2, min = 3];
	bcd2  b  [since = 2];
	bcd2  c  [since = 5, max = 20];
}
struct armed [version = rev] {
	u8  rev;
	u8  n;
	u8  d[n];
	variant held switch (n) {
		case 1:  u16     one   [since = 2, min = 5];
		case 2:  colour  two   [since = 3];
		default: u8      rest  [since = 4, max = 9];
	}
}
struct strict [version = rev] {
	u8  rev;
	u8  pick;
	variant held switch (pick) {
		case 1:  u8   one  [max = 3];
		case 2:  u16  two  [since = 2, max = 9];
		default: error;
	}
}
struct holder { u8 k; tail t; wide w; u8 z [max = 9]; }
struct many { u8 k; wide all[remaining]; }
"""

VERSIONS = {
	"tail":   ["0100", "010105", "02000005", "0201aa012c", "0300000501fe",
	           "0303aabbcc00050200"],
	"wide":   ["0001", "0002000003", "000212345699", "00050000031219",
	           "0100000004102000"],
	"armed":  ["010109", "0201090005", "02020102", "0302010202",
	           "0403010203", "0405010203040507"],
	"strict": ["010103", "02020009", "0102", "0203"],
	"holder": ["050100000103", "050201aa012c00020000030505",
	           "050300000501fe0005000003121909"],
	"many":   ["0500010001", "050002000003120001", "0500050000031219"],
}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_what_a_later_version_added_is_there_from_it(tmp_path: Path) -> None:
	"""A `[since]` member, or arm, is bytes, a value and a check from its
	version on and nothing before it, NIL where Python raises (26.1752).
	`[version]` had no `validate`, and such a member no getter."""
	schema = tmp_path / "versioned.situ"
	schema.write_text(VERSIONED, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		name: _cut_and_mutated([bytes.fromhex(one) for one in seeds])
		for name, seeds in VERSIONS.items()})


def test_reserved_bytes_a_later_version_added_are_measured_not_judged() -> None:
	"""Python holds them to their policy in every version, and the walker
	from theirs: this has no `validate`, and an extent as both have it."""
	parsed = parse_text("target buffer;\nendian big;\n"
	                    "struct s [version = ver] {\n\tu8 ver;\n"
	                    "\treserved u8 [since = 2, must_be_zero];\n}\n")
	text = generate(parsed, resolve(parsed, solve(parsed)), "unit").text
	assert "# No validate for s: s.<reserved0>" in text
	assert "2) 1 0)" in text.split("(de situ_s:extent")[1]


#: Every rule 26.1753 took: a sum of a run that may be empty and of digits, a
#: subtraction in a division, a size of a fixed member, a value the struct
#: names by each operator, and an invariant.
RULED = """target buffer;
endian big;
const sector = 16;
struct empty {
	u8  n;
	u8  prev[n];
	u8  z;
}
when empty.z == 1 && sum(empty.prev) != 0
	refuse named "first";
struct digits {
	u8          k;
	octal u8    size[3];
	decimal u8  count[2];
	u16         total;
}
when digits.total != digits.k + sum(digits.size) + sum(digits.count)
	refuse sum_wrong "sum";
struct table {
	u8  count;
	u8  last;
	u8  bytes[count];
}
when table.last < (table.count * 5 + sector - 1) / sector
	refuse inside "inside";
when table.last > size(table.count) + 9
	refuse far "far";
struct word {
	u8 a;
	u8 b;
	i8 c;
	let u8 sum = a + b;
	let i16 less = a - b;
	let u16 part = a / b;
	let u8 rest = a % b;
	let u32 moved = a << b;
	let u32 down = (a * 256) >> b;
	let i8 neg = -c;
	let u16 inv = ~a;
	let u8 order = c < b;
	let u8 mixed = (a & 15) | (b ^ 3);
}
when word.sum == 4
	refuse r1 "1";
when word.less < -200
	refuse r2 "2";
when word.part == 3
	refuse r3 "3";
when word.rest == 5
	refuse r4 "4";
when word.moved == 256
	refuse r5 "5";
when word.down == 6
	refuse r6 "6";
when word.neg == -7
	refuse r7 "7";
when word.inv == 0xFFF0
	refuse r8 "8";
when word.order == 0 && word.a == 77
	refuse r9 "9";
when word.mixed == 9
	refuse r10 "10";
struct derived {
	u16  total;
	u8   a;
	u32  b;
	u8   more;
}
invariant derived.total == size(derived.a) + size(derived.b);
invariant derived.more == size(derived.b) + 1;
"""

RULINGS = {
	"empty":   ["0001", "020000", "02000101"],
	"digits":  ["003132333435012a", "04000000000000", "05313030313000f7"],
	"table":   ["0301aabbcc", "0a03", "0100ff", "050200000000"],
	"word":    ["010300", "01c800", "0a0300", "0b0600", "040600", "060800",
	            "000007", "0f0000", "4d0501", "0a0000", "000a80", "ffffff"],
	"derived": ["0005010203040505", "0005000000000005"],
}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_rule_over_what_the_struct_works_out_is_asked(tmp_path: Path) -> None:
	"""gpt_header, ustar_header, derived and let_rule had no `validate`, and
	a run of no bytes summed to NIL, which no number is (26.1753)."""
	schema = tmp_path / "ruled.situ"
	schema.write_text(RULED, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		name: _cut_and_mutated([bytes.fromhex(one) for one in seeds])
		for name, seeds in RULINGS.items()})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("name, struct, at, size", [
	("gpt", "gpt_header", 512, 512), ("gpt", "disk", 0, 1536),
	("ustar", "ustar_header", 0, 512), ("ustar", "ustar_entry", 0, 1024),
	("cpio", "cpio_entry", 0, 132)])
def test_a_header_whose_rules_are_sums_is_asked_them(name: str, struct: str,
		at: int, size: int, tmp_path: Path) -> None:
	"""The corpus's own messages, whole, cut, and with bytes changed."""
	schema = ROOT / "example" / name / f"{name}.situ"
	source = Source(name, (schema.parent / f"{name}.vectors").read_text())
	whole  = next(bytes(one.data) for one in reversed(parse_vectors(source))
	              if len(one.data) >= at + size)[at:at + size]
	spots  = range(0, size, 7)
	_verdicts_as_python(schema, tmp_path, {struct: [
		whole, whole[:-1], whole[:size // 2],
		*(whole[:spot] + bytes([(whole[spot] + by) & 255]) + whole[spot + 1:]
		  for spot in spots for by in (1, 128))]})


#: A capacity ending in a zero byte, bytes reserved by a length, a bound that
#: is a member, sizes by a sum of `u16`s and by a mask's bits, and a checksum
#: of a few bits (26.1754).
COUNTED_BY = r"""target buffer;
endian big;
codec crc5_usb {
	kernel = polynomial(width = 5, poly = 0x05, init = 0x1F, xorout = 0x1F,
	                    reflect);
}
impl crc5_usb derived;
struct texts {
	u8 k;
	u8 s[4] [nul_terminated, encoding = utf8];
	u8 t[2] [encoding = ascii];
}
struct armed {
	u8 k;
	variant v switch (k) {
		case 1: u8 s[4] [nul_terminated];
		case 2: u8 u[3] [nul_terminated, encoding = utf8];
		default: u8 t;
	}
}
struct block {
	u8 n;
	u8 d[n];
	reserved u8 [align_up(n, 4) - n];
	u8 m;
	reserved u8 [m] [must_be_one];
	reserved u8 [m] [unknown];
	u8 z [max = 9];
}
struct bound {
	u8 lo;
	i8 hi;
	u8 a [min = lo];
	i16 b [max = hi];
	u16 c [must_eq = lo];
}
struct sums {
	u8 n;
	u16 lens[n];
	u8 d[sum(lens)];
	u8 z [max = 9];
}
struct bits {
	u16 mask;
	u8 v[popcount(mask)];
	u8 z [max = 9];
}
struct crcs [allow_straddle, bit_order = lsb_first] {
	authenticated body {
		u7 a;
		u4 b [max = 9];
	}
	checksum u5 crc covers(body) is crc5_usb;
	u8 z;
}
struct held {
	u8 k;
	crcs c;
	block b;
}
"""

COUNTINGS = {
	"texts":  ["01610062004142", "01c3a9000041ff"],
	"armed":  ["0161620000", "02c3a900", "0205"],
	"block":  ["03aabbcc0001ff0709", "05aabbccddee00000002ffff010203",
	           "04aabbccdd0000"],
	"bound":  ["03050400050003", "020a0200040002", "80ff80fff00080"],
	"sums":   ["02000100020a0b0c05", "0000", "0100030a0b0c09"],
	"bits":   ["0005010203", "000005",
	           "ffff0102030405060708090a0b0c0d0e0f1001"],
	"crcs":   ["11aa07", "ff0000"],
	"held":   ["0511aa0703aabbcc0001ff0709"],
}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_a_member_counted_or_bounded_by_others_is_held_to_it(
		tmp_path: Path) -> None:
	"""cpio's and ustar's entries, USB's token and seven structs of edges
	had no `validate` for one of these (26.1754)."""
	schema = tmp_path / "counted.situ"
	schema.write_text(COUNTED_BY, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		name: _cut_and_mutated([bytes.fromhex(one) for one in seeds])
		for name, seeds in COUNTINGS.items()})


#: A list of sections, each arm-linked to the next by where it stands: a
#: firmware image's, openmlx4's `gph_chain` (26.1755).
LINKED = """target buffer;
endian big;
struct finish { }
struct part {
	u8  len;
	u8  next;
	u8  d[len];
}
struct chain [limit = 4] {
	part head;
	variant rest switch (head.next) {
		case 0:    finish none;
		case 0xFF: finish end;
		default:   chain following at head.next;
	}
}
when chain.head.next != 0 && chain.head.next != 0xFF
	&& chain.head.next <= offset(chain)
	refuse backwards "a link goes forward";
struct holds {
	u8     k;
	chain  c;
	u8     z [max = 9];
}
struct other {
	u8  kind;
	u8  where;
	variant v switch (kind) {
		case 1:  part p at where;
		default: finish f;
	}
	u8  z;
}
"""

LINKINGS = {
	"chain": ["0000", "0104aa0000ff", "000200040006000800ff",
	          "0002000400060008000affff", "0104aa000006000800ff"],
	"holds": ["0500000300", "05000309 00ff09", "05000009"],
	"other": ["010301020007", "01040000010055", "0200030405"],
}


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_an_arm_linking_to_a_struct_of_any_size_is_followed(
		tmp_path: Path) -> None:
	"""Five sections hold and six pass the limit; a link back to where it stands,
	or before it, is refused, and one past the message (26.1755)."""
	schema = tmp_path / "linked.situ"
	schema.write_text(LINKED, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		name: _cut_and_mutated([bytes.fromhex(one) for one in seeds])
		for name, seeds in LINKINGS.items()})

"""The vector suites of each language, over schemas nobody wrote (26.2082).

A committed vector states what somebody chose to state. Here the schema and
the message are drawn, every member the Python reader has is stated, and the
suite of each language has to compile, run and agree.

`SITU_DRAWN=0:400` draws those seeds instead of the few below.
"""

from __future__ import annotations

import random
import shutil
from pathlib import Path

import pytest

import test_every_vector_target_builds_and_runs as suites
from situc import traverse, verify
from situc.cli import analyse
from situc.codegen.c.vectors import REFUSALS, Case, _nested_of, c_number, \
	element_step, getter_of_element, written
from situc.codegen.python.emit import py_name
from situc.codegen.python.vectors import reader_of
from situc.diagnostics import SituError
from situc.parser import parse
from situc.resolve import ResolvedSchema
from test_a_vector_states_a_named_value import LANGUAGES
from test_drawn_schemas_are_read_alike import HEAD, _message, _rules, \
	_schema, _seeds

#: An `opaque` of a size that stands did not compile in C, nor a number past
#: INT64_MAX or the least of an `i64` in C and C++. PicoLisp held each byte of a
#: run of a signed enum to -1, and no byte is (26.2084).
#: And `t`'s arm, of several values behind a length, was asked in Rust in a pair
#: of parentheses too many (26.2087).
STATED = """target buffer;
endian big;
enum e : u64 { a = 0xFFFFFFFFFFFFFFFE, default = pass }
enum step : i8 { back = -1, stay = 0, on = 1 }
struct in { u64 v; i64 m; opaque p[2]; }
struct s { u8 n; u64 v; e k; i64 m; in i; opaque a[3]; opaque b[n]; u8 c; step w[2]; }
struct one { u8 a [max = 200]; }
struct t { u8 f; u8 g[f]; u8 k;
           variant m[k] switch (k) { case 1 .. 2, 9: one a; default: error; } }
"""

STATED_SAID = """s one 02 FEFFFFFFFFFFFF09 FFFFFFFFFFFFFFFE 8000000000000000 FFFFFFFFFFFFFFFF 8000000000000000 11 22 AA BB CC DD EE 07 01 FF
	v = 18374686479671623433
	k = 18446744073709551614
	m = -9223372036854775808
	i.v = 18446744073709551615
	i.m = -9223372036854775808
	i.p = 11 22
	a = AA BB CC
	b = DD EE
	c = 7
	w = 01 FF
t two 01 AA 01 07
	m.a.a = 7
"""


def _run(schema: Path, target: str, out: Path) -> str:
	from test_a_vector_states_a_later_versions_members import _c_suite

	if LANGUAGES[target] is None:
		pytest.skip(f"no compiler or interpreter for {target}")
	if target == "c":
		assert _c_suite(schema, out).returncode == 0
	else:
		out.mkdir()
		{"python": suites.test_the_python_vector_suite_runs,
		 "cpp": suites.test_the_cpp_vector_suite_builds_and_runs,
		 "rust": suites.test_the_rust_vector_suite_builds_and_runs,
		 "picolisp": suites.test_the_picolisp_vector_suite_runs}[target](
			schema, out)
	return "".join(one.read_text()
	               for one in out.glob(f"{schema.stem}_vectors.*"))


@pytest.mark.parametrize("target", LANGUAGES)
def test_what_did_not_compile_is_compared(tmp_path: Path, target: str) -> None:
	schema = tmp_path / "later.situ"
	schema.write_text(STATED, encoding="ascii")
	schema.with_suffix(".vectors").write_text(STATED_SAID, encoding="ascii")
	text = _run(schema, target, tmp_path / "out")
	if target != "c":
		assert "11 field expectation(s)" in text
	wrong = STATED_SAID.replace("v = 18374686479671623433",
	                            "v = 18374686479671623432", 1)
	assert wrong != STATED_SAID
	schema.with_suffix(".vectors").write_text(wrong, encoding="ascii")
	with pytest.raises(AssertionError):
		_run(schema, target, tmp_path / "again")


def test_an_opaque_of_none_is_refused(tmp_path: Path) -> None:
	"""As `u8 z[0]` is; C, C++ and Rust each asked whether its length is
	below none, which their compilers refuse (26.2086)."""
	schema = tmp_path / "none.situ"
	schema.write_text("target buffer;\nstruct s { u8 n; opaque z[0]; }\n",
	                  encoding="ascii")
	with pytest.raises(SituError, match="opaque length is zero"):
		analyse(schema)


def test_a_number_is_spelled_as_c_takes_it() -> None:
	assert [c_number(one) for one in (
		"7", "0xFFFFFFFFFFFFFFFF", "9223372036854775807", "9223372036854775808",
		"-9223372036854775808", "-9223372036854775807", "SITU_E_A")] == [
		"7", "0xFFFFFFFFFFFFFFFF", "9223372036854775807",
		"9223372036854775808u", "(-9223372036854775807 - 1)",
		"-9223372036854775807", "SITU_E_A"]


def _paths(resolved: ResolvedSchema, struct: str, before: str = "",
		depth: int = 0) -> list[str]:
	"""What a vector of `struct` might state, two elements of each run."""
	held = resolved.find_struct(struct)
	if held is None or depth > 3:
		return []
	members = []
	for entry in traverse.own_entries(held):
		if entry.placement.kind == "variant":
			members += [arm for _, arm in
			            traverse.arm_members(held, entry.placement)
			            if arm is not None]
		elif not entry.placement.parameter:
			members.append(entry.placement)
	found = []
	for placement in members:
		local = before + traverse.local_name(held, placement)
		if "<" in local:
			continue
		for spelled in (local, f"{local}[0]", f"{local}[1]"):
			found.append(spelled)
			if placement.type_name in resolved.structs:
				found += _paths(resolved, placement.type_name, spelled + ".",
				                depth + 1)
	return found


def _value(resolved: ResolvedSchema, view: object, struct: str,
		path: str) -> str | None:
	"""What the Python reader answers, spelled as a vector states it."""
	found = written(resolved, f"{struct}.{path}")
	if found is None:
		return None
	nested = _nested_of(resolved, struct, path)
	name, index = element_step(path if nested is None else nested[0])
	if nested is not None:
		held = getattr(view, reader_of(resolved, struct, name))
		return _value(resolved, held if index is None else held(index),
		              nested[1], nested[2])
	asked = (f"{path}_value" if traverse.located_value(found.placement)
	         else getter_of_element(resolved, struct, path))
	read = getattr(view, py_name(asked))
	if index is not None:
		read = read(index)
	if isinstance(read, bytes | bytearray | memoryview):
		return " ".join(f"{one:02X}" for one in bytes(read)) or None
	return None if isinstance(read, float) else str(int(read))


def _stated(schema: Path, seed: int) -> list[str]:
	"""Two whole messages of each struct, and every value read in them; and
	one it refuses for each reason there is (26.2090)."""
	_, resolved, _ = analyse(schema)
	parsed = parse(analyse(schema)[0])
	module = verify._module(parsed, resolved, schema.stem)
	macros = verify._enum_macros(parsed, resolved)
	choice = random.Random(seed)
	lines: list[str] = []
	for name, struct in resolved.structs.items():
		if not (name[0] == "s" and name[1:].isdigit()) or any(
				one.parameter for one in traverse.own_members(struct)):
			continue
		held, kept = getattr(module, py_name(name)), 0
		reasons: set[str] = set()
		for _ in range(60):
			message = _message(choice)
			for end in range(1, len(message) + 1):
				data = message[:end]
				case = Case(name, f"n{kept}", data, line=1)
				came = verify._outcome(parsed, module, resolved, macros, held,
				                       struct, case, {})
				if came.refusal is None:
					break
				if came.reason in REFUSALS and came.reason not in reasons \
						and came.reason != "checksum" \
						and (not struct.layout.is_fixed_size
						     or end <= struct.layout.size_bytes):
					reasons.add(came.reason)
					lines += [f"{name} {came.reason} {data.hex()}",
					          f"\trefused {came.reason}"]
			else:
				continue
			whole = module.Message(bytearray(data))	# type: ignore[attr-defined]
			view  = (held.at(whole, 0, end) if "length" in
			         held.at.__code__.co_varnames else held.at(whole, 0))
			lines.append(f"{name} n{kept} {data.hex()}")
			for path in _paths(resolved, name):
				try:
					said = _value(resolved, view, name, path)
				except Exception:			# noqa: BLE001 -- not there
					continue
				if said is not None:
					lines.append(f"\t{path} = {said}")
			kept += 1
			if kept == 2:
				break
	return lines


@pytest.mark.parametrize("seed", _seeds() if len(_seeds()) != 40
                         else (1, 4, 32, 45))
def test_each_suite_agrees_with_the_python_reader(tmp_path: Path,
		seed: int) -> None:
	choice = random.Random(seed)
	text   = _schema(choice)
	schema = tmp_path / "later.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	try:
		analyse(schema)
		schema.write_text(HEAD + _rules(text, choice), encoding="ascii")
		lines = _stated(schema, seed)
	except SituError as exc:
		pytest.skip(f"no schema: {exc}")
	if not lines:
		pytest.skip("no whole message drawn")
	schema.with_suffix(".vectors").write_text("\n".join(lines) + "\n",
	                                          encoding="ascii")
	for target in LANGUAGES:
		if LANGUAGES[target] is not None:
			_run(schema, target, tmp_path / target)
			shutil.rmtree(tmp_path / target)

"""`example/dex`: what `d8` writes, read as `dexdump` prints it.

Class by class: its interfaces, each method's registers and size, what is
caught where and by what, the lines of its code, and every annotation. The
committed vector is one class; where the Android build tools are, a program
with more in it is compiled and compared too.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

ROOT  = Path(__file__).resolve().parents[2]
SDK   = Path(os.environ.get("ANDROID_HOME", Path.home() / "Android" / "Sdk"))
TOOLS = max((one.parent for one in SDK.glob("build-tools/*/dexdump")
             if (one.parent / "d8").exists()), default=None)
JAR   = max(SDK.glob("platforms/*/android.jar"), default=None)

needs_tools = pytest.mark.skipif(
	TOOLS is None or JAR is None or shutil.which("javac") is None,
	reason="no Android build tools, or no javac")

SOURCE = """
import java.lang.annotation.*;

@Retention(RetentionPolicy.RUNTIME) @interface Told {
	String value() default "";
	int[] numbers() default {};
	Class<?> of() default Object.class;
	boolean yes() default false;
	Inner inner() default @Inner(wide = 1L);
}
@Retention(RetentionPolicy.RUNTIME) @interface Inner { long wide(); }

@Told(value = "a class", numbers = {1, -70000, 3}, yes = true)
abstract class Many implements Runnable, Comparable<Many> {
	@Deprecated static final long WIDE = 1L << 40;
	static final double HALF = 0.5;
	static String said = "said";
	@Told(of = Many.class, inner = @Inner(wide = -5)) int count;

	abstract void nothing(@Told("first") int one, int two, @Deprecated int three);

	public int compareTo(Many other) {
		try {
			try {
				return count / other.count;
			} catch (ArithmeticException | NullPointerException gone) {
				return -1;
			}
		} catch (IllegalStateException other_kind) {
			return 1;
		} finally {
			said = null;
		}
	}

	@Told public void run() {
		for (int i = 0; i < 10; i++) {
			long there = i * WIDE;



			synchronized (this) {
				count += (int) there;
			}
		}
	}
}
interface Empty { }
enum Few { ONE, TWO }
"""


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("dex")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/dex/dex.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("dex_generated",
	                                              where / "dex.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _small() -> bytes:
	text = (ROOT / "example/dex/dex.vectors").read_text()
	line = next(one for one in text.splitlines()
	            if one.startswith("dex small "))
	return bytes.fromhex(line.removeprefix("dex small "))


@pytest.fixture(scope="module")
def many(tmp_path_factory: pytest.TempPathFactory) -> bytes:
	where = tmp_path_factory.mktemp("java")
	(where / "Many.java").write_text(SOURCE)
	made = where / "made"
	made.mkdir()
	subprocess.run(["javac", "-parameters", "-g", "-source", "8", "-target",
	                "8", "-nowarn", "-d", str(made), "Many.java"], cwd=where,
	               check=True, capture_output=True, timeout=120)
	assert TOOLS is not None
	subprocess.run([str(TOOLS / "d8"), "--min-api", "28", "--lib", str(JAR),
	                "--output", str(where),
	                *map(str, sorted(made.glob("*.class")))], check=True,
	               capture_output=True, timeout=120)
	return (where / "classes.dex").read_bytes()


class Reading:
	"""A file as `dexdump` tells it, in the lines `_printed` keeps."""

	def __init__(self, module: Any, data: bytes) -> None:
		self.module = module
		self.view   = module.dex.at(module.Message(bytearray(data)), 0)
		self.view.validate()
		self.names  = [bytes(one.said_view.bytes).decode() for one in
		               self._each(self.view.strings_view)]
		self.types  = [self.names[one.descriptor] for one in
		               self._each(self.view.types_view)]
		self.methods = self._each(self.view.methods_view)
		self.fields  = self._each(self.view.fields_view)
		self.lines: list[str] = []

	@staticmethod
	def _each(table: Any, run: str = "each") -> list[Any]:
		return [getattr(table, run)(k)
		        for k in range(getattr(table, f"{run}_count"))]

	def told(self) -> list[str]:
		for one in self._each(self.view.classes_view):
			if one.annotations_place:
				self._notes(one.annotated_some_annotations.body_view)
			self.lines.append(f"class {self.types[one.class_]} {one.access:x}")
			if one.interfaces_place:
				held = one.interfaces_some_interfaces.listed_view
				self.lines += [f"interface {self.types[held.types(k)]}"
				               for k in range(held.count)]
			if one.data_place:
				held = one.data_some_data.body_view
				self._members(held, "static_fields", self.fields)
				self._members(held, "instance_fields", self.fields)
				self._members(held, "direct_methods", self.methods)
				self._members(held, "virtual_methods", self.methods)
		return self.lines

	def _members(self, held: Any, run: str, table: list[Any]) -> None:
		number = 0
		for one in self._each(held, run):
			number += one.step
			self.lines.append(f"{run} {self.names[table[number].name]}"
			                  f" {one.access:x}")
			if run.endswith("methods") and one.place:
				self._code(one.implemented_some.body_view)

	def _code(self, code: Any) -> None:
		self.lines.append(f"code {code.registers} {code.ins} {code.outs}"
		                  f" {code.units}")
		if code.tries_size:
			listed, at, where = code.caught_listed, 0, {}
			at = len(_uleb(listed.count))
			for one in self._each(listed):
				where[at] = [
					*(f"{self.types[each.type]} -> 0x{each.address:04x}"
					  for each in self._each(one)),
					*(f"<any> -> 0x{one.catch_all_at(k):04x}"
					  for k in range(one.catch_all_count))]
				at += one._extent
			for one in self._each(code, "tries"):
				self.lines += [f"0x{one.start:04x} - "
				               f"0x{one.start + one.count:04x}",
				               *where[one.handler]]
		if code.debug_place:
			self._lines_of(code.described_lines.body_view)

	def _lines_of(self, debug: Any) -> None:
		line, address = debug.line, 0
		for one in self._each(debug, "steps"):
			if one.kind == 1:
				address += one.said_advance_address.value
			elif one.kind == 2:
				line += one.said_advance_line.value
			elif one.kind >= 10:
				address += (one.kind - 10) // 15
				line    += (one.kind - 10) % 15 - 4
				self.lines.append(f"0x{address:04x} line={line}")

	def _notes(self, held: Any) -> None:
		def of(what: str, notes: Any) -> None:
			self.lines.append(f"Annotations on {what}")
			self._set(notes)

		if held.class_place:
			of("class", held.of_class_some.body_view)
		for one in self._each(held, "of_fields"):
			name = self.names[self.fields[one.member].name]
			of(f"field #{one.member} '{name}'", one.held_view)
		for one in self._each(held, "of_methods"):
			name = self.names[self.methods[one.member].name]
			of(f"method #{one.member} '{name}'", one.held_view)
		for one in self._each(held, "of_parameters"):
			name = self.names[self.methods[one.method].name]
			self.lines.append(
				f"Annotations on method #{one.method} '{name}' parameters")
			for at, held_set in enumerate(self._each(one.held_view)):
				self.lines.append(f"#{at}")
				if held_set.place:
					self._set(held_set.held_some.body_view)

	def _set(self, notes: Any) -> None:
		for one in self._each(notes):
			held = one.held_view
			said = held.said
			self.lines.append(" ".join([
				"VISIBILITY_" + ("BUILD", "RUNTIME", "SYSTEM")[held.visibility],
				self.types[said.type],
				*(f"{self.names[each.name]}={self._value(each.held)}"
				  for each in self._each(said))]))

	def _value(self, value: Any) -> str:
		kind = value.kind
		if kind == 0x1F:
			return ("false", "true")[value.argument]
		if kind == 0x1E:
			return "null"
		if kind == 0x1C:
			held = [self._value(one) for one in self._each(value.held_listed)]
			return " ".join(["{", *held, "}"])
		if kind == 0x1D:
			said = value.held_described
			return " ".join([self.types[said.type], *(
				f"{self.names[one.name]}={self._value(one.held)}"
				for one in self._each(said))])
		number = int.from_bytes(bytes(value.held_bytes), "little",
		                        signed=kind in (0, 2, 4, 6))
		shown: str = str(number)
		if kind == 0x17:
			shown = f'"{self.names[number]}"'
		elif kind == 0x18:
			shown = self.types[number]
		elif kind == 0x1A:
			shown = self.names[self.methods[number].name]
		elif kind == 0x1B:
			shown = self.names[self.fields[number].name]
		return shown


def _uleb(value: int) -> bytes:
	out = bytearray()
	while True:
		out.append(value & 127 | (128 if value > 127 else 0))
		value >>= 7
		if not value:
			return bytes(out)


def _printed(path: Path) -> list[str]:
	"""`dexdump -a`'s lines that say what `Reading` does, in its words."""
	assert TOOLS is not None
	text = subprocess.run([str(TOOLS / "dexdump"), "-a", str(path)], check=True,
	                      capture_output=True, text=True, timeout=60).stdout
	lines: list[str] = []
	where = name = ""
	for raw in text.splitlines():
		line = raw.strip()
		said = line.partition(":")[2].strip()
		if line.startswith("Class descriptor"):
			name = said.strip("'")
		elif re.match(r"  (Static|Instance|Direct|Virtual) ", raw):
			where = raw.strip(" -").lower().replace(" ", "_")
		elif line.startswith("Access flags"):
			lines.append(f"class {name} {int(said.split()[0], 16):x}")
		elif re.match(r"#\d+ +: 'L", line):
			lines.append(f"interface {said[1:-1]}")
		elif line.startswith("name  "):
			name = said.strip("'")
		elif line.startswith("access  "):
			lines.append(f"{where} {name} {int(said.split()[0], 16):x}")
		elif line.startswith("registers  "):
			lines.append(f"code {said}")
		elif re.match(r"(ins|outs|insns size)  *:", line):
			lines[-1] += f" {said.split()[0]}"
		elif re.match(r"Annotations on |#\d+$|VISIBILITY_|0x[0-9a-f]+ line=|"
		              r"0x[0-9a-f]+ - 0x[0-9a-f]+$|(<any>|L\S+;) -> 0x", line):
			lines.append(line)
	return lines


def test_the_committed_class_is_what_its_source_says(generated: Any) -> None:
	data = _small()
	view = Reading(generated, data)
	view.view.lead.adler_check()
	assert int.from_bytes(view.view.lead.adler, "little") \
		== view.view.lead.adler_compute() == zlib.adler32(data[12:])
	assert view.view.file_size == len(data)
	assert view.told() == [
		"Annotations on field #0 'name'",
		"VISIBILITY_RUNTIME Ljava/lang/Deprecated;",
		"class LSmall; 0", "interface Ljava/lang/Runnable;",
		"static_fields name 8",
		"direct_methods <clinit> 10008", "code 1 0 0 5", "0x0000 line=2",
		"direct_methods <init> 10000", "code 1 1 1 4", "0x0000 line=1",
		"virtual_methods run 1", "code 2 1 1 11", "0x0000 - 0x0005",
		"Ljava/lang/NullPointerException; -> 0x0006",
		"0x0000 line=6", "0x0005 line=9", "0x0006 line=7", "0x0007 line=8",
		"0x000a line=10"]
	place = {one.type: (one.count, one.place)
	         for one in Reading._each(view.view.map_view)}
	assert place[0x0006] == (1, view.view.class_place)
	assert place[0x1000] == (1, view.view.map_place)


@needs_tools
@pytest.mark.parametrize("which", ["small", "many"])
def test_a_file_is_what_dexdump_prints(tmp_path: Path, generated: Any,
		request: pytest.FixtureRequest, which: str) -> None:
	data = _small() if which == "small" else request.getfixturevalue("many")
	path = tmp_path / "classes.dex"
	path.write_bytes(data)
	printed = _printed(path)
	assert Reading(generated, data).told() == printed
	if which == "many":
		text = "\n".join(printed)
		for one in ("<any> -> ", "ArithmeticException; -> ", " parameters",
		            "numbers={ 1 -70000 3 }", "inner=LInner; wide=-5"):
			assert one in text


def test_each_rule_is_asked(generated: Any) -> None:
	data = _small()

	def said(at: int, name: str) -> None:
		changed = bytearray(data)
		changed[at] = 0xEE
		view = generated.dex.at(generated.Message(changed), 0)
		with pytest.raises(generated.SituError) as why:
			view.validate()
		assert name in str(why.value)

	said(176, "no_such_string")
	said(232, "no_such_class")
	said(236, "no_such_name")
	said(280, "no_such_type")

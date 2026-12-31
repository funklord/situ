"""example/classfile: the classes of this machine's jars, read as `javap -v`
reads them (26.1979).

The constant pool is counted in slots and a long takes two, so each entry's
index is compared and not only how many there are: a run that ended an entry
early or late would number what follows wrong, and read the class behind it
from the middle of a constant.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT  = Path(__file__).resolve().parents[2]
JAVAP = shutil.which("javap")
JARS  = Path("/usr/share/java")

#: What javap calls each constant.
KINDS = {1: "Utf8", 3: "Integer", 4: "Float", 5: "Long", 6: "Double",
         7: "Class", 8: "String", 9: "Fieldref", 10: "Methodref",
         11: "InterfaceMethodref", 12: "NameAndType", 15: "MethodHandle",
         16: "MethodType", 17: "Dynamic", 18: "InvokeDynamic",
         19: "Module", 20: "Package"}


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("classfile")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/classfile/classfile.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("classfile_generated",
	                                              where / "classfile.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _view(module: Any, data: bytes) -> Any:
	return module.class_file.at(module.Message(bytearray(data)), 0, len(data))


def _vectors() -> list[bytes]:
	return [bytes.fromhex("".join(line.split()[2:])) for line in
	        (ROOT / "example/classfile/classfile.vectors").read_text().splitlines()
	        if line.startswith("class_file ")]


def _of_the_jars() -> list[bytes]:
	"""The class in the middle of each of forty jars."""
	found: list[bytes] = []
	for path in sorted(JARS.glob("*.jar")):
		if path.is_symlink() or len(found) == 40:
			continue
		with zipfile.ZipFile(path) as jar:
			names = [one for one in jar.infolist()
			         if one.filename.endswith(".class")]
			if names:
				found.append(jar.read(names[len(names) // 2]))
	return found


def _slots(view: Any) -> list[tuple[int, str]]:
	"""Each entry by its index."""
	slots, index = [], 1
	for k in range(view.pool_count):
		tag = int(view.pool(k).tag)
		slots.append((index, KINDS[tag]))
		index += 2 if tag in (5, 6) else 1
	assert index == view.constant_pool_count
	return slots


def _javap(files: list[Path]) -> list[str]:
	ran = subprocess.run([JAVAP or "javap", "-v", *map(str, files)],
	                     capture_output=True, text=True, timeout=600)
	parts = re.split(r"(?m)^Classfile ", ran.stdout)[1:]
	assert len(parts) == len(files), ran.stderr[-1000:]
	return parts


@pytest.mark.skipif(JAVAP is None, reason="no javap")
def test_each_constant_has_the_index_javap_gives_it(generated: Any,
		tmp_path: Path) -> None:
	classes = _vectors() + _of_the_jars()
	files   = []
	for k, data in enumerate(classes):
		files.append(tmp_path / f"{k}.class")
		files[-1].write_bytes(data)

	longs = 0
	for data, said in zip(classes, _javap(files)):
		view = _view(generated, data)
		view.validate()

		numbers = re.search(r"interfaces: (\d+), fields: (\d+), methods: (\d+),"
		                    r" attributes: (\d+)", said)
		assert numbers is not None
		assert [int(one) for one in numbers.groups()] == [
			view.interface_count, view.field_count, view.method_count,
			view.attribute_count]
		major = re.search(r"major version: (\d+)", said)
		flags = re.search(r"flags: \((0x[0-9a-f]+)\)", said)
		assert major is not None and int(major[1]) == view.major
		assert flags is not None and int(flags[1], 16) == view.access

		slots = _slots(view)
		assert slots == [(int(index), kind) for index, kind in re.findall(
			r"(?m)^ +#(\d+) = (\w+)", said)]
		longs += sum(kind in ("Long", "Double") for _, kind in slots)
	assert longs >= 2, "no class of two slots to one entry was asked"


def _refused(generated: Any, data: bytes) -> bool:
	try:
		_view(generated, data).validate()
	except generated.SituError:
		return True
	return False


def test_a_pool_that_counts_wrong_is_refused(generated: Any) -> None:
	"""One slot fewer ends inside the double that closes the count; one more
	reads the class's own flags as a constant."""
	data = _vectors()[0]
	assert not _refused(generated, data)
	for count in (0, 26, 28):
		wrong = data[:8] + count.to_bytes(2, "big") + data[10:]
		assert _refused(generated, wrong), count


def test_every_length_of_a_class_is_framed(generated: Any) -> None:
	"""`required` asks for no byte past the class and never stops early."""
	data = _vectors()[0]
	for cut in range(len(data)):
		with pytest.raises(generated.TruncatedError) as short:
			generated.class_file.required(data[:cut])
		assert cut < short.value.needed <= len(data), cut
	assert generated.class_file.required(data) == len(data)

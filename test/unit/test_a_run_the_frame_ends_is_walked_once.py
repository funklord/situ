"""A run the frame ends is walked once per pass, not once per element
(26.1217).

`x[remaining]` over elements of no single size has no count in the
message: its `_count` is a walk of the run. C's `_span_from` asked that
count in its loop's condition, and C's and Python's `_at` -- and so the
`_next` derived from it (0060), the cursor that exists to make a pass
linear -- asked it before walking. Each call walked the whole run again:
a pass of 200 elements with the cursor cost 2,121,574 instructions in C
and 46 ms in Python, and the span alone 2,062,228 instructions. The walk
stops where the count would, so neither asks it now.

Held here by what a pass costs in Python, counted rather than timed --
each element measured a bounded number of times however long the run --
and by C's loops naming no `_count`. That `_next` and `_at` still answer
alike is `test_a_cursor_walks_a_run_as_its_index_does`'s.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))

from situc.codegen.c import emit as c_emit		# noqa: E402
from situc.codegen.python import emit as python_emit	# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402

SCHEMA = """target buffer;
endian little;
struct item { u8 len; u8 data[len]; }
struct list { item all[remaining]; }
"""


def _python(tmp: Path) -> ModuleType:
	parsed = parse_text(SCHEMA)
	text   = python_emit.generate(parsed, resolve(parsed, solve(parsed)),
	                              "frame_ended").module
	path   = tmp / "frame_ended.py"
	path.write_text(text, encoding="utf-8")
	spec = importlib.util.spec_from_file_location("frame_ended", path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _measured(module: ModuleType, count: int) -> int:
	"""How many times a cursor pass over `count` elements measures one."""
	runtime = sys.modules[module.View.__module__]
	data = bytearray(b"\x01\x07" * count)
	view = module.list(module.Message(data), 0, len(data))
	asked = [0]
	before = module.item._extent

	def counted(self: object) -> int:
		asked[0] += 1
		return int(before.fget(self))
	module.item._extent = property(counted)
	try:
		cursor, seen = runtime.Cursor(), 0
		while True:
			try:
				view.all_next(cursor)
			except IndexError:
				break
			seen += 1
	finally:
		module.item._extent = before
	assert seen == count
	return asked[0]


def test_a_python_pass_measures_each_element_a_few_times(tmp_path: Path) -> None:
	module = _python(tmp_path)
	for count in (10, 100, 200):
		asked = _measured(module, count)
		assert asked <= 3 * count + 3, f"{count} elements measured {asked} times"


def test_c_walks_the_run_without_asking_its_count() -> None:
	parsed = parse_text(SCHEMA)
	header = c_emit.generate(parsed, resolve(parsed, solve(parsed)),
	                         "frame_ended").header
	for suffix in ("at", "next", "span_from"):
		start = header.index(f"situ_list_all_{suffix}(situ_view_t view")
		body = header[header.index("{", start):header.index("\n}\n", start)]
		assert not re.search(r"\bsitu_list_all_count\(", body), suffix


BEHIND = """target buffer;
endian little;
struct item { u8 len; u8 data[len]; }
struct tx { u8 ni; item ins[ni]; u8 no; item outs[no]; u8 tail; }
"""


def test_a_count_behind_a_run_is_read_once_per_walk(tmp_path: Path) -> None:
	"""Bitcoin's shape (26.1218): `no` stands behind the inputs, so each
	read of it walks them, and the outputs' walks read it per element --
	100 inputs and 100 outputs cost 81 ms to read `tail` in Python."""
	parsed = parse_text(BEHIND)
	text   = python_emit.generate(parsed, resolve(parsed, solve(parsed)),
	                              "behind").module
	path   = tmp_path / "behind.py"
	path.write_text(text, encoding="utf-8")
	spec = importlib.util.spec_from_file_location("behind", path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	before = module.item._extent
	asked = [0]

	def counted(self: object) -> int:
		asked[0] += 1
		return int(before.fget(self))
	module.item._extent = property(counted)
	cost: dict[int, list[int]] = {}
	try:
		for each in (20, 100):
			data = bytearray([each, *b"\x01\x09" * each, each,
			                  *b"\x01\x09" * each, 7])
			view = module.tx(module.Message(data), 0, len(data))
			cost[each] = []
			for ask in (lambda: view.tail, view.validate,
			            lambda: module.tx.required(data)):
				asked[0] = 0
				ask()
				cost[each].append(asked[0])
	finally:
		module.item._extent = before
	# Five times the elements, five times the measuring: linear. Read
	# per element, the count made it twenty-five.
	for small, large in zip(cost[20], cost[100]):
		assert large <= 6 * small, f"{small} measures became {large}"
	header = c_emit.generate(parsed, resolve(parsed, solve(parsed)),
	                         "behind").header
	start = header.index("situ_tx_outs_span_from(situ_view_t view")
	body = header[start:header.index("\n}\n", start)]
	assert "const uint32_t total = situ_tx_outs_count(view);" in body
	assert "while (n < total && at < view.limit) {" in body


def test_a_python_cursor_reads_a_count_behind_a_run_once(tmp_path: Path) -> None:
	"""A counted run's `_next` asked its count on every call, and
	bitcoin's outputs' count stands behind the inputs: a pass over 100
	outputs walked the inputs 100 times (26.1221). The cursor keeps it."""
	parsed = parse_text(BEHIND)
	text   = python_emit.generate(parsed, resolve(parsed, solve(parsed)),
	                              "behind_cursor").module
	path   = tmp_path / "behind_cursor.py"
	path.write_text(text, encoding="utf-8")
	spec = importlib.util.spec_from_file_location("behind_cursor", path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	runtime = sys.modules[module.View.__module__]
	before = module.item._extent
	asked = [0]

	def counted(self: object) -> int:
		asked[0] += 1
		return int(before.fget(self))
	module.item._extent = property(counted)
	cost: dict[int, int] = {}
	try:
		for each in (20, 100):
			data = bytearray([each, *b"\x01\x09" * each, each,
			                  *b"\x01\x09" * each, 7])
			view = module.tx(module.Message(data), 0, len(data))
			cursor, seen = runtime.Cursor(), 0
			asked[0] = 0
			while True:
				try:
					view.outs_next(cursor)
				except IndexError:
					break
				seen += 1
			assert seen == each
			cost[each] = asked[0]
	finally:
		module.item._extent = before
	assert cost[100] <= 6 * cost[20], f"{cost[20]} measures became {cost[100]}"


def test_every_cursor_keeps_a_count_behind_a_run() -> None:
	"""C, C++ and Rust read the count on a pass's first call and keep it on
	the cursor, as Python does (26.1224): asked per call, it walked the
	inputs once per output."""
	from situc.codegen.cpp import emit as cpp_emit
	from situc.codegen.rust import emit as rust_emit
	parsed   = parse_text(BEHIND)
	resolved = resolve(parsed, solve(parsed))
	header = c_emit.generate(parsed, resolved, "behind").header
	start = header.index("situ_tx_outs_next(situ_view_t view")
	body = header[start:header.index("\n}\n", start)]
	assert "\t\tcursor->total = situ_tx_outs_count(view);" in body
	assert "if (index >= cursor->total) {" in body
	assert "situ_tx_outs_count(view)" not in body.replace(
		"cursor->total = situ_tx_outs_count(view);", "")
	cpp = "\n".join(cpp_emit.generate(parsed, resolved, "behind")
	                .files().values())
	assert "cursor.total = outs_count();" in cpp
	rust = "\n".join(rust_emit.generate(parsed, resolved, "behind")
	                 .files().values())
	assert "cursor.total = self.outs_count();" in rust

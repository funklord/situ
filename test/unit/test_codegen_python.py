"""The Python backend (section 26.17).

Two things are worth testing. That the generated module describes the same
bytes as the C -- three backends over one layout that disagreed would mean a
schema means three things -- and that the places Python cannot enforce the
lattice say so, because a reader who has seen the C++ backend would otherwise
assume the guarantees came along.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from situc.diagnostics import SituError
from situc.codegen.c import generate as generate_c
from situc.codegen.python import generate as generate_py
from situc.codegen.python import frame as frame_py
# The framed set is a property of the schema rather than of a language,
# so it has one definition and the C module is where it lives.
from situc.codegen.c.frame import framed_structs
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

import python_floor
from every_schema import ROOT, SCHEMAS, ids, load_schema

RUNTIME = ROOT / "runtime"
HOST_CC = shutil.which("gcc") or shutil.which("cc")
LIBSITU = ROOT / "build" / "host" / "runtime" / "libsitu.a"

PREAMBLE = "target buffer;\nendian big;\nbit_order msb_first;\n"


def emit(body: str, preamble: str = PREAMBLE) -> str:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return generate_py(schema, resolved, "unit").module


def emit_materialized(body: str, preamble: str = PREAMBLE) -> str:
	"""The second accessor family as well (decision 0022)."""
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return generate_py(schema, resolved, "unit", materialize=True).module


def load(tmp_path: Path, body: str, preamble: str = PREAMBLE,
		module_text: str | None = None, materialize: bool = False) -> ModuleType:
	"""Generate the module, import it, and hand it back."""
	if module_text is None:
		module_text = (emit_materialized(body, preamble) if materialize
		               else emit(body, preamble))
	(tmp_path / "unit.py").write_text(module_text, encoding="ascii")

	runtime()			# so the generated import finds the cached one
	sys.path.insert(0, str(tmp_path))
	try:
		spec = importlib.util.spec_from_file_location("unit", tmp_path / "unit.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module
	finally:
		sys.path.remove(str(tmp_path))


def runtime() -> ModuleType:
	"""The Python runtime, loaded once and cached.

	By path rather than by name because it is not on the path mypy sees: it
	ships beside the generated code, not inside `situc`. Cached in
	`sys.modules` so the generated modules import the same object -- two copies
	would give two `ConstraintError` classes, and `except` would miss.
	"""
	cached = sys.modules.get("situ_runtime")
	if cached is not None:
		return cached

	spec = importlib.util.spec_from_file_location(
		"situ_runtime", RUNTIME / "python" / "situ_runtime.py")
	assert spec is not None and spec.loader is not None

	module = importlib.util.module_from_spec(spec)
	sys.modules["situ_runtime"] = module
	spec.loader.exec_module(module)
	return module


def test_an_arithmetic_count_counts_elements(tmp_path: Path) -> None:
	"""`T name[N]` counts elements, and every backend rendered `sized_by` as
	`count * width`. The `size_expr` branch beside it did not: `u32 d[n + 1]`
	advanced `n + 1` bytes where the solver said `(n + 1) * 4`, so the compiler
	disagreed with its own accessors by a factor of four and `tail` was read
	out of the array.

	Executed rather than matched, and against the solver's own arithmetic:
	`n = 2` means three `u32`s, so `tail` is at 1 + 12."""
	body   = "struct s { u8 n; u32 d[n + 1]; u16 tail; }\n"
	module = load(tmp_path, body)

	buf = bytearray(32)
	buf[0] = 2
	buf[13], buf[14] = 0xAB, 0xCD

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.tail == 0xABCD


def test_a_packed_pair_before_a_dynamic_member_is_one_byte(
		tmp_path: Path) -> None:
	"""Executed rather than matched. `hi` and `n` are a nibble each, so `d`
	starts at byte 1 and two `u32`s put `tail` at 9. The offset sum divided
	each member by eight and added the quotients, so it said 8."""
	module = load(tmp_path, "struct s { u4 hi; u4 n; u32 d[n]; u16 tail; }\n",
	              preamble="endian big;\nbit_order msb_first;\n")

	buf = bytearray(32)
	buf[0] = 0x02				# hi = 0, n = 2
	buf[9], buf[10] = 0xAB, 0xCD

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.tail == 0xABCD


def test_a_fixed_width_text_number_can_drive_a_length(tmp_path: Path) -> None:
	"""`decimal u32 n[4]` is a length field written as digits, and an
	expression over it names `n_value` -- the read that cannot fail, which
	only the delimited and nested forms of a text number emitted. This shape
	produced a module referring to a property nothing defined, and generated C
	that did not compile.

	Every text driver in `example/` is delimited or nested, which is why."""
	module = load(tmp_path, "struct s { decimal u32 n[4]; u16 d[n]; u16 tail; }\n")

	buf = bytearray(b"0004" + bytes(28))
	buf[12], buf[13] = 0xAB, 0xCD		# 4 + four u16s

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.n == 4
	assert held.tail == 0xABCD


def test_a_varint_can_drive_an_arithmetic_length(tmp_path: Path) -> None:
	"""Executed. `n = 2` means three `u16`s after the varint's one byte, so
	`tail` is at 7. The expression named `n` and nothing defined it."""
	module = load(
		tmp_path, "struct s { v n; u16 d[n + 1]; u16 tail; }\n",
		preamble=("endian big;\nvarint_type v { encoding = be128;"
		          " max_bits = 64; max_bytes = 9; }\n"))

	buf = bytearray(32)
	buf[0] = 2
	buf[7], buf[8] = 0xAB, 0xCD

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.tail == 0xABCD


def test_a_run_the_message_counts_is_read_by_index(tmp_path: Path) -> None:
	"""Executed. `u16 a[n]` is `u16 samples[4]` with its count in the message,
	and this handed back a `memoryview` of the raw bytes -- three lines under
	the comment saying why the constant-count form does not. A caller who cast
	it read host byte order for a schema that names big.

	The last assertion is the count: the message says four elements and the
	frame holds three, so a caller looping to it stays inside the buffer."""
	module = load(tmp_path, "struct s { u8 n; u16 a[n]; }\n")

	buf = bytearray(7)
	buf[0] = 4				# four elements claimed, three carried
	buf[1], buf[2] = 0x12, 0x34
	buf[3], buf[4] = 0xAB, 0xCD

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.a(0) == 0x1234
	assert held.a(1) == 0xABCD
	assert held.a_count == 3
	with pytest.raises(IndexError):
		held.a(3)


def test_an_arithmetic_count_of_wide_elements_is_read_by_index(
		tmp_path: Path) -> None:
	"""The same array with its count written as arithmetic, which is the
	spelling that reached C's *scalar* branch: one getter, no index, and every
	element after the first unreachable in the one backend that decoded any of
	them."""
	module = load(tmp_path, "struct s { u8 n; i32 b[n + 1]; }\n")

	buf = bytearray(9)
	buf[0] = 1				# n + 1 == two elements
	buf[1], buf[2], buf[3], buf[4] = 0xFF, 0xFF, 0xFF, 0xFE
	buf[5], buf[6], buf[7], buf[8] = 0x00, 0x00, 0x01, 0x00

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.b_count == 2
	assert held.b(0) == -2			# signed, and indexed
	assert held.b(1) == 256


def test_a_run_may_walk_a_fixed_size_element(tmp_path: Path) -> None:
	"""Executed. Two elements of two bytes each, the second failing the
	condition, so the run is four bytes and `tail` is at 4."""
	module = load(tmp_path, "struct e { u8 k; u8 pad; }\n"
	                        "struct s { e c[] while (k == 1) max 4; u16 tail; }\n")

	buf = bytearray(32)
	buf[0] = 1				# first element continues the run
	buf[2] = 0				# second ends it, and is part of it
	buf[4], buf[5] = 0xAB, 0xCD

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.c_count == 2
	assert held.c_span == 4
	assert held.tail == 0xABCD


def test_a_counted_run_of_variable_records_has_a_span(tmp_path: Path) -> None:
	"""Executed. Two records of two and three bytes, so the run is five and
	`tail` is at 6.

	The count says how many there are and each one says how long it is, which
	is a walk and not a stride. Nothing emitted a span for it: three backends
	declined every member after such a run, and C fell through to the
	counted-array branch and measured the run as `count` *bytes*."""
	module = load(tmp_path, "struct e { u8 k; u8 body[k]; }\n"
	                        "struct s { u8 c; e recs[c]; u16 tail; }\n")

	buf = bytearray(32)
	buf[0] = 2
	buf[1], buf[2] = 1, 0x11
	buf[3], buf[4], buf[5] = 2, 0x22, 0x33
	buf[6], buf[7] = 0xAB, 0xCD

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.recs_span == 5
	assert held.tail == 0xABCD


# -- the surface ------------------------------------------------------------


def test_fields_are_properties() -> None:
	"""A caller who has to write `packet.version()` writes the parser by hand
	instead, and a backend nobody uses enforces nothing at all."""
	module = emit("struct s { u8 version; u16 length; }")

	assert "\t@property\n\tdef version(self) -> int:" in module
	assert "\t@version.setter" in module


def test_what_a_property_hides_is_said_in_its_docstring() -> None:
	"""The syntax cannot show that a read costs a byte swap. The map can, and
	each field quotes it."""
	module = emit("struct s { u16 length; }")

	assert "repr=ValueConverted" in module


def test_a_covered_write_is_not_spelled_as_an_assignment() -> None:
	"""It leaves a tag stale, so it is not `x = value`. The C backend makes the
	same refusal and the two have to agree: a schema that means one thing in C
	must not mean another here."""
	module = emit("struct s { u8 hop; authenticated { u16 seq; } tag u8[16]; }")

	assert "No seq setter: writing it leaves tag stale." in module
	assert "def set_seq(self, msg: Message, value: int) -> None:" in module
	assert "msg.mark_dirty(self.DIRTY_TAG)" in module


def test_a_field_after_a_variable_member_still_writes_in_place() -> None:
	"""Its offset is dynamic; its mutation is not. Those are different axes and
	conflating them would refuse a setter the map allows."""
	module = emit("struct h { u8 v; u16 n; }"
	              "\nstruct s { h hdr; u8 opts[hdr.n]; u16 after; }")

	assert "offset=Dynamic" in module
	assert "\t@after.setter" in module


def test_an_enum_field_may_hold_a_value_that_is_not_a_member() -> None:
	"""Section 8.7's `default = error` rejects unknown values *on parse*, not on
	read -- and a getter is not where a caller should discover a malformed
	field. So the getter hands back the raw value and validate is what refuses."""
	module = emit("enum k : u8 { one = 1 }\nstruct s { k kind; }")

	assert "def kind(self) -> k | int:" in module
	assert "as_enum(k, " in module


MMIO = "target mmio;\nendian little;\nbit_order lsb_first;\n"

REGISTER = """register ctrl @ 0x00 {
	width        = 32;
	access_width = 32;
	volatile;
	no_rmw;

	bit       enable  [rw];
	bit       start   [wo, on_write = trigger];
	u3        mode    [rw];
	bit       busy    [ro];
	bit       error   [w1c];
	reserved  u25     [preserve];
}
"""


def test_a_register_composes_words_without_claiming_to_drive_a_bus() -> None:
	"""Python cannot promise `volatile`, so this is not a driver -- and the
	docstring says so where a reader will look. What it does exactly is the
	arithmetic, which is the shape section 15 asks for anyway."""
	module = emit(REGISTER, preamble=MMIO)

	assert "cannot promise `volatile`" in module
	assert "does not drive a bus" in module or "not drive a bus" in module
	assert "def with_enable(self, value: int)" in module


def test_a_python_register_enforces_its_access_modes(tmp_path: Path) -> None:
	"""The same modes the C++ backend enforces, checked the way Python can:
	the attribute is simply not there."""
	module = load(tmp_path, REGISTER, preamble=MMIO)

	word = module.ctrl.word(0).with_enable(1).with_mode(5)

	assert word.raw == 0x15
	assert (word.enable, word.mode, word.busy) == (1, 5, 0)
	assert not hasattr(word, "with_busy")	# ro
	assert not hasattr(word, "start")	# wo
	assert not hasattr(word, "with_error")	# w1c is not an assignment


def test_a_compose_leaves_reserved_bits_alone(tmp_path: Path) -> None:
	"""`with_x` clears only its own bits, which is what `[preserve]` asks."""
	module = load(tmp_path, REGISTER, preamble=MMIO)

	word = module.ctrl.word(0xFFFFFFFF).with_mode(0)

	assert word.raw == 0xFFFFFFFF & ~(0x7 << 2)


# -- what it does at run time ------------------------------------------------


def test_it_reads_and_writes_through_the_caller_s_buffer(tmp_path: Path) -> None:
	"""Zero copy: a write through a view is visible to whoever owns the bytes."""
	module = load(tmp_path, "struct s [allow_straddle] { u4 a; u4 b; u16 c; bit d; u15 e; }")
	rt     = runtime()

	buf = bytearray(5)
	s   = module.s.at(rt.Message(buf))

	s.a = 0xA
	s.b = 0x5
	s.c = 0x1234
	assert buf[0] == 0xA5
	assert bytes(buf[1:3]) == b"\x12\x34"
	assert (s.a, s.b, s.c) == (0xA, 0x5, 0x1234)


def test_a_stale_view_is_refused(tmp_path: Path) -> None:
	"""Section 12.3, and the one place Python is stronger than release-build C:
	there the generation check compiles out."""
	module = load(tmp_path, "struct s { u16 a; }")
	rt     = runtime()

	msg = rt.Message(bytearray(4))
	s   = module.s.at(msg)
	assert s.a == 0

	msg.touch()
	with pytest.raises(rt.StaleViewError):
		_ = s.a


def test_a_short_buffer_is_refused(tmp_path: Path) -> None:
	module = load(tmp_path, "struct s { u32 a; }")
	rt     = runtime()

	with pytest.raises(rt.BoundsError):
		module.s.at(rt.Message(bytearray(3)))


def test_validate_raises_rather_than_returning(tmp_path: Path) -> None:
	"""A return code a Python caller silently drops is worse than an exception
	they have to catch. Idiom is not a capability."""
	module = load(tmp_path, "struct s { u8 v [must_eq = 1]; }")
	rt     = runtime()

	buf = bytearray(1)
	s   = module.s.at(rt.Message(buf))

	with pytest.raises(rt.ConstraintError):
		s.validate()

	buf[0] = 1
	s.validate()


def test_an_element_is_bounded_by_the_count(tmp_path: Path) -> None:
	module = load(tmp_path, "struct h { u8 v; u16 n; }\nstruct r { u32 id; }\n"
	                        "struct s { h hdr; r recs[hdr.n]; }")
	rt     = runtime()

	buf = bytearray(32)
	msg = rt.Message(buf)
	s   = module.s.at(msg, 0, 32)
	s.hdr.n = 2

	# Re-acquired, because that write MOVED what follows it and section
	# 12.3 says every view taken before it is stale. This read through the
	# view it had written through, which worked only because nothing in
	# this backend bumped the generation -- the check ran on every access
	# and could not fire (26.306).
	s = module.s.at(msg, 0, 32)

	assert s.recs_count == 2
	assert s.recs(1)._at - s.recs(0)._at == 4
	with pytest.raises(IndexError):
		s.recs(2)


# -- the gate ---------------------------------------------------------------


SEALED = """codec aead {
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
impl aead extern "my_aead";

struct h { u8 v; u16 length; }
struct s {
	u8   hop;
	authenticated { h hdr; u8 nonce[12]; }
	sealed(aead, nonce = nonce) {
		u16  kind;
		u8   session_key[16] [secret];
	}
	tag  u8[16];
}
"""


def test_the_gate_refuses_an_unverified_open(tmp_path: Path) -> None:
	module = load(tmp_path, SEALED)
	rt     = runtime()

	s = module.s.at(rt.Message(bytearray(128)))

	with pytest.raises(rt.TagError):
		s.open_sealed(False)

	assert s.open_sealed(True).kind == 0


def test_the_gate_says_it_is_weaker_here_than_in_cpp() -> None:
	"""A reader who has seen the C++ backend would otherwise assume the same
	strength carried over. It did not: Python has no access control, and
	`object.__new__` will make a gate whatever the class says."""
	module = emit(SEALED)

	assert "not the C++ guarantee" in module
	assert "object.__new__" in module


def test_a_secret_field_gets_no_accessor(tmp_path: Path) -> None:
	"""Section 14.6, and it holds in every backend."""
	module = emit(SEALED)

	assert "session_key is [secret]" in module
	assert "def session_key" not in module


SEALED_RUN = """codec aead {
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
impl aead extern "my_aead";

struct s {
	u8   hop;
	u16  length [min = 4];
	u8   nonce[12];
	sealed(aead, nonce = nonce) {
		u8  payload[length - 4];
	}
	tag  u8[16];
}
"""


def test_a_byte_run_inside_the_gate_is_the_bytes(tmp_path: Path) -> None:
	"""`dtls.record.sealed.fragment` in miniature, and it is executed.

	A run whose length is arithmetic over a field has neither an
	`array_count` nor a `sized_by`, so admitting only `indexed_elements` let
	a run of *values* into the gate and kept a run of *bytes* out. DTLS's
	whole encrypted payload got no accessor and no note in this backend
	while C, C++ and Rust all answered it -- a member that simply vanishes,
	which is the one shape a reader cannot ask about (26.188).

	Read rather than grepped, because the length is computed through the
	gate's own view and an accessor that reaches the wrong bytes looks
	exactly like one that reaches the right ones.
	"""
	module = load(tmp_path, SEALED_RUN)
	rt     = runtime()

	# hop(1) length(2) nonce(12) payload(5) tag(16)
	buf = bytearray(36)
	buf[1:3]   = (9).to_bytes(2, "big")	# so `length - 4` is 5
	buf[15:20] = b"abcde"

	gate = module.s.at(rt.Message(buf), 0, len(buf)).open_sealed(True)

	assert bytes(gate.payload) == b"abcde"


def test_the_gate_declines_a_secret_run_exactly_once(tmp_path: Path) -> None:
	"""The note above and the note below are the same member.

	A `[secret]` run is a run, so it reaches the interior list now that byte
	runs do -- and it is also in the list of members that deliberately have
	no accessor. Both write a note, and two notes for one member is a report
	that reads like two findings.
	"""
	module = emit(SEALED)

	assert module.count("session_key is [secret]") == 1


def test_allow_unverified_read_leaves_no_gate_behind(tmp_path: Path) -> None:
	"""14.3's escape hatch, which for a long while only C honoured.

	`[allow_unverified_read]` sets `stage = TransformTime` on the interior,
	and the capability map is the arbiter. This backend emitted the gate
	anyway -- so a schema that had given the guarantee up in C still had it
	here, and the gate's own docstring told the reader the interior was
	"reachable only through a verified open", which is the opposite of what
	the schema says.

	The waiver moves the interior; it does not widen it. `session_key` is
	still `[secret]` and still gets nothing.
	"""
	body = SEALED.replace("sealed(aead, nonce = nonce) {",
	                      "sealed(aead, nonce = nonce) [allow_unverified_read] {")
	module = emit(body)

	assert "_sealed_gate" not in module
	assert "def open_sealed" not in module
	assert "bytes nobody has" in module
	assert "session_key is [secret]" in module
	assert "def session_key" not in module

	loaded = load(tmp_path, body, module_text=module)
	rt     = runtime()
	msg    = rt.Message(bytearray(128))
	view   = loaded.s.at(msg)

	# Read without opening anything: that is the whole of the waiver.
	assert view.sealed_kind == 0

	# And the write is the covered spelling, because a tag still covers it.
	assert not view.tag_is_dirty()
	view.set_sealed_kind(msg, 0x1234)
	assert view.sealed_kind == 0x1234
	assert view.tag_is_dirty()


# -- the claim that matters --------------------------------------------------


@pytest.mark.skipif(HOST_CC is None or not LIBSITU.exists(),
	reason="no host C compiler or runtime not built")
def test_the_python_and_c_backends_describe_the_same_bytes(tmp_path: Path) -> None:
	"""Three backends over one layout that disagreed would mean a schema means
	three things."""
	body = """enum protocol : u8 { tcp = 6, udp = 17 }
	struct addr { u8 octets[4]; }
	struct hdr [allow_straddle] {
		u4        version;
		u4        ihl;
		u16       total;
		bit       flag;
		u15       offset;
		protocol  proto;
		u8        ttl;
		addr      source;
	}
	"""
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))

	for name, text in generate_c(schema, resolved, "unit").files().items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text('''
#include <stdio.h>
#include "unit.h"
int main(void)
{
	uint8_t buf[13];
	situ_msg_t msg;
	situ_view_t v;

	for (unsigned i = 0; i < sizeof buf; i++) {
		buf[i] = (uint8_t)(i * 11 + 3);
	}
	situ_msg_init(&msg, buf, sizeof buf);
	situ_hdr_view(&msg, 0, &v);

	printf("%u %u %u %u %u %u %u\\n",
	       situ_hdr_version_get(v), situ_hdr_ihl_get(v),
	       situ_hdr_total_get(v), situ_hdr_flag_get(v),
	       situ_hdr_offset_get(v), situ_hdr_proto_get(v),
	       situ_hdr_ttl_get(v));
	return 0;
}
''', encoding="ascii")

	assert HOST_CC is not None
	build = subprocess.run(
		[HOST_CC, "-std=c11", "-O1", f"-I{RUNTIME / 'c'}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"), str(LIBSITU),
		 "-o", str(tmp_path / "probe")],
		capture_output=True, text=True, check=False)
	assert build.returncode == 0, build.stderr

	from_c = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                        text=True, check=False).stdout.split()

	module = load(tmp_path, body)
	rt     = runtime()
	buf    = bytearray((i * 11 + 3) & 0xFF for i in range(13))
	h      = module.hdr.at(rt.Message(buf))

	from_python = [str(int(value)) for value in
	               (h.version, h.ihl, h.total, h.flag, h.offset, h.proto, h.ttl)]

	assert from_python == from_c, f"python {from_python} != c {from_c}"


def test_an_enum_rejects_a_value_that_is_not_a_member(tmp_path: Path) -> None:
	"""Section 8.7. The gap that only surfaced because a third backend forced
	the comparison: C had never validated this either."""
	module = load(tmp_path, 'enum k : u8 { one = 1, two = 2 }\nstruct s { k kind; u8 pad; }')
	rt     = runtime()

	for value, admitted in ((1, True), (2, True), (9, False)):
		buf = bytearray([value, 0])
		s   = module.s.at(rt.Message(buf))

		if admitted:
			s.validate()
		else:
			with pytest.raises(rt.ConstraintError):
				s.validate()


def test_default_pass_admits_what_it_says_it_admits(tmp_path: Path) -> None:
	"""A schema that opts out of the rule is not second-guessed."""
	module = load(tmp_path, 'enum k : u8 { one = 1, two = 2, default = pass }\nstruct s { k kind; u8 pad; }')
	rt     = runtime()

	module.s.at(rt.Message(bytearray([9, 0]))).validate()


def test_a_constrained_field_at_a_dynamic_offset_is_validated(tmp_path: Path) -> None:
	"""Its offset is computed at run time; its constraint is checked all the
	same, which is what the C backend has always done."""
	module = load(tmp_path, "struct h { u8 v; u16 n; }\n"
	              "struct s { h hdr; u8 opts[hdr.n]; u16 after [must_eq = 7]; }")
	rt     = runtime()

	buf = bytearray(16)
	buf[2] = 2			# hdr.n = 2, so `after` lands at 5
	buf[5], buf[6] = 0, 7

	s = module.s.at(rt.Message(buf), 0, 16)
	assert s.after == 7
	s.validate()

	buf[6] = 9
	with pytest.raises(rt.ConstraintError):
		s.validate()


# -- delimited members (section 8.6) ----------------------------------------

BLOCK = (
	'struct kv { u8 key[] until ": "; u8 value[] until "\\r\\n"; }\n'
	'struct blk { kv entries[] until "\\r\\n"; u8 body[remaining]; }\n'
)

HTTP = (
	'struct msg {\n'
	'\tu8       method[] until " " max 8;\n'
	'\tdecimal  u32      length until "\\r\\n" max 12;\n'
	'\tu8       body[length];\n'
	'}\n'
)


def test_a_header_block_parses(tmp_path: Path) -> None:
	"""The claim the whole construct exists for, run rather than inspected."""
	module = load(tmp_path, BLOCK)
	raw    = bytearray(b"Host: example.com\r\nAccept: */*\r\n\r\nhello")
	view   = module.blk.at(runtime().Message(raw), 0, len(raw))

	assert view.entries_count == 2
	assert bytes(view.entries(0).key)   == b"Host"
	assert bytes(view.entries(0).value) == b"example.com"
	assert bytes(view.entries(1).key)   == b"Accept"
	assert bytes(view.body)             == b"hello"


def test_the_terminator_is_not_looked_for_inside_an_element(tmp_path: Path) -> None:
	"""A CRLF at the end of the first header line belongs to that line. Scanning
	for the terminator anywhere found it there and reported one field."""
	module = load(tmp_path, BLOCK)
	raw    = bytearray(b"A: 1\r\nB: 2\r\nC: 3\r\n\r\n")
	view   = module.blk.at(runtime().Message(raw), 0, len(raw))

	assert view.entries_count == 3


REQUEST = (b"GET /index.html HTTP/1.1\r\n"
	b"Host: example.com\r\n"
	b"Accept: */*\r\n\r\n")

RESPONSE = (b"HTTP/1.1 404 Not Found\r\n"
	b"Content-Length: 0\r\n\r\n")


def test_the_http_example_reads_an_http_message(tmp_path: Path) -> None:
	"""The worked example against the bytes it is about (26.32).

	Nothing did this. Every http test in the tree used a schema written for
	that test or a request line the dissector was handed, and `example/http`
	could not read a response: `max 3` on a three-digit status code caps the
	whole member, delimiter included (8.6.1), so the scan ran out at the third
	digit. `validate` called every real response a frame cut short, and
	`reason` kept the space that should have ended the code -- `" Not Found"`.

	A two-digit code parsed, which is why the property tests and the random
	buffers were all content.
	"""
	source = (ROOT / "example" / "http" / "http.situ").read_text(encoding="utf-8")
	module = load(tmp_path, "", module_text=emit(source, ""))
	rt     = runtime()

	raw  = bytearray(REQUEST)
	head = module.request_head.at(rt.Message(raw), 0, len(raw))
	head.validate()
	assert bytes(head.start.method)  == b"GET"
	assert bytes(head.start.target)  == b"/index.html"
	assert bytes(head.start.version) == b"HTTP/1.1"
	assert head.fields_count == 2
	assert bytes(head.fields(0).name)  == b"Host"
	assert bytes(head.fields(0).value) == b"example.com"

	raw  = bytearray(RESPONSE)
	held = module.response_head.at(rt.Message(raw), 0, len(raw))
	held.validate()
	held.start.validate()
	assert bytes(held.start.version) == b"HTTP/1.1"
	assert held.start.code           == 404
	assert bytes(held.start.reason)  == b"Not Found"
	assert held.fields_count == 1


def test_an_empty_run_has_no_elements(tmp_path: Path) -> None:
	"""The terminator standing where the first element would. The first thing
	a walk gets wrong, in one direction or the other."""
	module = load(tmp_path, BLOCK)
	raw    = bytearray(b"\r\nbody")
	view   = module.blk.at(runtime().Message(raw), 0, len(raw))

	assert view.entries_count == 0
	assert bytes(view.body) == b"body"


def test_an_index_past_the_end_raises(tmp_path: Path) -> None:
	module = load(tmp_path, BLOCK)
	raw    = bytearray(b"A: 1\r\n\r\n")
	view   = module.blk.at(runtime().Message(raw), 0, len(raw))

	with pytest.raises(IndexError):
		view.entries(1)


def test_a_text_length_drives_a_binary_body(tmp_path: Path) -> None:
	"""The shape that motivated the whole section: a header in text stating how
	long the bytes after it are."""
	module = load(tmp_path, HTTP)
	raw    = bytearray(b"GET 5\r\nhello")
	view   = module.msg.at(runtime().Message(raw), 0, len(raw))

	view.validate()
	assert view.length == 5
	assert bytes(view.body) == b"hello"


def test_digits_that_are_not_digits_raise(tmp_path: Path) -> None:
	"""Every other property here returns a value because every other conversion
	is total. Returning 0 for `5x` would hand back a number nobody wrote."""
	module = load(tmp_path, HTTP)
	raw    = bytearray(b"GET 5x\r\nhello")
	view   = module.msg.at(runtime().Message(raw), 0, len(raw))

	with pytest.raises(runtime().ConstraintError):
		view.length


def test_validate_reports_a_short_frame_before_the_digits(tmp_path: Path) -> None:
	"""For a frame cut short before the digits both are wrong, and "this frame
	stops early" is the more useful answer. C reports it in that order too."""
	module = load(tmp_path, HTTP)
	raw    = bytearray(b"GET ")
	view   = module.msg.at(runtime().Message(raw), 0, len(raw))

	with pytest.raises(runtime().ConstraintError, match="the frame stops first"):
		view.validate()


# -- a member nothing can measure -------------------------------------------

UNMEASURABLE = """
codec apart { expansion = ratio_bounded(2, 1); }
impl apart extern "my_apart";
struct label {
	u2 form;
	u6 rest;
	coded body(apart) { u8 text[rest]; }
}
struct name { label labels[] while (form == 0 && rest != 0) max 8; }
struct question { name qname; u16 qtype; }
"""


def test_an_unmeasurable_nested_member_gets_no_accessor(tmp_path: Path) -> None:
	"""A struct whose extent nothing can compute gets no accessor.

`label` ends in a region whose codec says no more than how much it may add
(an `opaque` arm stood here until one was measured, 26.1593); `name` is a run
of those, so its own length is unknown in turn; and `question.qname` is one of *those*. Each backend emitted
the accessor anyway and reached for an extent it had declined to emit --
an `AttributeError` on first access here.

Nothing after such a member can be placed either, which is why `qtype` goes
with it: its offset is the extent nobody can compute.
"""
	module = load(tmp_path, UNMEASURABLE)

	assert not hasattr(module.question, "qname")
	assert not hasattr(module.question, "qname_extent")
	assert not hasattr(module.question, "qtype")


def test_and_validating_one_does_not_reach_through_it(tmp_path: Path) -> None:
	"""The path least likely to be exercised, and the one where an
	`AttributeError` would surface as a parse failure on real input."""
	module = load(tmp_path, UNMEASURABLE)
	raw    = bytes([3]) + b"www" + bytes([0])

	module.question.at(module.Message(bytearray(raw)), 0, len(raw)).validate()


# -- a run whose element is a variant ---------------------------------------

DNS_LABEL = """
struct label {
	u2 form;
	u6 rest;
	variant body switch (form) {
		case 0:  u8 text[rest];
		case 3:  u8 pointer_low;
		default: error;
	}
}
struct name { label labels[] while (form == 0 && rest != 0) max 128; }
"""

NAMES = [
	# bytes, labels, extent
	(bytes([3]) + b"www" + bytes([7]) + b"example" + bytes([3]) + b"com"
	 + bytes([0]), 4, 17),
	(bytes([0xC0, 0x0C]), 1, 2),			# a pointer is a whole name
	(bytes([3]) + b"www" + bytes([0xC0, 0x0C]), 2, 6),	# www, then a pointer
]


def test_a_compressed_name_walks(tmp_path: Path) -> None:
	"""The four shapes a DNS name comes in, against a hand-checked count and
	extent -- the same table the C suite walks, because agreeing with the
	other backends is the property under test."""
	module = load(tmp_path, DNS_LABEL)

	for raw, labels, extent in NAMES:
		held = module.name.at(module.Message(bytearray(raw)), 0, len(raw))

		assert held.labels_count == labels, raw
		assert held.labels_span == extent, raw
		for index in range(labels):
			held.labels(index).validate()


def test_an_unrecognised_discriminant_is_rejected(tmp_path: Path) -> None:
	"""`form == 1` selects no arm, and `default: error` says there is no such
	message. Nothing rejected it before: the check had never been emitted by
	any backend, because nothing walked a variant to notice."""
	module = load(tmp_path, DNS_LABEL)
	raw    = bytes([0x40, 0x00])
	held   = module.name.at(module.Message(bytearray(raw)), 0, len(raw))

	# `VersionError`, which is what the runtime has called an unknown
	# discriminant since it was written and what the other three raise. This
	# expected a constraint failure, which is the opposite remedy: malformed
	# rather than newer than this code (19.4).
	with pytest.raises(module.VersionError):
		held.labels(0).validate()


# -- a length the message declares, and the frame it has to fit -------------

OVERLONG = "struct s { u8 n; u16 want; u8 body[want]; u8 tail[remaining]; }"


def test_a_declared_length_is_clamped_and_reported(tmp_path: Path) -> None:
	"""Python's slice already clamped, so this backend was memory-safe and
	silent: a message claiming 1000 bytes in a 16-byte frame handed back 13
	and said nothing. The other three were not safe, and none of the four
	reported it. Both halves now, in all four."""
	module = load(tmp_path, OVERLONG)
	raw    = bytearray(16)
	raw[1], raw[2] = 0x03, 0xE8		# says 1000 bytes of body

	held = module.s.at(module.Message(raw), 0, len(raw))

	assert len(held.body) == 13		# 16 bytes, 3 before the body
	# `BoundsError`: the message claims bytes that are not there, which is not
	# a value the schema forbids. The other three report it that way.
	with pytest.raises(module.BoundsError):
		held.validate()


# -- a member the data positions (section 9.8) ------------------------------

LOCATED = "struct s { u32 off; u16 n; u8 body[n] at off; u16 after; }"


def test_a_located_member_needs_no_extra_parameter_here(tmp_path: Path) -> None:
	"""A `View` already holds the `Message` it came from, so this backend can
	answer "where is offset zero" on its own. C, C++ and Rust carry a frame
	and nothing else and all three take the message. The asymmetry is in the
	runtimes, not in the construct."""
	module = load(tmp_path, LOCATED)
	raw    = bytearray(28)
	raw[4 + 3] = 16			# off = 16, from the message base
	raw[4 + 5] = 4			# n = 4
	raw[4 + 6], raw[4 + 7] = 0xBE, 0xEF
	raw[16:20] = b"DATA"

	held = module.s.at(module.Message(raw), 4)

	assert held.after == 0xBEEF	# placed as if `body` were not declared
	assert bytes(held.body) == b"DATA"


def test_and_the_offset_is_checked_on_every_read(tmp_path: Path) -> None:
	"""The frame starts at 4, not at 0. With it at 0 the frame base and the
	message base are the same address, and reading the offset from the wrong
	one gives the right answer -- which is how the C version of this test
	passed against a generator that used the frame."""
	module = load(tmp_path, LOCATED)
	raw    = bytearray(28)
	raw[4 + 5] = 4
	held   = module.s.at(module.Message(raw), 4)

	raw[4 + 3] = 200		# points outside the message
	with pytest.raises(module.BoundsError):
		held.body


# -- framing a stream -------------------------------------------------------

STREAM_FRAMED = "struct s { u8 version; u16 n; u8 body[n]; u16 trailer; }"


def test_required_never_reads_a_length_that_has_not_arrived(tmp_path: Path) -> None:
	"""Fed one byte at a time. Until `n` has wholly arrived the only honest
	answer is the minimum -- reading it from byte 1 alone would say 0x0004 or
	0x0400 depending on which byte turned up first, and that guess would size
	the next read. The same table the C suite walks."""
	module = load(tmp_path, STREAM_FRAMED)
	whole  = bytes([1, 0, 4]) + b"DATA" + bytes([0xBE, 0xEF])

	for have in range(len(whole)):
		with pytest.raises(module.TruncatedError) as caught:
			module.s.required(whole[:have])

		needed = caught.value.needed
		assert have < needed <= len(whole)
		if have < 3:
			# `n` is not wholly here, so the minimum is all that can be said.
			assert needed == module.s.SIZE_MIN
		elif have >= module.s.SIZE_MIN:
			# Past the gate, so `n` has been read and the answer is exact.
			assert needed == len(whole)

	assert module.s.required(whole) == len(whole)
	# More than a whole message is still one, and the answer is where it ends.
	assert module.s.required(whole + b"next") == len(whole)


TWO_LENGTHS = "struct s { u16 n; u8 a[n]; u16 m; u8 b[m]; }"


def test_a_length_behind_a_variable_member_resolves(tmp_path: Path) -> None:
	"""`m` sits at `2 + n`, so there is no constant to read it at -- and this
	backend read length drivers only at constant offsets, so `b` was dropped
	with a note and `required` declined along with it. Its own accessor knows
	where it is. C++, Python and Rust all had this; C did not."""
	module = load(tmp_path, TWO_LENGTHS)
	raw    = bytearray([0, 3]) + b"abc" + bytearray([0, 2]) + b"xy"
	held   = module.s.at(module.Message(raw), 0, len(raw))

	assert held.b_offset == 7
	assert bytes(held.b) == b"xy"
	assert module.s.required(bytes(raw)) == len(raw)


# -- a base the message puts past the end -----------------------------------

OVERREACHING = 'struct s { u16 n; u8 a[n]; u8 b[] until ";"; }'


def test_a_scan_base_past_the_frame_reads_nothing(tmp_path: Path) -> None:
	"""`n` is a `u16` the message chooses, so `b`'s base can sit past the end
	of a ten-byte frame. The scan limit was `len - base`, which underflows to
	about four billion, and the scan then searched that much memory.

	C++ read out of bounds -- an AddressSanitizer SEGV. Rust panicked on the
	slice before any limit applied. Python returned a wrong number. C had been
	saturating here since the `[remaining]` fix and the other three were not.
	All four now answer as C does: an empty scan."""
	module = load(tmp_path, OVERREACHING)
	raw    = bytearray(10)
	raw[0] = raw[1] = 0xFF		# n = 65535 in a ten-byte frame

	held = module.s.at(module.Message(raw), 0, 10)

	# The offset stops at the frame rather than running past it: every term of
	# it is a length the message chose (26.27).
	assert held.b_offset == 10
	assert held.b_len == 0


def test_an_offset_sum_keeps_a_running_total() -> None:
	"""Statements rather than one expression, because the running total has
	to be a variable. `0 + a_span + b_span` re-derives each term's base by
	rescanning everything before it, so the sum costs far more than the terms
	in it -- an eight-member record measured 389ms, then 113ms."""
	module = emit('struct s { u8 a[] until ";"; u8 b[] until ";"; u8 c[] until ";"; }')

	assert "at = 0" in module
	assert "at = advance(at, self.a_span_from(at), self._len)" in module
	assert "return 0 + self.a_span" not in module


# -- the second accessor family (decision 0022) -----------------------------

INDEXED_RUN = """
struct l { u2 f; u6 r; u8 t[r]; }
struct n { l ls[] while (f == 0 && r != 0) max 128; }
"""


def materialized(body: str, preamble: str = PREAMBLE) -> str:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return generate_py(schema, resolved, "unit", materialize=True).module


def test_the_second_family_is_off_by_default() -> None:
	assert "def ls_all" not in emit(INDEXED_RUN)


def test_a_run_is_walked_once_rather_than_per_index(tmp_path: Path) -> None:
	"""`ls(i)` rebuilds the walk on every call, so visiting all of them is
	quadratic: measured at 745ms against 21ms for forty labels.

	No `max` is needed here, unlike C -- the cap there is how many offsets to
	hold, because generated C never allocates, and this list is the
	language's. One decision, a different construct in each.
	"""
	module = load(tmp_path, INDEXED_RUN,
		module_text=materialized(INDEXED_RUN))
	raw    = bytearray()
	for _ in range(40):
		raw += bytes([1, ord("a")])
	raw += bytes([0])

	held = module.n.at(module.Message(raw), 0, len(raw))
	one  = [(held.ls(i)._at, held.ls(i)._len) for i in range(held.ls_count)]
	all_ = [(e._at, e._len) for e in held.ls_all()]

	assert one == all_
	assert len(all_) == 41


# -- reaching into a variant's arms (section 9.6) ---------------------------

ARMS = """
struct label {
	u2 form;
	u6 rest;
	variant body switch (form) {
		case 0:  u8 text[rest];
		case 3:  u8 pointer_low;
		default: error;
	}
}
"""


def test_each_arm_refuses_when_it_is_not_the_one_present(tmp_path: Path) -> None:
	"""Raises rather than returning a code, which is this backend's
	convention: `VersionError` is what an unrecognised discriminant gets, and
	reading the arm that is not there is the same mistake from the other
	end."""
	module = load(tmp_path, ARMS)

	text = module.label.at(module.Message(bytearray(b"\x03www")), 0, 4)
	assert bytes(text.body_text) == b"www"
	with pytest.raises(module.VersionError):
		text.body_pointer_low

	ptr = module.label.at(module.Message(bytearray(b"\xC0\x0C")), 0, 2)
	assert ptr.body_pointer_low == 0x0C
	with pytest.raises(module.VersionError):
		ptr.body_text


def test_an_arm_that_does_not_fit_is_clamped_and_reported(tmp_path: Path) -> None:
	"""Both halves of 26.27's bargain, on a variant this time.

	`\\x37` is a length label declaring 55 bytes, and four follow it. The
	accessor hands back the four -- clamping is what keeps a caller who never
	validates inside the buffer, and C and C++ handed out the 55 until 26.35 --
	and `validate` is where the message is called malformed rather than short.

	Neither half alone is enough, which is why they are one test: clamping
	without the report turns a lie into a truncation, and the caller cannot
	tell a message that ends early from one that lied about its length.
	"""
	module = load(tmp_path, ARMS)

	short = module.label.at(module.Message(bytearray(b"\x37abcd")), 0, 5)
	assert bytes(short.body_text) == b"abcd"
	with pytest.raises(module.BoundsError):
		short.validate()

	whole = module.label.at(module.Message(bytearray(b"\x04abcd")), 0, 5)
	assert bytes(whole.body_text) == b"abcd"
	whole.validate()

	# The other arm is not this arm's business: a pointer label declares no
	# length, so nothing here has an opinion about how many bytes follow it.
	module.label.at(module.Message(bytearray(b"\xC0\x0C")), 0, 2).validate()


ENUM_ARMS = """
enum K : u8 { a = 1, b = 2, }
struct A { u16 x; }
struct B { u32 y; }
struct S {
	K k;
	variant v switch (k) {
		case K.a: A p;
		case K.b: B q;
		default:  error;
	}
}
"""


def test_an_enum_discriminant_selects(tmp_path: Path) -> None:
	"""This backend was the one that worked, and only because it emits
	`enum.IntEnum` -- so `K.a != 1` is False and the comparison means what it
	reads as. C++ and Rust hand back types that do not compare to a number,
	and neither compiled such a schema at all.
	"""
	module = load(tmp_path, ENUM_ARMS)
	held   = module.S.at(module.Message(bytearray([1, 0xBE, 0xEF, 0, 0])), 0, 5)

	assert held.v_p.x == 0xBEEF
	with pytest.raises(module.VersionError):
		held.v_q


# -- every example, imported ------------------------------------------------


@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_every_generated_module_parses_at_the_declared_floor(schema: Path) -> None:
	"""Section 22 claims "Python (3.11+)", and that is a claim about *output*.

	The floor checks in `test_conventions` read the modules this repository
	ships. Generated code is neither shipped nor written by hand, so nothing
	asked it at all -- 33 modules and some nineteen thousand lines, verified
	only by being imported on whatever interpreter is present, which here is
	3.13. The backend could emit 3.12 grammar and every test would pass.

	`below_floor` is the same instrument the shipped modules get, and it is
	two instruments because each is blind where the other sees: `ast.parse`
	with `feature_version` catches grammar added since the floor and misses
	everything tokenizer-level, while the PEP 701 scan catches exactly the
	tokenizer-level f-string changes.
	"""
	if python_floor.floor_version() >= (3, 12):
		pytest.skip("the floor is 3.12 or later")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	module   = generate_py(parsed, resolved, schema.stem).module

	failed = [f"{line}: {why}" for line, why in python_floor.below_floor(module)]
	assert failed == [], (
		f"generated {schema.stem}.py needs newer than the declared floor:\n  "
		+ "\n  ".join(failed))


@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_every_schema_imports(schema: Path, tmp_path: Path) -> None:
	"""Python has no compiler, so importing is the check: it runs every class
	body, every annotation and every default. The C suite has compiled every
	example since phase 4 and the other three had no equivalent -- which is
	how three C++ examples and two Rust ones came to be broken.

	Every schema rather than every example, for the reason the C++ suite
	records: `test/schema/edges.situ` holds the constructs no worked example
	has, and a check globbing `example/` never reads it (26.31)."""
	runtime()
	sys.path.insert(0, str(tmp_path))
	try:
		parsed   = load_schema(schema)
		resolved = resolve(parsed, solve(parsed))
		module   = generate_py(parsed, resolved, schema.stem).module

		path = tmp_path / f"{schema.stem}.py"
		path.write_text(module, encoding="ascii")

		spec = importlib.util.spec_from_file_location(schema.stem, path)
		assert spec is not None and spec.loader is not None
		spec.loader.exec_module(importlib.util.module_from_spec(spec))
	finally:
		sys.path.remove(str(tmp_path))


# -- a coded region that ends at a delimiter (13.6) -------------------------

CODED = 'codec dot_stuffing {\n\tkernel = stuffing(worst_case = 3, per = 2, unit = stream, code = smtp_dot);\n}\nimpl dot_stuffing derived;\nstruct data_block {\n\tcoded body(dot_stuffing) until "\\r\\n.\\r\\n" {\n\t\tu8 content[remaining];\n\t}\n}\n'


def test_a_coded_region_is_framed_like_any_delimited_member(tmp_path: Path) -> None:
	"""A coded region that ends at a delimiter is framed like any other
	delimited member: the scan is over the *encoded* bytes, which is the order
	the format specifies -- a stuffing code protects its own terminator, so
	the sequence is unambiguous here and would not be after decoding (13.6).

	Three backends emitted nothing for one, because `traverse.classify`
	answered `REGION` before it asked about the delimiter. C reaches its
	delimited emitter for anything with a delimiter and does not use that
	function, so it had the accessors all along -- which is why the gap read
	as three backends being behind rather than one classifier being wrong.

	`Hello\\r\\n..dotted\\r\\n` then the terminator: 17 bytes of content,
	22 including it. All four agree."""
	module = load(tmp_path, CODED)
	raw    = bytearray(b"Hello\r\n..dotted\r\n\r\n.\r\nX")
	held   = module.data_block.at(module.Message(raw), 0, len(raw))

	assert held.body_len == 17
	assert held.body_span == 22
	assert held.body_terminated


# -- a coded region's bytes, and its transform (13.5) -----------------------

CODED_PRE  = 'target buffer;\nendian big;\nbit_order msb_first;\ncodec halve { kernel = table(input_bits = 1, output_bits = 2, code = manchester_802_3); }\nimpl halve derived;\n'
CODED_BODY = 'struct S { coded body(halve) { u8 raw[4]; } }'


def test_a_coded_region_hands_back_its_encoded_bytes(tmp_path: Path) -> None:
	"""A region with no delimiter emitted nothing at all, so the bytes on the
	wire were unreachable -- odd for a treat-as-bytes region, and true only of
	that case: the scan path emits an accessor for the delimited one."""
	module = load(tmp_path, CODED_BODY, preamble=CODED_PRE)
	raw    = bytearray(range(8))
	held   = module.S.at(module.Message(raw), 0)

	assert bytes(held.body) == bytes(range(8))


SIZED_BODY = ("struct S { u8 n; coded body(halve) { u8 raw[n]; }"
	" u8 trailer; }")


def test_a_region_the_data_sizes_reports_the_bytes_it_occupies(
		tmp_path: Path) -> None:
	"""Every coded region in this tree was fixed inside or ended at a
	delimiter, and those were the two paths the emitters had. A region whose
	*interior* the data sizes is the third, and all four backends answered it
	with the region's minimum -- zero -- beside a pointer at the right place
	and no refusal, so a non-empty region's wire bytes were unreachable in
	every language at once (26.35).

	The module contradicted itself, which is what makes this checkable from
	one buffer: `body` claimed no bytes while `trailer`, placed after it,
	resolved through the same expansion and landed at the right offset. The
	length was the only thing not asking `traverse.region_extent`.

	`halve` doubles, so three interior bytes are six on the wire and the
	trailer is at 1 + 6.
	"""
	module = load(tmp_path, SIZED_BODY, preamble=CODED_PRE)
	raw    = bytearray([3, *range(0x10, 0x16), 0xFF])
	held   = module.S.at(module.Message(raw), 0, len(raw))

	assert len(bytes(held.body)) == 6
	assert bytes(held.body) == bytes(range(0x10, 0x16))
	assert held.trailer == 0xFF

	# And clamped where the message declares more than it sent, which is the
	# bargain every other data-driven length here strikes.
	short = module.S.at(module.Message(bytearray([9, 1, 2, 3])), 0, 4)
	assert len(bytes(short.body)) == 3


def test_a_derived_region_decodes_natively(tmp_path: Path) -> None:
	"""The decode was left out, with a note to load the C codec through
	ctypes, because 0017 made the codec C's. Its amendment of 2026-09-04
	made `derived` native, and this module already carried native kernels
	for its checksums; a region's decode is the same kernel (26.996).

	Encoded with the module's own `halve_encode` and decoded through the
	accessor. Which way round each bit goes is the kernel's, held to C's
	by the codec tests; this asks only that the region reaches it."""
	module = load(tmp_path, CODED_BODY, preamble=CODED_PRE)
	plain  = bytes([0xA5, 0x3C, 0xF0, 0x0F])
	wire   = bytearray(8)
	assert module.halve_encode(plain, 32, wire) == 64
	assert wire != bytearray(8)

	held = module.acquire(module.S, module.Message(wire), 0, len(wire))
	assert held.body_decode() == plain
	assert "through ctypes" not in emit(CODED_BODY, CODED_PRE)


# -- tlv regions (section 9.5) ----------------------------------------------

TLV_PREAMBLE = (PREAMBLE
	+ "varint_type pb_varint { encoding = leb128; max_bits = 64; }\n")

TLV = """struct S {
	tlv fields (
		tag_type     = pb_varint,
		tag_decode   = { field = tag >> 3, wire = tag & 0x7 },
		tag_identity = field,
		value_size   = switch (wire) {
			case 0: self_delimiting,
			case 1: 8,
			case 2: prefixed(pb_varint),
			case 5: 4,
			default: error,
		},
		known = {
			1 : { name = user_id, wire = 0, type = pb_varint },
			2 : { name = label,   wire = 2, type = u8 },
		},
		unknown = preserve
	);
}"""

# protoc --encode=User <<< 'user_id: 150; username: "situ"; score: 1.5'
WIRE = (bytes([0x08, 0x96, 0x01, 0x12, 0x04]) + b"situ"
	+ bytes([0x1D, 0x00, 0x00, 0xC0, 0x3F]))


def test_a_tlv_region_gets_a_walk() -> None:
	"""It answered REGION in the shared classifier and this backend said "not
	emitted by this backend yet" -- the fallthrough note, for the one construct
	section 9.7 makes the conformance gate."""
	module = emit(TLV, preamble=TLV_PREAMBLE)

	assert "def fields_first(self) -> S_fields_item:" in module
	assert ("def fields_next(self, item: S_fields_item)"
	        " -> S_fields_item:") in module
	assert "not emitted by this backend yet" not in module


def test_iteration_is_a_generator() -> None:
	"""Where this backend departs from the other three on purpose: `for item
	in msg.fields()` is the shape a Python caller reaches for."""
	module = emit(TLV, preamble=TLV_PREAMBLE)

	assert "\t\t\t\tyield item" in module


def test_the_item_is_not_a_dataclass() -> None:
	"""A dataclass resolves its annotations through
	`sys.modules[cls.__module__]` under `from __future__ import annotations`,
	so a module loaded by `exec_module` on a spec -- which is how the example
	suite loads these -- raises on the class body. Generated code should not
	care how it was imported."""
	module = emit(TLV, preamble=TLV_PREAMBLE)

	assert "@dataclass" not in module
	assert "from dataclasses import" not in module
	assert '__slots__ = ("at", "next", "tag", "field", "wire",' in module


def test_the_walk_reads_protoc_output(tmp_path: Path) -> None:
	module = load(tmp_path, TLV, preamble=TLV_PREAMBLE)
	held   = module.S.at(runtime().Message(bytearray(WIRE)), 0, len(WIRE))

	assert held.fields_count == 3
	# Where each item starts, not where its value does.
	assert [item.at for item in held.fields()] == [0, 3, 9]

	item = held.user_id()
	assert item.wire == 0
	assert runtime().varint_get(bytes(held.fields_value(item)), 0, 10)[0] == 150

	item = held.label()
	assert item.wire == 2
	assert bytes(held.fields_value(item)) == b"situ"


def test_a_refused_wire_type_raises(tmp_path: Path) -> None:
	"""`default: error` is a rejection rather than a gap: groups have no
	extent this schema can compute."""
	module = load(tmp_path, TLV, preamble=TLV_PREAMBLE)
	held   = module.S.at(runtime().Message(bytearray([0x0B])), 0, 1)

	with pytest.raises(runtime().ConstraintError) as caught:
		held.fields_first()

	assert "wire type 3 is not one this schema sizes" in str(caught.value)


def test_a_missing_tag_raises(tmp_path: Path) -> None:
	module = load(tmp_path, TLV, preamble=TLV_PREAMBLE)
	held   = module.S.at(runtime().Message(bytearray(WIRE)), 0, len(WIRE))

	with pytest.raises(runtime().BoundsError):
		held.fields_find(9)


def test_the_item_repr_names_its_parts(tmp_path: Path) -> None:
	module = load(tmp_path, TLV, preamble=TLV_PREAMBLE)
	held   = module.S.at(runtime().Message(bytearray(WIRE)), 0, len(WIRE))

	assert repr(held.fields_first()) == (
		"S_fields_item(at=0, next=3, tag=8, field=1, wire=0, "
		"value_at=1, value_len=2)")


# -- indexed regions (section 9.3) ------------------------------------------

INDEXED = ("struct R { u32 id; u16 kind; }"
	"struct V { u16 len; u8 body[len]; }"
	"struct S { u16 n; indexed(offset_type = u16, count = n)"
	" { R fixed[]; } }"
	"struct T { u16 n; indexed(offset_type = u16, count = n)"
	" { V varying[]; } }")

S_BYTES = bytes([0, 3,
	0, 0x12, 0, 0x06, 0, 0x0C,
	0, 0, 0, 0xBB, 0, 2,
	0, 0, 0, 0xCC, 0, 3,
	0, 0, 0, 0xAA, 0, 1])
T_BYTES = bytes([0, 2, 0, 4, 0, 0x0B]) + bytes([0, 5]) + b"hello" \
	+ bytes([0, 2]) + b"hi"


def test_an_indexed_region_gets_its_table_walked() -> None:
	"""It answered REGION in the shared classifier and this backend said "not
	emitted by this backend yet" -- the fallthrough note, for the last
	construct no backend reached into."""
	module = emit(INDEXED)

	assert "def fixed_count(self) -> int:" in module
	assert "def fixed_offset(self, index: int) -> int:" in module
	assert "def fixed_at(self, index: int) -> R:" in module
	assert "not emitted by this backend yet" not in module


def test_an_index_entry_is_read_in_the_region_s_byte_order() -> None:
	module = emit(INDEXED)

	assert 'int.from_bytes(self._span[at:at + 2], "big")' in module


def test_the_index_reaches_elements_in_any_order(tmp_path: Path) -> None:
	"""Offsets deliberately out of order: a walk over an ascending table would
	prove nothing about a construct that exists to reach them in any."""
	module = load(tmp_path, INDEXED)
	held   = module.S.at(runtime().Message(bytearray(S_BYTES)), 0, len(S_BYTES))

	assert held.fixed_count == 3
	assert held.fixed_offset(0) == 0x12
	assert [held.fixed_at(i).id for i in range(3)] == [170, 187, 204]


def test_an_index_over_variable_elements_measures_one(tmp_path: Path) -> None:
	"""The construct exists for elements that are not the same size, so each
	is narrowed to its own extent rather than to the rest of the region."""
	module = load(tmp_path, INDEXED)
	held   = module.T.at(runtime().Message(bytearray(T_BYTES)), 0, len(T_BYTES))

	assert [bytes(held.varying_at(i).body) for i in range(2)] == [b"hello", b"hi"]


def test_an_entry_past_the_end_is_refused(tmp_path: Path) -> None:
	module = load(tmp_path, INDEXED)
	held   = module.S.at(runtime().Message(bytearray(S_BYTES)), 0, len(S_BYTES))

	with pytest.raises(IndexError):
		held.fixed_at(3)


# -- varint fields (section 8.1.1) ------------------------------------------

VARINT = "varint_type v { encoding = leb128; max_bits = 64; minimal; }"


def test_a_varint_field_decodes() -> None:
	"""It classified as NOTHING and this backend emitted nothing at all --
	not an accessor and not a note."""
	module = emit(VARINT + "struct S { u8 kind; v n; u16 after; }")

	assert "def n(self) -> int:" in module
	assert "def n_len(self) -> int:" in module


def test_a_member_after_a_varint_is_placed_past_it() -> None:
	module = emit(VARINT + "struct S { u8 kind; v n; u16 after; }")

	assert "self.n_len" in module
	assert "its offset cannot be resolved" not in module


def test_a_zigzag_varint_decodes_signed() -> None:
	module = emit("varint_type z { encoding = leb128; max_bits = 64;"
	              " transform = zigzag; }struct S { z n; }")

	assert "zigzag_decode(raw)" in module


def test_a_varint_reads_the_bytes_after_it(tmp_path: Path) -> None:
	module = load(tmp_path, VARINT + "struct S { u8 kind; v n; u16 after; }")
	held   = module.S.at(
		runtime().Message(bytearray([0x01, 0xAC, 0x02, 0xBE, 0xEF])), 0, 5)

	assert held.n == 300
	assert held.n_len == 2
	assert held.after == 0xBEEF


def test_a_minimal_varint_refuses_a_padded_encoding(tmp_path: Path) -> None:
	module = load(tmp_path, VARINT + "struct S { u8 kind; v n; u16 after; }")
	held   = module.S.at(
		runtime().Message(bytearray([0x01, 0x81, 0x00, 0xBE, 0xEF])), 0, 5)

	with pytest.raises(runtime().ConstraintError) as caught:
		_ = held.n

	assert "`minimal` admits one encoding" in str(caught.value)


def test_a_varint_may_size_an_array(tmp_path: Path) -> None:
	"""A real SQLite cell: `varint payload_size; varint rowid; u8 payload[]`,
	which was refused outright with "no fields are in scope at this point"."""
	module = load(tmp_path, VARINT
	              + "struct cell { v payload_size; v rowid; u8 payload[payload_size]; }")
	held   = module.cell.at(
		runtime().Message(bytearray([0x07, 0x01, 0x02, 0x17]) + b"alpha"), 0, 9)

	assert (held.payload_size, held.rowid) == (7, 1)
	assert bytes(held.payload)[2:] == b"alpha"


BE128 = "varint_type sq { encoding = be128; max_bits = 64; max_bytes = 9; }"
CELL  = BE128 + "struct cell { sq payload_size; sq rowid; u8 payload[payload_size]; }"


def test_a_be128_field_uses_the_big_endian_reader() -> None:
	module = emit(BE128 + "struct S { sq n; u16 after; }")

	assert "varint_be_get(data, at, 9, 8)" in module
	assert "\tvarint_be_get," in module


def test_a_be128_field_reads_what_sqlite_wrote(tmp_path: Path) -> None:
	"""2^56-1 is the longest eight-byte value and 2^60-1 needs the ninth,
	whose eight bits and absent continuation flag are the whole of what
	distinguishes this encoding from every other base-128."""
	module = load(tmp_path, CELL)
	rt     = runtime()

	small = module.cell.at(rt.Message(bytearray(
		bytes([0x07, 0x01, 0x02, 0x17]) + b"alpha")), 0, 9)
	assert small.rowid == 1
	assert bytes(small.payload)[2:] == b"alpha"

	eight = bytearray(bytes([0x03] + [0xFF] * 7 + [0x7F, 0x02, 0x0F]) + b"x")
	held  = module.cell.at(rt.Message(eight), 0, len(eight))
	assert held.rowid == (1 << 56) - 1
	assert held.rowid_len == 8

	nine = bytearray(bytes([0x03, 0x87] + [0xFF] * 8 + [0x02, 0x0F]) + b"y")
	held = module.cell.at(rt.Message(nine), 0, len(nine))
	assert held.rowid == (1 << 60) - 1
	assert held.rowid_len == 9


# -- a coded region that ends at a delimiter (13.6) -------------------------

STUFFED = ("codec stuff { kernel = stuffing(worst_case = 3, per = 2,"
	" unit = stream, code = smtp_dot); }\nimpl stuff derived;\n"
	'struct S { coded body(stuff) until "\\r\\n.\\r\\n" '
	"{ u8 content[remaining]; } }")


def test_a_delimited_coded_region_says_the_bytes_are_encoded() -> None:
	"""It emitted the bytes and nothing else, so a Python reader had nothing
	saying they were stuffed."""
	module = emit(STUFFED)

	assert "is `stuff` output, and the bytes" in module
	assert "the order the format specifies" in module


def test_a_stuffed_region_decodes_natively(tmp_path: Path) -> None:
	"""SMTP's dot-stuffing, undone by the module's own kernel (26.996): a
	line that began with a dot was sent with two, and the terminator is
	the region's, not its content."""
	module = load(tmp_path, STUFFED)
	raw    = bytearray(b"hi\r\n..dot\r\n.\r\n")
	held   = module.S.at(module.Message(raw), 0, len(raw))
	assert held.body_decode() == b"hi\r\n.dot"


# -- an endian marker (section 8.3) -----------------------------------------

MARKED = ("endian_marker order : u16 { little = 0x4949, big = 0x4D4D, }\n"
	"struct hdr [endian = from(order)] { endian_marker order; u16 magic;"
	" u32 offset; }")


def test_a_marker_gets_its_constants_and_predicate() -> None:
	module = emit(MARKED)

	assert "ORDER_LITTLE = 0x4949" in module
	assert "def order_is_little(self) -> bool:" in module
	assert "not emitted by this backend yet" not in module


def test_sys_is_imported_only_where_a_marker_needs_it() -> None:
	"""The host constant is built from `sys.byteorder`, and importing it where
	nothing uses one is the noise the other import gates exist to avoid."""
	assert "import sys" in emit(MARKED)
	assert "import sys" not in emit("struct s { u16 a; }")


def test_both_byte_orders_read_the_same_values(tmp_path: Path) -> None:
	"""Little-endian is the common case and is the one that was wrong: every
	field the marker governs was read big-endian regardless."""
	module = load(tmp_path, MARKED)
	rt     = runtime()

	little = bytearray(b"II" + (42).to_bytes(2, "little") + (8).to_bytes(4, "little"))
	big    = bytearray(b"MM" + (42).to_bytes(2, "big") + (8).to_bytes(4, "big"))

	held = module.hdr.at(rt.Message(little), 0)
	assert (held.magic, held.offset, held.order_is_little) == (42, 8, True)

	held = module.hdr.at(rt.Message(big), 0)
	assert (held.magic, held.offset, held.order_is_little) == (42, 8, False)


def test_a_write_agrees_with_the_read(tmp_path: Path) -> None:
	"""Or a round trip through one view swaps the value."""
	module = load(tmp_path, MARKED)
	buf    = bytearray(b"II" + (42).to_bytes(2, "little") + (8).to_bytes(4, "little"))
	held   = module.hdr.at(runtime().Message(buf), 0)

	held.offset = 0x12345678
	assert held.offset == 0x12345678
	assert buf[4] == 0x78		# stored little end first


# -- a fixed-width text number (section 8.6.2) ------------------------------

TEXT = "struct reply { decimal u16 code[3]; u8 sep; }"


def test_a_fixed_width_text_number_parses() -> None:
	module = emit(TEXT)

	assert "def code(self) -> int:" in module
	assert "parse_uint(self.code_digits, 10, 999)" in module


def test_the_digits_parse_as_smtp_writes_them(tmp_path: Path) -> None:
	"""Padded, and the leading zero required rather than tolerated."""
	module = load(tmp_path, TEXT)
	rt     = runtime()

	for line, want in ((b"250 ", 250), (b"007 ", 7)):
		held = module.reply.at(rt.Message(bytearray(line)), 0)
		assert held.code == want

	for line in (b"2x0 ", b"25  "):
		held = module.reply.at(rt.Message(bytearray(line)), 0)
		with pytest.raises(rt.ConstraintError):
			_ = held.code


MINIMAL = ('struct s { decimal u16 code until " " max 8 [minimal];'
	' u8 rest[] until "\\r\\n" max 8; }')


def test_the_minimal_check_reads_the_digits(tmp_path: Path) -> None:
	"""`[minimal]` is what makes a text number `Canonical`, and this backend
	handed the predicate the parsed *number*: `bytes(6)` in Python is six zero
	bytes rather than the digit `6`, so the check passed whatever the spelling
	-- and refused the one value whose digits are empty under that conversion,
	`0`. No exception either way, and the other three passed the bytes.

	`test_every_backend_enforces_minimal` was watching, and it asserts that the
	source contains `digits_minimal`. It did. Section 26.34's rule, one layer
	down: the test checked the text, and the check is what runs.
	"""
	module = load(tmp_path, MINIMAL)
	rt     = runtime()

	for line in (b"7 \r\n", b"0 \r\n", b"404 \r\n"):
		module.s.at(rt.Message(bytearray(line)), 0, len(line)).validate()

	for line in (b"007 \r\n", b"04 \r\n"):
		held = module.s.at(rt.Message(bytearray(line)), 0, len(line))
		with pytest.raises(rt.ConstraintError):
			held.validate()


# -- a tag's coverage, dirty bit and finalize (section 14.2) ----------------

TAGGED = ("struct s { u8 hop; authenticated { u16 seq; u8 body[4]; }"
	" tag u8 mac[16]; }")


def test_a_tag_gets_its_bytes_span_and_dirty_bit() -> None:
	module = emit(TAGGED)

	assert "def mac(self) -> memoryview:" in module
	assert "def mac_covered(self) -> tuple[int, int]:" in module
	assert "def mac_is_dirty(self) -> bool:" in module
	assert "def mac_finalize(self) -> None:" in module
	assert "not emitted by this backend yet" not in module


def test_the_dirty_bits_are_named(tmp_path: Path) -> None:
	"""They were literals at the call sites, so a reader comparing
	`mark_dirty(1)` here against `DIRTY_MAC` elsewhere had to work out that
	they were the same bit."""
	module = emit(TAGGED)

	assert "DIRTY_MAC = 0x1" in module
	assert "msg.mark_dirty(self.DIRTY_MAC)" in module


def test_the_span_and_the_bit_behave(tmp_path: Path) -> None:
	module = load(tmp_path, TAGGED)
	rt     = runtime()
	msg    = rt.Message(bytearray(32))
	held   = module.s.at(msg, 0)

	assert held.mac_covered() == (1, 6)	# the authenticated region
	assert len(held.mac) == 16
	assert not held.mac_is_dirty()

	held.set_seq(msg, 0x1234)
	assert held.mac_is_dirty()
	held.mac_finalize()
	assert not held.mac_is_dirty()


# -- the offset cache (decision 0022) ---------------------------------------

# -- an offset the message chooses (26.27) ---------------------------------


def test_a_member_past_the_frame_is_empty_not_short(tmp_path: Path) -> None:
	"""A message that says its payload is a thousand bytes, in seventy of them.

	Python is the one backend where this was never unsafe -- a `memoryview`
	slice past the end is short rather than a read out of bounds -- and a short
	slice read as an integer is still a number nobody wrote. The other three
	answer nothing rather than something wrong, and so does this one now
	(26.27)."""
	module = load(
		tmp_path,
		(ROOT / "example" / "packet" / "packet.situ").read_text(encoding="ascii"),
		preamble="")

	raw = bytearray(70)
	raw[4] = 1			# hdr.version, [must_eq = 1]
	raw[5] = 1			# hdr.type = hello
	raw[6] = 0x03			# hdr.length = 1000, inside [max = 1024]
	raw[7] = 0xe8

	msg  = module.Message(raw)
	view = module.packet(msg, 0, len(raw))

	assert len(view.tag) == 0
	with pytest.raises(module.BoundsError):
		view.validate()

	raw[6] = 0
	raw[7] = 8
	assert len(view.tag) == 16
	view.validate()


# -- framing a run (20.3) ---------------------------------------------------


def test_every_prefix_of_a_real_request_answers_honestly(tmp_path: Path) -> None:
	"""The claim the entry made: an HTTP header block could not be framed.

	`example/http` rather than a schema written for this, because that is what
	the entry named and 26.32's rule is that the worked example is the claim.
	Every prefix of a real request must come back truncated, and every bound
	must be a bound: greater than what is in hand, and never more than the
	message turns out to be. A framer that overshoots stalls waiting for bytes
	that will not come."""
	module = load(
		tmp_path,
		(ROOT / "example" / "http" / "http.situ").read_text(encoding="ascii"),
		preamble="")
	req = (b"GET /index.html HTTP/1.1\r\n"
	       b"Host: example.com\r\n"
	       b"Accept: */*\r\n"
	       b"\r\n")

	for i in range(len(req)):
		with pytest.raises(module.TruncatedError) as raised:
			module.request_head.required(req[:i])
		assert i < raised.value.needed <= len(req)

	assert module.request_head.required(req) == len(req)


KV = ('struct kv { u8 k[] until ": "; u8 v[] until "\\r\\n"; }\n'
	'struct block { u8 head[] until ";"; kv entries[] until "\\r\\n";'
	' u8 tail[remaining]; }')


def test_a_member_after_a_run_uses_the_runs_from_helper() -> None:
	"""A member after a run is placed through the run's `_from` helper.

	The runs were the last member kind without one: every accumulating pass
	holds the base already, and the plain span re-resolves it by rescanning
	everything before the run. Recorded as marginal in 26.31, and that
	depended on what precedes the run -- with a 400-byte member ahead of a
	twenty-record run, resolving what follows it is 1.6x faster for dropping
	the rescan."""
	module = emit(KV)

	assert "at = advance(at, self.entries_span_from(at), self._len)" in module
	assert "def entries_span_from(self, at: int) -> int:" in module


CHAIN = ('struct line { u8 method[] until " "; u8 target[] until " ";'
	' u8 version[] until "\\r\\n"; }')


def test_the_offset_cache_is_behind_the_flag() -> None:
	assert "resolve_offsets" not in emit(CHAIN)


def test_the_offset_cache_is_a_dict() -> None:
	"""Where this backend departs from the other three: the caller has one
	already, and a class per struct would be ceremony for a mapping Python
	spells inline. The keys are the member names, so a reader of one
	language's generated code recognises the other's."""
	module = emit_materialized(CHAIN)

	assert "def resolve_offsets(self) -> dict[str, int]:" in module
	assert 'found["target"] = at' in module


def test_the_cache_agrees_with_the_per_member_offsets(tmp_path: Path) -> None:
	module = load(tmp_path, CHAIN, materialize=True)
	line   = b"GET /index.html HTTP/1.1\r\n"
	held   = module.line.at(runtime().Message(bytearray(line)), 0, len(line))

	off = held.resolve_offsets()
	assert off == {"target": 4, "version": 16}
	assert off["target"] == held.target_offset
	assert off["version"] == held.version_offset


def test_an_opaque_region_hands_back_its_bytes(tmp_path: Path) -> None:
	module = load(tmp_path, "struct s { u16 n; opaque payload [n]; }")
	buf    = bytearray(bytes([0, 5]) + b"hello" + bytes(9))
	held   = module.s.at(runtime().Message(buf), 0, 16)

	assert bytes(held.payload) == b"hello"


def test_a_member_after_a_sealed_region_is_placed() -> None:
	module = emit("codec seal { granularity = byte; length_preserving;"
	              " seekable; authenticated; invertible; deterministic; }\n"
	              "impl seal extern \"x\";\n"
	              "struct s { u16 n; sealed(seal) { u8 body[n]; }"
	              " tag u8 mac[16]; }")

	assert "def mac_covered" in module
	assert "cannot resolve where the tag sits" not in module


WIDE = "struct w { u8 kind; u16 samples[4]; i32 deltas[2]; }"


def test_an_array_of_wide_scalars_gets_an_indexed_getter(tmp_path: Path) -> None:
	module = load(tmp_path, WIDE)
	buf    = bytearray(32)
	for i in range(4):
		buf[1 + i * 2] = 1
		buf[2 + i * 2] = 0x10 + i
	buf[9:13] = bytes([0xFF, 0xFF, 0xFF, 0xFB])
	held = module.w.at(runtime().Message(buf), 0)

	assert [held.samples(i) for i in range(4)] == [272, 273, 274, 275]
	assert held.deltas(0) == -5		# signed, and sign-extended

	with pytest.raises(IndexError):
		held.samples(4)


def test_an_lsb_first_field_across_a_byte_reads_the_way_c_reads_it(
		tmp_path: Path) -> None:
	"""`bit_order lsb_first` numbers bits from the least significant bit of
	the first byte, so earlier bytes carry the LESS significant bits -- which
	is what `situ_bits_get_lsb` says in C and what this runtime did not do.

	It only shows on a field that CROSSES a byte: within one byte the two
	assemblies are the same byte, and project.md's own worked example
	(`u3 low; u5 high;` over `0xAB`) is inside one. A four-bit field at bit 7
	of `15 EF` read 11 here and 14 in C.

	The corpus could not produce it either. `example/register` is the one
	schema that declares the axis, and a register is excluded from both
	differentials by construction -- 26.223 says so in as many words, having
	fixed the same fault in the walker (26.375).
	"""
	module = load(tmp_path, (
		"bit_order lsb_first;\n"
		"struct t [allow_straddle] { u7 a; u4 b; u5 c; }\n"))

	held = module.t.at(module.Message(bytearray(b"\x15\xef")), 0)
	assert (held.a, held.b, held.c) == (21, 14, 29), (
		"the bytes of a straddling lsb_first field are assembled in the "
		"direction the bit numbering runs, and C reads these as 21, 14, 29")


def test_an_lsb_first_field_across_a_byte_writes_what_it_reads(
		tmp_path: Path) -> None:
	"""Both ends of the same rule. A writer assembling one way and a reader
	the other round-trips and is still wrong on the wire, which is the shape
	26.223 records for the walker."""
	module = load(tmp_path, (
		"bit_order lsb_first;\n"
		"struct t [allow_straddle] { u7 a; u4 b; u5 c; }\n"))

	buffer = bytearray(2)
	held = module.t.at(module.Message(buffer), 0)
	held.a = 21
	held.b = 14
	held.c = 29

	assert bytes(buffer) == b"\x15\xef", (
		f"wrote {bytes(buffer).hex()}, and C writes 15ef for the same three "
		f"values")


# -- the module a caller type-checks (26.35) --------------------------------

#: `python3 -m mypy` rather than a `mypy` on the path: that is how `make check`
#: runs it, and the compiler's own suite does not require it to be installed as
#: a command.
HAS_MYPY = subprocess.run(
	[sys.executable, "-m", "mypy", "--version"],
	capture_output=True).returncode == 0


@pytest.mark.skipif(not HAS_MYPY, reason="no mypy")
@pytest.mark.parametrize("name", ["bytearray", "memoryview", "i"],
                         ids=lambda n: n)
def test_a_member_named_for_a_shadowed_builtin_type_checks(
		name: str, tmp_path: Path) -> None:
	"""`_unshadow` aliases a builtin a member has taken and rewrites the
	annotations, and it could see one only in FIRST position.

	The only place `bytearray` and `memoryview` appear in a generated module
	is the union `data: bytes | bytearray | memoryview`, where they are the
	second and third alternatives -- so for a member of either name the
	alias was emitted, never used, and the annotation resolved to the
	member's own property: *"Function `s.bytearray` is not valid as a
	type"*. The sibling above cannot reach this because no corpus schema
	carries such a name, and `py_compile` cannot either: `from __future__
	import annotations` makes the annotation a string, so only a type
	checker looks (26.704).
	"""
	shutil.copy(RUNTIME / "python" / "situ_runtime.py",
	            tmp_path / "situ_runtime.py")
	(tmp_path / "unit.py").write_text(
		emit(f"struct s {{ u8 {name} [max = 4]; u8 b[{name} + 1];"
		     f" u16 tail; }}"), encoding="ascii")

	checked = subprocess.run(
		[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
		 "--no-error-summary", str(tmp_path / "unit.py")],
		capture_output=True, text=True)

	assert checked.returncode == 0, checked.stdout + checked.stderr


def test_a_member_named_setter_still_gets_its_explanation() -> None:
	"""Section 1 asks that an absent operation be "deliberate, explained,
	and assertable", and the guard against explaining twice was a bare
	substring over every line.

	A member called `setter` renders `def setter_offset` and the like, so
	the guard matched the member's own accessors and the explanation was
	dropped -- silently, while C, C++ and Rust each still wrote theirs. The
	explanation is a COMMENT, which is what tells it from code (26.704).
	"""
	held = emit('struct s { u8 setter[] until "\\0"; u16 count2; }')
	control = emit('struct s { u8 i[] until "\\0"; u16 count2; }')

	# `# No setter setter: mutate is ...` -- the member's name, then the
	# word. One note each way is the assertion; the control is what says
	# the shape is normal rather than special to this name.
	assert "No setter setter: mutate is" in held
	assert held.count("mutate is") == control.count("mutate is") == 1


@pytest.mark.skipif(not HAS_MYPY, reason="no mypy")
def test_every_generated_module_type_checks(tmp_path: Path) -> None:
	"""The annotations are for a caller who runs a type checker over them, and
	nothing ran one. Thirty-one errors in fifteen of the twenty-five modules
	the first time this did: `as_enum` returned `object`, so every enum field
	in the tree was a type error; the `tlv` walk was emitted unannotated, so
	every use of it was an untyped call; `__all__ = []` has no element type.

	One invocation over every schema at once, which is a second or so -- the
	cost of a check that lives in the suite rather than in a habit.

	`--strict` because that is what the compiler holds itself to (`make
	check`), and generated code a caller cannot check as strictly as the
	generator was is an annotation that stops at the boundary.
	"""
	shutil.copy(RUNTIME / "python" / "situ_runtime.py",
	            tmp_path / "situ_runtime.py")

	for schema in SCHEMAS:
		parsed   = load_schema(schema)
		resolved = resolve(parsed, solve(parsed))
		(tmp_path / f"{schema.stem}.py").write_text(
			generate_py(parsed, resolved, schema.stem).module, encoding="ascii")

	checked = subprocess.run(
		[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
		 "--no-error-summary", str(tmp_path)],
		capture_output=True, text=True)

	assert checked.returncode == 0, checked.stdout + checked.stderr


def test_an_arm_of_wide_values_is_read_by_index(tmp_path: Path) -> None:
	"""Executed. The arm the discriminant selects hands back values by index;
	the other one raises, which is this backend's spelling of the refusal
	every backend makes.

	No backend emitted either accessor before: a variant arm may be a scalar,
	a byte run or a struct, and a run of values is none of those."""
	module = load(tmp_path, (
		"enum k : u8 { one = 0x11, two = 0x22, default = error }\n"
		"struct s {\n"
		"\tk   which;\n"
		"\tu8  n;\n"
		"\tvariant body switch (which) {\n"
		"\t\tcase k.one: u16  wide[n];\n"
		"\t\tcase k.two: u8   raw[n];\n"
		"\t}\n"
		"}\n"))

	buf = bytearray(8)
	buf[0] = 0x11				# the counted-run arm
	buf[1] = 3				# three claimed, three carried
	buf[2], buf[3] = 0x12, 0x34
	buf[4], buf[5] = 0xAB, 0xCD
	buf[6], buf[7] = 0x00, 0x01

	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.body_wide_count == 3
	assert held.body_wide(0) == 0x1234
	assert held.body_wide(2) == 1
	with pytest.raises(IndexError):
		held.body_wide(3)

	buf[0] = 0x22				# ...and now it is the other arm
	held = module.s.at(module.Message(buf), 0, len(buf))
	with pytest.raises(module.VersionError):
		held.body_wide_count


def test_a_marker_governs_a_member_behind_a_variable_one(
		tmp_path: Path) -> None:
	"""Executed, in both orders. Every marker in the tree governs fields at
	constant offsets, so a marker-conditional read at an offset the message
	decides had never run."""
	module = load(tmp_path, (
		"endian_marker mark : u16 { little = 0x4949, big = 0x4D4D }\n"
		"struct s [endian = from(mark)] {\n"
		"\tendian_marker  mark;\n"
		"\tu8             n;\n"
		"\tu8             pad[n];\n"
		"\tu16            after;\n"
		"}\n"), preamble="target buffer;\n")

	buf = bytearray(b"\x4d\x4d\x02\x00\x00\x12\x34")	# "MM": big
	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.after == 0x1234

	buf[0], buf[1] = 0x49, 0x49				# "II": little
	held = module.s.at(module.Message(buf), 0, len(buf))
	assert held.after == 0x3412


def test_value_bounds_are_exported_as_class_constants() -> None:
	"""`[min]`/`[max]` shared with hand-written callers (26.125)."""
	source = emit("const CAP = 9216;\n"
	              "struct s { u16 mtu [min = 576, max = CAP];"
	              " i8 bias [min = -20]; u16 size [max = 100]; }")
	assert "MTU_VALUE_MIN = 576" in source
	assert "MTU_VALUE_MAX = 9216" in source
	assert "BIAS_VALUE_MIN = -20" in source
	assert "SIZE_VALUE_MAX = 100" in source


def test_value_bounds_agree_with_validate(tmp_path: Path) -> None:
	"""The exported constant and the emitted check are one fact, executably.

	Both come from the same `[max]` today, so this is a canary rather than a
	discovery: if the constant's folding and `validate`'s rendering ever
	diverge -- one changed without the other -- a value at `VALUE_MAX` no
	longer passes or one past it no longer fails, and the drift the constants
	exist to prevent has reached the compiler itself."""
	module = load(tmp_path, "struct s { u16 mtu [min = 576, max = 9216]; }")

	def view(value: int) -> Any:
		buf = value.to_bytes(2, "big")
		return module.s.at(module.Message(buf))

	view(module.s.MTU_VALUE_MAX).validate()
	view(module.s.MTU_VALUE_MIN).validate()
	with pytest.raises(module.ConstraintError):
		view(module.s.MTU_VALUE_MAX + 1).validate()
	with pytest.raises(module.ConstraintError):
		view(module.s.MTU_VALUE_MIN - 1).validate()


def test_value_bounds_agree_with_validate_for_a_converted_type(
		tmp_path: Path) -> None:
	"""The same fact where the bytes and the value are not the same number.

	A plain `u16` cannot tell a right-domain constant from a wrong-domain
	one, because for it the two coincide -- which is why the canary above
	could not have caught fixed point and BCD being excluded on the grounds
	that their constants would be in the wrong domain. These two can:

	* `q8_8 trim [max = 100]` is 100 *raw units*, since 8.1 has the getter
	  return the stored integer and the caller scale with `_SCALE`. A
	  constant exported pre-scaled would be 25600, and a buffer holding raw
	  25600 fails `validate` -- so a scaled export cannot pass this.
	* `bcd2 month [max = 12]` is 12 *decoded*. A constant exported as the
	  packed nibbles would be 0x12 = 18, and a buffer BCD-encoding 18 reads
	  back as 18, which fails -- so a raw export cannot pass this either.

	The BCD half is only true in all four descriptions since 26.274; before
	it Rust compared this bound against the packed nibbles.
	"""
	module = load(tmp_path, "bit_order msb_first;\n"
	              "struct s { q8_8 trim [min = -50, max = 100]; }")

	def trim(value: int) -> Any:
		return module.s.at(module.Message(
			bytearray(int(value & 0xFFFF).to_bytes(2, "big"))))

	trim(module.s.TRIM_VALUE_MAX).validate()
	trim(module.s.TRIM_VALUE_MIN).validate()
	with pytest.raises(module.ConstraintError):
		trim(module.s.TRIM_VALUE_MAX + 1).validate()
	with pytest.raises(module.ConstraintError):
		trim(module.s.TRIM_VALUE_MIN - 1).validate()

	bcd_dir = tmp_path / "bcd"
	bcd_dir.mkdir()
	packed = load(bcd_dir, "bit_order msb_first;\n"
	              "struct s { bcd2 month [min = 1, max = 12]; }")

	def month(value: int) -> Any:
		# The BCD spelling of a decimal number: 12 is the byte 0x12.
		return packed.s.at(packed.Message(bytearray([int(str(value), 16)])))

	month(packed.s.MONTH_VALUE_MAX).validate()
	month(packed.s.MONTH_VALUE_MIN).validate()
	with pytest.raises(packed.ConstraintError):
		month(packed.s.MONTH_VALUE_MAX + 1).validate()
	with pytest.raises(packed.ConstraintError):
		month(packed.s.MONTH_VALUE_MIN - 1).validate()


TOKENS = """
tokens verb [case_insensitive] {
	helo = "HELO",
	quit = "QUIT",
	extended = "EXTENDED",
}

struct command {
	verb  keyword  until " "  max 16;
}
"""


def test_a_token_set_reports_which_arm_and_refuses_the_rest(
		tmp_path: Path) -> None:
	"""0055, executed rather than matched.

	Four things at once, because each is silent on its own: the arm ids,
	case folding that does not consult a locale, a prefix NOT matching a
	longer arm, and a longer span not matching a shorter arm. The last two
	are what a `startswith` quietly gets wrong, and the dict lookup compares
	the whole key precisely so that it cannot.
	"""
	module = load(tmp_path, TOKENS)

	def one(text: str) -> tuple[bool, int]:
		data = text.encode("ascii")
		held = module.command.at(module.Message(bytearray(data)), 0, len(data))
		try:
			held.validate()
			valid = True
		except module.ConstraintError:
			valid = False
		return valid, module.verb.which(held.keyword_raw)

	assert one("HELO ")     == (True,  module.verb.HELO)
	assert one("QUIT ")     == (True,  module.verb.QUIT)
	assert one("EXTENDED ") == (True,  module.verb.EXTENDED)
	assert one("helo ")     == (True,  module.verb.HELO)
	assert one("HeLo ")     == (True,  module.verb.HELO)
	assert one("HEL ")      == (False, module.verb.UNKNOWN)
	assert one("HELOX ")    == (False, module.verb.UNKNOWN)
	assert one("NOPE ")     == (False, module.verb.UNKNOWN)


def test_a_token_set_that_passes_unknown_spellings_accepts_them(
		tmp_path: Path) -> None:
	"""The control, and the reason it is a separate test.

	Both checks on a delimited member raise `ConstraintError`, so a refusal
	alone does not say which check refused. "NOPE " is delimited, so the
	delimiter check passes and only the token check can speak -- and with
	`default = pass` the refusal disappears while the delimiter situation is
	identical, which it could not do if it had come from the delimiter.
	"""
	module = load(tmp_path, TOKENS.replace(
		'extended = "EXTENDED",', 'extended = "EXTENDED",\n\tdefault = pass,'))

	data = b"NOPE "
	held = module.command.at(module.Message(bytearray(data)), 0, len(data))

	held.validate()
	assert module.verb.which(held.keyword_raw) == module.verb.UNKNOWN


SCALED = 'struct s { scaled i64 v until ","; u8 rest[remaining]; }'


def test_a_scaled_number_reads_as_an_exact_pair(tmp_path: Path) -> None:
	"""0056, executed. The pair reflects the BYTES, so `1.50` is not `1.5`.

	`parse_scaled` is written out rather than deferred to `decimal.Decimal`,
	which accepts `Infinity`, `NaN`, a leading `+` and surrounding space --
	spellings this grammar does not have and the other three backends would
	refuse. Narrowing it afterwards would be a second set of rules to keep
	in step with four others.
	"""
	module = load(tmp_path, SCALED)

	def one(text: str) -> tuple[bool, int, int]:
		data = text.encode("ascii")
		held = module.s.at(module.Message(bytearray(data)), 0, len(data))
		try:
			held.validate()
			valid = True
		except module.ConstraintError:
			valid = False
		return valid, held.v_significand, held.v_exponent

	assert one("12.5e3,") == (True, 125, 2)
	assert one("-0.004,") == (True, -4, -3)
	assert one("1.50,")   == (True, 150, -2)
	assert one("1.5,")    == (True, 15, -1)
	assert one("-0,")     == (True, 0, 0)
	for bad in (".5,", "12.,", "1e,", "1e+,", "+1,", "1.2.3,", "12x,",
	            "0x10,", "Infinity,", "NaN,", " 1,"):
		assert one(bad)[0] is False, bad


# ---------------------------------------------------------------------------
# The messages sibling (0051)
# ---------------------------------------------------------------------------

SAYS = """struct S {
	u8  ver;
	u16 length;
}

when S.ver == 0
	refuse zero_version
	"version 0 was never shipped";

when S.length > 4096
	warn oversized
	"longer than any early reader was written to hold";
"""


def test_a_message_gets_an_attribute_and_no_string() -> None:
	"""Without `--messages` the identity is emitted and the text is not.

	Python pays for a string in a dict rather than in flash, so the flag
	buys this backend little on its own -- it is here so the four agree
	about what a default build contains, which is the property a caller
	reading one backend's output and writing against another relies on.
	"""
	module = emit(SAYS)

	assert "MSG_ZERO_VERSION = 0" in module
	assert "MSG_OVERSIZED = 1" in module
	assert "version 0 was never shipped" not in module
	assert "MESSAGE_TEXT" not in module


def test_the_messages_sibling_reports_every_message_that_holds(
		tmp_path: Path) -> None:
	"""Imported and run. The quiet frame is the control: nothing holds, so
	nothing is reported -- without it a method returning everything it
	carries passes the other case."""
	schema   = parse_text(PREAMBLE + SAYS)
	resolved = resolve(schema, solve(schema))
	module   = load(tmp_path, SAYS, module_text=generate_py(
		schema, resolved, "unit", messages=True).module)

	loud = module.S.at(module.Message(bytes([0, 0x23, 0x28])), 0)
	assert loud.messages() == [module.S.MSG_ZERO_VERSION,
	                           module.S.MSG_OVERSIZED]
	assert loud.message_text(module.S.MSG_OVERSIZED) == \
		"longer than any early reader was written to hold"
	assert loud.message_text(77) is None

	quiet = module.S.at(module.Message(bytes([2, 0, 10])), 0)
	assert quiet.messages() == []


def test_a_struct_with_nothing_to_say_gets_no_sibling() -> None:
	assert "def messages(" not in emit("struct S { u8 a; }")


def test_a_refuse_changes_the_verdict_and_a_warn_does_not(
		tmp_path: Path) -> None:
	"""0051's other half. The warn frame is what separates this from a
	validator that refuses any message with something to say about it."""
	module = load(tmp_path, SAYS)
	runtime_module = runtime()

	refused = module.S.at(module.Message(bytes([0, 0, 10])), 0)
	with pytest.raises(runtime_module.ConstraintError):
		refused.validate()

	warned = module.S.at(module.Message(bytes([2, 0x23, 0x28])), 0)
	assert warned.validate() is None


# ---------------------------------------------------------------------------
# Which member refused (26.231's half, in Python)
# ---------------------------------------------------------------------------

CHECKED = """struct reading {
	u8  kind [must_eq = 7];
	u8  level [max = 3];
}
"""


def test_a_struct_that_can_refuse_publishes_an_id_per_member() -> None:
	"""The identity C has had since 26.231, in Python (0051)."""
	module = emit(CHECKED)

	assert "\tCHECK_KIND = 0" in module
	assert "\tCHECK_LEVEL = 1" in module
	assert "\tNO_CHECK = NO_CHECK" in module


def test_a_struct_that_cannot_refuse_publishes_none() -> None:
	"""An id nothing can report means "did not happen" and "has no name" at
	once, and the module does not import a name it never uses."""
	module = emit("struct S { u8 a; u8 b; }")

	assert "CHECK_" not in module
	assert "NO_CHECK" not in module


def test_the_exception_names_the_member_it_refused_over(
		tmp_path: Path) -> None:
	"""Imported and run. The identity is on the exception, which is where a
	Python caller already has to look: the other three take an
	out-parameter and a Python caller does not pass one.

	The clean case has no exception to carry an id, so what is asserted
	there is that `validate` returns -- the control without which a
	`validate` that refused everything would pass the other two.
	"""
	module = load(tmp_path, CHECKED)
	held   = runtime()

	assert module.reading.at(
		module.Message(bytes([7, 3])), 0).validate() is None

	for raw, want in ((bytes([9, 3]), "CHECK_KIND"),
	                  (bytes([7, 9]), "CHECK_LEVEL")):
		view = module.reading.at(module.Message(raw), 0)
		with pytest.raises(held.ConstraintError) as refused:
			view.validate()
		assert refused.value.which == getattr(module.reading, want)


def test_a_refusal_that_names_no_member_says_so(tmp_path: Path) -> None:
	"""A frame shorter than the struct is not a member being wrong, so the
	id is the sentinel -- the distinction invariant 154 is about, and the
	same answer C writes into `*which` before returning BOUNDS.

	The view is built directly rather than through `at`, because `at`
	refuses a short frame itself and `validate`'s own floor is the path a
	sub-view takes: an arm taken at a computed extent does not go through
	acquisition, which is how a four-byte JSON buffer reached
	`value.validate` (26.322). Reaching it here needs the same door.
	"""
	module = load(tmp_path, CHECKED)
	held   = runtime()

	view = module.reading(module.Message(bytes([7])), 0, 1)
	with pytest.raises(held.SituError) as refused:
		view.validate()
	assert refused.value.which == module.reading.NO_CHECK


#: `lead` comes BEFORE the nested member on purpose. With `f` first, the
#: parent's id for it and the nested struct's own id for `kind` are both 0,
#: so a relabelling that did nothing passed -- right by coincidence, which
#: reads exactly like right. `lead` makes `outer.CHECK_F` 1 while `flags`
#: still numbers its own member 0, and the two answers separate.
NESTED = """struct flags {
	u8 kind [must_eq = 1];
}

struct outer {
	u8    lead [max = 3];
	flags f;
	u8    tail [max = 3];
}
"""


def test_a_nested_refusal_is_relabelled_with_the_parent_s_id(
		tmp_path: Path) -> None:
	"""The fault every backend had, in Python's spelling.

	A nested member refuses by PROPAGATING, so the exception arrives
	carrying the nested struct's id -- which means nothing in the parent's
	id space. The parent relabels it, which is what C, C++ and Rust do by
	setting `*which` before they propagate. Without that, `outer` reported
	`flags`' own numbering, confidently.
	"""
	module = load(tmp_path, NESTED)
	held   = runtime()

	assert module.outer.CHECK_F != module.flags.CHECK_KIND, (
		"the fixture cannot separate a relabelled id from the nested one")

	view = module.outer.at(module.Message(bytes([0, 9, 0])), 0)
	with pytest.raises(held.SituError) as refused:
		view.validate()
	assert refused.value.which == module.outer.CHECK_F

	# And the parent's own member still reports the parent's id, so the
	# relabelling has not swallowed the ordinary case.
	view = module.outer.at(module.Message(bytes([0, 1, 9])), 0)
	with pytest.raises(held.ConstraintError) as refused:
		view.validate()
	assert refused.value.which == module.outer.CHECK_TAIL


# ---------------------------------------------------------------------------
# A view takes its arguments (0050)
# ---------------------------------------------------------------------------

TAKES = """struct frame {
	parameter u8 n [stream];
	u8        body[n];
	u8        tail;
}
"""


def test_at_takes_the_argument_and_the_view_carries_it() -> None:
	"""Keyword-only and undefaulted, and both halves are deliberate.

	Keyword-only because the arguments are named facts rather than a second
	positional list a caller has to get in order, and because adding one
	later must not silently reassign an existing call's `offset`.
	Undefaulted because a default is a guess: situ does not know the
	caller's block size, and a view built on the wrong one reads the wrong
	bytes confidently.
	"""
	module = emit(TAKES)

	assert ("def at(cls, msg: Message, offset: int, length: int, *, "
	        "arg_n: int) -> \"frame\":") in module
	assert "view.arg_n = arg_n" in module
	# And no accessor: `self.arg_n` IS the argument, so a property over it
	# would read the buffer at its offset -- which is where `body` begins.
	# Prefixed since 26.706, because a keyword argument named `msg`,
	# `offset` or `cls` is a SyntaxError in `at`'s own parameter list.
	assert "def n(self)" not in module
	assert "def arg_n(self)" not in module


def test_the_layout_follows_the_argument(tmp_path: Path) -> None:
	"""Run, and the claim is that the SAME bytes read differently.

	`tail` is the half that catches an argument counted as bytes: it sits
	immediately after `body`, so if the offset chain has added the
	parameter's own width it is one byte late for every value of `n`.

	That chain is `traverse.fixed_span_bits`, which answers for four
	backends and both walkers -- and it counted the width. Found by running
	the generated Python rather than by reading it: every offset in the
	module was otherwise correct, and `tail` was one byte late.
	"""
	module = load(tmp_path, TAKES)
	raw    = bytes([0x11, 0x22, 0x33, 0x44, 0x55])

	for n, body, tail in ((0, "", 0x11), (2, "1122", 0x33), (4, "11223344", 0x55)):
		view = module.frame.at(module.Message(raw), 0, len(raw), arg_n=n)
		assert bytes(view.body).hex() == body, n
		assert view.tail == tail, n


def test_an_argument_is_not_counted_in_the_struct_s_extent(
		tmp_path: Path) -> None:
	"""The layout cursor's half: two one-byte members behind a two-byte
	argument is a two-byte struct, not a four-byte one.

	This is the solver's rule (26.386) and NOT `fixed_span_bits`' -- it
	passes with that one sabotaged, which is worth saying because the two
	look like the same claim. What holds the offset CHAIN is
	`test_the_layout_follows_the_argument` below, which fails the moment a
	parameter's width is added back to it.
	"""
	schema   = parse_text(PREAMBLE + "struct S { parameter u16 block; "
	                      "u8 a; u8 b; }")
	resolved = resolve(schema, solve(schema))

	assert resolved.structs["S"].layout.size_bytes == 2


def test_a_variant_arm_at_a_dynamic_offset_reads_the_right_bytes() -> None:
	"""`situc build --target python` raised `AssertionError`, not a
	diagnostic -- a traceback. `_arm_member` passed no offset to
	`_raw_load`, which falls back to `placement.offset_bytes`, whose own
	assertion reads *offset is dynamic*.

	Three of four backends had it and C alone did not, on a shape with no
	parameter in it: `u8 body[len]` before a variant is ordinary. The
	corpus carries variants and carries data-sized runs and never one
	after the other.

	Asserted on the rendered offset rather than on generating at all,
	because generating is the weaker claim -- the arm has to read where
	the data says, and a constant that happens to be in range would
	generate just as happily.
	"""
	module = emit("""struct inner { u16 v; }
struct S {
	u8 len;
	u8 body[len];
	u8 kind;
	variant held switch (kind) {
		case 1:  inner one;
		case 2:  u8    two;
		default: error;
	}
}
""")

	# `len` at 0, `body` at 1, `kind` at 1 + len, the arm at 2 + len.
	# Through the leaf bound and the clamp (26.646); the 2 is the claim.
	assert ("advance(2, (nonneg(leaf(self._read(0, 1, signed=False, "
	        "big=True))))" in module)

	# The control: an arm the schema places keeps its constant, so a
	# change that always computed an expression would churn every header.
	fixed = emit("""struct inner { u16 v; }
struct S {
	u8 kind;
	variant held switch (kind) {
		case 1:  inner one;
		case 2:  u8    two;
		default: error;
	}
}
""")
	assert "self._read(1, 1, signed=False, big=True)" in fixed


def test_the_argument_is_declared_on_the_class_and_reaches_required(
		) -> None:
	"""Two faults the corpus struct found within the hour of landing.

	`at` did `view.<name> = <name>` and the class declared the attribute
	nowhere, so `mypy --strict` -- which this suite runs over every
	generated module -- said *"negotiated" has no attribute "block"*. The
	other backends always said it in their own way: Rust a `pub arg_n: u8`
	field, C++ a data member. Python's way is an annotation, and it is the
	same statement: the argument is part of what a view IS.

	And `required` took no argument at all, while its body reads
	`probe.<name>` -- so it raised `AttributeError` naming a field the
	class does declare. The other three backends' `required` all take it,
	for the reason 26.395 gives: how far a message reaches can follow an
	argument, and a framer that could not be told would answer about a
	different message.

	Neither could be caught before `test/schema/edges.situ` carried a
	`parameter`, because nothing else in the tree generated this branch.
	"""
	module = emit(TAKES)

	# Declared, not merely assigned.
	assert "\targ_n: int" in module
	# `required` takes it, in `at`'s keyword-only shape.
	assert "def required(cls, data: bytes | bytearray | memoryview, *," \
		" arg_n: int) -> int:" in module
	# ...and puts it on the probe, which is built directly rather than
	# through `at` and so gets none of `at`'s work for free.
	assert "\t\tprobe.arg_n = arg_n" in module

	# The control: a struct with no parameter grows none of it, so a
	# declaration emitted unconditionally fails here.
	plain = emit("struct frame { u8 n; u8 body[n]; }")
	assert "\tn: int" not in plain
	assert "probe.n = n" not in plain


def test_a_struct_that_takes_an_argument_cannot_be_a_member() -> None:
	"""Refused by name until a parent can carry it (0050).

	A nested view is built by the parent's accessor, which has no argument
	to pass -- so it would be built with whatever a missing one means,
	which is a wrong number rather than a refusal.
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + "struct inner { parameter u8 n [stream]; "
		           "u8 body[n]; }\nstruct outer { u8 a; inner it; }")

	assert "cannot be a member yet" in str(refused.value)


def test_a_struct_that_takes_an_argument_cannot_be_a_variant_arm() -> None:
	"""The same refusal, reached through an arm (26.430).

	`check_parameter_nesting` walked `struct.members`, and a variant's ARM
	is not in that list -- so the refusal above covered `inner it;` and not
	`case 1: inner it;`. All four backends accepted the arm form and C
	emitted a header naming an undeclared `arg_n`, which is the state 0050
	exists to prevent: a wrong number rather than a refusal, except that
	here it was not even a number.

	The control is the member form above. Both must refuse, and a fix that
	covers only one of them leaves `situc` reporting success for a schema
	it has decided it cannot compile.
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + "struct inner { parameter u8 n [stream]; "
		           "u8 body[n]; }\nstruct outer { u8 pick; "
		           "variant held switch (pick) { case 1: inner it; "
		           "case 2: u8 fixed[3]; default: error; } }")

	assert "cannot be a member yet" in str(refused.value)
	# The caret lands on the ARM's member rather than on the variant, so
	# the author is pointed at what they have to change. Read from the
	# rendered diagnostic rather than from `str()`, which carries the
	# headline alone.
	assert "outer.it" in refused.value.diagnostic.render()


def test_a_struct_that_takes_an_argument_cannot_name_itself_yet() -> None:
	"""Its child is a view the parent's accessor builds, like any member's.

	The refusal let a struct naming itself through, and C then declared
	`node_required` taking the argument and called it without one -- a
	header that does not compile, for a schema `situc` accepted (26.794).
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + "struct node [depth = 4] { parameter u8 b; "
		           "u8 n; node kids[n]; }")

	assert "cannot be a member yet" in str(refused.value)


def test_a_block_does_not_hide_a_member_from_the_parameter_rules() -> None:
	"""`positional` and `authenticated` hold members the rules must see.

	Both checks walked a struct's members and its arms and stopped there,
	so a block was a way past them (26.796): `positional { e inner; }`
	reached C as `situ_e_validate(nested)` with no argument and did not
	compile, and `authenticated { u8 body[n]; }` let a parameter with no
	`[stream]` move a member. The control is the `[stream]` form, which
	must still be accepted.
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + "struct e { parameter u8 b; u8 x; }\n"
		           "struct s { u8 a; positional { e inner; } }")
	assert "cannot be a member yet" in str(refused.value)

	sealed = ("struct s {{ parameter u8 n{}; u8 a; "
	          "authenticated {{ u8 body[n]; u8 after; }} "
	          "tag u8[16] covers(authenticated); }}")
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + sealed.format(""))
	assert "must be `[stream]`" in str(refused.value)

	parse_text(PREAMBLE + sealed.format(" [stream]"))


def test_a_parameter_that_moves_a_variant_arm_must_be_stream() -> None:
	"""The `[stream]` refusal, reached through an arm (26.432).

	`case 1: u8 body[n];` moves whatever follows the variant exactly as
	`u8 body[n];` does, and `check_parameters` walked `struct.members`,
	which an arm is not in. So the member form was refused and the arm form
	accepted, and C emitted an accessor naming an undeclared `arg_n`.

	Two controls, because one alone would not separate the cases. The
	member form must still refuse -- otherwise the widening broke the
	original -- and the `[stream]` form must still be ACCEPTED, or the
	refusal has stopped being about `[stream]` and started being about
	arms.
	"""
	armed = ("struct armed {{ parameter u8 n{}; u8 pick; "
	         "variant held switch (pick) {{ case 1: u8 body[n]; "
	         "case 2: u8 fixed[3]; default: error; }} u8 after; }}")

	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + armed.format(""))
	assert "must be `[stream]`" in str(refused.value)
	# The caret is on the ARM's size expression, not on the variant.
	assert "case 1" in refused.value.diagnostic.render()

	# Control one: the same parameter moving an ordinary member.
	with pytest.raises(SituError) as member:
		parse_text(PREAMBLE + "struct plain { parameter u8 n; "
		           "u8 body[n]; u8 after; }")
	assert "must be `[stream]`" in str(member.value)

	# Control two: `[stream]` says it is fixed for a stream, which is
	# exactly what the refusal asks for -- so this must go through.
	parse_text(PREAMBLE + armed.format(" [stream]"))


def test_a_parameter_cannot_be_declared_in_a_variant_arm() -> None:
	"""An argument the caller supplies cannot be conditional (26.432).

	The caller supplies it before the discriminant is read, so "this
	message takes an argument when `pick` is 1" is not something anybody
	can honour.

	Found by sweeping for the shape 26.430 and 26.423 share, and it was
	not a missing refusal but a silent DISAGREEMENT: C emitted nothing at
	all for such a field while C++, Rust and Python emitted an ordinary
	arm accessor, rereading `parameter u8 n [stream]` as a plain member.
	Four backends, three answers, and a schema saying something none of
	them implemented.

	The control is the same declaration among the struct's own members,
	which is where it belongs and must still go through.
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + "struct pinned { u8 pick; "
		           "variant held switch (pick) { "
		           "case 1: parameter u8 n [stream]; "
		           "case 2: u8 fixed[3]; default: error; } }")

	assert "cannot be declared in a variant arm" in str(refused.value)

	# The control: declared where it applies to every message.
	parse_text(PREAMBLE + "struct fine { parameter u8 n [stream]; "
	           "u8 pick; variant held switch (pick) { "
	           "case 1: u8 body[n]; case 2: u8 fixed[3]; "
	           "default: error; } }")


VARINT_PRE = ("varint_type vt { encoding = be128; max_bits = 64; "
              "max_bytes = 9; }\n")


def test_a_varint_cannot_be_a_variant_arm() -> None:
	"""No backend emits the accessor all four call (26.433).

	Placing what follows a variant means asking each arm its length, and a
	varint's length is decided by its own bytes. Every backend puts that
	`_len` call in the extent arithmetic, the offset terms and the bounds
	check, and none of them defines it -- so `situc build` reported
	success and the C would not compile:

	    implicit declaration of `situ_one_held_x_len`

	26.410 had recorded a varint arm as merely *unchecked*, which presumed
	the backends emit working code and simply write no constraints. They
	emit code that does not build.

	Two controls. A varint as an ordinary MEMBER is fully supported and
	must still go through -- otherwise this refuses the type rather than
	the position. And a non-varint arm beside it must be unaffected.
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + VARINT_PRE + "struct one { u8 pick; "
		           "variant held switch (pick) { case 1: vt x; "
		           "case 2: u8 fixed[3]; default: error; } u8 after; }")

	assert "cannot be a variant arm" in str(refused.value)

	# Control one: the same varint as a member of the same struct.
	parse_text(PREAMBLE + VARINT_PRE + "struct fine { u8 pick; vt x; "
	           "u8 after; }")

	# Control two: a variant whose arms hold no varint is untouched.
	parse_text(PREAMBLE + VARINT_PRE + "struct plain { u8 pick; "
	           "variant held switch (pick) { case 1: u8 a; "
	           "case 2: u8 fixed[3]; default: error; } u8 after; }")


# -- a constraint declared on a variant ARM (26.414) -------------------------

#: A schema whose two arms are a byte-run enum and a bounded scalar, sharing
#: the offset the discriminant chooses between them.
#:
#: The overlap is what makes the not-selected assertions below mean anything:
#: with `kind = 2` the bytes `07 00` are a legal `flag` and an illegal
#: `marker`, and with `kind = 1` the bytes `BM` are a legal `marker` whose
#: first byte read as `flag` is 66. So each message violates the arm it did
#: not select, and a check asked unconditionally refuses it.
ARM_CONSTRAINTS = (
	'enum sig : u8[2] { bmp = "BM", pe = "MZ" }\n'
	"struct frame {\n"
	"\tu8 kind;\n"
	"\tvariant held switch (kind) {\n"
	"\t\tcase 1:  sig marker;\n"
	"\t\tcase 2:  u8  flag [max = 7];\n"
	"\t\tdefault: error;\n"
	"\t}\n"
	"\tu8 trailer;\n"
	"}\n")


def _framed(module: ModuleType, kind: int, first: int, second: int) -> Any:
	"""One `frame`, with the two bytes the arms share written directly."""
	return module.frame.at(
		module.Message(bytearray([kind, first, second, 0xFF])), 0, 4)


def test_a_field_arms_constraints_are_enforced_behind_the_discriminant(
		tmp_path: Path) -> None:
	"""`validate` enforces a constraint declared on a FIELD arm (26.414).

	`_arm_validation` reaches a STRUCT arm through the nested type's own
	`validate`. A byte-run enum arm and a bounded scalar arm have no nested
	type, and they are not members of the enclosing struct either, so
	neither route reached them: the schema declared `[max = 7]` and
	`sig`'s membership, and no backend asked. `situc gen-checks` was
	meanwhile writing a test asserting both were enforced, so two
	generators disagreed about one schema.

	Executed rather than matched. Reading the emitter is how the gap
	survived: the branch that would have checked these was present and
	returned nothing.
	"""
	module = load(tmp_path, ARM_CONSTRAINTS)

	# The span arm: a byte-run enum admits its members and nothing else.
	_framed(module, 1, ord("B"), ord("M")).validate()
	_framed(module, 1, ord("M"), ord("Z")).validate()
	with pytest.raises(module.ConstraintError, match="must_eq"):
		_framed(module, 1, ord("X"), ord("Y")).validate()

	# The scalar arm: its own `[max]`.
	_framed(module, 2, 7, 0).validate()
	with pytest.raises(module.ConstraintError, match="max 7"):
		_framed(module, 2, 9, 0).validate()


def test_an_arm_that_is_not_selected_is_not_checked(tmp_path: Path) -> None:
	"""The regression the suppression was written for, and why it is a
	GUARD rather than a deletion.

	`example/packet` emitted the `connect` arm's magic inline and refused
	every packet that was not a CONNECT, whatever the discriminant said;
	the four-way differential caught it, and the check was removed rather
	than made conditional. So the answer to a check asked unconditionally
	is to ask it conditionally, and this is the assertion that says so.

	Both messages below are valid, and each violates the arm it did not
	select -- which is exactly what an unconditional check reads. Remove
	either `if` from `_arm_member_checks` and this goes red while the test
	above stays green, because that one only ever looks at the arm the
	discriminant chose.
	"""
	module = load(tmp_path, ARM_CONSTRAINTS)

	# `kind = 2` selects `flag`, and 7 is within `[max = 7]`. The same two
	# bytes read as `marker` are b'\x07\x00', which is neither 'BM' nor
	# 'MZ' -- so an unconditional membership check refuses this message.
	_framed(module, 2, 7, 0).validate()

	# `kind = 1` selects `marker`, and 'BM' is a member. Byte 1 read as
	# `flag` is 0x42 = 66, well past `[max = 7]` -- so an unconditional
	# bound refuses this one.
	_framed(module, 1, ord("B"), ord("M")).validate()
	_framed(module, 1, ord("M"), ord("Z")).validate()

	# And a discriminant selecting no arm is still the variant's own
	# refusal, not a constraint borrowed from an arm nobody chose.
	with pytest.raises(module.VersionError, match="no arm for this kind"):
		_framed(module, 3, ord("X"), ord("Y")).validate()


def test_an_enum_arms_membership_is_enforced_behind_the_discriminant(
		tmp_path: Path) -> None:
	"""The same gap for a SCALAR enum arm, which is the other half of it.

	A byte-run enum arm goes through the pinned-run comparison and a
	scalar enum arm through `known_enum`, so the two shapes reach
	`validate` by different branches and one working says nothing about
	the other. The membership test is the emitter's own helper, shared
	with an ordinary member, rather than a second spelling here.
	"""
	module = load(tmp_path, (
		"enum code : u8 { one = 1, two = 2, default = error }\n"
		"struct s {\n"
		"\tu8 kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1:  code sel;\n"
		"\t\tcase 2:  u8   raw;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"\tu8 tail;\n"
		"}\n"))

	def held(kind: int, byte: int) -> Any:
		# Fixed size, every arm being one byte, so `at` needs no length.
		return module.s.at(module.Message(bytearray([kind, byte, 0xFF])))

	held(1, 1).validate()
	held(1, 2).validate()
	with pytest.raises(module.ConstraintError, match="not a code"):
		held(1, 3).validate()

	# `raw` is an unconstrained `u8`, so 3 is a fine message under `kind =
	# 2` -- and it is the same byte the membership test refuses above.
	held(2, 3).validate()


@pytest.mark.skipif(not HAS_MYPY, reason="no mypy")
def test_a_module_with_a_constrained_arm_type_checks(tmp_path: Path) -> None:
	"""`--strict` over the shape, because no corpus schema carries it yet.

	`test_every_generated_module_type_checks` sweeps the corpus, and the
	corpus has no constrained arm -- 26.414 records the entry being held
	back until this is fixed. So the sweep is green about a construct it
	has never seen, and this is where that construct is type-checked until
	the entry lands.

	The branch at risk is a real one: the scalar arm's value is bound to a
	local and then set to `None` where the arm is not present, which is a
	second assignment of another type to one name. `_arm_validation` above
	it names the same hazard for a different reason.
	"""
	shutil.copy(RUNTIME / "python" / "situ_runtime.py",
	            tmp_path / "situ_runtime.py")
	(tmp_path / "arms.py").write_text(emit(ARM_CONSTRAINTS), encoding="ascii")

	checked = subprocess.run(
		[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
		 "--no-error-summary", str(tmp_path)],
		capture_output=True, text=True)

	assert checked.returncode == 0, checked.stdout + checked.stderr


def test_a_default_arm_carries_its_constraints_too(tmp_path: Path) -> None:
	"""The other half of `_arm_guard`, which nothing else here reaches.

	A `case` arm is present when the discriminant equals one value, so its
	guard is one comparison and its negation is one comparison. A `default`
	arm is present when NO case matched, so its guard is the negation of
	every case at once -- a different expression built by a different
	branch, and a backend can have the first right and the second wrong.

	The default arm here is a SPAN deliberately. A scalar arm's gate is its
	own accessor raising `VersionError`, so a scalar default arm exercises
	the accessor and not the guard at all: sabotaging the guard's `default`
	branch leaves such a test green, which is how this one came to be
	rewritten. The span arm reads the bytes directly and the guard is the
	only thing standing between it and every message.
	"""
	module = load(tmp_path, (
		'enum sig : u8[2] { bmp = "BM", pe = "MZ" }\n'
		"struct s {\n"
		"\tu8 kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1:  u8  narrow [min = 4];\n"
		"\t\tdefault: sig other;\n"
		"\t}\n"
		"\tu8 tail;\n"
		"}\n"))

	def held(kind: int, first: int, second: int) -> Any:
		buf = bytearray([kind, first, second, 0xFF])
		return module.s.at(module.Message(buf), 0, 4)

	# Nothing matched, so the default arm is the one present.
	held(7, ord("B"), ord("M")).validate()
	with pytest.raises(module.ConstraintError, match="must_eq"):
		held(7, ord("X"), ord("Y")).validate()

	# `kind = 1` claims the bytes for `narrow`, where 4 is legal. Read as
	# `other` they are b'\x04\x00', a member of nothing -- so a default
	# arm whose guard were the wrong way round, or absent, refuses this.
	held(1, 4, 0).validate()
	with pytest.raises(module.ConstraintError, match="min 4"):
		held(1, 3, 0).validate()


def test_a_span_arm_longer_than_the_minimum_reports_bounds(
		tmp_path: Path) -> None:
	"""A fixed-size arm can end past the struct's minimum, and the check
	this feature adds is what reads there.

	`SIZE_MIN` is the SHORTEST arm's, so the two-byte frame below is
	accepted and `case 1`'s two-byte marker at offset 1 is not in it.
	Neither existing bounds check covers that: `_fits_check` skips a dotted
	path, and `_arm_fits_check` answers only for an arm whose length the
	message declares.

	The other three backends overread -- C's was caught under
	AddressSanitizer as a `heap-buffer-overflow` in `situ_frame_check`, and
	Rust panics on the slice. Python does not: a slice clamps. Its symptom
	is the second case below, which is worse for being quiet -- a two-byte
	VIEW inside a longer buffer read the bytes after the frame and called
	the message valid, so the verdict came from bytes the caller had said
	were not part of it.

	`BoundsError` and not `ConstraintError`, because that is what the other
	three report: a frame that does not hold the member is short, not a
	value the schema forbids. A differential over random buffers is what
	makes that distinction load-bearing rather than cosmetic.

	The scalar arm needs no such guard and is asserted here rather than
	assumed: its accessor bounds-checks itself, and `validate` catches only
	`VersionError`, so the bounds refusal propagates.
	"""
	module = load(tmp_path, (
		'enum sig : u8[2] { bmp = "BM", pe = "MZ" }\n'
		"struct frame {\n"
		"\tu8 kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1:  sig marker;\n"
		"\t\tcase 2:  u8  flag [max = 7];\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n"))

	assert module.frame.SIZE_MIN == 2, "the shortest arm's, which is the" \
		" whole premise: a two-byte frame is accepted"

	def view(buf: bytes, length: int) -> Any:
		return module.frame.at(module.Message(bytearray(buf)), 0, length)

	# The frame is the buffer, and the marker is half here.
	with pytest.raises(module.BoundsError, match="outside the frame"):
		view(b"\x01B", 2).validate()

	# The bytes exist and are a valid signature -- and they are past the
	# frame the caller declared. Before the guard this answered OK.
	with pytest.raises(module.BoundsError, match="outside the frame"):
		view(b"\x01BM\xFF\xFF\xFF", 2).validate()

	# A frame that does hold it is unaffected, in both directions.
	view(b"\x01BM", 3).validate()
	with pytest.raises(module.ConstraintError, match="must_eq"):
		view(b"\x01XY", 3).validate()

	# ...and the short arm is still judged on its own length.
	view(b"\x02\x07", 2).validate()
	with pytest.raises(module.ConstraintError, match="max 7"):
		view(b"\x02\x09", 2).validate()


def test_a_scalar_arm_past_the_minimum_reports_bounds_through_its_accessor(
		tmp_path: Path) -> None:
	"""The same hazard for a SCALAR arm, which needs no guard of its own.

	Measured rather than assumed, because "it goes through the accessor" is
	the kind of claim that is true until somebody changes the accessor. A
	`u32` arm at offset 1 needs five bytes and the struct's minimum is two,
	so this is the scalar spelling of the case above -- and the refusal has
	to survive `validate`'s `except VersionError`, which is the part a
	wider `except` would silently break.
	"""
	module = load(tmp_path, (
		"struct frame {\n"
		"\tu8 kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1:  u32 wide [max = 7];\n"
		"\t\tcase 2:  u8  flag [max = 7];\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n"))

	assert module.frame.SIZE_MIN == 2

	def view(buf: bytes, length: int) -> Any:
		return module.frame.at(module.Message(bytearray(buf)), 0, length)

	with pytest.raises(module.BoundsError, match="outside the frame"):
		view(b"\x01\x00", 2).validate()
	# The bytes are in the buffer and not in the frame.
	with pytest.raises(module.BoundsError, match="outside the frame"):
		view(b"\x01\x00\x00\x00\x03\xFF", 2).validate()

	view(b"\x01\x00\x00\x00\x03", 5).validate()
	with pytest.raises(module.ConstraintError, match="max 7"):
		view(b"\x01\x00\x00\x00\x09", 5).validate()


def test_a_counted_run_in_an_arm_is_declined_rather_than_named() -> None:
	"""The fourth backend of a gap the other three had already closed.

	An arm is emitted by a family of its own, which reaches a scalar, a
	byte run, a run of wide values and one fixed-size struct -- never a run
	of records. C, C++ and Rust decline the member after such a variant and
	say why; this backend answered, naming `<arm>_span` where the arm
	family defines `<arm>_extent`. Five references, no definition: a
	getter, a setter and `required` all raising `AttributeError` on first
	use, where C would not have compiled (26.689).

	Both halves, because the first alone passes for a backend that emits
	nothing: the span must not be named, and the member must carry the note
	saying why it is absent.
	"""
	module = emit("""struct piece { u8 len; u8 body[len]; }
	struct arms {
		u8 kind;
		variant body switch (kind) {
			case 1:  piece  recs[kind];
			default: u8     raw;
		}
		u16 after;
	}
	""")

	assert "body_recs_span" not in module
	assert "arms.after: its offset cannot be resolved" in module

	# And the run itself is declined, as the other three decline it: this
	# backend took it for ONE `piece` and named an extent for that record
	# (26.779). `validate` walks the run instead, so the variant's check is
	# still there -- the guard cannot be passing by declining everything.
	assert "body_recs_extent" not in module
	assert "`recs` is not a shape this backend reaches into yet" in module
	assert "CHECK_BODY" in module


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_schema_frame_layer_imports(path: Path, tmp_path: Path) -> None:
	"""Rung 4, which only C compiled -- so only C's faults were caught.

	`test_every_schema_frame_layer_compiles` has built the C frame layer
	since 26.260, when slip's reader called a `situ_frame_required` the
	same header declined to define. The other three were generated and
	never built by anything: 26.689's `unwalkable_arm` put a Reader naming
	a missing `required` into all four at once, and one compiler found it
	while three shipped it.

	Importing rather than byte-compiling, because the fault class is a name
	that is not there and `py_compile` does not resolve names. An import
	executes the module body, which is where the class definitions and
	their method bodies are built -- so a reader built out of a `required`
	nothing defines is a module that imports and then raises on use, and
	the stronger assertion is below: every struct the layer frames answers
	`required` when asked.
	"""
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")

	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	files    = frame_py.generate(schema, resolved, "unit")
	if "unit_frame.py" not in files:
		pytest.skip("no struct this schema frames")

	(tmp_path / "unit.py").write_text(
		generate_py(schema, resolved, "unit").module, encoding="ascii")
	(tmp_path / "unit_frame.py").write_text(
		files["unit_frame.py"], encoding="ascii")

	runtime()
	sys.path.insert(0, str(tmp_path))
	try:
		spec = importlib.util.spec_from_file_location(
			"unit", tmp_path / "unit.py")
		assert spec is not None and spec.loader is not None
		unit = importlib.util.module_from_spec(spec)
		sys.modules["unit"] = unit
		spec.loader.exec_module(unit)

		spec = importlib.util.spec_from_file_location(
			"unit_frame", tmp_path / "unit_frame.py")
		assert spec is not None and spec.loader is not None
		layer = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(layer)
	finally:
		sys.modules.pop("unit", None)
		sys.path.remove(str(tmp_path))

	# The name the C test's compiler resolves for free. A Reader is emitted
	# per framed struct and asks that struct's `required`, so the absence
	# this is looking for is an attribute error on first use rather than on
	# import.
	framed = [struct.name for struct in framed_structs(resolved)]
	assert framed, "the layer was emitted for no struct"
	for name in framed:
		# A namespaced struct is `wire::framed_body` in the schema and
		# `wire_framed_body` as a class: this backend has no namespaces, so
		# the separator flattens (0036).
		held = getattr(unit, name.replace("::", "_"), None)
		assert held is not None, f"{name} is framed and not defined"
		if (path.name, name) in FRAME_REQUIRED_APART:
			continue
		assert hasattr(held, "required"), (
			f"{name} is framed and has no `required` for its Reader to call")


#: Framed structs whose `required` this backend declines while its own frame
#: layer calls it -- an `AttributeError` on first use of the Reader.
#:
#: Found by the test above on its first run, which is the whole argument for
#: having written it: three of the four frame layers were generated and
#: never built by anything, so 26.260's fault -- a Reader calling a function
#: the same generation declined to define -- was caught in C and shipped in
#: the other three. C defines `situ_pickle_string_required` for the same
#: schema, so this is a divergence between the shared `frameable` and what
#: this backend's `_has_length` will answer, which is 26.689's Python gap one
#: function over.
#:
#: Held out rather than deleted, because the assertion is sound for the other
#: 38 schemas and a held-out set with a reason is what this tree does with a
#: gap it has measured and not yet closed. 26.692 has the reproduction and
#: why it is not fixed here.
#: EMPTY now, and the history says what it held. `coap`,
#: `proto_message` and `tagged_options` were here until 26.729 and were a
#: different fault: each holds a `tlv` region, which C framed at the
#: length of its fixed members while the other three declined, and
#: `frameable` refuses one now. `byte_run` and `pickle_string` were here
#: until 26.731 gave this backend the `pad_to` branch in `_required`.
#:
#: Kept rather than removed because the mechanism is live: the frame layer
#: asks the shared `frameable` and each emitter's `_required` then applies
#: its own conditions, so a construct one backend gains first puts a pair
#: back here.
FRAME_REQUIRED_APART: frozenset[tuple[str, str]] = frozenset()


#: The four names that broke this backend when a schema used one for a
#: `parameter`, from the sweep in 26.706. All four are `at`'s own parameter
#: list -- `at(cls, msg, offset, length, *, <name>)` -- and `data` is
#: `required`'s buffer besides.
COLLIDING_ARGUMENT = ("cls", "msg", "offset", "data")


@pytest.mark.parametrize("name", COLLIDING_ARGUMENT)
def test_a_parameter_named_for_ats_own_arguments_imports(
		tmp_path: Path, name: str) -> None:
	"""A duplicate parameter is a `SyntaxError`, so the module is unusable.

	Not a failure at a call the way most of this backend's faults are: the
	module does not import at all, which is the one failure Python cannot
	defer. `def at(cls, msg, offset, length, *, offset)` is where three of
	the four landed, and a schema author has no way to know the list.

	The argument is prefixed now, which is what C always did. `length` is
	absent from the four because the front end refuses it as a member name
	for its own reason, which is a different outcome from a broken module.
	"""
	module = load(tmp_path, f"""struct s {{
	parameter u8 {name} [stream];
	u8        payload[{name}];
	u16       checksum;
}}
""")

	assert hasattr(module.s, "at")
	assert hasattr(module.s, "required")


def test_the_argument_reaches_the_run_it_sizes(tmp_path: Path) -> None:
	"""The half importing cannot show, over a name that never collided.

	A rename that moved the keyword argument and left `self.<name>` behind
	would import and then read an attribute nothing had set, so this passes
	a block size in and reads the run back. 3 bytes of payload from a 6-byte
	frame, under the prefixed keyword.
	"""
	module  = load(tmp_path, """struct s {
	parameter u8 block [stream];
	u8        payload[block];
	u16       checksum;
}
""")
	message = runtime().Message(bytearray(b"\x01\x02\x03\x04\x05\x06"))
	view    = module.s.at(message, 0, 6, arg_block=3)

	assert bytes(view.payload) == b"\x01\x02\x03"
	assert view.arg_block == 3

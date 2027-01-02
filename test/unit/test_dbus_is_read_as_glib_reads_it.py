"""example/dbus against GLib and libdbus (26.2119).

GLib writes messages in both byte orders, and each is read here as GLib reads
it. Each is then spoiled a byte at a time and handed to libdbus, the reference
implementation: what the schema refuses libdbus refuses too, and what it does
not is a body's or a signature's, which the schema says it leaves.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import importlib.util
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
gi   = pytest.importorskip("gi", reason="needs python3-gi")
try:
	gi.require_version("Gio", "2.0")
	from gi.repository import Gio, GLib	# type: ignore[import-untyped]
except (ImportError, ValueError):
	pytest.skip("needs GLib's typelibs", allow_module_level=True)

NONE    = Gio.DBusCapabilityFlags.NONE
LIBRARY = ctypes.util.find_library("dbus-1")
NAMES   = ("path", "interface", "member", "error_name", "reply_serial",
           "destination", "sender", "signature", "unix_fds")


@pytest.fixture(scope="module")
def dbus(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("dbus")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/dbus/dbus.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("dbus_generated",
	                                              where / "dbus.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _view(dbus: Any, data: bytes) -> Any:
	from situ_runtime import Message	# type: ignore[import-not-found]
	view = dbus.message.at(Message(bytearray(data)), 0, len(data))
	view.validate()
	return view


def _fields(view: Any) -> dict[int, Any]:
	from situ_runtime import Cursor
	cursor = Cursor()
	found: dict[int, Any] = {}
	while True:
		try:
			field = view.fields_listed.each_next(cursor)
		except IndexError:
			return found
		code = int(field.code)
		held = getattr(field, f"value_{NAMES[code - 1]}")
		found[code] = bytes(held.types).decode() if code == 8 else \
			held.value if code in (5, 9) else bytes(held.value).decode()


def _by_glib(said: Any) -> dict[int, Any]:
	found = {}
	for code in said.get_header_fields():
		held = said.get_header(Gio.DBusMessageHeaderField(code))
		found[int(code)] = held.get_uint32() \
			if held.get_type_string() == "u" else held.get_string()
	return found


def _messages(rng: random.Random) -> list[bytes]:
	def word() -> str:
		return "".join(rng.choices("abcXYZ_", k=rng.randrange(1, 9)))

	def name(parts: int = 3) -> str:
		return ".".join(word() for _ in range(parts))

	def path() -> str:
		return "/" + "/".join(word() for _ in range(rng.randrange(3)))

	def maybe(said: str) -> str | None:
		return said if rng.random() < 0.5 else None

	found = []
	for at in range(200):
		asked = Gio.DBusMessage.new_method_call(maybe(name()), path(),
		                                        maybe(name()), word())
		asked.set_serial(rng.randrange(1, 1 << 32))
		said = (asked, Gio.DBusMessage.new_signal(path(), name(), word()),
		        asked.new_method_reply(),
		        asked.new_method_error_literal(name(), "no " + word()))[at % 4]
		said.set_sender(maybe(f":1.{rng.randrange(999)}"))
		said.set_destination(maybe(name()))
		if at % 4 != 3 and rng.random() < 0.6:
			said.set_body(GLib.Variant("(sua{sv})", (
				"hi" * rng.randrange(9), 7, {"x": GLib.Variant("d", 1.5)})))
		said.set_serial(rng.randrange(1, 1 << 32))
		said.set_byte_order(rng.choice((Gio.DBusMessageByteOrder.LITTLE_ENDIAN,
		                                Gio.DBusMessageByteOrder.BIG_ENDIAN)))
		found.append(bytes(said.to_blob(NONE)))
	return found


def test_each_message_is_glib_s(dbus: Any) -> None:
	orders = set()
	for data in _messages(random.Random(2119)):
		ours = _view(dbus, data)
		said = Gio.DBusMessage.new_from_blob(data, NONE)
		assert _fields(ours) == _by_glib(said), data.hex()
		assert ours.serial == said.get_serial()
		assert int(ours.kind) == int(said.get_message_type())
		assert 16 + (ours.fields_length + 7) // 8 * 8 + len(ours.body) \
			== len(data)
		orders.add(data[0])
	assert orders == {0x6C, 0x42}


class _Error(ctypes.Structure):
	_fields_ = [("name", ctypes.c_char_p), ("message", ctypes.c_char_p),
	            ("flags", ctypes.c_uint), ("padding", ctypes.c_void_p)]


def _refusal(library: Any, data: bytes) -> str | None:
	"""Why libdbus takes the bytes for no message, or None where it does."""
	error = _Error()
	library.dbus_error_init(ctypes.byref(error))
	held = library.dbus_message_demarshal(data, len(data), ctypes.byref(error))
	if held:
		library.dbus_message_unref(ctypes.c_void_p(held))
		return None
	said = (error.message or b"?").decode()
	library.dbus_error_free(ctypes.byref(error))
	return said


@pytest.mark.skipif(LIBRARY is None, reason="needs libdbus")
def test_what_is_refused_libdbus_refuses(dbus: Any) -> None:
	from situ_runtime import SituError
	library = ctypes.CDLL(LIBRARY or "")
	library.dbus_message_demarshal.restype = ctypes.c_void_p
	rng     = random.Random(9112)
	left: set[str] = set()
	both    = 0
	for data in _messages(rng)[:100]:
		header = 16 + (_view(dbus, data).fields_length + 7) // 8 * 8
		for _ in range(40):
			broken = bytearray(data)
			broken[rng.randrange(header)] = rng.choice(
				(0, 1, 2, 0xFF, rng.randrange(256)))
			theirs = _refusal(library, bytes(broken))
			try:
				_view(dbus, bytes(broken))
			except SituError as why:
				# A connection's own name with no dot in it, which the
				# specification forbids and libdbus lets pass.
				assert theirs is not None or "bus_name" in str(why), \
					(str(why), broken.hex())
				both += theirs is not None
			else:
				if theirs is not None:
					left.add(theirs[theirs.index("(") + 1:-1])
	assert both > 2500, both
	assert left <= {
		# The body's, which is bytes here.
		"Not enough data", "Too much data", "Length out of bounds",
		"Variant signature empty", "Variant signature length out of bounds",
		"Alignment padding not null", "Bad path",
		# How a signature's letters nest.
		"Dict entry not inside array", "Dict entry ended but not started",
		"Struct ended but not started", "Struct started but not ended",
		"Dict entry started but not ended", "Missing array element type",
		"Dict entry has no fields", "Dict entry has only one field",
		"Dict entry has too many fields", "Struct has no fields",
		"Dict key must be basic type",
		# Of the list as a whole: one past its stated end by less than its
		# padding, and a code said twice.
		"Array length incorrect", "Header field appears twice",
	}, left

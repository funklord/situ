"""example/postgres against libpq, PostgreSQL's own client (26.2094).

A server of this test answers it with the vectors' bytes. So libpq reads what
the schema says a server writes, a NULL apart from an empty string among it,
and what it writes itself is read by the schema.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import importlib.util
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

ROOT  = Path(__file__).resolve().parents[2]
LIBPQ = ctypes.util.find_library("pq")
ASKED = b"select id, name from things where id > $1 and $2 is null and $3 = ''"


@pytest.fixture(scope="module")
def postgres(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("postgres")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/postgres/postgres.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("postgres_generated",
	                                              where / "postgres.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vector(name: str) -> bytes:
	for line in (ROOT / "example/postgres/postgres.vectors").read_text() \
			.splitlines():
		words = line.split()
		if len(words) > 2 and words[1] == name:
			return bytes.fromhex("".join(words[2:]))
	raise AssertionError(name)


def _read(module: Any, struct: str, data: bytes) -> Any:
	view = getattr(module, struct).at(
		module.Message(bytearray(data)), 0, len(data))
	view.validate()
	return view


def _cell(cell: Any) -> bytes | None:
	return None if cell.length < 0 else bytes(cell.v_value.data)


def _until(peer: socket.socket, ends: Any) -> bytes:
	held = b""
	while not ends(held):
		more = peer.recv(4096)
		if not more:
			break
		held += more
	return held


def _answer(listening: socket.socket, said: list[bytes]) -> None:
	"""One connection: refuse to encrypt, greet, answer, refuse a query."""
	peer, _ = listening.accept()
	with peer:
		peer.settimeout(20)
		whole = lambda held: len(held) >= 4 \
			and len(held) >= int.from_bytes(held[:4], "big")
		said.append(_until(peer, whole))
		while len(said[-1]) == 8:
			peer.sendall(b"N")
			said.append(_until(peer, whole))
		peer.sendall(_vector("greets"))
		said.append(_until(peer, lambda held: held.endswith(b"S\0\0\0\4")))
		peer.sendall(_vector("answers"))
		said.append(_until(peer, bool))
		peer.sendall(_vector("objects"))
		said.append(_until(peer, bool))


@pytest.mark.skipif(LIBPQ is None, reason="no libpq")
def test_libpq_and_the_schema_read_each_other(postgres: Any) -> None:
	assert LIBPQ is not None
	pq = ctypes.CDLL(LIBPQ)
	for name in ("PQconnectdb", "PQexecParams", "PQexec"):
		getattr(pq, name).restype = ctypes.c_void_p
	for name in ("PQgetvalue", "PQfname", "PQresultErrorField", "PQcmdStatus",
	             "PQparameterStatus"):
		getattr(pq, name).restype = ctypes.c_char_p

	said: list[bytes] = []
	with socket.socket() as listening:
		listening.bind(("127.0.0.1", 0))
		listening.listen(1)
		listening.settimeout(20)
		server = threading.Thread(target=_answer, args=(listening, said),
		                          daemon=True)
		server.start()
		conn = ctypes.c_void_p(pq.PQconnectdb(
			b"host=127.0.0.1 port=%d user=situ dbname=example sslmode=prefer"
			b" application_name=vectors gssencmode=prefer connect_timeout=20"
			% listening.getsockname()[1]))
		assert pq.PQstatus(conn) == 0
		# Held, as libpq calls it after this line.
		quiet = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p)(
			lambda _, text: None)
		pq.PQsetNoticeProcessor(conn, quiet, None)
		values = (ctypes.c_char_p * 3)(b"1", None, b"")
		rows = ctypes.c_void_p(pq.PQexecParams(conn, ASKED, 3, None, values,
		                                       None, None, 0))
		failed = ctypes.c_void_p(pq.PQexec(conn, b"selec"))

		answers = _read(postgres, "from_server", _vector("answers")).each
		columns = answers(2).body_columns
		assert [bytes(columns.each(i).name) for i in range(columns.count)] == [
			pq.PQfname(rows, i) for i in range(pq.PQnfields(rows))]
		held = [[_cell(one.body_values.each(i))
		         for i in range(one.body_values.count)]
		        for one in (answers(at) for at in range(3, 6))]
		assert held == [[None if pq.PQgetisnull(rows, at, i) else
		                 pq.PQgetvalue(rows, at, i) for i in range(2)]
		                for at in range(pq.PQntuples(rows))]
		assert held[1][1] is None and held[2][1] == b""
		assert bytes(answers(6).body_tag.text) == pq.PQcmdStatus(rows)

		greeting = _read(postgres, "from_server", _vector("greets")).each
		assert greeting(3).body_cancel_by.process == pq.PQbackendPID(conn)
		told = greeting(1).body_set
		assert bytes(told.value) == pq.PQparameterStatus(conn, bytes(told.key))

		why = _read(postgres, "from_server",
		            _vector("objects")).each(1).body_why
		for at in range(why.each_count):
			one = why.each(at)
			assert bytes(one.text) == pq.PQresultErrorField(failed, one.code)

		for result in (rows, failed):
			pq.PQclear(result)
		pq.PQfinish(conn)
		server.join(20)

	assert _read(postgres, "startup", said[0]).code == 80877103
	options = _read(postgres, "startup", said[-4]).v_asked
	assert {bytes(options.each(i).key): bytes(options.each(i).value)
	        for i in range(options.each_count)} == {
		b"user": b"situ", b"database": b"example",
		b"application_name": b"vectors"}
	asks = _read(postgres, "from_client", said[-3]).each
	assert bytes(asks(0).body_prepared.query) == ASKED
	bound = asks(1).body_bound
	assert [_cell(bound.parameters(i))
	        for i in range(bound.parameter_count)] == [b"1", None, b""]
	assert bytes(_read(postgres, "client_message",
	                   said[-2]).body_text.text) == b"selec"
	assert said[-1] == _vector("goodbye")

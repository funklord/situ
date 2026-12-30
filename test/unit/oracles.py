"""Independent implementations of formats this repository describes.

Every test that reads bytes here was written by whoever wrote the schema. That
is the failure mode a differential test exists to break: a hand-authored vector
encodes *what the author believed the format says*, so when the author misreads
the specification the schema and the vector are wrong in the same direction and
agree with each other forever. Nothing about a green suite says otherwise.

An independent implementation is wrong in a *different* direction, which is why
disagreement becomes visible. So each oracle here does two things situ never
does:

  * **writes the corpus**, using the third-party tool rather than bytes chosen
    here -- `cpio -o` lays out the archive, ImageMagick lays out the bitmap.
    Nothing in the input is this project's opinion.
  * **reads it back**, again with the third-party tool, into facts that are
    compared against what situ's accessors say.

Neither end is authored here. What is authored here is only the
*correspondence* -- that cpio's "size" and `cpio_header.filesize` are the same
number -- which is a short, checkable list rather than a table of expected
values.

The suggestion came from `suggestion/apt-emerge.md`, which arrived at it from
the other side: that project's two most valuable suites are differential
against `dpkg --compare-versions` and `diff3`, and both found bugs that
hand-written expectations had not.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Generator
from typing import Any
from dataclasses import dataclass
from pathlib import Path

from every_schema import ROOT


@dataclass(frozen=True)
class Oracle:
	"""One format, one third-party implementation of it."""

	#: What this is called in test ids and in the report.
	name: str
	#: The schema whose accessors are on trial.
	schema: Path
	#: The command this needs. Absent means skip, loudly.
	tool: str
	#: Why this pairing is worth having, for the reader of a failure.
	why: str


def have(tool: str) -> bool:
	"""Whether the oracle's implementation is on this machine.

	Most are commands. `pymodbus` is a library, so asking the PATH about it
	would report it missing on every machine and skip the oracle silently --
	which is the failure this whole file is about.
	"""
	if tool in ("pymodbus", "json", "reedsolo", "websockets", "mutagen",
	            "fontTools"):
		import importlib.util
		return importlib.util.find_spec(tool) is not None
	return shutil.which(tool) is not None or tool == "zic" and _zic() is not None


def _zic() -> str | None:
	"""zic is the administrator's, and so not on everybody's PATH."""
	return shutil.which("zic") or shutil.which("zic", path="/usr/sbin:/sbin")


def _run(args: list[str], cwd: Path | None = None) -> str:
	"""Run a tool and hand back its stdout, or raise."""
	done = subprocess.run(args, capture_output=True, text=True, check=True,
	                      cwd=cwd)
	return done.stdout


# -- cpio ---------------------------------------------------------------------
#
# The strongest pairing here: GNU cpio writes the archive and lists it back,
# and the newc header is thirteen ASCII hex numbers -- which is `hex u32 x[8]`
# in situ and the only text-number path any example exercises.

def cpio_corpus(tmp: Path) -> bytes:
	"""An archive GNU cpio laid out, over files of deliberately awkward sizes.

	One byte, six, seventeen and zero: the padding after the name and after
	the data rounds to four, so a run of sizes mod 4 is what exercises it. A
	zero-length file is here because an empty run is the case a walk skips.
	"""
	src = tmp / "src"
	(src / "sub").mkdir(parents=True)
	(src / "tiny.bin").write_bytes(b"x")
	(src / "greeting.txt").write_bytes(b"hello\n")
	(src / "sub" / "deep.txt").write_bytes(b"nested data here\n")
	(src / "empty").write_bytes(b"")

	listing = _run(["find", ".", "-type", "f"], cwd=src)
	made    = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"],
	                         input=listing.encode("ascii"), cwd=src,
	                         capture_output=True)
	assert made.returncode == 0, made.stderr
	return made.stdout


def _plain(name: str) -> str:
	"""One spelling of a path, so a leading `./` is not mistaken for a finding.

	`find` emits `./greeting.txt` and cpio stores exactly that; `cpio -tv`
	prints it back without the prefix. Both are the same entry, and the
	normalisation is applied to both sides rather than to whichever one is
	inconvenient -- a comparison that edits one side is a comparison that can
	be made to pass.
	"""
	return name[2:] if name.startswith("./") else name


def cpio_says(archive: bytes, tmp: Path) -> list[dict[str, object]]:
	"""What `cpio -tv` reports: one row per entry."""
	shown = subprocess.run(["cpio", "-tv", "--quiet"], input=archive,
	                       capture_output=True)
	assert shown.returncode == 0, shown.stderr

	found: list[dict[str, object]] = []
	for line in shown.stdout.decode("utf-8", "replace").splitlines():
		parts = line.split()
		if len(parts) < 9:
			continue
		# `-rw-rw-r-- 1 user group SIZE Mon DD HH:MM name`
		found.append({"name": _plain(parts[-1]), "filesize": int(parts[4]),
		              "nlink": int(parts[1])})
	return sorted(found, key=lambda row: str(row["name"]))


def cpio_situ(module: object, archive: bytes) -> list[dict[str, object]]:
	"""The same rows, read through situ's accessors and nothing else."""
	from situ_runtime import Message  # type: ignore[import-not-found]

	msg   = Message(bytearray(archive))
	at    = 0
	found: list[dict[str, object]] = []

	while at < len(archive):
		entry = module.cpio_entry.at(msg, at, len(archive) - at)   # type: ignore[attr-defined]
		entry.validate()
		header = entry.header
		name   = bytes(entry.name).split(b"\0")[0].decode("ascii")
		if name == "TRAILER!!!":
			break
		found.append({"name": _plain(name), "filesize": header.filesize,
		              "nlink": header.nlink})
		# The entry ends where its data ends, rounded up to four.
		at = (at + entry.data_offset + header.filesize + 3) & ~3

	return sorted(found, key=lambda row: str(row["name"]))


# -- elf ----------------------------------------------------------------------
#
# GNU binutils lays the binary out and readelf reads it back: the tables sit
# where the header says, so a section header read at the wrong offset, or
# its fields read in the wrong order, shows in every row (26.1177).

ELF_SOURCE = """\t.globl _start
\t.text
_start:
\tmov $60, %eax
\txor %edi, %edi
\tsyscall
\t.section .rodata
\t.ascii "situ elf oracle\\n"
\t.data
\t.quad 1, 2, 3
"""


def elf_corpus(tmp: Path) -> bytes:
	"""An executable with code, read-only data, data and a section table."""
	(tmp / "tiny.s").write_text(ELF_SOURCE, encoding="ascii")
	_run(["as", "--64", "-o", str(tmp / "tiny.o"), str(tmp / "tiny.s")])
	_run(["ld", "-s", "-n", "-o", str(tmp / "tiny"), str(tmp / "tiny.o")])
	return (tmp / "tiny").read_bytes()


def elf_says(binary: bytes, tmp: Path) -> list[tuple[int, int, int]]:
	"""Every section's type, offset and size, as `readelf -S -W` prints them."""
	path = tmp / "oracle.elf"
	path.write_bytes(binary)
	shown = _run(["readelf", "-S", "-W", str(path)])
	types = {"NULL": 0, "PROGBITS": 1, "SYMTAB": 2, "STRTAB": 3, "NOBITS": 8}
	found = []
	for line in shown.splitlines():
		matched = re.match(r"\s*\[\s*(\d+)\]\s+(\S*)\s+([A-Z_]+)\s+[0-9a-f]+"
		                   r"\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
		if matched:
			found.append((types.get(matched.group(3), -1),
			              int(matched.group(4), 16), int(matched.group(5), 16)))
	return found


def elf_situ(module: object, binary: bytes) -> list[tuple[int, int, int]]:
	"""The same rows through situ's accessors: the header's `shoff` and
	`shnum` place the table, and each entry says the rest."""
	from situ_runtime import Message

	head  = module.elf64.at(Message(bytearray(binary)), 0)   # type: ignore[attr-defined]
	head.validate()
	table = head.sections_view
	types = {0, 1, 2, 3, 8}
	return [(entry.type if entry.type in types else -1, entry.offset,
	         entry.size)
	        for entry in (table.entries(index)
	                      for index in range(table.entries_count))]


# -- zip ----------------------------------------------------------------------
#
# Info-ZIP writes the archive and CPython's `zipfile` reads it: the central
# directory is where the end record says, handed the count the end record
# states (26.1177, 26.1178). A deflated file makes the two sizes differ, so a
# swap of them cannot agree by accident.

def zip_corpus(tmp: Path) -> bytes:
	"""Three files: one deflated, one stored, one empty."""
	src = tmp / "zipsrc"
	src.mkdir()
	(src / "squeezed.txt").write_bytes(b"situ reads the bytes. " * 40)
	(src / "tiny.bin").write_bytes(b"\x01\x02\x03")
	(src / "empty").write_bytes(b"")
	_run(["zip", "-X", "-q", str(tmp / "oracle.zip"), "squeezed.txt",
	      "tiny.bin", "empty"], cwd=src)
	return (tmp / "oracle.zip").read_bytes()


def zip_says(archive: bytes, tmp: Path) -> list[tuple[str, int, int, int, int]]:
	"""Name, compressed and plain size, CRC and local header, per entry."""
	import io
	import zipfile

	with zipfile.ZipFile(io.BytesIO(archive)) as held:
		return [(one.filename, one.compress_size, one.file_size, one.CRC,
		         one.header_offset) for one in held.infolist()]


def zip_situ(module: object, archive: bytes) -> list[tuple[str, int, int, int, int]]:
	"""The same, through the end record and the directory it places."""
	from situ_runtime import Message

	whole = module.archive.at(Message(bytearray(archive)), 0, len(archive))   # type: ignore[attr-defined]
	whole.validate()
	table = whole.directory_view
	found = []
	for index in range(table.entries_count):
		entry = table.entries(index)
		found.append((bytes(entry.name).decode("ascii"), entry.compressed,
		              entry.uncompressed, entry.crc, entry.local_offset))
	return found


# -- isobmff ------------------------------------------------------------------
#
# FFmpeg writes an MP4 and ffprobe's trace names every top-level box it
# reads: its type and where its payload starts. A 64-bit box, which a file
# this small never needs, is appended from 14496-12 section 4.2, after
# `mdat` so no sample offset moves (26.1180).

def isobmff_corpus(tmp: Path) -> bytes:
	"""One frame of video, and a `free` box in the 64-bit form."""
	made = tmp / "oracle.mp4"
	_run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
	      "color=c=black:s=16x16:d=0.04", "-frames:v", "1", "-c:v",
	      "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
	      str(made)])
	large = (1).to_bytes(4, "big") + b"free" + (24).to_bytes(8, "big") \
		+ b"situ\0\0\0\0"
	return made.read_bytes() + large


def isobmff_says(data: bytes, tmp: Path) -> list[tuple[str, int]]:
	"""Each top-level box's type and payload start, from ffprobe's trace."""
	path = tmp / "oracle-in.mp4"
	path.write_bytes(data)
	traced = subprocess.run(["ffprobe", "-v", "trace", "-i", str(path)],
	                        capture_output=True, text=True)
	return [(kind, int(start)) for kind, start in
	        re.findall(r"type:'(\w{4})' parent:'root' sz: \d+ (\d+)",
	                   traced.stderr)]


def isobmff_situ(module: object, data: bytes) -> list[tuple[str, int]]:
	"""The same through situ's walk of the file's boxes."""
	from situ_runtime import Message

	whole = module.file.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	found = []
	for index in range(whole.boxes_count):
		one = whole.boxes(index)
		header = 16 if one.size == 1 else 8
		found.append((one.kind.to_bytes(4, "big").decode("ascii"),
		              one._at + header))
	return found


# -- ogg ----------------------------------------------------------------------
#
# FFmpeg writes an Opus file and mutagen's OggPage reads every page: its
# sequence, granule position, serial and the total of its packets. Each page
# is placed by the lacing totals of the ones before it, and its CRC is
# checked by the kernel the schema declares (26.1187).

def ogg_corpus(tmp: Path) -> bytes:
	"""Half a second of a sine, in Opus, in Ogg."""
	made = tmp / "oracle.opus"
	_run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
	      "sine=f=440:d=0.5", "-c:a", "libopus", "-b:a", "16k", str(made)])
	return made.read_bytes()


def ogg_says(data: bytes, tmp: Path) -> list[tuple[int, int, int, int]]:
	"""Each page as mutagen reads it."""
	import io

	from mutagen.ogg import OggPage

	stream = io.BytesIO(data)
	found = []
	while stream.tell() < len(data):
		one = OggPage(stream)				# type: ignore[no-untyped-call]
		found.append((one.sequence, one.position, one.serial,
		              sum(len(packet) for packet in one.packets)))
	return found


def ogg_situ(module: object, data: bytes) -> list[tuple[int, int, int, int]]:
	"""The same through situ's pages."""
	from situ_runtime import Message

	whole = module.stream.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	found = []
	for index in range(whole.pages_count):
		one = whole.pages(index)
		# FFmpeg's CRCs, which an Ogg reader refuses a page without: the
		# kernel the schema declares has to reproduce every one.
		one.crc_check()
		found.append((one.sequence, one.granule_position, one.serial,
		              len(bytes(one.body))))
	return found


# -- pe -----------------------------------------------------------------------
#
# MinGW's gcc links an executable and its own objdump reads it: the image
# base, each section's name, address, size and place in the file, the
# exceptions directory and every `.pdata` function (26.1516).

PE_SOURCE = """int table[4] = {1, 2, 3, 4};
int *where[3] = {&table[1], &table[2], &table[3]};
__attribute__((noinline)) int fill(volatile int *room)
{
	for (int i = 0; i < 64; i++) room[i] = i;
	return room[5];
}
int pick(int i) { volatile int room[64]; return i < 4 ? table[i] : fill(room); }
int start(void) { return pick(2) + pick(7) + *where[table[0]]; }
"""


def pe_corpus(tmp: Path) -> bytes:
	"""A small 64-bit executable with four sections and a function table."""
	source, made = tmp / "oracle.c", tmp / "oracle.exe"
	source.write_text(PE_SOURCE, encoding="ascii")
	_run(["x86_64-w64-mingw32-gcc", "-O1", "-nostdlib", "-e", "start",
	      "-Wl,--dynamicbase", str(source), "-o", str(made)])
	return made.read_bytes()


def pe_says(data: bytes, tmp: Path) -> list[tuple[object, ...]]:
	"""objdump's reading of the same file."""
	import re

	path = tmp / "read.exe"
	path.write_bytes(data)
	headers = _run(["x86_64-w64-mingw32-objdump", "-h", str(path)])
	private = _run(["x86_64-w64-mingw32-objdump", "-p", str(path)])
	found = re.search(r"^ImageBase\s+([0-9a-f]+)", private, re.M)
	base = int(found.group(1), 16) if found else -1
	entry = re.search(r"^Entry 3 ([0-9a-f]+) ([0-9a-f]+)", private, re.M)
	rows: list[tuple[object, ...]] = [
		("base", base),
		("exceptions", *((int(entry.group(1), 16), int(entry.group(2), 16))
		                 if entry else (0, 0)))]
	for name, size, vma, at in re.findall(
			r"^\s+\d+ (\S+)\s+([0-9a-f]+)  ([0-9a-f]+)  [0-9a-f]+  "
			r"([0-9a-f]+)", headers, re.M):
		rows.append((name, int(vma, 16) - base, int(size, 16), int(at, 16)))
	for begin, end, unwind in re.findall(
			r"^ [0-9a-f]+:\s+([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+)\s*$",
			private, re.M):
		rows.append(("function", int(begin, 16) - base, int(end, 16) - base,
		             int(unwind, 16) - base))
	kinds = {"ABSOLUTE": 0, "HIGHLOW": 3, "DIR64": 10}
	for page, fixups in re.findall(
			r"^Virtual Address: ([0-9a-f]+) Chunk size \d+ \(0x[0-9a-f]+\) "
			r"Number of fixups \d+\n((?:\s+reloc.*\n)*)", private, re.M):
		rows.append(("block", int(page, 16),
		             *((int(offset, 16), kinds[kind]) for offset, kind in
		               re.findall(r"offset\s+([0-9a-f]+) \[[0-9a-f]+\] (\S+)",
		                          fixups))))
	return rows


def pe_situ(module: object, data: bytes) -> list[tuple[object, ...]]:
	"""The same through situ's headers."""
	from situ_runtime import Message

	message = Message(bytearray(data))
	dos = module.dos_header.at(message, 0)			# type: ignore[attr-defined]
	dos.validate()
	head = module.pe_header.at(message, dos.pe_at,		# type: ignore[attr-defined]
	                           len(data) - dos.pe_at)
	head.validate()
	optional = head.optional_view
	exceptions = optional.directories(3)
	rows: list[tuple[object, ...]] = [
		("base", optional.image_base),
		("exceptions", exceptions.rva, exceptions.size)]
	placed = 0
	for index in range(head.section_count):
		one = head.sections(index)
		name = bytes(one.name).rstrip(b"\0").decode("ascii")
		rows.append((name, one.virtual_address, one.virtual_size, one.raw_at))
		if one.virtual_address <= exceptions.rva \
				< one.virtual_address + max(one.virtual_size, 1):
			placed = one.raw_at + exceptions.rva - one.virtual_address
	for index in range(exceptions.size // 12 if placed else 0):
		one = module.runtime_function.at(message,		# type: ignore[attr-defined]
		                                 placed + index * 12)
		one.validate()
		rows.append(("function", one.begin, one.end, one.unwind))
	relocations = optional.directories(5)
	for index in range(head.section_count):
		one = head.sections(index)
		if not one.virtual_address <= relocations.rva \
				< one.virtual_address + max(one.virtual_size, 1):
			continue
		table = module.relocations.at(				# type: ignore[attr-defined]
			message, one.raw_at + relocations.rva - one.virtual_address,
			relocations.size)
		table.validate()
		for at in range(table.blocks_count):
			block = table.blocks(at)
			entries = block.entries_view
			rows.append(("block", block.page,
			             *((entries.all(i).offset, entries.all(i).kind)
			               for i in range(entries.all_count))))
	return rows


# -- mpegts -------------------------------------------------------------------
#
# FFmpeg muxes a few frames into a transport stream and tshark's mp2t
# dissector reads every packet: its PID, counter, adaptation control,
# adaptation-field length and unit-start bit (26.1186).

def mpegts_corpus(tmp: Path) -> bytes:
	"""Three frames of video, muxed by FFmpeg."""
	made = tmp / "oracle.ts"
	_run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
	      "color=c=black:s=16x16:d=0.12", "-frames:v", "3", "-c:v",
	      "libx264", "-pix_fmt", "yuv420p", "-f", "mpegts", str(made)])
	return made.read_bytes()


def mpegts_says(data: bytes, tmp: Path) -> list[tuple[int, int, int, int, int]]:
	"""Each packet as tshark reads it."""
	path = tmp / "oracle-in.ts"
	path.write_bytes(data)
	said = _run(["tshark", "-r", str(path), "-T", "fields", "-e", "mp2t.pid",
	             "-e", "mp2t.cc", "-e", "mp2t.afc", "-e", "mp2t.af.length",
	             "-e", "mp2t.pusi"])
	found = []
	for line in said.splitlines():
		pid, counter, control, length, start = line.split("\t")
		found.append((int(pid, 16), int(counter), int(control, 16),
		              int(length) if length else -1, int(start)))
	return found


def mpegts_situ(module: object, data: bytes) -> list[tuple[int, int, int, int, int]]:
	"""The same through situ's packets."""
	from situ_runtime import Message

	whole = module.transport_stream.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	found = []
	for index in range(whole.packets_count):
		one = whole.packets(index)
		control = one.adaptation_control
		length = (one.body_both.length if control == 3
		          else one.body_adaptation.length if control == 2 else -1)
		found.append((one.pid, one.continuity, control, length,
		              one.payload_unit_start))
	return found


# -- pcapng -------------------------------------------------------------------
#
# editcap converts a classic capture to pcapng and tshark reads each packet
# back: its captured and original lengths and its timestamp. Every block is
# placed by the lengths of the ones before it, and a packet's fields by its
# block's layout (26.1184).

def pcapng_corpus(tmp: Path) -> bytes:
	"""Three Ethernet frames of different lengths, converted by editcap."""
	import struct

	header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
	frames = [bytes(range(42)), bytes(61), bytes(range(255)) * 2]
	records = b"".join(struct.pack("<IIII", 1700000000 + index, 250000 * index,
	                               len(frame), len(frame)) + frame
	                   for index, frame in enumerate(frames))
	classic = tmp / "oracle-in.pcap"
	classic.write_bytes(header + records)
	_run(["editcap", "-F", "pcapng", str(classic), str(tmp / "oracle.pcapng")])
	return (tmp / "oracle.pcapng").read_bytes()


def pcapng_says(data: bytes, tmp: Path) -> list[tuple[int, int, str]]:
	"""Each packet's captured length, original length and time, by tshark."""
	path = tmp / "oracle-read.pcapng"
	path.write_bytes(data)
	said = _run(["tshark", "-r", str(path), "-T", "fields", "-e",
	             "frame.cap_len", "-e", "frame.len", "-e", "frame.time_epoch"])
	found = []
	for line in said.splitlines():
		captured, original, when = line.split("\t")
		found.append((int(captured), int(original), f"{float(when):.6f}"))
	return found


def pcapng_situ(module: object, data: bytes) -> list[tuple[int, int, str]]:
	"""The same from situ's Enhanced Packet Blocks, in microseconds."""
	from situ_runtime import Message

	whole = module.file.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	found = []
	for index in range(whole.blocks_count):
		one = whole.blocks(index)
		if one.type != 6:
			continue
		packet = one.body_packet
		micros = (packet.timestamp_high << 32) | packet.timestamp_low
		found.append((packet.captured_length, packet.original_length,
		              f"{micros / 1e6:.6f}"))
	return found


# -- gzip ---------------------------------------------------------------------
#
# GNU gzip writes a member with the file's name in it and reads it back:
# `gzip -dc` inflates it with its own deflate reader, and situ has to place
# the deflate stream exactly, after the optional parts the flags announce
# and before the trailer, for zlib to inflate it to the same bytes (26.1183).

def gzip_corpus(tmp: Path) -> bytes:
	"""A text compressed by `gzip`, its name stored."""
	source = tmp / "oracle-notes.txt"
	source.write_bytes(b"situ reads the header gzip wrote.\n" * 40)
	_run(["gzip", "-f", "-9", str(source)])
	return (tmp / "oracle-notes.txt.gz").read_bytes()


def gzip_says(data: bytes, tmp: Path) -> tuple[bytes, int, int]:
	"""What gzip inflates the member to, with the CRC and size of that."""
	import zlib

	path = tmp / "oracle-in.gz"
	path.write_bytes(data)
	body = subprocess.run(["gzip", "-dc", str(path)], capture_output=True,
	                      check=True).stdout
	return body, zlib.crc32(body), len(body)


def gzip_situ(module: object, data: bytes) -> tuple[bytes, int, int]:
	"""The deflate stream situ places, inflated, and the trailer situ reads."""
	import zlib
	from situ_runtime import Message

	member = module.member.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	member.validate()
	return zlib.decompress(bytes(member.deflated), -15), member.crc32, member.isize


# -- websocket ----------------------------------------------------------------
#
# The Python `websockets` library writes a stream of frames in every length
# form and parses it back with its own reader, which knows nothing of situ.
# The 64-bit form needs a payload past 65535 bytes, which is why this is an
# oracle rather than a vector (26.1181).

def _websocket_frames() -> list[object]:
	from websockets.frames import Close, Frame, Opcode

	return [
		Frame(Opcode.TEXT, b"Hello"),
		Frame(Opcode.BINARY, bytes(range(256)) * 300),       # 64-bit
		Frame(Opcode.PING, b"are you there"),
		Frame(Opcode.BINARY, bytes(range(200))),             # 16-bit
		Frame(Opcode.TEXT, b"frag", fin=False),
		Frame(Opcode.CONT, b"ment"),
		Frame(Opcode.CLOSE, Close(1000, "bye").serialize()),
	]


def websocket_corpus(tmp: Path) -> bytes:
	"""The frames above, a client's (masked) and a server's in turn."""
	return b"".join(frame.serialize(mask=index % 2 == 0)   # type: ignore[attr-defined]
	                for index, frame in enumerate(_websocket_frames()))


def websocket_says(data: bytes, tmp: Path) -> list[tuple[int, bool, bytes]]:
	"""Each frame's opcode, fin and unmasked payload, by websockets' parser."""
	from websockets.frames import Frame

	at = 0

	def read_exact(count: int) -> Generator[None, None, bytes]:
		"""`parse`'s reader, a generator that never has to wait."""
		nonlocal at
		got = data[at:at + count]
		at += count
		yield from ()
		return got

	found = []
	while at < len(data):
		parser = Frame.parse(read_exact, mask=data[at + 1] & 0x80 != 0)
		try:
			while True:
				next(parser)
		except StopIteration as done:
			frame = done.value
		found.append((int(frame.opcode), frame.fin, bytes(frame.data)))
	return found


def websocket_situ(module: object, data: bytes) -> list[tuple[int, bool, bytes]]:
	"""The same through situ's frames, unmasked with the key situ found."""
	from situ_runtime import Message

	whole = module.stream.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	found = []
	for index in range(whole.frames_count):
		one = whole.frames(index)
		payload = bytes(one.payload)
		if one.masked:
			key = bytes(one.mask_key.key)
			payload = bytes(byte ^ key[i % 4] for i, byte in enumerate(payload))
		found.append((one.opcode, bool(one.fin), payload))
	return found


# -- ustar ---------------------------------------------------------------------
#
# GNU tar writes the archive and Python's `tarfile` reads it back: two
# implementations from different hands, and every number in the header is
# octal digits that stop short of their field (26.948), so `[padded]` is the
# path on trial, along with the size that places every entry after the first.

def ustar_corpus(tmp: Path) -> bytes:
	"""A ustar archive GNU tar laid out, over sizes either side of a block.

	Zero, one, six, 512 and 513 bytes: the data is padded to 512, so a size
	one either side of a block is what exercises the rounding, and an empty
	file is the run a walk skips.
	"""
	src = tmp / "src"
	(src / "sub").mkdir(parents=True)
	(src / "empty").write_bytes(b"")
	(src / "tiny.bin").write_bytes(b"x")
	(src / "greeting.txt").write_bytes(b"hello\n")
	(src / "sub" / "block.bin").write_bytes(b"b" * 512)
	(src / "sub" / "over.bin").write_bytes(b"o" * 513)
	names = ["empty", "tiny.bin", "greeting.txt", "sub/block.bin",
	         "sub/over.bin"]
	made = subprocess.run(["tar", "--format=ustar", "--owner=0", "--group=0",
	                       "--numeric-owner", "-cf", "-", *names],
	                      cwd=src, capture_output=True)
	assert made.returncode == 0, made.stderr
	return made.stdout


def ustar_says(archive: bytes, tmp: Path) -> list[dict[str, object]]:
	"""What Python's `tarfile` reports: one row per member."""
	import io
	import tarfile

	with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as held:
		found = [{"name": member.name, "size": member.size,
		          "mode": member.mode, "mtime": int(member.mtime),
		          "uid": member.uid} for member in held.getmembers()]
	return sorted(found, key=lambda row: str(row["name"]))


def ustar_situ(module: object, archive: bytes) -> list[dict[str, object]]:
	"""The same rows, read through situ's accessors and nothing else."""
	from situ_runtime import Message

	msg   = Message(bytearray(archive))
	at    = 0
	found: list[dict[str, object]] = []

	# The archive ends at a block of zeros, which is no header: its magic
	# is no arm of `ustar_magic`, so the caller's loop is what stops.
	while at + 512 <= len(archive) and any(archive[at:at + 512]):
		entry = module.ustar_entry.at(msg, at, len(archive) - at)   # type: ignore[attr-defined]
		entry.validate()
		header = entry.header
		name   = bytes(header.name).split(b"\0")[0].decode("ascii")
		found.append({"name": name, "size": header.size, "mode": header.mode,
		              "mtime": header.mtime, "uid": header.uid})
		at += 512 + (header.size + 511) // 512 * 512

	return sorted(found, key=lambda row: str(row["name"]))


# -- pcap ---------------------------------------------------------------------
#
# Wireshark's text2pcap writes a capture and editcap cuts it to a snapshot
# length, so two records keep fewer bytes than they had; tshark reads it
# back. The records are in the order the header's magic states, which is the
# argument `record` takes (26.961), and `data[incl_len]` is what places every
# record after the first.

def pcap_corpus(tmp: Path) -> bytes:
	"""Packets of 1, 14, 60 and 300 bytes, cut at 40."""
	lines = []
	for size in (1, 14, 60, 300):
		data = bytes((size * 7 + one * 13) % 256 for one in range(size))
		for at in range(0, size, 16):
			lines.append(f"{at:04x} " + " ".join(f"{one:02x}"
			                                     for one in data[at:at + 16]))
		lines.append("")
	(tmp / "packets.txt").write_text("\n".join(lines) + "\n", encoding="ascii")
	_run(["text2pcap", "-q", "-F", "pcap", str(tmp / "packets.txt"),
	      str(tmp / "full.pcap")])
	_run(["editcap", "-F", "pcap", "-s", "40", str(tmp / "full.pcap"),
	      str(tmp / "cut.pcap")])
	return (tmp / "cut.pcap").read_bytes()


def pcap_says(capture: bytes, tmp: Path) -> list[dict[str, int]]:
	"""Each frame's kept and original length, as tshark reports them."""
	path = tmp / "read.pcap"
	path.write_bytes(capture)
	shown = _run(["tshark", "-r", str(path), "-T", "fields",
	              "-e", "frame.cap_len", "-e", "frame.len"])
	return [{"incl_len": int(kept), "orig_len": int(whole)}
	        for kept, whole in (line.split() for line in shown.splitlines())]


def pcap_situ(module: object, capture: bytes) -> list[dict[str, int]]:
	"""The same, through situ's accessors and nothing else."""
	from situ_runtime import Message

	view = module.pcap.at(Message(bytearray(capture)), 0, len(capture))  # type: ignore[attr-defined]
	view.validate()
	return [{"incl_len": int(one.incl_len), "orig_len": int(one.orig_len)}
	        for one in (view.packets(index)
	                    for index in range(view.packets_count))]


# -- gitidx -------------------------------------------------------------------
#
# git writes the pack and its index from a repository whose names and dates
# are fixed, and `git show-index` reads the index back: each object's name,
# its offset in the pack and its CRC-32. Three runs the same `count` sizes,
# laid one after another, so reading a run at the wrong offset moves every
# fact after it.

#: Fixed so that the same commands write the same bytes, as the committed
#: vector's header says.
_GIT_ENV = {"GIT_AUTHOR_NAME": "situ", "GIT_AUTHOR_EMAIL": "situ@example.invalid",
            "GIT_COMMITTER_NAME": "situ",
            "GIT_COMMITTER_EMAIL": "situ@example.invalid",
            "GIT_AUTHOR_DATE": "2026-11-13T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-11-13T00:00:00Z",
            "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"}


def _git(args: list[str], cwd: Path) -> str:
	import os

	done = subprocess.run(["git", *args], capture_output=True, text=True,
	                      check=True, cwd=cwd, env={**os.environ, **_GIT_ENV})
	return done.stdout


def gitidx_corpus(tmp: Path) -> bytes:
	"""An index of thirty-odd objects: files, trees and commits."""
	repo = tmp / "repo"
	repo.mkdir()
	_git(["init", "-q", "-b", "main"], repo)
	for round_ in range(3):
		for one in range(8):
			(repo / f"f{one}").write_text(f"file {one} round {round_}\n",
			                              encoding="ascii")
		_git(["add", "."], repo)
		_git(["commit", "-qm", f"round {round_}"], repo)
	_git(["-c", "pack.writeReverseIndex=false", "repack", "-qad"], repo)
	index = next((repo / ".git" / "objects" / "pack").glob("*.idx"))
	return index.read_bytes()


def gitidx_says(index: bytes, tmp: Path) -> list[dict[str, object]]:
	"""Each object as git reads the index: name, offset and CRC, in order."""
	path = tmp / "read.idx"
	path.write_bytes(index)
	with path.open("rb") as handle:
		shown = subprocess.run(["git", "show-index"], stdin=handle,
		                       capture_output=True, text=True,
		                       check=True).stdout
	facts = []
	for line in shown.splitlines():
		offset, name, crc = line.split()
		facts.append({"name": name, "offset": int(offset),
		              "crc": int(crc.strip("()"), 16)})
	return facts


def gitidx_situ(module: object, index: bytes) -> list[dict[str, object]]:
	"""The same, through situ's accessors and nothing else."""
	from situ_runtime import Message

	view = module.pack_index.at(Message(bytearray(index)), 0, len(index))  # type: ignore[attr-defined]
	view.validate()
	return [{"name": bytes(view.names(at).sha1).hex(),
	         "offset": int(view.offsets(at)), "crc": int(view.crc32(at))}
	        for at in range(view.count)]


# -- bmp ----------------------------------------------------------------------
#
# ImageMagick writes the bitmap and reports its geometry. The interesting part
# is `height`, which BMP stores signed and bottom-up.

def bmp_corpus(tmp: Path) -> bytes:
	"""A bitmap ImageMagick laid out. 7x5 so neither dimension is a round
	number and the row padding to four bytes is not trivially zero."""
	made = tmp / "made.bmp"
	_run(["convert", "-size", "7x5", "xc:red", "BMP3:" + str(made)])
	return made.read_bytes()


def bmp_says(image: bytes, tmp: Path) -> dict[str, object]:
	path = tmp / "read.bmp"
	path.write_bytes(image)
	shown = _run(["identify", "-format", "%w %h %z %B", str(path)])
	width, height, depth, size = shown.split()
	return {"width": int(width), "height": int(height),
	        "file_size": int(size), "bits_per_pixel": int(depth) * 3}


def bmp_situ(module: object, image: bytes) -> dict[str, object]:
	from situ_runtime import Message

	msg  = Message(bytearray(image))
	view = module.bitmap_file.at(msg, 0)                             # type: ignore[attr-defined]
	view.validate()
	head = view.info

	# BMP stores height negative for a top-down image; the magnitude is the
	# pixel count either way, and that is what `identify` reports.
	return {"width": head.width, "height": abs(head.height),
	        "file_size": view.file.file_size,
	        "bits_per_pixel": head.bits_per_pixel}


# -- protobuf -----------------------------------------------------------------
#
# `protoc` encodes the message and decodes it back, and the example's own
# `user.proto` says why that matters: "a description that agrees only with its
# own compiler has demonstrated nothing." The varint is the part worth testing
# -- 4294967297 is five LEB128 bytes with continuation bits set in four of
# them, which is where an off-by-one in a shift shows up.

PROTO_TEXT = (
	'user_id: 4294967297\n'
	'username: "situ-oracle"\n'
	'score: 0.5\n'
)


# -- id3 ----------------------------------------------------------------------
#
# THREE PARTIES, which is what makes this pairing worth having: ffmpeg writes
# the tag, mutagen reads it, and situ reads it. Neither reader has seen the
# other's code and neither wrote the bytes, so a disagreement is a
# disagreement rather than one project's opinion of itself.
#
# What is on trial is the SYNCHSAFE INTEGER. Every size in the format is
# seven bits to a byte, so one group read in the wrong place shifts every
# frame after it -- there is no way to agree about the sixth frame's text by
# accident. The tag's own size, the per-frame sizes and the encoding byte all
# have to be right for the lists to match.


def id3_corpus(tmp: Path) -> bytes:
	"""An MP3 ffmpeg wrote, tagged v2.4.

	`-id3v2_version 4` rather than the default 3, because v2.3 sizes are
	plain `u32` and this schema pins `major` to 4. A third of a second of a
	sine wave: what is under test is the tag, and the audio only has to be
	long enough for ffmpeg to write a file.

	Six frames, in three of the shapes the catalogue defines -- a title, an
	artist, an album, a genre, a track number and the encoder's own `TSSE`,
	which ffmpeg adds unasked and is kept rather than suppressed: a frame the
	oracle did not choose is the one most likely to catch a reader that
	assumes what it will find.
	"""
	made = tmp / "oracle.mp3"
	_run(["ffmpeg", "-loglevel", "error",
	      "-f", "lavfi", "-i", "sine=frequency=440:duration=0.3",
	      "-id3v2_version", "4", "-write_xing", "0",
	      # A TITLE LONG ENOUGH TO NEED THE SECOND GROUP of the synchsafe
	      # size, which is the difference between this oracle checking the
	      # decode and only appearing to. Every short frame's whole size
	      # lives in the lowest seven bits, so `size_2` is zero and a third
	      # group shifted by 8 rather than 7 produces identical output.
	      # Measured: that sabotage left this oracle green until the title
	      # grew. The tag's own size was already over 127, so the header's
	      # decode was covered and no frame's was.
	      #
	      # A TITLE rather than a comment, which was tried first: ffmpeg
	      # writes a comment as `TXXX`, whose content is a description and
	      # a value either side of a NUL, which is ID3v2.4's 4.2.6 -- a
	      # different shape from
	      # a plain `T???` frame, and one this schema says it does not
	      # describe. Comparing it would have been comparing something the
	      # schema makes no claim about.
	      "-metadata", "title=miau sat " + "pudinha " * 24,
	      "-metadata", "artist=pudinha",
	      "-metadata", "album=emscripten",
	      "-metadata", "genre=sat",
	      "-metadata", "track=7",
	      "-y", str(made)])
	return made.read_bytes()


def id3_says(audio: bytes, tmp: Path) -> object:
	"""mutagen's reading: the tag's total length, and every frame's text.

	`tag.size` counts the ten header bytes and any padding, which is the
	number situ derives from four seven-bit groups -- so it checks the
	header's synchsafe decode on its own, before any frame is looked at.
	"""
	from mutagen.id3 import ID3

	# mutagen ships no type information, so both calls are untyped in a
	# strict file. Ignored at the call sites rather than by an override on
	# this module: an override would turn the check off for every third-party
	# call in the file, including the typed ones.
	path = tmp / "mutagen.mp3"
	path.write_bytes(audio)
	tag = ID3(path)				# type: ignore[no-untyped-call]
	return (tag.size,
	        sorted((frame.FrameID, str(frame))
	               for frame in tag.values()))	# type: ignore[no-untyped-call]


def id3_situ(module: object, audio: bytes) -> object:
	"""The same, through the generated accessors.

	The run stops where the padding starts: `until "\\0"` asks about the
	byte where the next frame would begin, which is 3.1's rule. It was a
	`while` run that took the padding's first ten bytes as its last frame,
	and once a run's elements were validated that frame refused every
	padded tag (26.789). ffmpeg leaves padding, so the case is reached on
	every run, and `validate` accepting the tag is the check that it stops.
	"""
	from situ_runtime import Message

	size = (audio[6] << 21) | (audio[7] << 14) | (audio[8] << 7) | audio[9]
	tag  = module.id3_tag.at(		# type: ignore[attr-defined]
		Message(bytearray(audio)), 0, 10 + size)
	tag.validate()

	held = ((int(tag.size_0) << 21) | (int(tag.size_1) << 14)
	        | (int(tag.size_2) << 7) | int(tag.size_3))

	found: list[tuple[str, str]] = []
	for index in range(tag.frames_count):
		frame = tag.frames(index)
		ident = bytes(int(getattr(frame, f"identifier_{n}"))
		              for n in range(4))
		assert ident[0] != 0, "id3: the padding was taken as a frame"
		body = bytes(frame.content)
		# The encoding byte, then the text. 0 is ISO-8859-1 and 3 is UTF-8;
		# ffmpeg writes 3 for everything, so the other three encodings are
		# not reached here and the schema's enum is what refuses a fifth.
		text = body[1:].rstrip(b"\x00").decode(
			"utf-8" if body[:1] == b"\x03" else "latin-1")
		found.append((ident.decode("latin-1"), text))

	return (10 + held, sorted(found))


def tiff_corpus_little(tmp: Path) -> bytes:
	"""A TIFF ImageMagick laid out, little-endian.

	7x5 for `bmp_corpus`'s reason. The endianness is asked for rather than
	taken, because the pair is the point: one schema, two byte orders, and a
	marker in the first two bytes deciding which.
	"""
	return _tiff(tmp, "lsb", "7x5")


def tiff_corpus_big(tmp: Path) -> bytes:
	"""The same image, big-endian.

	`endian_marker` is a first-class construct with exactly one example in
	this tree (section 8.3), and until this nothing outside situ had ever
	confirmed it reads either order correctly -- let alone both.

	A different size, which is not decoration. The two images must not put
	their IFD at the same offset, or `ifd_offset` replaced by the constant
	218 satisfies both and the comparison cannot tell a field that was read
	from a number that was typed. 7x5 lands at 218 and 13x11 at 866.
	"""
	return _tiff(tmp, "msb", "13x11")


def _tiff(tmp: Path, endian: str, size: str) -> bytes:
	made = tmp / f"made-{endian}.tif"
	_run(["convert", "-size", size, "xc:red",
	      "-define", f"tiff:endian={endian}", "TIFF:" + str(made)])
	return made.read_bytes()



def png_corpus(tmp: Path) -> bytes:
	"""A PNG ImageMagick wrote.

	Small, because what is on trial is the chunk walk rather than the image:
	a 7x5 solid colour is a signature, an IHDR, one IDAT and an IEND, which
	is every chunk shape this schema describes and four independent CRCs.
	"""
	made = tmp / "made.png"
	_run(["convert", "-size", "7x5", "xc:red", "PNG:" + str(made)])
	return made.read_bytes()


def png_says(image: bytes, tmp: Path) -> list[object]:
	"""Every chunk, and `zlib`'s CRC over the bytes PNG says are covered.

	`zlib.crc32` is the independent implementation here, and it is a real
	one: it is not situ's derived codec, it is the CRC every PNG encoder on
	the planet was checked against, and the file was written by a third
	tool. What the comparison is really asking is whether situ agrees about
	*which bytes are covered* -- the length is outside the CRC and the CRC
	field is outside it too, so a span that is one field wrong produces a
	number that is entirely wrong.
	"""
	import zlib

	del tmp
	found: list[object] = []
	at = 8					# past the signature
	while at + 8 <= len(image):
		length = int.from_bytes(image[at:at + 4], "big")
		kind   = image[at + 4:at + 8]
		body   = image[at + 8:at + 8 + length]
		stored = int.from_bytes(image[at + 8 + length:at + 12 + length], "big")
		found.append((kind.decode("latin-1"), length,
		              zlib.crc32(kind + body) & 0xFFFFFFFF, stored))
		at += 12 + length
	return found


def png_situ(module: object, image: bytes) -> list[object]:
	"""The same chunks, walked through the generated accessors.

	situ's own `crc_compute` now, rather than `zlib` over the span situ
	names. When this was written the Python backend had no derived codec to
	call, so the oracle supplied the arithmetic and checked only the
	boundaries -- which was enough to catch 26.244's covered-span bug. With
	a Python `gen-derived` the schema computes its own sum, so what `zlib`
	checks is the whole answer: situ's table, situ's loop and situ's span
	against an implementation nobody here wrote.
	"""
	import zlib

	from situ_runtime import Message

	held = Message(bytearray(image))
	sig  = module.png_signature.at(held, 0)		# type: ignore[attr-defined]
	sig.validate()					# the eight-byte preamble

	found: list[object] = []
	at = 8
	while at + 8 <= len(image):
		# A chunk is not fixed-size, so its view is acquired with an extent:
		# 12 bytes of frame plus the length this chunk declares.
		length = int.from_bytes(image[at:at + 4], "big")
		view = module.chunk.at(held, at, 12 + length)	# type: ignore[attr-defined]
		view.validate()
		# View-relative, so the chunk's own offset goes back on: `crc_covered`
		# answers about the view it was asked of, not about the file.
		start, count = view.crc_covered()
		start += at
		del count
		kind   = bytes(view.kind)
		assert int(view.length) == length, "situ read a different length"
		stored = int.from_bytes(bytes(view.crc), "big")
		found.append((kind.decode("latin-1"), length,
		              view.crc_compute(), stored))
		at += 12 + length
	return found


def tiff_says(image: bytes, tmp: Path) -> dict[str, object]:
	"""`file`'s TIFF line: the byte order, and how many IFD entries follow.

	`direntries` is the fact worth having. It is not in the eight bytes situ
	parses -- it sits *at* the offset those bytes carry -- so agreeing about
	it means the marker resolved, the magic was where it should be and the
	offset was read in the order the marker named. One number that only comes
	out right if the whole header did.
	"""
	path = tmp / "read.tif"
	path.write_bytes(image)
	shown = _run(["file", "-b", str(path)])

	facts: dict[str, object] = {}
	for part in (piece.strip() for piece in shown.split(",")):
		if part in ("little-endian", "big-endian"):
			facts["little"] = part == "little-endian"
		elif part.startswith("direntries="):
			facts["direntries"] = int(part.split("=", 1)[1])
	return facts


def tiff_situ(module: object, image: bytes) -> dict[str, object]:
	"""The same two facts, out of the generated accessors.

	The entry count was read by hand here while the schema stopped at the
	header. It describes the first directory now -- `tiff_file.first`,
	placed by `ifd_offset` and handed the header's byte order (26.968) --
	so the count is the directory's own, and `validate` has walked every
	entry in the marker's order before it is asked.
	"""
	from situ_runtime import Message

	msg  = Message(bytearray(image))
	view = module.tiff_file.at(msg, 0)                       # type: ignore[attr-defined]
	view.validate()
	directory = view.first_view
	return {"little": bool(view.byte_order_is_little),
	        "direntries": int(directory.count)}


def proto_corpus(tmp: Path) -> bytes:
	proto = tmp / "user.proto"
	proto.write_text((ROOT / "example" / "protobuf" / "user.proto")
	                 .read_text(encoding="ascii"), encoding="ascii")

	made = subprocess.run(["protoc", "--encode=User", "user.proto"],
	                      input=PROTO_TEXT.encode("ascii"), cwd=tmp,
	                      capture_output=True)
	assert made.returncode == 0, made.stderr
	return made.stdout


def proto_says(message: bytes, tmp: Path) -> dict[int, str]:
	"""`protoc --decode_raw`: field number to printed value."""
	shown = subprocess.run(["protoc", "--decode_raw"], input=message,
	                       capture_output=True)
	assert shown.returncode == 0, shown.stderr

	found: dict[int, str] = {}
	for line in shown.stdout.decode("ascii").splitlines():
		number, _, value = line.partition(":")
		found[int(number.strip())] = value.strip()
	return found


def _leb128(raw: bytes) -> int:
	"""A second implementation of the varint, deliberately not situ's.

	Three lines, and the point of them is that they were written from the
	encoding rather than from `situc/varint.py`. A harness that decoded
	through situ would be comparing situ against itself again.
	"""
	value = 0
	for index, byte in enumerate(raw):
		value |= (byte & 0x7F) << (7 * index)
	return value


def proto_situ(module: object, message: bytes) -> dict[int, str]:
	from situ_runtime import Message

	view = module.proto_message.at(Message(bytearray(message)), 0,          # type: ignore[attr-defined]
	                               len(message))
	view.validate()

	found: dict[int, str] = {}
	for name in ("user_id", "username", "score"):
		item = getattr(view, name)()
		raw  = message[item.value_at:item.value_at + item.value_len]

		if item.wire == 0:
			found[item.field] = str(_leb128(raw))
		elif item.wire == 2:
			found[item.field] = '"' + raw.decode("ascii") + '"'
		else:
			# Wire type 5 is four bytes; `--decode_raw` prints them as a
			# big-endian hex word because it cannot know the declared type.
			found[item.field] = "0x" + raw[::-1].hex()
	return found


# -- bmp, read by a second implementation --------------------------------------
#
# `file` is a different codebase from ImageMagick and reports two fields
# ImageMagick does not: `cbSize` and `bits offset`, which are the header's own
# `file_size` and `pixel_offset`. Two independent readers of one format is
# worth more than one -- and if the two ever disagree with each other, that is
# a finding about them rather than about situ, which is also worth knowing.

def file_says(image: bytes, tmp: Path) -> dict[str, object]:
	"""`file`'s BMP line, which is a comma-separated list of facts."""
	path = tmp / "read.bmp"
	path.write_bytes(image)
	shown = _run(["file", "-b", str(path)])

	facts: dict[str, object] = {}
	for part in (piece.strip() for piece in shown.split(",")):
		if re.fullmatch(r"\d+ x \d+ x \d+", part):
			width, height, depth = (int(n) for n in part.split(" x "))
			facts.update(width=width, height=height, bits_per_pixel=depth)
		elif part.startswith("cbSize "):
			facts["file_size"] = int(part.split()[1])
		elif part.startswith("bits offset "):
			facts["pixel_offset"] = int(part.split()[2])
	return facts


def file_situ(module: object, image: bytes) -> dict[str, object]:
	from situ_runtime import Message

	view = module.bitmap_file.at(Message(bytearray(image)), 0)       # type: ignore[attr-defined]
	view.validate()
	head = view.info

	return {"width": head.width, "height": abs(head.height),
	        "bits_per_pixel": head.bits_per_pixel,
	        "file_size": view.file.file_size,
	        "pixel_offset": view.file.pixel_offset}


# -- sqlite -------------------------------------------------------------------
#
# sqlite3 writes the database and reports how many rows are in it; situ reads
# the b-tree leaf page header and reports how many cells the page holds. For a
# table small enough to sit on one page those are the same number, and nothing
# in either tool knows that the other exists.

ROWS = (("42", "'situ'"), ("-7", "'oracle'"), ("999999", "'a longer value'"))


def sqlite_corpus(tmp: Path) -> bytes:
	made   = tmp / "made.db"
	values = ", ".join(f"({a}, {b})" for a, b in ROWS)
	_run(["sqlite3", str(made),
	      f"create table t(a integer, b text); insert into t values {values};"])
	return made.read_bytes()


def sqlite_says(database: bytes, tmp: Path) -> dict[str, object]:
	path = tmp / "read.db"
	path.write_bytes(database)
	rows = _run(["sqlite3", str(path), "select count(*) from t;"]).strip()
	size = _run(["sqlite3", str(path), "pragma page_size;"]).strip()
	return {"cell_count": int(rows), "page_size": int(size)}


def sqlite_situ(module: object, database: bytes) -> dict[str, object]:
	from situ_runtime import Message

	# The file header names the page size at offset 16, big endian; the table
	# lives on page 2, which starts one page in. Read from the format rather
	# than assumed, because a different sqlite3 could choose differently.
	page_size = int.from_bytes(database[16:18], "big")
	page      = database[page_size:page_size * 2]

	view = module.btree_leaf_page.at(Message(bytearray(page)), 0, len(page))  # type: ignore[attr-defined]
	view.validate()
	return {"cell_count": view.cell_count, "page_size": page_size}


# -- the network formats ------------------------------------------------------
#
# The corpus problem these had until now: something has to *write* a packet,
# and capturing one needs a network and root. `randpkt` solves it -- it ships
# with Wireshark but is a separate program from the dissection engine, so the
# bytes and the interpretation still come from different code.
#
# Its packets carry random field values, which is better here than a
# well-known capture would be: a hand-picked packet exercises the values
# somebody thought of. What both sides must agree on is whatever number is at
# whatever offset.
#
# `validate()` is deliberately not called. A randpkt ARP frame is not a valid
# ARP frame -- `arp_generic` requires `protocol_type == 0x0800` and randpkt
# fills it with noise -- and situ is right to refuse it. What is under test is
# whether the accessors *read the same bytes tshark read*, which is a
# different question from whether the packet is well-formed.

#: How many packets a network oracle asks `randpkt` for.
#:
#: Forty rather than a handful, because randpkt truncates and the comparable
#: frames are a fraction of what it writes: with eight, a tcp run produced no
#: usable frame about one time in twenty and the "compared nothing" guard --
#: correctly -- failed the suite. The cure for a flake is its cause, and the
#: cause here was too small a sample rather than the randomness (invariant 99).
RANDPKT_COUNT = 40


def _randpkt(tmp: Path, kind: str, count: int = RANDPKT_COUNT) -> Path:
	out = tmp / f"{kind}.pcap"
	_run(["randpkt", "-b", "120", "-c", str(count), "-t", kind,
	      "-F", "pcap", str(out)])
	return out


def _frames(capture: Path) -> list[dict[str, object]]:
	"""Every frame, as tshark's own JSON, raw bytes included."""
	import json

	shown = _run(["tshark", "-r", str(capture), "-T", "json", "-x"])
	return [frame["_source"]["layers"] for frame in json.loads(shown)]


def _layer(frame: dict[str, object], name: str) -> tuple[bytes, int]:
	"""One layer's bytes and where they start, as tshark reports them.

	Taken from tshark rather than computed here on purpose: an offset this
	file worked out for itself would be this project's opinion about the
	framing, which is the thing being checked.
	"""
	raw = frame[f"{name}_raw"]
	return bytes.fromhex(raw[0]), int(raw[1])      # type: ignore[index]


def eth_corpus(tmp: Path) -> bytes:
	"""The capture file itself is the corpus; the readers below open it."""
	return _randpkt(tmp, "arp").read_bytes()


#: Scratch directories this process made, kept alive so that each one's
#: finalizer runs when the interpreter exits.
#:
#: `tempfile.mkdtemp` leaves the directory behind for ever, and the three
#: oracle entry points that take no `tmp_path` -- `eth_situ`, `arp_situ` and
#: the TCP reader -- called it on every run. Measured before this was fixed:
#: 1591 `/tmp/oracle-*` directories, the oldest a fortnight old, each holding
#: one `read.pcap`. Small on disk and unbounded in count, which is the shape
#: that goes unnoticed until an inode table or a full `/` makes it somebody's
#: afternoon.
#:
#: A `TemporaryDirectory` rather than a sweep over a glob at exit: it removes
#: the directory *this* process created and nothing that merely looks like
#: it, which is the difference between vouching for a name and vouching for a
#: pattern. A concurrent run's scratch is not ours to delete.
_SCRATCH: list[tempfile.TemporaryDirectory[str]] = []


def _scratch(prefix: str) -> Path:
	"""A directory that goes away when this process does."""
	made = tempfile.TemporaryDirectory(prefix=prefix)
	_SCRATCH.append(made)
	return Path(made.name)


def _capture(corpus: bytes, tmp: Path | None = None) -> Path:
	"""The capture on disk, because tshark reads files rather than stdin."""
	where = _scratch("oracle-") if tmp is None else tmp
	path  = where / "read.pcap"
	path.write_bytes(corpus)
	return path


def eth_says(corpus: bytes, tmp: Path) -> list[dict[str, object]]:
	found = []
	for frame in _frames(_capture(corpus, tmp)):
		eth = frame["eth"]
		found.append({
			"destination": str(eth["eth.dst"]).replace(":", ""),   # type: ignore[index]
			"source":      str(eth["eth.src"]).replace(":", ""),   # type: ignore[index]
			"ethertype":   int(str(eth["eth.type"]), 16),          # type: ignore[index]
		})
	return found


def eth_situ(module: object, corpus: bytes) -> list[dict[str, object]]:
	from situ_runtime import Message

	found = []
	for frame in _frames(_capture(corpus)):
		raw, _ = _layer(frame, "eth")
		view   = module.ethernet_header.at(Message(bytearray(raw)), 0)   # type: ignore[attr-defined]
		found.append({
			"destination": bytes(view.destination.octets).hex(),
			"source":      bytes(view.source.octets).hex(),
			"ethertype":   int(view.ethertype),
		})
	return found


#: What tshark calls the five ARP header fields, against what situ calls them.
ARP_FIELDS = (
	("arp.hw.type",    "hardware_type",   10),
	("arp.proto.type", "protocol_type",   16),
	("arp.hw.size",    "hardware_length", 10),
	("arp.proto.size", "protocol_length", 10),
	("arp.opcode",     "operation",       10),
)


#: `arp_generic`'s own minimum: eight fixed bytes and four runs of at least
#: one. Asserted against the generated module in `arp_situ` rather than trusted,
#: so a schema change fails here instead of quietly filtering every frame away.
ARP_MIN_BYTES = 12


def _whole_arp(frame: dict[str, object]) -> bool:
	"""Whether this frame is one both tools answer the same question about.

	Two ways it is not, and `randpkt` produces both because it truncates:

	  * tshark reached only some of the header, and reports the fields it got.
	    Comparing against a field it never produced would be comparing against
	    nothing.
	  * the ARP layer is shorter than `arp_generic`'s minimum -- ten bytes,
	    say. tshark dissects the eight-byte fixed header it can see; situ
	    declines to acquire a view for a struct that does not fit, which is
	    correct and is a different question rather than a different answer.

	Both sides apply this same predicate, so neither chooses its own subset,
	and the caller asserts the comparison was not left empty.
	"""
	arp = frame.get("arp")
	if not isinstance(arp, dict) or not all(name in arp for name, _, _ in ARP_FIELDS):
		return False

	raw = frame.get("arp_raw")
	return isinstance(raw, list) and len(bytes.fromhex(raw[0])) >= ARP_MIN_BYTES


def arp_says(corpus: bytes, tmp: Path) -> list[dict[str, int]]:
	found = []
	for frame in _frames(_capture(corpus, tmp)):
		if not _whole_arp(frame):
			continue
		arp = frame["arp"]
		found.append({ours: int(str(arp[theirs]), base)             # type: ignore[index]
		              for theirs, ours, base in ARP_FIELDS})
	return found


def arp_situ(module: object, corpus: bytes) -> list[dict[str, int]]:
	from situ_runtime import Message

	assert module.arp_generic.SIZE_MIN == ARP_MIN_BYTES, (        # type: ignore[attr-defined]
		"arp_generic's minimum moved; ARP_MIN_BYTES must follow it or this "
		"oracle silently stops comparing frames")

	found = []
	for frame in _frames(_capture(corpus)):
		if not _whole_arp(frame):
			continue
		raw, _ = _layer(frame, "arp")
		view   = module.arp_generic.at(Message(bytearray(raw)), 0, len(raw))  # type: ignore[attr-defined]
		found.append({
			"hardware_type":   int(view.hardware_type),
			"protocol_type":   int(view.protocol_type),
			"hardware_length": int(view.hardware_length),
			"protocol_length": int(view.protocol_length),
			"operation":       int(view.operation),
		})
	return found


# -- the rest of the network stack --------------------------------------------
#
# One shape, five formats. Each names the randpkt type that writes the bytes,
# the tshark layer that reads them back, and the fields the two sides both
# name. `situ` is a function because what it takes out of the layer differs --
# a bit-packed nibble is not a `u16` -- but everything else is a table.

def _comparable(frame: dict[str, object], layer: str,
		fields: tuple[tuple[str, str, int], ...], least: int) -> bool:
	"""Whether both tools are answering the same question about this frame.

	Two ways they are not, and `randpkt` produces both because it truncates:
	tshark reached only part of the header and reports what it got, or the
	layer is shorter than the struct's own minimum, where situ declines to
	hand out a view at all. Neither is a disagreement about the bytes
	(invariant 98).

	One predicate, evaluated identically on both sides, so neither gets to
	choose its own subset -- which is what a `try/except: continue` on the
	situ side amounts to, and it is how the udp oracle first read seven rows
	against tshark's eight.
	"""
	seen = frame.get(layer)
	if not isinstance(seen, dict):
		return False
	if not all(name in seen for name, _, _ in fields):
		return False

	raw = frame.get(f"{layer}_raw")
	return isinstance(raw, list) and len(bytes.fromhex(raw[0])) >= least


def _reader(layer: str, fields: tuple[tuple[str, str, int], ...],
		least: int) -> Callable[[bytes, Path], list[dict[str, int]]]:
	"""What tshark says about `layer`, for frames both tools can answer."""

	def says(corpus: bytes, tmp: Path) -> list[dict[str, int]]:
		return [{ours: int(str(frame[layer][theirs]), base)      # type: ignore[index]
		         for theirs, ours, base in fields}
		        for frame in _frames(_capture(corpus, tmp))
		        if _comparable(frame, layer, fields, least)]

	return says


def _situ_reader(layer: str, fields: tuple[tuple[str, str, int], ...],
		struct: str, read: Callable[[Any], dict[str, int]],
		least: int) -> Callable[[object, bytes], list[dict[str, int]]]:
	"""The same frames, through situ's accessors on the same byte span.

	`least` is asserted against the generated module rather than trusted: a
	schema whose minimum moves would otherwise start filtering frames neither
	side mentions, and a comparison that quietly shrinks to nothing passes.
	"""

	def situ(module: object, corpus: bytes) -> list[dict[str, int]]:
		from situ_runtime import Message

		held  = getattr(module, struct)
		# A fixed-size struct's `at` takes no length: its extent is the
		# constant, and passing one is a TypeError rather than a bounds
		# check.
		fixed = getattr(held, "SIZE_BYTES", 0)
		floor = getattr(held, "SIZE_MIN", 0) or fixed
		assert floor == least, (
			f"{struct}'s minimum is {floor}, not the {least} this oracle "
			f"filters on; update it or the comparison silently shrinks")

		found = []
		for frame in _frames(_capture(corpus)):
			if not _comparable(frame, layer, fields, least):
				continue
			raw  = bytes.fromhex(frame[f"{layer}_raw"][0])  # type: ignore[index]
			view = (held.at(Message(bytearray(raw)), 0) if fixed
			        else held.at(Message(bytearray(raw)), 0, len(raw)))
			found.append(read(view))
		return found

	return situ


#: tshark's name for a field, situ's name for it, and the base tshark prints
#: it in. Everything else about these five oracles is shared machinery.
IPV4_FIELDS = (
	("ip.version", "version", 10),
	("ip.hdr_len", "ihl", 10),
	("ip.ttl", "time_to_live", 10),
	("ip.proto", "protocol", 10),
	("ip.len", "total_length", 10),
	("ip.id", "identification", 16),
)

ICMP_FIELDS = (
	("icmp.type", "type", 10),
	("icmp.code", "code", 10),
)

UDP_FIELDS = (
	("udp.srcport", "source_port", 10),
	("udp.dstport", "destination_port", 10),
	("udp.length", "length", 10),
)

#: The raw sequence numbers. tshark's `tcp.seq` is relative to the stream it
#: has been tracking, which is its own bookkeeping rather than the bytes.
TCP_FIELDS = (
	("tcp.srcport", "source_port", 10),
	("tcp.dstport", "destination_port", 10),
	("tcp.seq_raw", "sequence", 10),
	("tcp.ack_raw", "acknowledgement", 10),
)

DNS_FIELDS = (
	("dns.id", "id", 16),
	("dns.count.queries", "question_count", 10),
	("dns.count.answers", "answer_count", 10),
	("dns.count.auth_rr", "authority_count", 10),
	("dns.count.add_rr", "additional_count", 10),
)


def _ipv4_read(view: Any) -> dict[str, int]:
	"""An `authenticated` region flattens onto its struct, so these are
	`view.version` rather than `view.header.version`."""
	# tshark reports `ip.hdr_len` in bytes; the field on the wire is words.
	return {"version": int(view.version), "ihl": int(view.ihl) * 4,
	        "time_to_live": int(view.time_to_live),
	        "protocol": int(view.protocol),
	        "total_length": int(view.total_length),
	        "identification": int(view.identification)}


# -- modbus -------------------------------------------------------------------
#
# `pymodbus` builds the frames and decodes them back, and unlike every other
# oracle here the corpus is a *stream*: several ADUs end to end, which is what
# a Modbus TCP connection carries. Both sides therefore have to agree on where
# each frame stops, and `example/modbus/modbus.situ` names that as the one
# arithmetic fact implementations get wrong -- `length` counts the unit
# identifier and the PDU, so the next frame begins at `6 + length`.
#
# It is a library rather than a command, so there is no `shutil.which` to ask;
# `have("pymodbus")` is special-cased on the import.

MODBUS_REQUESTS = (
	("read_holding", 0x1234, 7, 3, None),
	("read_coils",   0x0020, 9, 17, None),
	("write_multi",  0x0005, 2, 4, [9, 8]),
	("read_input",   0x00FF, 125, 1, None),
)


def _pymodbus() -> tuple[Any, Any, list[Any]]:
	import pymodbus.pdu as pdu
	import pymodbus.pdu.bit_message as bits
	import pymodbus.pdu.register_message as regs
	from pymodbus.framer import FramerSocket

	made: list[Any] = []
	for name, address, count, unit, values in MODBUS_REQUESTS:
		if name == "read_holding":
			made.append(regs.ReadHoldingRegistersRequest(
				address=address, count=count, dev_id=unit,
				transaction_id=len(made) + 1))
		elif name == "read_coils":
			made.append(bits.ReadCoilsRequest(
				address=address, count=count, dev_id=unit,
				transaction_id=len(made) + 1))
		elif name == "write_multi":
			made.append(regs.WriteMultipleRegistersRequest(
				address=address, count=count, registers=values, dev_id=unit,
				transaction_id=len(made) + 1))
		else:
			made.append(regs.ReadInputRegistersRequest(
				address=address, count=count, dev_id=unit,
				transaction_id=len(made) + 1))

	# `is_server=True` decodes *requests*. The other way round it fails on
	# frames pymodbus itself built, reading a read-holding request's address
	# as a response's byte count.
	return FramerSocket, pdu.DecodePDU, made


def modbus_corpus(tmp: Path) -> bytes:
	framer_class, decode_class, made = _pymodbus()
	framer = framer_class(decode_class(True))
	return b"".join(framer.buildFrame(one) for one in made)


def modbus_says(stream: bytes, tmp: Path) -> list[dict[str, int]]:
	framer_class, decode_class, _ = _pymodbus()
	framer = framer_class(decode_class(True))

	found: list[dict[str, int]] = []
	rest = stream
	while rest:
		used, one = framer.processIncomingFrame(rest)
		if not used or one is None:
			break
		found.append({"transaction_id": one.transaction_id,
		              "unit_id": one.dev_id,
		              "function": one.function_code,
		              "frame_bytes": used})
		rest = rest[used:]
	return found


def modbus_situ(module: object, stream: bytes) -> list[dict[str, int]]:
	from situ_runtime import Message

	msg   = Message(bytearray(stream))
	at    = 0
	found: list[dict[str, int]] = []

	while at < len(stream):
		head = module.mbap_header.at(msg, at)           # type: ignore[attr-defined]
		head.validate()
		# 6 + length: the three fields ahead of `length` are not counted by
		# it, and the unit identifier is.
		whole = 6 + int(head.length)
		body  = module.request.at(msg, at + 7, whole - 7)  # type: ignore[attr-defined]

		found.append({"transaction_id": int(head.transaction_id),
		              "unit_id": int(head.unit_id),
		              "function": int(body.function),
		              "frame_bytes": whole})
		at += whole

	return found


# -- mqtt ---------------------------------------------------------------------
#
# Three implementations touch these bytes and none of them is this file.
# `paho-mqtt` lays out the packets -- it is a client, so it is given a socket
# that records instead of sending. `text2pcap` wraps each one in a TCP frame,
# which is carriage rather than interpretation. `tshark` dissects them, from a
# codebase entirely unrelated to paho's. situ reads the raw MQTT bytes.
#
# One packet per frame on purpose: several MQTT packets in one TCP segment are
# collapsed into a single `mqtt` layer by tshark's JSON output, and the
# comparison would silently be about the last one.
#
# The remaining length is the field worth the trouble. It is a varint, and
# paho emits 207 as two bytes with the continuation bit set -- the case a
# fixed vector never happens to contain.

MQTT_PACKETS = (
	("connect", 60, None, None, 0),
	("publish", 0, b"sensor/temp", b"21.5", 0),
	("publish", 7, b"a/b", b"x" * 200, 1),
	("subscribe", 0, b"topic/#", None, 2),
	("pingreq", 0, None, None, 0),
	("disconnect", 0, None, None, 0),
)


class _Recorder:
	"""A socket that keeps what was written to it."""

	def __init__(self) -> None:
		self.out = bytearray()

	def send(self, data: bytes) -> int:
		self.out += data
		return len(data)

	def fileno(self) -> int:
		return -1

	def close(self) -> None:
		pass


def _paho_packets() -> list[bytes]:
	import paho.mqtt.client as mqtt

	# `CallbackAPIVersion` is re-exported rather than declared in
	# `paho.mqtt.client`, which mypy is right to point out and which is
	# paho's business rather than ours.
	client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,   # type: ignore[attr-defined]
	                     client_id="situ-oracle")
	sock   = _Recorder()
	client._sock = sock                                # type: ignore[assignment]

	made: list[bytes] = []
	for kind, number, topic, payload, qos in MQTT_PACKETS:
		sock.out.clear()
		if kind == "connect":
			client._send_connect(number)
		elif kind == "publish":
			client._send_publish(number, topic or b"", payload or b"", qos=qos,
			                     info=mqtt.MQTTMessageInfo(number))
		elif kind == "subscribe":
			client._send_subscribe(False, [(topic or b"", qos)])
		elif kind == "pingreq":
			client._send_pingreq()
		else:
			client._send_disconnect()
		made.append(bytes(sock.out))
	return made


def mqtt_corpus(tmp: Path) -> bytes:
	"""Every packet, one per line, as text2pcap's hex-dump input.

	The corpus is that text rather than a pcap: `_capture` writes what it is
	given to a file, and turning it into frames is the reader's job -- both
	readers get the identical bytes out of it.
	"""
	lines = []
	for packet in _paho_packets():
		lines.append("000000 " + " ".join(f"{byte:02x}" for byte in packet))
	return ("\n".join(lines) + "\n").encode("ascii")


def _mqtt_pcap(corpus: bytes, tmp: Path | None = None) -> Path:
	where = _scratch("mqtt-") if tmp is None else tmp
	text  = where / "mqtt.txt"
	text.write_bytes(corpus)
	made = where / "mqtt.pcap"
	_run(["text2pcap", "-q", "-T", "45000,1883", str(text), str(made)])
	return made


MQTT_FIELDS = (("mqtt.msgtype", "kind"), ("mqtt.len", "length"))


def mqtt_says(corpus: bytes, tmp: Path) -> list[dict[str, int]]:
	found = []
	for frame in _frames(_mqtt_pcap(corpus, tmp)):
		seen = frame.get("mqtt")
		for one in (seen if isinstance(seen, list) else [seen]):
			if not isinstance(one, dict):
				continue
			flags = one.get("mqtt.hdrflags_tree")
			if not isinstance(flags, dict):
				continue
			found.append({"kind": int(str(flags["mqtt.msgtype"])),
			              "length": int(str(one["mqtt.len"]))})
	return found


def _unhex(corpus: bytes) -> list[bytes]:
	"""The corpus back into packets.

	Read from the corpus rather than by calling paho again: a reader that
	regenerates its own input is not reading the bytes the other side read,
	and the two only agree for as long as the generator stays deterministic.
	The hex dump is this file's own carriage format, so reversing it is not
	parsing a protocol.
	"""
	found = []
	for line in corpus.decode("ascii").splitlines():
		_, _, body = line.partition(" ")
		if body:
			found.append(bytes.fromhex(body.replace(" ", "")))
	return found


def mqtt_situ(module: object, corpus: bytes) -> list[dict[str, int]]:
	from situ_runtime import Message

	found = []
	for packet in _unhex(corpus):
		view = module.packet.at(Message(bytearray(packet)), 0, len(packet))  # type: ignore[attr-defined]
		view.validate()
		found.append({"kind": int(view.kind), "length": int(view.length)})
	return found


# -- opentype -----------------------------------------------------------------
#
# fontTools lays a font out from descriptions, places every table, subtable
# and string itself, and reads the file back: three triangles and a few
# substitutions, so nobody's typeface.

def opentype_corpus(tmp: Path) -> bytes:
	from fontTools.feaLib.builder import addOpenTypeFeaturesFromString  # type: ignore[import-untyped]
	from fontTools.fontBuilder import FontBuilder  # type: ignore[import-untyped]
	from fontTools.pens.ttGlyphPen import TTGlyphPen  # type: ignore[import-untyped]

	names = [".notdef", "a", "b", "f_i"]
	made  = FontBuilder(1000, isTTF=True)
	made.setupGlyphOrder(names)
	made.setupCharacterMap({97: "a", 98: "b", 0x1F600: "f_i"})
	outlines = {}
	for at, name in enumerate(names):
		pen = TTGlyphPen(None)
		for step, point in enumerate([(0, 0), (100 + at, 0), (0, 200)]):
			(pen.lineTo if step else pen.moveTo)(point)
		pen.closePath()
		outlines[name] = pen.glyph()
	made.setupGlyf(outlines)
	made.setupHorizontalMetrics({name: (500, 0) for name in names})
	made.setupHorizontalHeader(ascent=800, descent=-200)
	made.setupNameTable({"familyName": "Oracle", "styleName": "Regular"})
	made.setupOS2(sTypoAscender=790, usWinDescent=210, version=4)
	made.setupPost()
	addOpenTypeFeaturesFromString(made.font, """
		languagesystem DFLT dflt; languagesystem latn dflt;
		feature liga { sub a b by f_i; } liga;
		feature smcp { sub a by b; } smcp;""")
	path = tmp / "oracle.ttf"
	made.save(str(path))
	return path.read_bytes()


def opentype_says(data: bytes, tmp: Path) -> dict[str, object]:
	from fontTools.ttLib import TTFont  # type: ignore[import-untyped]

	path = tmp / "oracle-in.ttf"
	path.write_bytes(data)
	font = TTFont(path)
	glyph = font.getGlyphID
	return {
		"tables": [(tag, one.offset, one.length)
		           for tag, one in sorted(font.reader.tables.items())],
		"lines": (font["hhea"].ascent, font["hhea"].descent,
		          font["OS/2"].sTypoAscender, font["OS/2"].usWinDescent),
		"names": sorted((one.platformID, one.nameID, one.string)
		                for one in font["name"].names),
		"posts": list(font["post"].extraNames),
		"cmap": {char: glyph(name) for char, name in next(
			one for one in font["cmap"].tables if one.format == 12).cmap.items()},
		"features": [(one.FeatureTag, one.Feature.LookupListIndex)
		             for one in font["GSUB"].table.FeatureList.FeatureRecord],
		"ligatures": [
			(glyph(first), [glyph(name) for name in each.Component],
			 glyph(each.LigGlyph))
			for lookup in font["GSUB"].table.LookupList.Lookup
			for one in lookup.SubTable if lookup.LookupType == 4
			for first, held in one.ligatures.items() for each in held],
	}


def opentype_situ(module: object, data: bytes) -> dict[str, object]:
	from situ_runtime import Message

	font = module.font.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	font.validate()
	records = [font.tables(at) for at in range(font.tables_count)]
	held = {bytes(one.tag).decode("ascii"): one for one in records}

	names = held["name"].table_name_view.data_view
	texts = []
	for at in range(names.count):
		one = names.records(at)
		arm = {0: "unicode", 3: "windows"}.get(one.platform_id)
		texts.append((one.platform_id, one.name_id, bytes(
			getattr(one, f"value_{arm}").units if arm else one.value_other.text)))

	gsub  = held["GSUB"].table_gsub_view.data_view
	marks = gsub.feature_part_features_view
	ligatures = []
	lookups = gsub.lookup_part_lookups_view
	for at in range(lookups.count):
		lookup = lookups.lookups(at).table_view
		for nth in range(lookup.count):
			if lookup.lookup_type != 4:
				continue
			one = lookup.subtables(nth).table_view.body_ligatures
			covered = one.covered_view.body_glyphs
			for of in range(one.count):
				every = one.sets(of).table_view
				for on in range(every.count):
					each = every.ligatures(on).table_view
					ligatures.append((covered.glyphs(of), [
						each.components(part) for part in
						range(each.components_count)], each.glyph))

	listed = held["post"].table_post_view.data_view.names_listed
	groups = next(one.body_groups for one in (
		held["cmap"].table_cmap_view.data_view.encodings(at).subtable_view
		for at in range(held["cmap"].table_cmap_view.data_view.num_tables))
		if one.format == 12)
	return {
		"tables": [(bytes(one.tag).decode("ascii"), one.offset, one.length)
		           for one in records],
		"lines": (held["hhea"].table_hhea_view.data_view.ascender,
		          held["hhea"].table_hhea_view.data_view.descender,
		          held["OS/2"].table_os_2_view.data_view.typo_ascender,
		          held["OS/2"].table_os_2_view.data_view.win_descent),
		"names": sorted(texts),
		"posts": [bytes(listed.names(at).text).decode("ascii")
		          for at in range(listed.names_count)],
		"cmap": {char: one.glyph + char - one.start_char for one in (
			groups.groups(at) for at in range(groups.num_groups))
			for char in range(one.start_char, one.end_char + 1)},
		"features": [(bytes(one.tag).decode("ascii"),
		              [one.table_view.lookups(of)
		               for of in range(one.table_view.lookup_count)])
		             for one in (marks.features(at) for at in range(marks.count))],
		"ligatures": ligatures,
	}


# -- tzif ---------------------------------------------------------------------
#
# zic compiles a zone of our own with leap seconds and both blocks full, and
# CPython's zoneinfo reads the 64-bit one and the footer.

def tzif_corpus(tmp: Path) -> bytes:
	source = tmp / "oracle.zone"
	source.write_text(
		"Rule O 1996 2004 - Mar lastSun 1:00u 1:00 S\n"
		"Rule O 1996 2004 - Oct lastSun 1:00u 0 -\n"
		"Zone Oracle/Zone 0:34:08 - LMT 1893 Apr 1\n"
		"\t\t\t1:00 O OR%sT 2005\n\t\t\t-3:30 - -0330\n", encoding="ascii")
	leaps = tmp / "oracle.leaps"
	leaps.write_text("Leap 1998 Dec 31 23:59:60 + S\n"
	                 "Leap 2005 Dec 31 23:59:60 + S\n", encoding="ascii")
	_run([_zic() or "zic", "-b", "fat", "-L", str(leaps), "-d",
	      str(tmp / "zones"), str(source)])
	return (tmp / "zones" / "Oracle" / "Zone").read_bytes()


def tzif_says(data: bytes, tmp: Path) -> dict[str, object]:
	import io
	from zoneinfo import _common

	index, times, offsets, summer, names, rule = _common.load_data(io.BytesIO(data))
	return {"index": list(index), "times": list(times), "offsets": list(offsets),
	        "summer": list(summer), "names": list(names), "rule": bytes(rule or b"")}


def tzif_situ(module: object, data: bytes) -> dict[str, object]:
	from situ_runtime import Message

	whole = module.tzif.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	second = whole.rest_second
	block  = second.block
	assert block.header.leapcnt == whole.first.header.leapcnt == 2
	kinds  = [block.local.types(at) for at in range(block.local.types_count)]
	counted = range(block.header.timecnt)
	return {"index": [block.transition_types(at).index for at in counted],
	        "times": [block.transition_times(at) for at in counted],
	        "offsets": [one.utoff for one in kinds],
	        "summer": [one.isdst for one in kinds],
	        "names": [bytes(one.designation_view.text).decode("ascii")
	                  for one in kinds],
	        "rule": bytes(second.rule)}


# -- gettext ------------------------------------------------------------------
#
# msgfmt compiles a catalogue as a big-endian machine would write it, the
# order this machine is not, and CPython's gettext reads it.

def gettext_corpus(tmp: Path) -> bytes:
	source = tmp / "oracle.po"
	source.write_text(
		'msgid ""\nmsgstr "Content-Type: text/plain; charset=UTF-8\\n"\n\n'
		+ "".join(f'msgid "{word}"\nmsgstr "{word[::-1]}"\n\n'
		          for word in ("one", "two", "three", "four", "five")),
		encoding="ascii")
	_run(["msgfmt", "--endianness=big", "-o", str(tmp / "oracle.mo"),
	      str(source)])
	return (tmp / "oracle.mo").read_bytes()


def gettext_says(data: bytes, tmp: Path) -> dict[str, str]:
	import gettext
	import io

	return dict(gettext.GNUTranslations(io.BytesIO(data))._catalog)   # type: ignore[attr-defined]


def gettext_situ(module: object, data: bytes) -> dict[str, str]:
	from situ_runtime import Message

	whole = module.catalogue.at(Message(bytearray(data)), 0, len(data))   # type: ignore[attr-defined]
	whole.validate()
	pairs = [[bytes(table.entries(at).held_view.text).decode("utf-8")
	          for at in range(whole.count)]
	         for table in (whole.originals_view, whole.translations_view)]
	return dict(zip(*pairs))


# -- mqtt5 and ssh ------------------------------------------------------------
#
# The same pairing for MQTT 5, its properties read as tshark lists them, and
# for SSH the greeting OpenSSH's client sends to whoever answers.

def _paho5_packets() -> list[bytes]:
	import paho.mqtt.client as mqtt
	from paho.mqtt.packettypes import PacketTypes
	from paho.mqtt.properties import Properties
	from paho.mqtt.reasoncodes import ReasonCode
	from paho.mqtt.subscribeoptions import SubscribeOptions

	def given(kind: int, **values: object) -> Properties:
		made = Properties(kind)			# type: ignore[no-untyped-call]
		for name, value in values.items():
			for one in (value if isinstance(value, list) else [value]):
				setattr(made, name, one)
		return made

	client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,   # type: ignore[attr-defined]
	                     client_id="situ-oracle", protocol=mqtt.MQTTv5)
	client.will_set("gone", b"x", 1, properties=given(
		PacketTypes.WILLMESSAGE, WillDelayInterval=5, ContentType="text/plain"))
	client._connect_properties = given(
		PacketTypes.CONNECT, SessionExpiryInterval=30, ReceiveMaximum=20,
		UserProperty=[("a", "b"), ("a", "c")])
	client._clean_start = True
	sock = _Recorder()
	client._sock = sock                                # type: ignore[assignment]
	made: list[bytes] = []

	def keep() -> None:
		made.append(bytes(sock.out))
		sock.out.clear()

	client._send_connect(60)
	keep()
	client._send_publish(7, b"a/b", b"x" * 200, qos=1,
	                     info=mqtt.MQTTMessageInfo(7), properties=given(
		PacketTypes.PUBLISH, TopicAlias=3, MessageExpiryInterval=9,
		ResponseTopic="r/1", CorrelationData=b"\0\1"))
	keep()
	client._send_subscribe(False, [(b"topic/#", SubscribeOptions(2, True))],
	                       given(PacketTypes.SUBSCRIBE,
	                             SubscriptionIdentifier=300))
	keep()
	client._send_unsubscribe(False, [b"topic/#"], given(
		PacketTypes.UNSUBSCRIBE, UserProperty=("k", "v")))
	keep()
	client._send_disconnect(
		ReasonCode(PacketTypes.DISCONNECT, "Disconnect with will message"),
		given(PacketTypes.DISCONNECT, ReasonString="bye"))
	keep()
	return made


def mqtt5_corpus(tmp: Path) -> bytes:
	"""Every packet, one per line, as `mqtt_corpus` has them."""
	return ("\n".join("000000 " + " ".join(f"{byte:02x}" for byte in packet)
	                  for packet in _paho5_packets()) + "\n").encode("ascii")


def mqtt5_says(corpus: bytes, tmp: Path) -> list[dict[str, object]]:
	shown = _run(["tshark", "-r", str(_mqtt_pcap(corpus, tmp)), "-T", "fields",
	              "-E", "separator=|", "-e", "mqtt.msgtype", "-e", "mqtt.len",
	              "-e", "mqtt.property_id"])
	found: list[dict[str, object]] = []
	for line in shown.splitlines():
		kind, length, names = line.split("|")
		found.append({"kind": int(kind), "length": int(length),
		              "properties": [int(one, 0) for one in names.split(",")]})
	return found


def mqtt5_situ(module: object, corpus: bytes) -> list[dict[str, object]]:
	from situ_runtime import Message

	found: list[dict[str, object]] = []
	for packet in _unhex(corpus):
		view = module.packet.at(Message(bytearray(packet)), 0, len(packet))  # type: ignore[attr-defined]
		view.validate()
		body = getattr(view, f"body_{view.kind.name}")
		lists = [body]
		if view.kind.name == "disconnect":
			lists = [body.why_explained]
		elif view.kind.name == "connect":
			lists.append(body.will_will_present)
		seen = []
		for one in lists:
			held = one.properties_view
			seen += [int(held.items(at).id) for at in range(held.items_count)]
		found.append({"kind": int(view.kind), "length": int(view.length),
		              "properties": seen})
	return found


def ssh_corpus(tmp: Path) -> bytes:
	"""What OpenSSH's client sends to a server that only says hello: its
	identification line and its KEXINIT, before any key or name of this
	machine's is asked for."""
	import socket

	server = socket.socket()
	server.bind(("127.0.0.1", 0))
	server.listen(1)
	server.settimeout(30)
	client = subprocess.Popen(
		["ssh", "-F", "/dev/null", "-o", "BatchMode=yes",
		 "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		 "-o", "IdentityFile=none", "-o", "IdentityAgent=none", "-p",
		 str(server.getsockname()[1]), "nobody@127.0.0.1"],
		stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
	held = b""
	try:
		peer, _ = server.accept()
		with peer:
			peer.settimeout(30)
			peer.sendall(b"SSH-2.0-situ\r\n")
			while b"\r\n" not in held or len(held) < (
					at := held.index(b"\r\n") + 2) + 4 \
					or len(held) < at + 4 + int.from_bytes(held[at:at + 4], "big"):
				more = peer.recv(4096)
				if not more:
					break
				held += more
	finally:
		client.kill()
		client.wait()
		server.close()
	return held


SSH_LISTS = (
	("kex", "ssh.kex_algorithms"),
	("host_key", "ssh.server_host_key_algorithms"),
	("encryption_to_server", "ssh.encryption_algorithms_client_to_server"),
	("encryption_to_client", "ssh.encryption_algorithms_server_to_client"),
	("mac_to_server", "ssh.mac_algorithms_client_to_server"),
	("compression_to_client", "ssh.compression_algorithms_server_to_client"),
)


def ssh_says(corpus: bytes, tmp: Path) -> list[dict[str, object]]:
	cut   = corpus.index(b"\r\n") + 2
	text  = tmp / "ssh.txt"
	text.write_text("".join(
		"000000 " + " ".join(f"{byte:02x}" for byte in part) + "\n"
		for part in (corpus[:cut], corpus[cut:])), encoding="ascii")
	_run(["text2pcap", "-q", "-T", "45000,22", str(text), str(tmp / "ssh.pcap")])
	shown = _run(["tshark", "-r", str(tmp / "ssh.pcap"), "-T", "fields", "-E",
	              "separator=|", "-e", "ssh.protocol", "-e",
	              "ssh.packet_length", "-e", "ssh.padding_length",
	              *(word for _, name in SSH_LISTS for word in ("-e", name))])
	hello, offer = (line.split("|") for line in shown.splitlines())
	return [{"protocol": hello[0]},
	        {"length": int(offer[1]), "padding": int(offer[2]),
	         **{name: held for (name, _), held in zip(SSH_LISTS, offer[3:])}}]


def ssh_situ(module: object, corpus: bytes) -> list[dict[str, object]]:
	from situ_runtime import Message

	cut     = corpus.index(b"\r\n") + 2
	message = Message(bytearray(corpus))
	hello   = module.identification.at(message, 0, cut)  # type: ignore[attr-defined]
	hello.validate()
	packet  = module.packet.at(message, cut, len(corpus) - cut)  # type: ignore[attr-defined]
	packet.validate()
	offer   = packet.payload_proposal
	return [{"protocol": f"SSH-{bytes(hello.protocol).decode()}-"
	                     f"{bytes(hello.software).decode()}"},
	        {"length": packet.packet_length, "padding": packet.padding_length,
	         **{name: bytes(getattr(offer, name).names).decode()
	            for name, _ in SSH_LISTS}}]


#: Structures for the JSON corpus. Shapes rather than bytes: what goes on
#: the wire is `json.dumps`'s, and every framing decision in it -- where a
#: comma goes, how a string is quoted, where a value ends -- is CPython's.
#:
#: Strings only, and compact, because that is the subset `example/json`
#: describes and says it describes. The filter is declared in the schema
#: rather than applied quietly here, which is the difference between a
#: narrowed corpus and a corpus chosen to make a schema look right.
JSON_SHAPES: tuple[object, ...] = (
	"hi",
	{"a": "b"},
	{"a": "b", "c": "d"},
	{"a": {"b": "c"}},
	["x", "y"],
	{"a": ["b", {"c": "d"}]},
	[["x"]],
	{"key with spaces": "and a longer value"},
	True,
	False,
	None,
)


def _json_dumps(shape: object) -> str:
	"""CPython's writer, compact. Kept in its own helper so that the corpus
	function below visibly delegates to it, which is what
	`test_the_corpus_is_not_this_project_s_opinion` reads."""
	import json

	return json.dumps(shape, separators=(",", ":"))


def json_corpus(tmp: Path) -> bytes:
	"""One document per line, each written by CPython's `json`."""
	return ("\n".join(_json_dumps(shape) for shape in JSON_SHAPES)
	        + "\n").encode("ascii")


def json_says(corpus: bytes, tmp: Path) -> list[dict[str, int]]:
	"""Where each document ends, according to the reader that wrote it.

	`raw_decode` returns the index one past the value it parsed, which is
	exactly the question a situ extent answers -- so this is a differential
	on framing rather than on values, and framing is what a layout language
	is for.
	"""
	import json

	reader = json.JSONDecoder()
	found  = []
	for line in corpus.decode("ascii").splitlines():
		_value, end = reader.raw_decode(line)
		found.append({"kind": line.encode("ascii")[0], "extent": end})
	return found


def json_situ(module: object, corpus: bytes) -> list[dict[str, int]]:
	from situ_runtime import Message

	found = []
	for line in corpus.decode("ascii").splitlines():
		data = line.encode("ascii")
		view = module.value(Message(bytearray(data)), 0, len(data))  # type: ignore[attr-defined]
		view.validate()
		found.append({"kind": int(view.kind), "extent": int(view._extent)})
	return found


ORACLES: tuple[Oracle, ...] = (
	Oracle(
		name   = "ogg",
		schema = ROOT / "example" / "ogg" / "ogg.situ",
		tool   = "mutagen",
		why    = ("FFmpeg writes the stream and mutagen's OggPage parses "
		          "every page. A page's body is the sum of its lacing "
		          "table, so a sum read wrong moves every page after it."),
	),
	Oracle(
		name   = "pe",
		schema = ROOT / "example" / "pe" / "pe.situ",
		tool   = "x86_64-w64-mingw32-objdump",
		why    = ("MinGW's gcc links the executable and its objdump reads "
		          "the base, every section, the exceptions directory and "
		          "each `.pdata` function. The section table starts where "
		          "the optional header's stated size ends, so a field read "
		          "wrong there moves every section."),
	),
	Oracle(
		name   = "mpegts",
		schema = ROOT / "example" / "mpegts" / "mpegts.situ",
		tool   = "tshark",
		why    = ("FFmpeg muxes the stream and tshark's mp2t dissector reads "
		          "each packet's header and adaptation field. The two "
		          "control bits choose the packet's inside, so a header bit "
		          "read one place off reads every packet as another case."),
	),
	Oracle(
		name   = "pcapng",
		schema = ROOT / "example" / "pcapng" / "pcapng.situ",
		tool   = "tshark",
		why    = ("editcap writes the file and tshark reads every packet "
		          "back. Each block is placed by the lengths before it, so "
		          "one length read wrong moves every packet after it."),
	),
	Oracle(
		name   = "gzip",
		schema = ROOT / "example" / "gzip" / "gzip.situ",
		tool   = "gzip",
		why    = ("GNU gzip writes the member with its name stored and "
		          "inflates it with its own reader. The deflate stream is "
		          "placed after the parts the flags announce, so a flag read "
		          "wrong moves it and zlib cannot inflate what situ hands it."),
	),
	Oracle(
		name   = "websocket",
		schema = ROOT / "example" / "websocket" / "websocket.situ",
		tool   = "websockets",
		why    = ("The websockets library serializes frames in all three "
		          "length forms, masked and not, and parses the stream back "
		          "with its own reader. Every frame is placed by the lengths "
		          "before it, so the 64-bit form read wrong moves every frame "
		          "after it."),
	),
	Oracle(
		name   = "isobmff",
		schema = ROOT / "example" / "isobmff" / "isobmff.situ",
		tool   = "ffprobe",
		why    = ("FFmpeg writes the file and ffprobe's trace lists each "
		          "top-level box it reads. Every box is placed by the sizes "
		          "of the ones before it, so one size read wrong -- the "
		          "64-bit escape above all -- moves every box after it."),
	),
	Oracle(
		name   = "elf",
		schema = ROOT / "example" / "elf" / "elf.situ",
		tool   = "readelf",
		why    = ("GNU as and ld lay the binary out and readelf lists its "
		          "sections: the table is where `shoff` says and holds "
		          "`shnum` entries, so a header read at the wrong place or "
		          "a count handed wrong shows in every row."),
	),
	Oracle(
		name   = "zip",
		schema = ROOT / "example" / "zip" / "zip.situ",
		tool   = "zip",
		why    = ("Info-ZIP writes the archive and CPython's zipfile reads "
		          "it. ZIP is read from its end: the directory is where the "
		          "end record places it, with the count the end record "
		          "states -- a field read after a run of unknown length."),
	),
	Oracle(
		name   = "json",
		schema = ROOT / "example" / "json" / "json.situ",
		tool   = "json",
		why    = ("CPython's `json` writes each document and `raw_decode` "
		          "says where it ends -- which is the question a situ extent "
		          "answers, so what is on trial is framing rather than "
		          "values. The independent implementation is a library "
		          "rather than a command, as `pymodbus` is."),
	),
	Oracle(
		name   = "id3",
		schema = ROOT / "example" / "id3" / "id3.situ",
		tool   = "ffmpeg",
		why    = ("ffmpeg writes the tag and mutagen reads it, so neither "
		          "side of the comparison is situ and neither reader wrote "
		          "the bytes. What is on trial is the synchsafe integer: "
		          "every size in the format is seven bits to a byte, so a "
		          "group read in the wrong place shifts every frame after "
		          "it and no later frame can match by accident."),
	),
	Oracle(
		name   = "cpio",
		schema = ROOT / "example" / "cpio" / "cpio.situ",
		tool   = "cpio",
		why    = ("GNU cpio writes the archive and lists it back. The newc "
		          "header is thirteen ASCII hex numbers, which is the only "
		          "text-number path any example exercises."),
	),
	Oracle(
		name   = "ustar",
		schema = ROOT / "example" / "ustar" / "ustar.situ",
		tool   = "tar",
		why    = ("GNU tar writes the archive and Python's tarfile reads it "
		          "back. Every number in the header is octal digits that "
		          "stop short of their field, which is `[padded]`, and the "
		          "checksum is validated on every entry."),
	),
	Oracle(
		name   = "png",
		schema = ROOT / "example" / "png" / "png.situ",
		tool   = "convert",
		why    = ("ImageMagick writes the file and `zlib` checks the CRCs. "
		          "situ supplies the boundaries and something else supplies "
		          "the arithmetic, so what is on trial is which bytes a "
		          "chunk's CRC covers -- the length is outside it and the "
		          "CRC field is outside it too, and three backends used to "
		          "say the span ran to the end of the buffer (26.244)."),
	),
	Oracle(
		name   = "tiff",
		schema = ROOT / "example" / "tiff" / "tiff.situ",
		tool   = "convert",
		why    = ("ImageMagick writes the file and `file` reads it back. "
		          "`endian_marker` is the construct on trial: the same two "
		          "bytes are 42 either way round, and the offset after them "
		          "is only right if the marker resolved."),
	),
	Oracle(
		name   = "tiff-be",
		schema = ROOT / "example" / "tiff" / "tiff.situ",
		tool   = "convert",
		why    = ("The same image the other way round. One order alone "
		          "cannot show a marker was read at all -- a backend that "
		          "ignored it and guessed would still pass whichever guess "
		          "it made."),
	),
	Oracle(
		name   = "protobuf",
		schema = ROOT / "example" / "protobuf" / "protobuf.situ",
		tool   = "protoc",
		why    = ("`protoc` encodes the message and decodes it back. The "
		          "varint is the part worth testing: 4294967297 is five "
		          "LEB128 bytes with the continuation bit set in four of "
		          "them."),
	),
	Oracle(
		name   = "ethernet",
		schema = ROOT / "example" / "ethernet" / "ethernet.situ",
		tool   = "tshark",
		why    = ("`randpkt` writes the frames and tshark dissects them; the "
		          "two are separate programs. Fourteen fixed bytes, so any "
		          "disagreement is about byte order or about the MAC "
		          "sub-struct."),
	),
	Oracle(
		name   = "arp",
		schema = ROOT / "example" / "arp" / "arp.situ",
		tool   = "tshark",
		why    = ("Random field values from `randpkt`, which is the point: a "
		          "hand-picked packet exercises the values somebody thought "
		          "of. `validate()` is not called -- randpkt's ARP is not "
		          "valid ARP, and situ is right to say so."),
	),
	Oracle(
		name   = "ipv4",
		schema = ROOT / "example" / "ipv4" / "ipv4.situ",
		tool   = "tshark",
		why    = ("A bit-packed version and header length in the first byte, "
		          "which is where a nibble read from the wrong end shows up."),
	),
	Oracle(
		name   = "icmp",
		schema = ROOT / "example" / "icmp" / "icmp.situ",
		tool   = "tshark",
		why    = "Type and code, ahead of a variant that switches on the type.",
	),
	Oracle(
		name   = "udp",
		schema = ROOT / "example" / "udp" / "udp.situ",
		tool   = "tshark",
		why    = "Four fixed u16s; any disagreement is byte order.",
	),
	Oracle(
		name   = "tcp",
		schema = ROOT / "example" / "tcp" / "tcp.situ",
		tool   = "tshark",
		why    = ("32-bit sequence and acknowledgement numbers, read raw: "
		          "tshark's relative ones are its own bookkeeping, not the "
		          "bytes."),
	),
	Oracle(
		name   = "dns",
		schema = ROOT / "example" / "dns" / "dns.situ",
		tool   = "tshark",
		why    = ("Four counts behind a bit-packed flags word, so a wrong "
		          "flags width moves all four."),
	),
	Oracle(
		name   = "mqtt",
		schema = ROOT / "example" / "mqtt" / "mqtt.situ",
		tool   = "tshark",
		why    = ("paho lays the packets out, tshark dissects them, and "
		          "neither knows the other. The remaining length is a "
		          "varint: paho emits 207 as two bytes with the continuation "
		          "bit set, which a fixed vector never happens to contain."),
	),
	Oracle(
		name   = "mqtt5",
		schema = ROOT / "example" / "mqtt5" / "mqtt5.situ",
		tool   = "tshark",
		why    = ("paho writes each packet with properties of every shape, "
		          "tshark lists which, and a property measured wrong loses "
		          "the rest of its list."),
	),
	Oracle(
		name   = "opentype",
		schema = ROOT / "example" / "opentype" / "opentype.situ",
		tool   = "fontTools",
		why    = ("Every offset in a font counts from something else, the "
		          "file, a table, a subtable or a string storage, and "
		          "fontTools wrote and followed each."),
	),
	Oracle(
		name   = "gettext",
		schema = ROOT / "example" / "gettext" / "gettext.situ",
		tool   = "msgfmt",
		why    = ("msgfmt writes the other byte order, CPython reads it. Two "
		          "tables of offsets say where every string is."),
	),
	Oracle(
		name   = "tzif",
		schema = ROOT / "example" / "tzif" / "tzif.situ",
		tool   = "zic",
		why    = ("zic compiles, CPython's zoneinfo reads. The second block "
		          "stands behind the whole of the first, whose six counts say "
		          "how long that is, in another order than its runs."),
	),
	Oracle(
		name   = "ssh",
		schema = ROOT / "example" / "ssh" / "ssh.situ",
		tool   = "tshark",
		why    = ("OpenSSH's own greeting: ten lists each placed by the one "
		          "before, so the last is right only where all are."),
	),
	Oracle(
		name   = "modbus",
		schema = ROOT / "example" / "modbus" / "modbus.situ",
		tool   = "pymodbus",
		why    = ("The corpus is a stream of ADUs, so both sides must agree "
		          "where each frame stops. modbus.situ names `6 + length` as "
		          "the one arithmetic fact implementations get wrong."),
	),
	Oracle(
		name   = "sqlite",
		schema = ROOT / "example" / "sqlite" / "sqlite.situ",
		tool   = "sqlite3",
		why    = ("sqlite3 writes the database and counts the rows; situ "
		          "reads the b-tree leaf page header and counts the cells. "
		          "Neither knows the other exists."),
	),
	Oracle(
		name   = "pcap",
		schema = ROOT / "example" / "pcap" / "pcap.situ",
		tool   = "editcap",
		why    = ("text2pcap and editcap write the capture and tshark reads "
		          "it back; situ reads each record in the order the header's "
		          "magic states, handed to `record` as an argument. Two "
		          "records are cut short, so a kept length read from the "
		          "wrong field misplaces every record after it."),
	),
	Oracle(
		name   = "gitidx",
		schema = ROOT / "example" / "gitidx" / "gitidx.situ",
		tool   = "git",
		why    = ("git writes the pack index and `git show-index` reads it "
		          "back; situ reads three runs `count` sizes, one after "
		          "another, and holds the names in order. A run read at the "
		          "wrong offset moves every fact after it."),
	),
	Oracle(
		name   = "bmp-file",
		schema = ROOT / "example" / "bmp" / "bmp.situ",
		tool   = "file",
		why    = ("A second reader of the same format, from a different "
		          "codebase than ImageMagick, and it reports two fields "
		          "ImageMagick does not: cbSize and bits offset."),
	),
	Oracle(
		name   = "bmp",
		schema = ROOT / "example" / "bmp" / "bmp.situ",
		tool   = "identify",
		why    = ("ImageMagick writes the bitmap and reports its geometry. "
		          "`height` is signed and bottom-up, which is the field a "
		          "hand-written vector is most likely to agree with the "
		          "schema about and both be wrong."),
	),
)

#: A way to make each schema lie, for the test that requires the comparison to
#: be capable of disagreeing (invariant 97). Each is a pair of adjacent members
#: swapped: the fields stay, the offsets move, and any oracle actually reading
#: bytes must notice. An oracle with no entry here is one nobody has shown can
#: fail.
LIES = {
	# The serial and the sequence number: each page keeps its place and
	# reads the other's number.
	# A section's address and its size in memory: the table keeps its shape
	# and each reads the other's number.
	"pe": ("\tu32  virtual_size;\n\tu32  virtual_address;",
	       "\tu32  virtual_address;\n\tu32  virtual_size;"),
	"ogg": ("\t\tu32 serial;\n\t\tu32 sequence;",
	        "\t\tu32 sequence;\n\t\tu32 serial;"),
	# The scrambling and adaptation-control bits: every packet chooses its
	# arm from the bits beside the right ones.
	"mpegts": ("\tu2   scrambling;\n\tu2   adaptation_control;",
	           "\tu2   adaptation_control;\n\tu2   scrambling;"),
	# The timestamp's two halves: every packet keeps its place and its
	# length, and every time moves by 2^32 microseconds.
	"pcapng": ("\tu32 timestamp_high;\n\tu32 timestamp_low;",
	           "\tu32 timestamp_low;\n\tu32 timestamp_high;"),
	# FNAME and FEXTRA: a named member's name is read as an extra field's
	# length and bytes, and the deflate stream lands somewhere else.
	"gzip": ("\tbit  fname;\n\tbit  fextra;", "\tbit  fextra;\n\tbit  fname;"),
	# The final bit and the reserved ones: fin is read from rsv3, which is
	# zero in every frame, and a set fin lands in a must-be-zero field.
	"websocket": ("\tbit            fin;\n\treserved u3    [must_be_zero];",
	              "\treserved u3    [must_be_zero];\n\tbit            fin;"),
	# The size and the type: two u32s, so the header keeps its eight bytes
	# and each box is measured by its type's four characters instead.
	"isobmff": ("\tu32 size;\n\tu32 kind;",
	            "\tu32 kind;\n\tu32 size;"),
	# Two u64s, so the section header keeps its size and only where each
	# section is and how long trade places.
	"elf": ("\tu64 offset;      // where its bytes start in the file\n"
	        "\tu64 size;",
	        "\tu64 size;\n"
	        "\tu64 offset;      // where its bytes start in the file"),
	# The two sizes, which a deflated entry makes differ.
	"zip": ("\tu32 compressed;\n\tu32 uncompressed;",
	        "\tu32 uncompressed;\n\tu32 compressed;"),
	# The kept and the original length: equal for two records and not for
	# the two editcap cut, so the swap reads 60 bytes where 40 are kept.
	"pcap": ("\tu32  incl_len;\n\tu32  orig_len;",
	         "\tu32  orig_len;\n\tu32  incl_len;"),
	# The CRCs and the offsets: two runs of one width and one count, so the
	# layout still measures the same and only the facts trade places.
	"gitidx": ("\tu32 crc32[count];\n\tu32 offsets[count];",
	           "\tu32 offsets[count];\n\tu32 crc32[count];"),
	"bmp": ("\ti32          width;\n\ti32          height;",
	        "\ti32          height;\n\ti32          width;"),
	"bmp-file": ("\ti32          width;\n\ti32          height;",
	             "\ti32          height;\n\ti32          width;"),
	# Not a swap of two like-sized fields: `magic` is a u16 and `ifd_offset`
	# a u32, so exchanging them moves both and the header still measures
	# eight bytes, which is what `require size(tiff_header) == 8` insists on.
	# The byte order still resolves -- the marker has not moved -- so an
	# oracle comparing only that would not notice. `direntries` is what does.
	# `tiff_file`'s, which is what the oracle reads since it describes the
	# directory (26.968): the swapped offset puts the directory elsewhere.
	"tiff":    ("\tu16                      magic       [must_eq = 42];\n"
	            "\tu32                      ifd_offset;",
	            "\tu32                      ifd_offset;\n"
	            "\tu16                      magic       [must_eq = 42];"),
	"tiff-be": ("\tu16                      magic       [must_eq = 42];\n"
	            "\tu32                      ifd_offset;",
	            "\tu32                      ifd_offset;\n"
	            "\tu16                      magic       [must_eq = 42];"),
	"ethernet": ("\tmac_address  destination;\n\tmac_address  source;",
	             "\tmac_address  source;\n\tmac_address  destination;"),
	# Two u16s, so the layout keeps its size and only the values move -- the
	# mutation has to be one the schema still compiles under, or the test
	# would be proving the parser rejects nonsense rather than proving the
	# oracle compares bytes.
	# Swapping `length` and `unit_id` moves the length field by a byte and
	# changes its width, so the frame walk lands in the wrong place -- which
	# is exactly the arithmetic this oracle exists to check.
	# Two four-bit fields in one byte: swapping them keeps every offset and
	# reads the flags nibble as the packet kind.
	"mqtt": ("\tcontrol_kind      kind;                         // 2.2.1\n"
	         "\tu4                flags;                        // 2.2.2",
	         "\tu4                flags;                        // 2.2.2\n"
	         "\tcontrol_kind      kind;                         // 2.2.1"),
	"mqtt5": ("\tcontrol_kind kind;\n\tu4           flags;",
	          "\tu4           flags;\n\tcontrol_kind kind;"),
	"opentype": ("\ti16  ascender;\n\ti16  descender;",
	             "\ti16  descender;\n\ti16  ascender;"),
	# Every message translated back.
	"gettext": ("\tu32  originals_offset;\n\tu32  translations_offset;\n"
	            "\tu32  hash_size;",
	            "\tu32  translations_offset;\n\tu32  originals_offset;\n"
	            "\tu32  hash_size;"),
	"tzif": ("\tu8   isdst           [max = 1];\n\tu8   idx;",
	         "\tu8   idx;\n\tu8   isdst           [max = 1];"),
	# A list read into its neighbour's name.
	"ssh": ("\tname_list kex;\n\tname_list host_key;",
	        "\tname_list host_key;\n\tname_list kex;"),
	"modbus": ("\tu16  length       [min = 2, max = 254]; // unit + PDU, 1 + 253 at most\n"
	           "\tu8   unit_id;",
	           "\tu8   unit_id;\n"
	           "\tu16  length       [min = 2, max = 254]; // unit + PDU, 1 + 253 at most"),
	"udp": ("\t\tu16  source_port;\n\t\tu16  destination_port;",
	        "\t\tu16  destination_port;\n\t\tu16  source_port;"),
	"tcp": ("\t\tu32       sequence;\n\t\tu32       acknowledgement;",
	        "\t\tu32       acknowledgement;\n\t\tu32       sequence;"),
	"dns": ("\tu16           question_count;\n\tu16           answer_count;",
	        "\tu16           answer_count;\n\tu16           question_count;"),
	"ipv4": ("\t\tu16       total_length;\n\t\tu16       identification;",
	         "\t\tu16       identification;\n\t\tu16       total_length;"),
	"icmp": ("\t\ticmp_type  type;\n\t\tu8         code;",
	         "\t\tu8         code;\n\t\ticmp_type  type;"),
	"arp": ("\thardware_type  hardware_type    [must_eq = hardware_type.ethernet];\n"
	        "\tu16           protocol_type    [must_eq = 0x0800];",
	        "\tu16           protocol_type    [must_eq = 0x0800];\n"
	        "\thardware_type  hardware_type    [must_eq = hardware_type.ethernet];"),
}

#: How to drive each oracle. Kept beside `ORACLES` rather than in it so the
#: dataclass stays data.
DRIVERS = {
	"json": (json_corpus, json_says, json_situ),
	"id3":  (id3_corpus, id3_says, id3_situ),
	"cpio": (cpio_corpus, cpio_says, cpio_situ),
	"ustar": (ustar_corpus, ustar_says, ustar_situ),
	"bmp":  (bmp_corpus, bmp_says, bmp_situ),
	"protobuf": (proto_corpus, proto_says, proto_situ),
	"elf":  (elf_corpus, elf_says, elf_situ),
	"zip":  (zip_corpus, zip_says, zip_situ),
	"isobmff": (isobmff_corpus, isobmff_says, isobmff_situ),
	"websocket": (websocket_corpus, websocket_says, websocket_situ),
	"gzip": (gzip_corpus, gzip_says, gzip_situ),
	"pcapng": (pcapng_corpus, pcapng_says, pcapng_situ),
	"mpegts": (mpegts_corpus, mpegts_says, mpegts_situ),
	"ogg": (ogg_corpus, ogg_says, ogg_situ),
	"pe": (pe_corpus, pe_says, pe_situ),
	"sqlite":   (sqlite_corpus, sqlite_says, sqlite_situ),
	"bmp-file": (bmp_corpus, file_says, file_situ),
	"pcap":     (pcap_corpus, pcap_says, pcap_situ),
	"gitidx":   (gitidx_corpus, gitidx_says, gitidx_situ),
	"png":      (png_corpus, png_says, png_situ),
	"tiff":     (tiff_corpus_little, tiff_says, tiff_situ),
	"tiff-be":  (tiff_corpus_big, tiff_says, tiff_situ),
	"modbus":   (modbus_corpus, modbus_says, modbus_situ),
	"mqtt":     (mqtt_corpus, mqtt_says, mqtt_situ),
	"mqtt5":    (mqtt5_corpus, mqtt5_says, mqtt5_situ),
	"opentype": (opentype_corpus, opentype_says, opentype_situ),
	"gettext":  (gettext_corpus, gettext_says, gettext_situ),
	"tzif":     (tzif_corpus, tzif_says, tzif_situ),
	"ssh":      (ssh_corpus, ssh_says, ssh_situ),
	"ethernet": (eth_corpus, eth_says, eth_situ),
	"arp":      (eth_corpus, arp_says, arp_situ),
	# From the udp capture rather than the `ip` one: `randpkt -t ip` fills the
	# header with noise, so tshark reports `ip.version` and gives up, and the
	# comparison filters to nothing. The udp generator emits a well-formed IP
	# header underneath -- the corpus still comes from randpkt, and the layer
	# under test is still IPv4.
	"ipv4": (lambda tmp: _randpkt(tmp, "udp").read_bytes(),
	         _reader("ip", IPV4_FIELDS, 20),
	         _situ_reader("ip", IPV4_FIELDS, "ipv4_header", _ipv4_read, 20)),
	"icmp": (lambda tmp: _randpkt(tmp, "icmp").read_bytes(),
	         _reader("icmp", ICMP_FIELDS, 8),
	         _situ_reader("icmp", ICMP_FIELDS, "icmp_message",
	                      lambda v: {"type": int(v.type),
	                                 "code": int(v.code)}, 8)),
	"udp":  (lambda tmp: _randpkt(tmp, "udp").read_bytes(),
	         _reader("udp", UDP_FIELDS, 8),
	         _situ_reader("udp", UDP_FIELDS, "udp_header",
	                      lambda v: {"source_port": int(v.source_port),
	                                 "destination_port": int(v.destination_port),
	                                 "length": int(v.length)}, 8)),
	"tcp":  (lambda tmp: _randpkt(tmp, "tcp").read_bytes(),
	         _reader("tcp", TCP_FIELDS, 20),
	         _situ_reader("tcp", TCP_FIELDS, "tcp_header",
	                      lambda v: {"source_port": int(v.source_port),
	                                 "destination_port": int(v.destination_port),
	                                 "sequence": int(v.sequence),
	                                 "acknowledgement": int(v.acknowledgement)}, 20)),
	"dns":  (lambda tmp: _randpkt(tmp, "dns").read_bytes(),
	         _reader("dns", DNS_FIELDS, 12),
	         _situ_reader("dns", DNS_FIELDS, "dns_header",
	                      lambda v: {"id": int(v.id),
	                                 "question_count": int(v.question_count),
	                                 "answer_count": int(v.answer_count),
	                                 "authority_count": int(v.authority_count),
	                                 "additional_count": int(v.additional_count)}, 12)),
}

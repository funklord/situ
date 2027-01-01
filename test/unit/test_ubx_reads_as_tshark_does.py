"""`example/ubx`: messages drawn at random, and what tshark says of them.

The payloads are random bytes under the count each message states, so every
field takes values no receiver would send; and two sums that are right, or
have a bit wrong.
"""

from __future__ import annotations

import importlib.util
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[2]
HAVE = shutil.which("tshark") is not None and shutil.which("text2pcap") is not None

#: Each message's arm, the bytes before its records and of one, where its
#: count stands, and each member beside the last word of tshark's name for it.
MESSAGES: dict[int, tuple[str, str, int, int, int, str, str]] = {
	0x0101: ("position", "nav.posecef", 20, 0, 0,
	         "time_of_week itow x ecefx y ecefy z ecefz accuracy pacc",
	         ""),
	0x0104: ("dilutions", "nav.dop", 18, 0, 0,
	         "time_of_week itow geometric gdop position pdop time tdop"
	         " vertical vdop horizontal hdop northing ndop easting edop",
	         ""),
	0x0107: ("solved", "nav.pvt", 92, 0, 0,
	         "time_of_week itow year year month month day day hour hour"
	         " minute min second sec date_valid valid.validdate time_valid"
	         " valid.validtime fully_resolved valid.fullyresolved"
	         " magnetic_valid valid.validmag time_accuracy tacc nanosecond"
	         " nano kind fixtype fix_ok flags.gnssfixok differential"
	         " flags.diffsoln power_state flags.psmstate heading_valid"
	         " flags.headvehvalid confirmed_available flags2.confirmedavai"
	         " date_confirmed flags2.confirmeddate time_confirmed"
	         " flags2.confirmedtime satellites numsv longitude lon latitude"
	         " lat height height height_sea hmsl horizontal_accuracy hacc"
	         " vertical_accuracy vacc north veln east vele down veld"
	         " ground_speed gspeed heading_motion headmot speed_accuracy sacc"
	         " heading_accuracy headacc dilution pdop place_invalid"
	         " invalidllh correction_age lastcorrectionage heading_vehicle"
	         " headveh declination magdec declination_accuracy magacc",
	         ""),
	0x0109: ("travelled", "nav.odo", 20, 0, 0,
	         "version version time_of_week itow distance distance total"
	         " totaldistance deviation distancestd",
	         ""),
	0x0111: ("velocity", "nav.velecef", 20, 0, 0,
	         "time_of_week itow x ecefvx y ecefvy z ecefvz accuracy sacc",
	         ""),
	0x0120: ("gps", "nav.timegps", 16, 0, 0,
	         "time_of_week itow nanosecond ftow week week leap_seconds leaps"
	         " time_valid valid.towvalid week_valid valid.weekvalid"
	         " leap_valid valid.leapsvalid accuracy tacc",
	         ""),
	0x0121: ("utc", "nav.timeutc", 20, 0, 0,
	         "time_of_week itow accuracy tacc nanosecond nano year year"
	         " month month day day hour hour minute min second sec time_valid"
	         " valid.validtow week_valid valid.validwkn utc_valid"
	         " valid.validutc standard valid.utcstandard",
	         ""),
	0x0132: ("corrected", "nav.sbas", 12, 12, 8,
	         "time_of_week itow satellite geo mode mode system sys services"
	         " service count cnt",
	         "satellite sv_id flags flags deviation udre system sv_sys"
	         " services sv_service pseudorange prc ionosphere ic"),
	0x0135: ("seen", "nav.sat", 8, 12, 5,
	         "time_of_week itow version version count num_svs",
	         "gnss gnss_id number sv_id strength cn0 elevation elev azimuth"
	         " azim residual pr_res quality flags.quality_ind used"
	         " flags.sv_used health flags.health corrected flags.diff_corr"
	         " smoothed flags.smoothed orbit flags.orbit_src ephemeris"
	         " flags.eph_avail almanac flags.alm_avail"),
	# Its signal, frequency and channel tshark shows for some versions alone.
	0x0213: ("sent", "rxm.sfrbx", 8, 4, 4,
	         "gnss gnssid number svid count numwords version version",
	         ""),
	0x0215: ("measured", "rxm.rawx", 16, 32, 11,
	         "received rcvtow week week leap_seconds leaps count nummeas"
	         " leap_known recstat.leapsec clock_reset recstat.clkreset"
	         " version version",
	         "pseudorange prmes carrier_phase cpmes doppler domes gnss"
	         " gnssid number svid signal sigid frequency freqid locked"
	         " locktime strength cn0 pseudorange_deviation prstdev"
	         " phase_deviation cpstdev doppler_deviation dostdev"
	         " pseudorange_valid trkstat.prvalid phase_valid trkstat.cpvalid"
	         " half_cycle trkstat.halfcyc half_cycle_subtracted"
	         " trkstat.subhalfcyc"),
	0x0500: ("refused", "ack.nak", 2, 0, 0,
	         "of msg_class_id",
	         ""),
	0x0501: ("accepted", "ack.ack", 2, 0, 0,
	         "of msg_class_id",
	         ""),
	0x063E: ("gnss", "cfg.gnss", 4, 8, 3,
	         "version version channels numtrkchhw channels_used numtrkchuse"
	         " count numconfigblocks",
	         "gnss gnssid reserved_channels restrkch most_channels maxtrkch"
	         " enabled enabled signals sigcfgmask"),
}


@pytest.fixture(scope="module")
def ubx(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("ubx")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(ROOT / "example/ubx/ubx.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location("ubx_read", where / "ubx.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		setattr(module, "runtime", sys.modules["situ_runtime"])
	finally:
		sys.path.remove(str(where))
	return module


def framed(kind: int, body: bytes) -> bytes:
	data = struct.pack(">H", kind) + struct.pack("<H", len(body)) + body
	one = two = 0
	for byte in data:
		one = (one + byte) % 256
		two = (two + one) % 256
	return b"\xb5\x62" + data + bytes((one, two))


def message(draw: random.Random, kind: int) -> bytes:
	_, _, head, each, at, _, _ = MESSAGES[kind]
	body = bytearray(draw.randbytes(head))
	if each:
		body[at] = draw.randrange(5)
		if kind == 0x0213:		# tshark reads some systems' words further
			body[0] = 3
		if kind == 0x0215:		# numbers, which random bytes may not be
			body[:8] = struct.pack("<d", draw.uniform(0, 604800))
		for _ in range(body[at]):
			one = bytearray(draw.randbytes(each))
			if kind == 0x0215:
				one[:20] = struct.pack("<ddf", draw.uniform(0, 1e8),
				                       draw.uniform(-1e9, 1e9),
				                       draw.uniform(-5000, 5000))
			body += one
	data = framed(kind, bytes(body))
	if draw.random() < .2:
		at    = draw.randrange(len(data) - 2, len(data))
		data  = data[:at] + bytes((data[at] ^ 1 << draw.randrange(8),)) \
			+ data[at + 1:]
	return data


def told_by_tshark(messages: list[bytes], tmp: Path
		) -> list[dict[str, list[tuple[str, str]]]]:
	dump = tmp / "u.od"
	dump.write_text("\n".join(
		"".join(f"{at:06x} {data[at:at + 16].hex(' ')}\n"
		        for at in range(0, len(data), 16)) for data in messages))
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump),
	                str(tmp / "u.pcap")], check=True, timeout=60)
	said = ElementTree.fromstring(subprocess.run(
		["tshark", "-r", str(tmp / "u.pcap"), "-T", "pdml", "-o",
		 'uat:user_dlts:"User 0 (DLT=147)","ubx","0","","0",""'],
		capture_output=True, text=True, check=True, timeout=120).stdout)
	every = []
	for one in said.iter("packet"):
		found: dict[str, list[tuple[str, str]]] = {}
		for field in one.iter("field"):
			found.setdefault(field.get("name", ""), []).append(
				(field.get("show", ""), field.get("showname", "")))
		every.append(found)
	return every


def told_by_situ(view: Any) -> dict[str, list[Any]]:
	arm, lead, _, each, _, head, records = MESSAGES[int(view.kind)]
	held: dict[str, list[Any]] = {}

	def say(holder: Any, names: str) -> None:
		mine = names.split()
		for name, theirs in zip(mine[::2], mine[1::2]):
			held.setdefault(f"ubx.{lead}.{theirs}", []).append(
				getattr(holder, name))

	body = getattr(view, f"body_{arm}")
	say(body, head)
	if records:
		assert body.each_count == body.count
		for at in range(body.each_count):
			say(body.each(at), records)
	return held


@pytest.mark.skipif(not HAVE, reason="no tshark and text2pcap")
def test_situ_reads_what_tshark_reads(ubx: Any, tmp_path: Path) -> None:
	draw     = random.Random(8)
	messages = [message(draw, kind) for kind in MESSAGES for _ in range(12)]
	theirs   = told_by_tshark(messages, tmp_path)
	assert len(theirs) == len(messages)
	seen: dict[str, int] = {}
	wrong = 0
	for data, said in zip(messages, theirs):
		view = ubx.frame.at(ubx.runtime.Message(data), 0, len(data))
		view.validate()
		try:
			view.sums_check()
			right = True
		except ubx.runtime.ChecksumError:
			right = False
			wrong += 1
		assert ("[correct]" in said["ubx.checksum"][0][1]) == right, data.hex()
		for name, values in told_by_situ(view).items():
			told = said.get(name, [])
			if ".rawx.trkstat." in name:
				# tshark 4.4 reads every record's from the first one.
				values, told = values[:1], told[:1]
			assert len(told) == len(values), (name, data.hex(), told, values)
			for (show, _), value in zip(told, values):
				if isinstance(value, float):
					assert float(show) == pytest.approx(value, rel=1e-5), name
				else:
					number = {"True": 1, "False": 0}.get(show)
					assert (int(show, 0) if number is None else number) \
						== int(value), (name, data.hex(), show)
			seen[name] = seen.get(name, 0) + len(values)
	assert 20 < wrong < 60
	assert len(seen) > 120 and sum(seen.values()) > 2000, (
		len(seen), sum(seen.values()))


def test_a_message_of_another_length_is_refused(ubx: Any) -> None:
	for kind, body in ((0x0501, b"\x06"),			# shorter than its arm
	                   (0x0135, bytes(5) + b"\x02" + bytes(14))):	# one of two
		data = framed(kind, body)
		with pytest.raises(ubx.runtime.SituError):
			ubx.frame.at(ubx.runtime.Message(data), 0, len(data)).validate()

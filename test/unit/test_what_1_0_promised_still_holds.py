"""A schema written for 1.0 still builds, and reads the same, in every
language (26.1409).

`test/compat/1.0.json.xz` is what 1.0 shipped, recorded by its own compiler:
every schema it came with, what each language's generated code declared, and
what every accessor answered about every vector. Here today's `situc` is given
those schemas, not the tree's, and held to all three, and to what they cost
to build (`test/compat/cost.json`, which `record.py --cost` writes).

The other languages' answers are held through Python's: that the four and the
walkers agree today is what the differential suites are for.

A difference is either a fault here or a break of what 1.x aims to keep,
made on purpose: README, *Distribution and the packed image*, which says the
four are an aim and not yet a promise (holder, 2026-12-13). A break goes in
`CHANGELOG.md`, and is named in `CHANGED` below with its record.
"""

from __future__ import annotations

import json
import lzma
import re
import sys
from pathlib import Path

import pytest

from situc.wire import compare, render_verdict
from situc.cli import main

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "test/compat"))

import surface							# noqa: E402

with lzma.open(ROOT / "test/compat/1.0.json.xz", "rt", encoding="utf-8") as held:
	SHIPPED = json.load(held)
SCHEMAS = sorted(SHIPPED["schemas"])
COST    = json.loads((ROOT / "test/compat/cost.json").read_text())

#: By schema: what 1.0 declared or answered that is otherwise now, and why.
_ONLY_ITS_END = ("which authenticator an NTP datagram ends with, only its end "
                 "says: at 48 bytes it was called whole (26.1541)")
CHANGED: dict[str, dict[str, str]] = {
	"example/ntp/ntp.situ": dict.fromkeys((
		'extern "" / static inline situ_err_t situ_ntp_datagram_required('
		"const uint8_t*data,uint32_t have,uint32_t*need)",
		"namespace situ / class ntp_datagram / [[nodiscard]] ::situ::rt::err "
		"framed(std::uint32_t&need)const noexcept",
		"namespace situ / class ntp_datagram / [[nodiscard]] static "
		"::situ::rt::err required(const std::uint8_t*data,std::uint32_t have,"
		"std::uint32_t&need)noexcept",
		"ntp_datagram.@classmethod required(cls, data: bytes | bytearray | "
		"memoryview) -> int",
		"impl<'a>NtpDatagram<'a> / pub fn required(data:&[u8])"
		"->situ_rt::Framing"), _ONLY_ITS_END),
}


#: The builder's argument that is gone is the number the message works out.
_WORKED_OUT = "a builder asked for what an invariant says (26.2125)"
CHANGED["test/schema/edges.situ"] = dict.fromkeys((
	'extern "" / static inline situ_err_t situ_derived_build(uint8_t*situ_out,'
	"uint32_t situ_cap,uint16_t total,uint8_t a,uint32_t b,uint16_t sequence,"
	"situ_seal_fn situ_seal,void*situ_seal_ctx,uint32_t*situ_wrote)",
	"namespace situ_build / [[nodiscard]] inline ::situ::rt::err derived("
	"std::uint8_t*situ_out,std::uint32_t situ_cap,std::uint16_t total,"
	"std::uint8_t a,std::uint32_t b,std::uint16_t sequence,situ_seal_fn "
	"situ_seal,void*situ_seal_ctx,std::uint32_t&situ_wrote)noexcept",
	"build_derived(situ_out: bytearray, total: int, a: int, b: int, "
	"sequence: int, situ_seal: Callable[[Sealing], object]) -> int",
	"pub fn build_derived(situ_out:&mut [u8],total: u16,a: u8,b: u32,"
	"sequence: u16,situ_seal:&mut dyn FnMut(&mut situ_rt::Sealing<'_>)"
	"->bool,)->Result<usize>"), _WORKED_OUT)


#: A statement of 1.0 that was false and unchecked, and is refused: the build
#: is of the schema as its author has to mend it.
MENDED = {
	# A whole struct's `require` asked nothing of its members, and this
	# header's payload stands behind options of any length (26.1971).
	"example/tcp/tcp.situ": ("require absolute_static(tcp_header);",
	                         "require absolute_static(tcp_header.urgent_pointer);"),
}


def _of_the_check(declared: str) -> bool:
	"""A helper of C++'s one-pass check, which hands it the places it has
	measured so far: nobody else can, and what is measured changes with how
	an offset is worked out (26.1978)."""
	return re.search(r"\w_lifted(?:_\d+)?\(std::uint32_t e_", declared) is not None


def _arguments_in_the_view(declared: set[str]) -> set[str]:
	"""C's functions as 1.0 spelled them: a struct's arguments stand behind
	the call and every view is a `situ_view_t`.

	A break made on purpose, once, and the holder's word (26.1521): the view
	holds them now. So a function of 1.0 is kept where the same one, its
	arguments counted out and its view's name aside, is declared today."""
	plain = (re.sub(r"\bsitu_\w+_view_t\b", "situ_view_t", one)
	         for one in declared)
	return {re.sub(r",\w+ arg_\w+", "", one).replace("static inline ", "")
	        for one in plain}


def _told_the_message(declared: set[str]) -> set[str]:
	"""Today's setters that take the message, as they were before they did.

	A break made on purpose (26.1747): each of these moves another member, and
	in 1.0 it left every view acquired before it reading bytes that had
	moved. A setter that moves what follows takes the message to say so
	(12.3), as a length's always did."""
	return {re.sub(r"situ_msg_t\*msg,(situ_\w*view_t)", r"\1", one)
	        .replace("(::situ::rt::message&owner,", "(")
	        for one in declared
	        if re.search(r"_set\(situ_msg_t\*msg,| set_\w+\(::situ::rt::message&", one)}


def _annotated(declared: str) -> str:
	"""A Python signature with the types' own names: a file where a member is
	called `int` annotates with `_situ_int`, which is the same type, and one
	where it is called as a class of the file with `_situ_flags` (26.2075)."""
	return re.sub(r"\b_situ_(?=\w)", "", declared)


@pytest.fixture(scope="module")
def shipped(tmp_path_factory: pytest.TempPathFactory) -> Path:
	"""The schemas as 1.0 had them, where their imports find each other."""
	tree = tmp_path_factory.mktemp("shipped")
	for name, text in SHIPPED["files"].items():
		path = tree / name
		path.parent.mkdir(parents=True, exist_ok=True)
		if name in MENDED:
			assert text.count(MENDED[name][0]) == 1
			text = text.replace(*MENDED[name])
		path.write_text(text, encoding="utf-8")
	return tree


def test_the_record_is_of_something() -> None:
	assert SHIPPED["release"] == "v1.0"
	assert len(SCHEMAS) > 60
	assert sum(len(one["cases"]) for one in SHIPPED["schemas"].values()) > 200
	for target in surface.SUFFIXES:
		assert sum(len(one["declares"][target])
		           for one in SHIPPED["schemas"].values()) > 8000


@pytest.mark.parametrize("name", SCHEMAS, ids=lambda name: Path(name).stem)
def test_a_schema_of_1_0(name: str, shipped: Path, tmp_path: Path) -> None:
	was   = SHIPPED["schemas"][name]
	known = CHANGED.get(name, {})
	calls: dict[str, int] = {}
	now   = surface.build(ROOT, shipped / name, tmp_path, calls)

	held = _arguments_in_the_view(
		{one for one in now["c"] if re.search(r"\bsitu_\w+_view_t\b", one)})
	told = {target: _told_the_message(set(now[target])) for target in ("c", "cpp")}
	held |= _arguments_in_the_view(told["c"])
	told["python"] = {_annotated(one) for one in now["python"]}
	gone = [f"{target}: {one}" for target, names in was["declares"].items()
	        for one in names if one not in now[target] and one not in known
	        and one not in told.get(target, ())
	        and not (target == "python" and _annotated(one) in told[target])
	        and not _of_the_check(one)
	        and not (target == "c" and _arguments_in_the_view({one}) <= held)]
	assert not gone, "declared by 1.0 and not now, or not alike:\n" \
		+ "\n".join(gone[:20])

	if was["cases"]:
		answers = surface.read(ROOT / "runtime/python",
		                       tmp_path / "python" / f"{Path(name).stem}.py",
		                       was["cases"])
		moved = [line for case, reading in was["answers"].items()
		         for line in _moved(case, reading, answers[case], known)]
		assert not moved, "answered by 1.0 and not now:\n" \
			+ "\n".join(moved[:20])


	# What the build costs, in calls: two commits made radiotap's seven times
	# as dear and it read as a machine under load (26.1405).
	dearer = {target: f"{COST[name][target]} -> {spent}"
	          for target, spent in calls.items()
	          if spent > 1.5 * COST[name][target] + 200_000}
	assert not dearer, f"calls to build {name}, where test/compat/cost.json" \
		f" has fewer: {dearer}"


def _moved(where: str, was: object, now: object,
		known: dict[str, str]) -> list[str]:
	"""Each accessor of 1.0 that answers otherwise. One more is none."""
	if isinstance(was, dict) and isinstance(now, dict):
		return [line for name, held in was.items()
		        for line in _moved(f"{where}.{name}", held,
		                           now.get(name, "nothing"), known)]
	if isinstance(was, list) and isinstance(now, list) and len(was) == len(now):
		return [line for at, held in enumerate(was)
		        for line in _moved(f"{where}[{at}]", held, now[at], known)]
	if was == now or where.partition(" ")[2] in known:
		return []
	return [f"{where}: {was!r} -> {now!r}"]

#: A contract whose lines are of another form now, and how many of them.
#: `--check` names each, and the file is written again once.
RESTATED = {
	# An arm that is `opaque` read `error` in a signature (26.2032).
	"test/schema/edges.situ": (2, "a signature from before situc 1.26 said"),
}


@pytest.mark.parametrize(
	"name", [one for one in SCHEMAS if f"{one}.wire" in SHIPPED["files"]],
	ids=lambda name: Path(name).stem)
def test_its_wire_contract_is_current(name: str, shipped: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	lines, why = RESTATED.get(name, (0, ""))
	code = main(["wire", str(shipped / name), "--check"])
	said = capsys.readouterr().out
	assert code == (1 if lines else 0), said
	if lines:
		assert f"0 breaking, {lines} compatible" in said \
			and said.count(why) == lines, said


def test_a_difference_is_seen(shipped: Path, tmp_path: Path) -> None:
	"""The three comparisons, each over a schema changed so as to fail it."""
	name  = "example/udp/udp.situ"
	was   = SHIPPED["schemas"][name]
	plain = SHIPPED["files"][name]
	other = tmp_path / "udp.situ"

	renamed = plain.replace("destination_port", "target_port")
	assert renamed != plain
	other.write_text(renamed)
	now = surface.build(ROOT, other, tmp_path / "renamed")
	for target, names in was["declares"].items():
		assert any("destination" in one for one in set(names) - now[target]), target

	swapped = plain.replace("endian big", "endian little")
	assert swapped != plain
	other.write_text(swapped)
	surface.build(ROOT, other, tmp_path / "swapped")
	answers = surface.read(ROOT / "runtime/python",
	                       tmp_path / "swapped/python/udp.py", was["cases"])
	assert any(_moved(case, reading, answers[case], {})
	           for case, reading in was["answers"].items())

	contract = SHIPPED["files"][f"{name}.wire"]
	verdict  = compare(contract, contract.replace(" big", " little"))
	assert verdict.breaking, render_verdict(verdict)

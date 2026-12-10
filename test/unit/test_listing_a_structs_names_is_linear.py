"""Which names an expression may use is answered in one pass over a struct.

`readable_names` asked of each dotted name whether a read of it goes through
the nested struct, and each answer built a table of every member, so a list of
n names looked at n * n of them. The backends ask for the list each time an
expression is spelled: `example/radiotap` took 317 s of CPU to build where it
had taken 42 (26.1405).

Counted and not timed: a wall-clock bound fails on a loaded machine, which is
what the first timeouts were taken for.
"""

from __future__ import annotations

import pytest

from situc import traverse
from situc.layout import Placement, solve
from situc.parser import parse_text
from situc.resolve import ResolvedStruct, resolve


def _resolved(members: int) -> ResolvedStruct:
	fields = "".join(f"\tu8 f{i};\n" for i in range(members))
	schema = parse_text(
		"target buffer;\nendian big;\n"
		f"struct held {{\n{fields}}}\n"
		"struct rec {\n\theld h;\n\tu8 data[h.f0];\n}\n", "t.situ")
	return resolve(schema, solve(schema)).structs["rec"]


def _names_looked_at(monkeypatch: pytest.MonkeyPatch, members: int,
		source: str | None) -> tuple[int, int]:
	"""How many member names one answer reads, and how long the answer is."""
	struct = _resolved(members)
	looked = 0
	plain = traverse.local_name

	def counted(of: ResolvedStruct, placement: Placement) -> str:
		nonlocal looked
		looked += 1
		return plain(of, placement)

	with monkeypatch.context() as patch:
		patch.setattr(traverse, "local_name", counted)
		found = traverse.readable_names(struct) if source is None \
			else traverse.fields_named(struct, source)
	return looked, len(found)


@pytest.mark.parametrize("source", [None, "h.f1 + h.f2"])
def test_twice_the_members_is_twice_the_work(
		monkeypatch: pytest.MonkeyPatch, source: str | None) -> None:
	small, few = _names_looked_at(monkeypatch, 40, source)
	large, many = _names_looked_at(monkeypatch, 80, source)
	if source is None:
		# Every nested name is in the list, or nothing was asked of them.
		assert few >= 40 and many >= 80
	else:
		assert few == many == 2
	assert large < 2.5 * small, (
		f"{small} names looked at for 40 members and {large} for 80")


def test_the_second_question_does_not_list_them_again(
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""A selector is spelled thousands of times over one struct."""
	struct = _resolved(80)
	first  = traverse.readable_by_name(struct)

	def refused(of: ResolvedStruct, placement: Placement) -> bool:
		raise AssertionError(f"{placement.path} was asked about again")

	monkeypatch.setattr(traverse, "_is_readable", refused)
	assert traverse.readable_by_name(struct) is first
	assert len(traverse.readable_names(struct)) == len(first)
	assert [held.path for held in traverse.fields_named(struct, "h.f1")] \
		== ["rec.h.f1"]

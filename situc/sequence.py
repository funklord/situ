"""Hold a trace of register accesses to the schema's sequences (26.1265).

A register says what its bits mean; nothing said in what order a driver
may touch them, and that order is what keeps openmlx4's card from being
bricked -- take the flash semaphore, write the gateway address and the
command with BUSY, poll BUSY clear within a bound, read the data, release.
A `sequence` declares it, and this holds a trace to it: one access a line,
`R <address> <value>` or `W <address> <value>`, in hex, recorded by the
consumer's own simulator, so no situ code runs in the consumer.

The model, which the record states and the tests hold:

- Each step takes one access or a bounded run of them. `lock R` reads R
  until a read returns 0 (the test-and-set of 26.1258); `poll R [f = v]
  max N` reads R until the fields read those values, N reads at most;
  `unlock R` writes 0; `write R [f = v]` writes with those fields;
  `read R` reads once.
- A register some sequence names is GOVERNED: every access to it must be
  a step of an instance of a sequence. One outside any instance, or one
  no live instance can take, is reported. Accesses to other registers are
  not this check's business and pass.
- An instance starts at an access a sequence's first step takes. Several
  sequences sharing a beginning are followed side by side, and the first
  to complete is the one the trace performed; the trace ending inside an
  instance is reported.
- Values are the register's value as the program reads and writes it --
  after the byte order of 26.1257, so a field is the same bits the
  generated accessors read.
"""

from __future__ import annotations

from dataclasses import dataclass

from situc import ast
from situc.resolve import ResolvedSchema

__all__ = ["Access", "check", "parse_trace"]


@dataclass(frozen=True)
class Access:
	"""One line of a trace."""

	line: int
	write: bool
	address: int
	value: int


@dataclass(frozen=True)
class Register:
	name: str
	address: int
	#: field -> (lowest bit, width), numbered as the datasheet numbers them.
	fields: dict[str, tuple[int, int]]

	def field(self, value: int, name: str) -> int:
		low, wide = self.fields[name]
		return (value >> low) & ((1 << wide) - 1)


class TraceError(ValueError):
	"""A trace line that is not `R|W <address> <value>`."""


def parse_trace(text: str) -> list[Access]:
	"""The accesses in a trace, skipping blank lines and `#` comments."""
	found = []
	for number, line in enumerate(text.splitlines(), 1):
		words = line.split("#", 1)[0].split()
		if not words:
			continue
		if len(words) != 3 or words[0].upper() not in ("R", "W"):
			raise TraceError(f"line {number}: expected `R|W <address> "
			                 f"<value>`, found {line.strip()!r}")
		try:
			address, value = int(words[1], 16), int(words[2], 16)
		except ValueError:
			raise TraceError(f"line {number}: address and value are hex, "
			                 f"found {line.strip()!r}") from None
		found.append(Access(number, words[0].upper() == "W", address, value))
	return found


def registers(schema: ast.Schema,
		resolved: ResolvedSchema) -> dict[str, Register]:
	"""Every register with an address, its fields by bit."""
	found = {}
	for name, struct in resolved.structs.items():
		info = struct.layout.register
		if info is None or info.address is None:
			continue
		fields = {}
		for entry in struct.entries:
			placement = entry.placement
			if placement.offset_bits is None or placement.size_bits is None:
				continue
			low = placement.offset_bits
			if placement.bit_order is ast.BitOrder.MSB_FIRST:
				low = info.width - placement.offset_bits - placement.size_bits
			fields[placement.name] = (low, placement.size_bits)
		found[name] = Register(name, info.address, fields)
	return found


def _describe(step: ast.SequenceStep) -> str:
	fields = ", ".join(f"{name} = {value}" for name, value in step.fields)
	bound = f" max {step.bound}" if step.bound is not None else ""
	return f"{step.action} {step.register}" + (f" [{fields}]" if fields
	                                           else "") + bound


def _takes(step: ast.SequenceStep, held: Register,
		access: Access) -> str | None:
	"""Whether `step` takes `access`: "stay" where the step goes on,
	"advance" where the access finishes it, None where it is no part of
	it."""
	if access.address != held.address:
		return None
	matches = all(held.field(access.value, name) == value
	              for name, value in step.fields)
	if step.action == "lock":
		if access.write:
			return None
		return "advance" if access.value == 0 else "stay"
	if step.action == "unlock":
		return "advance" if access.write and access.value == 0 else None
	if step.action == "write":
		return "advance" if access.write and matches else None
	if step.action == "read":
		return None if access.write else "advance"
	# poll
	if access.write:
		return None
	return "advance" if matches else "stay"


def check(schema: ast.Schema, resolved: ResolvedSchema,
		accesses: list[Access]) -> tuple[list[str], int]:
	"""What in the trace breaks a sequence, and how many instances it
	completed."""
	held = registers(schema, resolved)
	sequences = schema.sequences()
	governed = {held[step.register].address for sequence in sequences
	            for step in sequence.steps if step.register in held}
	problems: list[str] = []
	completed = 0
	#: (sequence, step, reads the current step has taken)
	live: list[tuple[int, int, int]] = []

	def advance(candidates: list[tuple[int, int, int]],
			access: Access) -> tuple[list[tuple[int, int, int]], str | None]:
		moved = []
		why = None
		for which, at, taken in candidates:
			step = sequences[which].steps[at]
			said = _takes(step, held[step.register], access)
			if said == "stay":
				if step.bound is not None and taken + 1 >= step.bound:
					why = (f"`{sequences[which].name}`: {_describe(step)} "
					       f"ran past its bound")
					continue
				moved.append((which, at, taken + 1))
			elif said == "advance":
				moved.append((which, at + 1, 0))
			elif why is None:
				why = (f"`{sequences[which].name}` expected "
				       f"{_describe(step)}")
		return moved, why

	def name_of(access: Access) -> str:
		return next((one.name for one in held.values()
		             if one.address == access.address),
		            f"{access.address:#x}")

	for access in accesses:
		if access.address not in governed:
			continue
		kind = "write" if access.write else "read"
		if live:
			live, why = advance(live, access)
			if not live:
				problems.append(f"line {access.line}: {kind} of "
				                f"`{name_of(access)}` ({access.value:#x}): "
				                f"{why}")
				continue
		else:
			starts = [(which, 0, 0) for which in range(len(sequences))]
			live, _ = advance(starts, access)
			if not live:
				problems.append(f"line {access.line}: {kind} of "
				                f"`{name_of(access)}` ({access.value:#x}) "
				                "outside any sequence")
				continue
		if any(at == len(sequences[which].steps) for which, at, _ in live):
			completed += 1
			live = []
	for which, at, _ in live[:1]:
		problems.append(f"the trace ends inside `{sequences[which].name}`, "
		                f"before {_describe(sequences[which].steps[at])}")
	return problems, completed

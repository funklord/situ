"""The expression bytecode, evaluated.

Section 10's language is total -- no calls, no recursion, no iteration, no
floating point -- so this is a loop over a switch with no jumps and no way to
not terminate: the program counter only ever advances, so a program's length
is its own bound. That property is the whole argument for shipping an
evaluator to a device, and it is a property of the language rather than of
this implementation.

It is also why nothing here needs a step limit. A guard that cannot fire is
worse than no guard, because it suggests the danger it does not address.
"""

from __future__ import annotations

import struct as _struct
from collections.abc import Callable

#: Opcodes, matching `situc/pack.py`. Two copies of one table is exactly what
#: the image exists to avoid -- but the compiler must not import the walker
#: (0026), and the walker must not import the compiler, or the fifth column
#: would be comparing a backend against itself. So the numbers are repeated
#: here on purpose and `test_the_opcodes_match_the_packer` reads both files
#: and fails when they drift.
END, PUSH, FIELD, REMAINING, SIZE, OFFSET, COUNT = range(7)
#: `sum(lens)`: a run's elements added (26.896).
SUM = 10
#: `offset(s)` of a `when`'s own struct: where the frame being walked starts
#: in the message (26.1045). Ambient, like `REMAINING`.
HERE = 11
#: Only relation programs carry this (26.95). A relation's two
#: parameters are usually the same struct, so a placement index alone
#: does not say which message to read it out of; the operand is a
#: parameter byte and then the index.
ARG_FIELD = 7
#: `FIELD` plus the byte offset the referenced field's struct sits at in the
#: frame being walked. A placement's own offset is within its own struct, so
#: a field of a nested struct needs the nesting offset as well -- without it
#: the read lands at the right offset of the wrong struct, which is right
#: only where the nested struct is at offset 0 (26.184).
FIELD_IN = 8
#: `FIELD_IN` for a struct at a dynamic offset: the member holding it, the
#: field, and the field's struct's static base inside it. The member's
#: offset is measured at walk time and added to the base (26.1178).
FIELD_AT = 0x1C
#: A base, popped, to where a member of the struct there sits; and to the
#: field there (26.1393).
OFFSET_IN, FIELD_FROM = 0x1E, 0x1F
#: The raw tag of the `tlv` item being measured (section 9.5). Ambient, the
#: way `REMAINING` is: a selector is arithmetic over the tag -- protobuf's is
#: `tag & 0x7` -- and the tag is not a field anything can be addressed by, so
#: there is no placement index to load it through.
#:
#: Only a selector program carries this, and `run` refuses it where no tag
#: was supplied rather than substituting zero: a selector evaluated without
#: one would pick a rule, confidently, for an item nobody read.
TAG = 9
#: A decoded tag part by its slot (+ u8): a region whose parts are read on
#: from after the tag compiles over these rather than over TAG (26.1262).
#: Refused where no parts were supplied, as TAG is.
PART = 0x1D
ADD, SUB, MUL, DIV, MOD, AND, OR, XOR, SHL, SHR, NEG, NOT = range(0x10, 0x1C)
EQ, NE, LT, LE, GT, GE, LAND, LOR = range(0x20, 0x28)
MIN, MAX, ALIGN_UP, POPCOUNT = range(0x30, 0x34)
#: One number of a table, its index popped, 0 where there is none (26.2038):
#: + u8 bytes each, u16 how many, and those, little-endian.
LOOKUP = 0x34
#: The rest of the program computes as a named value does (26.1059):
#: modulo 2^64 on the bits, `/` `%` `>>` unsigned, and `/` and `%` by zero
#: 0 -- `traverse.LetSpelling`, which all four backends spell. A length
#: divides by zero to 0 as well (26.1675).
WRAP = 0x0C
#: Whether a token member spells one arm (26.1082): the placement, a flags
#: byte (bit 0 folds ASCII case), the arm's length and its bytes. 1 or 0.
SPELLS = 0x0D
#: A struct's `let`, by its row in the lets section (26.1102): the value its own
#: program assembles, held to its width and sign as the getter is.
LET = 0x0E
#: A rule over a run's elements (26.1170): + u32 row of `image_run_rule`.
RULE = 0x0F
#: `matches(s.f, g)` (26.1493): + u32 placement, u32 the grammar's offset.
MATCHES = 0x28
#: One element of a run, its index popped (26.1895): + u32 run, u32 field or
#: none, u32 where in the element the struct holding that field starts.
ELEMENT = 0x29
#: The same of a run in a struct whose base is on the stack (26.1939).
ELEMENT_IN = 0x2B
#: Which element of a run is being handed its arguments (26.1897).
INDEX = 0x2A
#: How many elements of a run add up to the number popped (26.1979): the run,
#: and where the program over each element starts.
TALLY = 0x2C
_U64 = (1 << 64) - 1


def _wrapped(op: int, left: int, right: int) -> int:
	"""One binary operator in a named value's arithmetic."""
	a, b = left & _U64, right & _U64
	if op == ADD:
		return (a + b) & _U64
	if op == SUB:
		return (a - b) & _U64
	if op == MUL:
		return (a * b) & _U64
	if op == DIV:
		return 0 if b == 0 else a // b
	if op == MOD:
		return 0 if b == 0 else a % b
	if op == AND:
		return a & b
	if op == OR:
		return a | b
	if op == XOR:
		return a ^ b
	if op == SHL:
		return (a << b) & _U64 if b < 64 else 0
	if op == SHR:
		return a >> b if b < 64 else 0
	# A comparison is 1 or 0 over the bits, unsigned (26.1079); a signed
	# one arrives with both sign bits flipped by the packer (26.1431). It
	# was missing, so every `let` that compares raised here and the report
	# left it out without a word.
	if op in COMPARE:
		return COMPARE[op](a, b)
	raise VmError(f"opcode {op:#04x} is not a named value's arithmetic")


COMPARE: dict[int, Callable[[int, int], int]] = {
	EQ: lambda a, b: int(a == b), NE: lambda a, b: int(a != b),
	LT: lambda a, b: int(a < b), LE: lambda a, b: int(a <= b),
	GT: lambda a, b: int(a > b), GE: lambda a, b: int(a >= b),
}


class VmError(Exception):
	"""The program is not one this walker can run. Raised rather than
	returning a number: a wrong length is indistinguishable from a right one
	once it leaves here."""


class NoIndex(VmError):
	"""`index` where no element is being handed it: also what stands for a
	size the image could not carry (26.1943)."""


def _align_up(value: int, to: int) -> int:
	if to <= 0:
		raise VmError("align_up to a non-positive boundary")
	return ((value + to - 1) // to) * to


#: Every binary operator, by opcode. Division and modulo by zero are 0, as
#: the four readers divide (26.1581, 26.1675): the solver admits a field as
#: a divisor where a constraint rules zero out, which holds only of a
#: validated message, and `validate` refuses one that breaks it. Raising
#: here ended the whole listing over ext4's `blocks_per_group` of 0, and
#: the C walker called every member after it malformed.
def _div(a: int, b: int) -> int:
	if b == 0:
		return 0
	return abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)


def _mod(a: int, b: int) -> int:
	if b == 0:
		return 0
	return a - _div(a, b) * b


BINARY: dict[int, Callable[[int, int], int]] = {
	ADD: lambda a, b: a + b,
	SUB: lambda a, b: a - b,
	MUL: lambda a, b: a * b,
	DIV: _div,
	MOD: _mod,
	AND: lambda a, b: a & b,
	OR:  lambda a, b: a | b,
	XOR: lambda a, b: a ^ b,
	SHL: lambda a, b: a << b if 0 <= b < 64 else 0,
	SHR: lambda a, b: a >> b if 0 <= b < 64 else 0,
	EQ:  lambda a, b: int(a == b),
	NE:  lambda a, b: int(a != b),
	LT:  lambda a, b: int(a < b),
	LE:  lambda a, b: int(a <= b),
	GT:  lambda a, b: int(a > b),
	GE:  lambda a, b: int(a >= b),
	LAND: lambda a, b: int(bool(a) and bool(b)),
	LOR: lambda a, b: int(bool(a) or bool(b)),
	MIN: min,
	MAX: max,
	ALIGN_UP: _align_up,
}


def run(code: bytes, at: int, load_field: Callable[[int], int],
        size_of: Callable[[int], int], offset_of: Callable[[int], int],
        count_of: Callable[[int], int],
        remaining: int | Callable[[], int],
        load_arg: Callable[[int, int], int] | None = None,
        load_field_in: Callable[[int, int], int] | None = None,
        offset_in: Callable[[int, int], int] | None = None,
        tag: int | None = None,
        sum_of: Callable[[int], int] | None = None,
        here: int | None = None,
        spells: Callable[[int, bytes, bool], int] | None = None,
        let_of: Callable[[int], int] | None = None,
        rule_of: Callable[[int], int] | None = None,
        matches_of: Callable[[int, int], int] | None = None,
        parts: list[int] | None = None,
        element_of: Callable[[int, int, int, int, int | None], int]
                    | None = None,
        nth: int | None = None,
        tally_of: Callable[[int, int, int], int] | None = None) -> int:
	"""Evaluate the program starting at `at` and return its one value.

	The callbacks are what ties an expression to a message: `load_field`
	reads a placement's value out of the buffer, and the other three answer
	the section 10 builtins. They are passed rather than reached for so that
	this module knows nothing about buffers, which is what makes it testable
	against hand-written programs.

	`remaining` may be a value or a thunk, and the thunk is why: it is
	measured from the member's own offset, so the caller had to compute that
	offset before running a program that mostly does not ask for it --
	which recursed where the member was interior to a region whose own size
	the sum then needed (26.585). Lazy, it is computed by the one op that
	wants it, like every other input here.
	"""
	stack: list[int] = []
	pc = at
	wrapping = False
	while True:
		if pc >= len(code):
			raise VmError("program ran off the end without END")
		op = code[pc]
		pc += 1

		if op == END:
			if len(stack) != 1:
				raise VmError(f"END with {len(stack)} values on the stack")
			return stack[0] & _U64 if wrapping else stack[0]
		if op == WRAP:
			wrapping = True
			continue
		if op == PUSH:
			stack.append(_struct.unpack_from("<q", code, pc)[0])
			pc += 8
			continue
		if op == SPELLS:
			index = _struct.unpack_from("<I", code, pc)[0]
			fold  = bool(code[pc + 4] & 1)
			width = code[pc + 5]
			run   = bytes(code[pc + 6:pc + 6 + width])
			pc   += 6 + width
			if spells is None:
				raise VmError("this program tests a token and nothing here "
				              "reads one")
			stack.append(spells(index, run, fold))
			continue
		if op == LET:
			row = _struct.unpack_from("<I", code, pc)[0]
			pc += 4
			if let_of is None:
				raise VmError("this program reads a `let` and nothing here "
				              "computes one")
			stack.append(let_of(row))
			continue
		if op == MATCHES:
			index, grammar = _struct.unpack_from("<II", code, pc)
			pc += 8
			if matches_of is None:
				raise VmError("this program asks a run against a grammar and "
				              "nothing here runs one")
			stack.append(matches_of(index, grammar))
			continue
		if op in (ELEMENT, ELEMENT_IN):
			held, field, base = _struct.unpack_from("<III", code, pc)
			pc += 12
			frame = stack.pop() if op == ELEMENT_IN and stack else None
			if element_of is None or not stack:
				raise VmError("this program reads an element of a run and "
				              "nothing here finds one")
			stack.append(element_of(held, stack.pop(), field, base, frame))
			continue
		if op == TALLY:
			held, body = _struct.unpack_from("<II", code, pc)
			pc += 8
			if tally_of is None or not stack:
				raise VmError("this program counts a run up to a number and "
				              "nothing here walks one")
			stack.append(tally_of(held, stack.pop(), body))
			continue
		if op == RULE:
			row = _struct.unpack_from("<I", code, pc)[0]
			pc += 4
			if rule_of is None:
				raise VmError("this program asks a rule over a run and nothing "
				              "here walks one")
			stack.append(rule_of(row))
			continue
		if op == SUM:
			if sum_of is None:
				raise VmError("this program sums a run and nothing here reads one")
			stack.append(sum_of(_struct.unpack_from("<I", code, pc)[0]))
			pc += 4
			continue
		if op in (FIELD, SIZE, OFFSET, COUNT):
			index = _struct.unpack_from("<I", code, pc)[0]
			pc += 4
			stack.append({FIELD: load_field, SIZE: size_of,
			              OFFSET: offset_of, COUNT: count_of}[op](index))
			continue
		if op == FIELD_IN:
			index = _struct.unpack_from("<I", code, pc)[0]
			base  = _struct.unpack_from("<i", code, pc + 4)[0]
			pc += 8
			if load_field_in is None:
				raise VmError("field_in needs a base-aware loader")
			stack.append(load_field_in(index, base))
			continue
		if op == FIELD_AT:
			# `FIELD_IN` whose base is where a member sits, measured now
			# rather than packed: a struct after a run (26.1178).
			holder = _struct.unpack_from("<I", code, pc)[0]
			index  = _struct.unpack_from("<I", code, pc + 4)[0]
			base   = _struct.unpack_from("<i", code, pc + 8)[0]
			pc += 12
			if load_field_in is None:
				raise VmError("field_at needs a base-aware loader")
			stack.append(load_field_in(index, offset_of(holder) + base))
			continue
		if op in (OFFSET_IN, FIELD_FROM):
			# Each struct on the way the message places, then the field
			# (26.1393): the base is on the stack and not in the code.
			index = _struct.unpack_from("<I", code, pc)[0]
			pc += 4
			base  = stack.pop()
			if load_field_in is None or offset_in is None:
				raise VmError("a step into a struct needs a base-aware loader")
			stack.append(offset_in(index, base) if op == OFFSET_IN
			             else load_field_in(index, base))
			continue
		if op == ARG_FIELD:
			if load_arg is None:
				raise VmError("arg_field outside a relation")
			arg   = code[pc]
			index = _struct.unpack_from("<I", code, pc + 1)[0]
			pc += 5
			stack.append(load_arg(arg, index))
			continue
		if op == REMAINING:
			stack.append(remaining() if callable(remaining)
			             else remaining)
			continue
		if op == HERE:
			# Where the frame being walked starts in the message (26.1045):
			# refused where the caller did not say, as a tag is, rather
			# than read as zero for a struct that is not the root.
			if here is None:
				raise VmError("this program reads where its struct sits "
				              "and no position was supplied")
			stack.append(here)
			continue
		if op == INDEX:
			# Refused where nobody said, as `here` is: a run whose every
			# element read entry 0 looks like one that was read (26.1897).
			if nth is None:
				raise NoIndex("this program reads which element of a run it "
				              "is for and no index was supplied")
			stack.append(nth)
			continue
		if op == PART:
			slot = code[pc]
			pc += 1
			if parts is None or slot >= len(parts):
				raise VmError("this program reads a decoded tag part and "
				              "none was supplied")
			stack.append(parts[slot])
			continue
		if op == TAG:
			if tag is None:
				raise VmError("this program reads a `tlv` item's tag and "
				              "no tag was supplied")
			stack.append(tag)
			continue
		if op in (NEG, NOT):
			if not stack:
				raise VmError("unary operator on an empty stack")
			value = stack.pop()
			if wrapping:
				stack.append((-value if op == NEG else ~value) & _U64)
			else:
				stack.append(-value if op == NEG else ~value)
			continue
		if op == LOOKUP:
			each, count = _struct.unpack_from("<BH", code, pc)
			table = bytes(code[pc + 3:pc + 3 + each * count])
			pc   += 3 + each * count
			if not stack or len(table) != each * count:
				raise VmError("a look-up without an index or its table")
			index = stack.pop()
			stack.append(int.from_bytes(
				table[index * each:(index + 1) * each], "little")
				if 0 <= index < count else 0)
			continue
		if op == POPCOUNT:
			if not stack:
				raise VmError("popcount on an empty stack")
			stack.append((stack.pop() & (1 << 64) - 1).bit_count())
			continue

		operator = BINARY.get(op)
		if operator is None:
			raise VmError(f"opcode {op:#04x} is not one this walker knows")
		if len(stack) < 2:
			raise VmError("binary operator without two values")
		right = stack.pop()
		left  = stack.pop()
		stack.append(_wrapped(op, left, right) if wrapping
		             else operator(left, right))

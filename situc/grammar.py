"""Regular grammars over bytes, compiled to a DFA (26.1464 plan D).

A `grammar` checks the bytes of one field: accepted or refused, with no
tree, no captures and no offsets inside -- which is the whole of what
keeps it inside 8.6.5's line. A regular language is what a DFA decides in
one pass with one state word and a constant table, so a check costs time
linear in the field and nothing else; the bound on the table is the bound
on the code, and situc refuses a grammar whose minimal DFA passes it.

The pattern is the bytes of a string literal, after the literal's own
escapes, in this syntax:

    a | b       either
    a b         one then the other (juxtaposition; spaces are not bytes)
    ( a )       grouping
    a? a* a+    at most once, any number, at least once
    a{m} a{m,} a{m,n}
    [a-z_]      a class of bytes; [^...] its complement
    .           any byte
    <name>      a grammar declared earlier, inlined
    \\c         the byte c itself, for a metacharacter or a space

A space matches nothing: write `\\ ` or `[ ]` for one. Classes and
literals are bytes, so a grammar over UTF-8 text names the bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: The most states a grammar's minimal DFA may have. Past it the table is
#: a cost the schema did not state, and regular languages hide cost in
#: exactly this way: `(a|b)*a(a|b){n}` needs 2^n states.
STATES_MOST = 1024

#: The largest repeat count written in a pattern: `{m,n}` copies its operand
#: n times, and a count past this is a size nobody meant.
REPEAT_MOST = 255

#: Bytes that mean something outside a class.
_META = frozenset(b"|()?*+{}[].<>\\ \t\r\n")


class GrammarError(Exception):
	"""A pattern that is not one, with the byte offset it went wrong at."""

	def __init__(self, message: str, at: int) -> None:
		super().__init__(message)
		self.at = at


# ---------------------------------------------------------------------------
# The pattern, as a tree
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Node:
	"""One piece of a pattern."""


@dataclass(frozen=True)
class Bytes(Node):
	"""One byte out of a set."""

	held: frozenset[int]


@dataclass(frozen=True)
class Concat(Node):
	parts: tuple[Node, ...]


@dataclass(frozen=True)
class Alt(Node):
	choices: tuple[Node, ...]


@dataclass(frozen=True)
class Repeat(Node):
	"""`low` to `high` copies; `high` None is unbounded."""

	operand: Node
	low: int
	high: int | None


EMPTY = Concat(())


class _Parser:
	def __init__(self, text: bytes, refs: dict[str, Node]) -> None:
		self.text = text
		self.at   = 0
		self.refs = refs

	def fail(self, message: str) -> GrammarError:
		return GrammarError(message, self.at)

	def skip(self) -> None:
		while self.at < len(self.text) and self.text[self.at] in b" \t\r\n":
			self.at += 1

	def peek(self) -> int | None:
		self.skip()
		return self.text[self.at] if self.at < len(self.text) else None

	def parse(self) -> Node:
		node = self.alternation()
		if self.peek() is not None:
			raise self.fail(f"unexpected `{chr(self.text[self.at])}`")
		return node

	def alternation(self) -> Node:
		choices = [self.concatenation()]
		while self.peek() == ord("|"):
			self.at += 1
			choices.append(self.concatenation())
		return choices[0] if len(choices) == 1 else Alt(tuple(choices))

	def concatenation(self) -> Node:
		parts: list[Node] = []
		while (byte := self.peek()) is not None and byte not in b"|)":
			parts.append(self.repetition())
		return parts[0] if len(parts) == 1 else Concat(tuple(parts))

	def repetition(self) -> Node:
		node = self.atom()
		while True:
			byte = self.peek()
			if byte == ord("?"):
				low, high = 0, 1
			elif byte == ord("*"):
				low, high = 0, None
			elif byte == ord("+"):
				low, high = 1, None
			elif byte == ord("{"):
				self.at += 1
				low, high = self.counts()
				node = Repeat(node, low, high)
				continue
			else:
				return node
			self.at += 1
			node = Repeat(node, low, high)

	def number(self) -> int:
		self.skip()
		start = self.at
		while self.at < len(self.text) and 0x30 <= self.text[self.at] <= 0x39:
			self.at += 1
		if start == self.at:
			raise self.fail("expected a number")
		value = int(self.text[start:self.at])
		if value > REPEAT_MOST:
			raise self.fail(f"a repeat count of {value} is past "
			                f"{REPEAT_MOST}")
		return value

	def counts(self) -> tuple[int, int | None]:
		low = self.number()
		high: int | None = low
		if self.peek() == ord(","):
			self.at += 1
			high = None if self.peek() == ord("}") else self.number()
		if self.peek() != ord("}"):
			raise self.fail("expected `}`")
		self.at += 1
		if high is not None and high < low:
			raise self.fail(f"`{{{low},{high}}}` counts down")
		return low, high

	def atom(self) -> Node:
		byte = self.peek()
		assert byte is not None
		if byte == ord("("):
			self.at += 1
			node = self.alternation() if self.peek() != ord(")") else EMPTY
			if self.peek() != ord(")"):
				raise self.fail("expected `)`")
			self.at += 1
			return node
		if byte == ord("["):
			self.at += 1
			return Bytes(self.byte_class())
		if byte == ord("."):
			self.at += 1
			return Bytes(frozenset(range(256)))
		if byte == ord("<"):
			end = self.text.find(b">", self.at)
			if end < 0:
				raise self.fail("expected `>` after a grammar's name")
			name = self.text[self.at + 1:end].decode("latin-1").strip()
			if name not in self.refs:
				raise self.fail(f"no grammar `{name}` declared before this")
			self.at = end + 1
			return self.refs[name]
		if byte == ord("\\"):
			self.at += 1
			if self.at >= len(self.text):
				raise self.fail("a `\\` at the end escapes nothing")
			self.at += 1
			return Bytes(frozenset((self.text[self.at - 1],)))
		if byte in _META:
			raise self.fail(f"`{chr(byte)}` here needs a `\\`")
		self.at += 1
		return Bytes(frozenset((byte,)))

	def class_byte(self) -> int:
		if self.at >= len(self.text):
			raise self.fail("expected `]`")
		byte = self.text[self.at]
		self.at += 1
		if byte == ord("\\"):
			if self.at >= len(self.text):
				raise self.fail("a `\\` at the end escapes nothing")
			byte = self.text[self.at]
			self.at += 1
		return byte

	def byte_class(self) -> frozenset[int]:
		negate = self.at < len(self.text) and self.text[self.at] == ord("^")
		if negate:
			self.at += 1
		held: set[int] = set()
		first = True
		while True:
			if self.at >= len(self.text):
				raise self.fail("expected `]`")
			if self.text[self.at] == ord("]") and not first:
				self.at += 1
				break
			first = False
			low = self.class_byte()
			if self.at + 1 < len(self.text) and self.text[self.at] == ord("-") \
					and self.text[self.at + 1] != ord("]"):
				self.at += 1
				high = self.class_byte()
				if high < low:
					raise self.fail(f"a range from {low:#04x} down to "
					                f"{high:#04x}")
				held.update(range(low, high + 1))
			else:
				held.add(low)
		chosen = frozenset(range(256)) - held if negate else frozenset(held)
		if not chosen:
			raise self.fail("a class of no bytes matches nothing")
		return chosen


def parse(text: bytes, refs: dict[str, Node] | None = None) -> Node:
	"""A pattern's tree; `refs` holds the grammars `<name>` may name."""
	return _Parser(text, refs or {}).parse()


# ---------------------------------------------------------------------------
# NFA, then DFA, then the minimal DFA
# ---------------------------------------------------------------------------


@dataclass
class _Nfa:
	#: Per state: (bytes, next) edges, and epsilon edges.
	edges: list[list[tuple[frozenset[int], int]]] = field(default_factory=list)
	eps: list[list[int]] = field(default_factory=list)

	def state(self) -> int:
		self.edges.append([])
		self.eps.append([])
		return len(self.edges) - 1


def _thompson(node: Node, nfa: _Nfa) -> tuple[int, int]:
	"""The fragment for `node`: its entry and its exit."""
	if isinstance(node, Bytes):
		start, end = nfa.state(), nfa.state()
		nfa.edges[start].append((node.held, end))
		return start, end
	if isinstance(node, Concat):
		start = end = nfa.state()
		for part in node.parts:
			inner, out = _thompson(part, nfa)
			nfa.eps[end].append(inner)
			end = out
		return start, end
	if isinstance(node, Alt):
		start, end = nfa.state(), nfa.state()
		for choice in node.choices:
			inner, out = _thompson(choice, nfa)
			nfa.eps[start].append(inner)
			nfa.eps[out].append(end)
		return start, end
	assert isinstance(node, Repeat)
	start = end = nfa.state()
	for _ in range(node.low):
		inner, out = _thompson(node.operand, nfa)
		nfa.eps[end].append(inner)
		end = out
	if node.high is None:
		inner, out = _thompson(node.operand, nfa)
		nfa.eps[end].append(inner)
		nfa.eps[out].append(inner)
		after = nfa.state()
		nfa.eps[end].append(after)
		nfa.eps[out].append(after)
		return start, after
	after = nfa.state()
	for _ in range(node.high - node.low):
		nfa.eps[end].append(after)
		inner, out = _thompson(node.operand, nfa)
		nfa.eps[end].append(inner)
		end = out
	nfa.eps[end].append(after)
	return start, after


@dataclass(frozen=True)
class Dfa:
	"""A minimal DFA over byte classes.

	`classes[b]` is byte b's class; `table[s][c]` the next state, and state
	0 is the start. `dead` is the state no input leaves, where it exists --
	a reader may stop there -- and `accepting` the states that accept.
	"""

	classes: bytes
	table: tuple[tuple[int, ...], ...]
	accepting: frozenset[int]
	dead: int | None

	@property
	def class_count(self) -> int:
		return max(self.classes) + 1

	def matches(self, data: bytes) -> bool:
		state = 0
		for byte in data:
			state = self.table[state][self.classes[byte]]
		return state in self.accepting


class TooManyStates(Exception):
	"""The minimal DFA passes `STATES_MOST`; its count, where it was known."""

	def __init__(self, states: int) -> None:
		super().__init__(f"{states} states")
		self.states = states


def _byte_classes(nfa: _Nfa) -> bytes:
	"""Partition 0..255 so that no edge tells two bytes of one class apart."""
	signature: dict[int, list[int]] = {byte: [] for byte in range(256)}
	sets: dict[frozenset[int], int] = {}
	for edges in nfa.edges:
		for held, _ in edges:
			number = sets.setdefault(held, len(sets))
			for byte in held:
				signature[byte].append(number)
	names: dict[tuple[int, ...], int] = {}
	out = bytearray(256)
	for byte in range(256):
		out[byte] = names.setdefault(tuple(signature[byte]), len(names))
	return bytes(out)


def compile_node(node: Node, states_most: int = STATES_MOST) -> Dfa:
	"""The minimal DFA accepting exactly the bytes `node` describes."""
	nfa = _Nfa()
	start, end = _thompson(node, nfa)
	classes = _byte_classes(nfa)
	count = max(classes) + 1
	member = [next(b for b in range(256) if classes[b] == c)
	          for c in range(count)]

	def closure(states: frozenset[int]) -> frozenset[int]:
		seen = set(states)
		stack = list(states)
		while stack:
			for nxt in nfa.eps[stack.pop()]:
				if nxt not in seen:
					seen.add(nxt)
					stack.append(nxt)
		return frozenset(seen)

	# Subset construction, bounded as it goes: a DFA past the bound before
	# minimising can still minimise under it, so the bound here is looser.
	first = closure(frozenset((start,)))
	index = {first: 0}
	order = [first]
	rows: list[list[int]] = []
	while len(rows) < len(order):
		here = order[len(rows)]
		row = []
		for klass in range(count):
			byte = member[klass]
			moved = frozenset(nxt for state in here
			                  for held, nxt in nfa.edges[state] if byte in held)
			target = closure(moved)
			if target not in index:
				index[target] = len(order)
				order.append(target)
				if len(order) > states_most * 16:
					raise TooManyStates(len(order))
			row.append(index[target])
		rows.append(row)
	accepting = {i for i, held in enumerate(order) if end in held}

	# Moore's refinement: split blocks until every state of a block agrees
	# on which block each class leads to.
	block = [1 if i in accepting else 0 for i in range(len(rows))]
	while True:
		keys = [(block[i], tuple(block[t] for t in rows[i]))
		        for i in range(len(rows))]
		names: dict[tuple[int, tuple[int, ...]], int] = {}
		# Numbered by first appearance from state 0, so the start is block 0.
		refined = [names.setdefault(key, len(names)) for key in keys]
		if len(names) == len(set(block)):
			block = refined
			break
		block = refined

	total = max(block) + 1
	if total > states_most:
		raise TooManyStates(total)
	table = [[0] * count for _ in range(total)]
	for i, moves in enumerate(rows):
		for klass, goes in enumerate(moves):
			table[block[i]][klass] = block[goes]
	final = frozenset(block[i] for i in accepting)
	dead = next((s for s in range(total) if s not in final
	             and all(t == s for t in table[s])), None)
	return Dfa(classes, tuple(tuple(row) for row in table), final, dead)


def compile_pattern(text: bytes, refs: dict[str, Node] | None = None,
		states_most: int = STATES_MOST) -> Dfa:
	"""`parse`, then `compile_node`."""
	return compile_node(parse(text, refs), states_most)


# ---------------------------------------------------------------------------
# What a reader carries
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Flat:
	"""A DFA as every reader's table: `classes` is the 256-byte class map,
	`table` the next state, row-major (`state * class_count + class`),
	`accepting` one bit per state, low bit first, and `dead` the state no
	input leaves or -1. The image carries exactly this."""

	classes: bytes
	class_count: int
	states: int
	table: tuple[int, ...]
	accepting: bytes
	dead: int


def flat(dfa: Dfa) -> Flat:
	states = len(dfa.table)
	bits = bytearray((states + 7) // 8)
	for state in dfa.accepting:
		bits[state >> 3] |= 1 << (state & 7)
	return Flat(dfa.classes, dfa.class_count, states,
	            tuple(target for row in dfa.table for target in row),
	            bytes(bits), -1 if dfa.dead is None else dfa.dead)


def _can_finish(dfa: Flat, length: int) -> list[set[int]]:
	"""`[k]`: the states from which some word of exactly `k` more bytes
	ends accepting, for every `k` up to `length`."""
	accepting = {state for state in range(dfa.states)
	             if (dfa.accepting[state >> 3] >> (state & 7)) & 1}
	finish = [accepting]
	for _ in range(length):
		after = finish[-1]
		finish.append({state for state in range(dfa.states)
		               if any(dfa.table[state * dfa.class_count + one]
		                      in after for one in range(dfa.class_count))})
	return finish


def word_of_length(dfa: Flat, length: int) -> bytes | None:
	"""The smallest word of the grammar exactly `length` bytes long, or
	None where it has none: a generated check's baseline for a fixed run
	held to a grammar (26.1497)."""
	finish = _can_finish(dfa, length)
	if 0 not in finish[length]:
		return None
	word = bytearray()
	state = 0
	for left in range(length, 0, -1):
		byte = next(one for one in range(256)
		            if dfa.table[state * dfa.class_count + dfa.classes[one]]
		            in finish[left - 1])
		word.append(byte)
		state = dfa.table[state * dfa.class_count + dfa.classes[byte]]
	return bytes(word)


def breaking_byte(dfa: Flat, length: int) -> int | None:
	"""The smallest first byte after which no word of the grammar is
	exactly `length` bytes long, or None where every first byte leaves one:
	what a generated check writes to see a fixed run refused (26.1497)."""
	if length < 1:
		return None
	finish = _can_finish(dfa, length)
	return next((one for one in range(256)
	             if dfa.table[dfa.classes[one]] not in finish[length - 1]),
	            None)


def of(attrs: "tuple[object, ...]", grammars: "dict[str, Dfa]"
		) -> tuple[str, Flat] | None:
	"""The grammar `[matches = name]` names among `attrs`, or None."""
	for attr in attrs:
		if getattr(attr, "name", None) == "matches":
			name = getattr(getattr(attr, "value", None), "name", None)
			if name in grammars:
				return name, flat(grammars[name])
	return None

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
- An instance starts at an access a root sequence's first step takes,
  and goes on while any configuration of any root takes the next
  governed access; it ends, counted, when none does and one could stop
  -- longest match, so a `repeat` runs to what follows it (26.1272). The
  trace ending inside an instance is reported.
- Values are the register's value as the program reads and writes it --
  after the byte order of 26.1257, so a field is the same bits the
  generated accessors read.
- `[f -> name]` binds a field's value, at the access that finishes the
  step, for the rest of the instance; where `name` is bound already the
  field is held to it instead, so one name written and read back states
  that the two agree. `where (expr)` must be true of that access, over
  its register's fields, the bindings and the schema's constants, in
  that order of precedence (26.1314).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from situc import ast
from situc.expr import Env, evaluate
from situc.resolve import ResolvedSchema
from situc.unparse import step_to_source

__all__ = ["Access", "check", "modes", "parse_trace"]


@dataclass(frozen=True, slots=True)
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

	def slice(self, value: int, held: ast.FieldValue) -> int:
		"""`value`'s field, or the slice of it `held` names."""
		got = self.field(value, held.name)
		if held.bits is not None:
			high, low = (int(one) for one in held.bits)
			got = (got >> low) & ((1 << (high - low + 1)) - 1)
		return got

	def matches(self, value: int, held: ast.FieldValue) -> bool:
		"""Whether `value`'s field, or the slice of it named, is `held`'s."""
		return self.slice(value, held) == held.value


#: An instance's bindings, sorted, so a configuration carrying them is
#: hashable and two that bound the same are one (26.1314).
Bindings = tuple[tuple[str, int], ...]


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


def _matches(step: ast.SequenceStep, held: Register, access: Access) -> bool:
	"""The values a step holds its fields to. A binding is no value, and
	`_bound` asks it."""
	return all(held.matches(access.value, one) for one in step.fields
	           if one.bind is None)


def _binds(step: ast.SequenceStep) -> bool:
	return step.where is not None or any(one.bind is not None
	                                     for one in step.fields)


def _bound(step: ast.SequenceStep, held: Register, access: Access,
		env: Bindings, consts: dict[str, int],
		enums: dict[str, dict[str, int]]) -> Bindings | None:
	"""The bindings after `access` finishes `step`, or None where a value,
	a binding or the `where` does not hold of it (26.1314)."""
	bound = dict(env)
	for one in step.fields:
		got = held.slice(access.value, one)
		if one.bind is None:
			if got != one.value:
				return None
		elif bound.setdefault(one.bind, got) != got:
			return None
	if step.where is not None:
		names = {**consts, **bound,
		         **{name: held.field(access.value, name)
		            for name in held.fields}}
		if not evaluate(step.where, Env(consts=names, enums=enums)):
			return None
	return tuple(sorted(bound.items()))


def _describe(step: ast.SequenceStep) -> str:
	return step_to_source(step)


def _takes(step: ast.SequenceStep, held: Register,
		access: Access) -> str | None:
	"""Whether `step` takes `access`: "stay" where the step goes on,
	"advance" where the access finishes it, None where it is no part of
	it. Bindings and `where` are `_bound`'s, asked only of a step that has
	them, so a sequence without them costs what it did."""
	if access.address != held.address:
		return None
	if step.action == "lock":
		if access.write:
			return None
		return "advance" if access.value == 0 else "stay"
	if step.action == "unlock":
		return "advance" if access.write and access.value == 0 else None
	# Asked only where a step names values, and only once the action
	# agrees: the field comparison was most of a trace's time (26.1297).
	if step.action == "write":
		return ("advance" if access.write and _matches(step, held, access)
		        else None)
	if step.action == "read":
		return ("advance" if not access.write
		        and _matches(step, held, access) else None)
	# poll
	if access.write:
		return None
	return "advance" if _matches(step, held, access) else "stay"


@dataclass
class _Node:
	"""One state of a root sequence's automaton.

	`step`: an access, taken once or -- `lock`, `poll` -- as a counted run
	that stays here. `any`: a set of single accesses, each at most once,
	the set taken so far carried in the configuration. `split`: no access,
	only the nodes it leads to. `accept`: the sequence may end here."""

	kind: str
	step: ast.SequenceStep | None = None
	steps: tuple[ast.SequenceStep, ...] = ()
	next: list[int] = field(default_factory=list)


class _Automaton:
	"""Thompson's construction over a sequence's items (26.1272)."""

	def __init__(self, sequences: dict[str, ast.Sequence]) -> None:
		self.nodes: list[_Node] = []
		self.sequences = sequences

	def add(self, node: _Node) -> int:
		self.nodes.append(node)
		return len(self.nodes) - 1

	def build(self, items: tuple[ast.SequenceItem, ...], after: int) -> int:
		"""The node `items` start at, leading to `after` once taken."""
		start = after
		for item in reversed(items):
			start = self.item(item, start)
		return start

	def item(self, item: ast.SequenceItem, after: int) -> int:
		if isinstance(item, ast.SequenceStep):
			return self.add(_Node("step", step=item, next=[after]))
		if isinstance(item, ast.SequenceAny):
			return self.add(_Node("any", steps=item.steps, next=[after]))
		if isinstance(item, ast.SequenceUse):
			return self.build(_constrained(self.sequences[item.name].steps,
			                               item.conditions), after)
		if isinstance(item, ast.SequenceRepeat):
			loop = self.add(_Node("split", next=[after]))
			body = self.build(item.items, loop)
			self.nodes[loop].next.insert(0, body)
			return loop
		return self.add(_Node("split", next=[self.build(branch, after)
		                                     for branch in item.branches]))


def _constrained(items: tuple[ast.SequenceItem, ...],
		conditions: tuple[ast.UseCondition, ...],
		) -> tuple[ast.SequenceItem, ...]:
	"""`items` with a use's conditions added to every step on their
	registers, at any depth: a nested use carries them on (26.1315)."""
	if not conditions:
		return items
	found: list[ast.SequenceItem] = []
	for item in items:
		if isinstance(item, ast.SequenceStep):
			found.append(_constrain(item, conditions))
		elif isinstance(item, ast.SequenceAny):
			found.append(replace(item, steps=tuple(
				_constrain(step, conditions) for step in item.steps)))
		elif isinstance(item, ast.SequenceRepeat):
			found.append(replace(item, items=_constrained(item.items,
			                                              conditions)))
		elif isinstance(item, ast.SequenceEither):
			found.append(replace(item, branches=tuple(
				_constrained(branch, conditions) for branch in item.branches)))
		else:
			found.append(replace(item, conditions=item.conditions + conditions))
	return tuple(found)


def _constrain(step: ast.SequenceStep,
		conditions: tuple[ast.UseCondition, ...]) -> ast.SequenceStep:
	for condition in conditions:
		if condition.register != step.register:
			continue
		where = step.where
		if condition.where is not None:
			where = (condition.where if where is None
			         else ast.Binary(condition.span, "&&", where,
			                         condition.where))
		step = replace(step, fields=step.fields + condition.fields,
		               where=where)
	return step


#: (root, node, count or the `any` steps taken, the instance's bindings)
_Config = tuple[int, int, object, Bindings]


def _roots(sequences: list[ast.Sequence]) -> list[ast.Sequence]:
	"""The sequences a trace is split into: those no other one names."""
	named = {use.name for sequence in sequences
	         for use in ast.sequence_uses(sequence.steps)}
	return [sequence for sequence in sequences if sequence.name not in named]


def _registers_of(sequence: ast.Sequence,
		declared: dict[str, ast.Sequence], seen: set[str]) -> set[str]:
	if sequence.name in seen:
		return set()
	seen.add(sequence.name)
	found = {step.register for step in ast.sequence_steps(sequence.steps)}
	for use in ast.sequence_uses(sequence.steps):
		found |= _registers_of(declared[use.name], declared, seen)
	return found


def _with_bits(items: tuple[ast.SequenceItem, ...],
		consts: dict[str, int], unknown: set[str],
		) -> tuple[ast.SequenceItem, ...]:
	"""`items` with every slice bound that names a `const` replaced by its
	value, the names nothing defines collected in `unknown` (26.1316)."""
	def fields(held: tuple[ast.FieldValue, ...]) -> tuple[ast.FieldValue, ...]:
		found = []
		for one in held:
			if one.bits is not None and any(isinstance(bit, str)
			                                for bit in one.bits):
				bits = []
				for bit in one.bits:
					if isinstance(bit, str):
						if bit not in consts:
							unknown.add(bit)
						bit = consts.get(bit, 0)
					bits.append(bit)
				one = replace(one, bits=(bits[0], bits[1]))
			found.append(one)
		return tuple(found)

	def step(held: ast.SequenceStep) -> ast.SequenceStep:
		return replace(held, fields=fields(held.fields))

	found: list[ast.SequenceItem] = []
	for item in items:
		if isinstance(item, ast.SequenceStep):
			found.append(step(item))
		elif isinstance(item, ast.SequenceAny):
			found.append(replace(item, steps=tuple(step(one)
			                                      for one in item.steps)))
		elif isinstance(item, ast.SequenceRepeat):
			found.append(replace(item, items=_with_bits(item.items, consts,
			                                            unknown)))
		elif isinstance(item, ast.SequenceEither):
			found.append(replace(item, branches=tuple(
				_with_bits(branch, consts, unknown)
				for branch in item.branches)))
		else:
			found.append(replace(item, conditions=tuple(
				replace(condition, fields=fields(condition.fields))
				for condition in item.conditions)))
	return tuple(found)


def _unknown_names(declared: dict[str, ast.Sequence],
		held: dict[str, Register], consts: dict[str, int]) -> list[str]:
	"""A `where` naming what is no field of its register, binding or
	constant, said once rather than as a failure of every instance."""
	conditions = [(sequence, condition) for sequence in declared.values()
	              for use in ast.sequence_uses(sequence.steps)
	              for condition in use.conditions]
	bound = {one.bind for sequence in declared.values()
	         for step in ast.sequence_steps(sequence.steps)
	         for one in step.fields if one.bind is not None}
	bound |= {one.bind for _, condition in conditions
	          for one in condition.fields if one.bind is not None}
	asked = [(sequence.name, step.register, step.where, _describe(step))
	         for sequence in declared.values()
	         for step in ast.sequence_steps(sequence.steps)
	         if step.where is not None]
	asked += [(sequence.name, condition.register, condition.where,
	           f"{condition.register} where (...)")
	          for sequence, condition in conditions
	          if condition.where is not None]
	found = []
	for name, register, where, said in asked:
		if register not in held:
			continue
		known = bound | set(consts) | set(held[register].fields)
		for unknown in sorted(_names_in(where) - known):
			found.append(f"`{name}`: `{said}` names `{unknown}`, which is "
			             f"no field of `{register}`, binding or constant")
	return found


def _names_in(expr: ast.Expr) -> set[str]:
	"""The bare names an expression uses. An enum member, `kind.erase`, is
	an `Access` the evaluator folds from the schema's enums, so it is
	none of them."""
	if isinstance(expr, ast.NameRef):
		return {expr.name}
	if isinstance(expr, ast.Access):
		return set()
	found: set[str] = set()
	for value in vars(expr).values():
		if isinstance(value, ast.Expr):
			found |= _names_in(value)
		elif isinstance(value, (tuple, list)):
			for one in value:
				if isinstance(one, ast.Expr):
					found |= _names_in(one)
	return found


def check(schema: ast.Schema, resolved: ResolvedSchema,
		accesses: list[Access]) -> tuple[list[str], int]:
	"""What in the trace breaks a sequence, and how many instances it
	completed.

	Each root sequence is an automaton, and the trace is held to them
	together: an instance starts at an access some root's start takes,
	goes on while some configuration takes the next governed access, and
	ends -- counted -- when none does and one of them could end there,
	the next access then starting an instance of its own. Longest match,
	so `repeat` inside a lock runs to the `unlock`."""
	held      = registers(schema, resolved)
	schema_env = resolved.layout.env
	consts    = dict(schema_env.consts)
	enums     = schema_env.enums
	named: set[str] = set()
	declared  = {sequence.name: replace(sequence, steps=_with_bits(
	                 sequence.steps, consts, named))
	             for sequence in schema.sequences()}
	if named:
		return [f"a slice names `{name}`, which is no constant of the schema"
		        for name in sorted(named)], 0
	roots     = _roots(list(declared.values()))
	machine   = _Automaton(declared)
	accept    = machine.add(_Node("accept"))
	starts    = [machine.build(root.steps, accept) for root in roots]
	governed  = {held[name].address for root in roots
	             for name in _registers_of(root, declared, set())
	             if name in held}
	nodes     = machine.nodes
	problems: list[str] = []
	completed = 0
	unknown = _unknown_names(declared, held, consts)
	if unknown:
		return unknown, 0

	def closure(configs: list[_Config]) -> list[_Config]:
		found: list[_Config] = []
		seen: set[_Config] = set()
		stack = list(reversed(configs))
		while stack:
			config = stack.pop()
			if config in seen:
				continue
			seen.add(config)
			root, at, aux, env = config
			node = nodes[at]
			if node.kind == "split":
				stack.extend((root, one, 0, env)
				             for one in reversed(node.next))
				continue
			found.append(config)
			if node.kind == "any":
				stack.append((root, node.next[0], 0, env))
		return found

	#: The closure of one configuration, which the automaton fixes: a
	#: trace asks the same few hundred thousands of times (26.1297).
	closed: dict[_Config, list[_Config]] = {}

	def closure_of(config: _Config) -> list[_Config]:
		found = closed.get(config)
		if found is None:
			found = closed[config] = closure([config])
		return found

	def advance(configs: list[_Config],
			access: Access) -> tuple[list[_Config], str | None]:
		moved: list[_Config] = []
		why = None
		#: Steps that did not take the access, described only where no
		#: configuration did: the text was built for every access and
		#: read for the few that were problems (26.1297).
		wanted: list[tuple[int, ast.SequenceStep]] = []
		#: Steps the access reached that a binding or condition refused:
		#: said in preference to what could have come next, which reads
		#: as though the access were the wrong kind (26.1315).
		refused: list[tuple[int, ast.SequenceStep, Bindings]] = []
		for root, at, aux, env in configs:
			node = nodes[at]
			if node.kind == "step":
				assert node.step is not None
				step = node.step
				said = _takes(step, held[step.register], access)
				after: Bindings | None = env
				if said == "advance" and _binds(step):
					after = _bound(step, held[step.register], access, env,
					               consts, enums)
					if after is None:
						if step.action != "poll":
							refused.append((root, step, env))
						said = None if step.action != "poll" else "stay"
				if said == "stay":
					taken = int(aux) + 1		# type: ignore[call-overload]
					if step.bound is not None and taken >= step.bound:
						why = why or (f"`{roots[root].name}`: "
						              f"{_describe(step)} ran past its bound")
						continue
					moved.append((root, at, taken, env))
				elif said == "advance" and after is not None:
					moved.extend(closure_of((root, node.next[0], 0, after)))
				else:
					wanted.append((root, step))
			elif node.kind == "any":
				used = aux if isinstance(aux, frozenset) else frozenset()
				for index, step in enumerate(node.steps):
					if index in used or _takes(
							step, held[step.register], access) != "advance":
						continue
					after = env
					if _binds(step):
						after = _bound(step, held[step.register], access,
						               env, consts, enums)
						if after is None:
							refused.append((root, step, env))
							continue
					moved.extend(closure_of((root, at, used | {index}, after)))
					break
		unique = list(dict.fromkeys(moved))
		if why is None and refused and not unique:
			root, step, env = refused[0]
			values = ", ".join(f"{name} = {value:#x}" for name, value in env)
			why = (f"`{roots[root].name}`: {_describe(step)} does not hold of "
			       "it" + (f" ({values})" if values else ""))
		if why is None and wanted and not unique:
			# Every step that could have come next, so a missing `unlock`
			# is named beside the transaction that could also have gone on.
			first = f"`{roots[wanted[0][0]].name}`"
			steps = list(dict.fromkeys(_describe(step) for _, step in wanted))
			why = f"{first} expected {' or '.join(steps)}"
		return unique, why

	def expected(configs: list[_Config]) -> str:
		for root, at, _, _ in configs:
			node = nodes[at]
			if node.kind == "step" and node.step is not None:
				return (f"`{roots[root].name}`, before "
				        f"{_describe(node.step)}")
		return f"`{roots[configs[0][0]].name}`" if configs else "a sequence"

	def accepting(configs: list[_Config]) -> bool:
		return any(nodes[at].kind == "accept" for _, at, _, _ in configs)

	start = closure([(index, node, 0, ()) for index, node in enumerate(starts)])
	live: list[_Config] = []
	name_of = {one.address: one.name for one in held.values()}
	#: After a problem, the trace is lost until an access starts a
	#: sequence again, and what it passes over meanwhile is counted under
	#: that problem: a fault inside a burn's lock would otherwise report
	#: every one of the thousands of accesses after it.
	lost, skipped = False, 0

	def where(access: Access) -> str:
		kind = "write" if access.write else "read"
		return (f"line {access.line}: {kind} of "
		        f"`{name_of.get(access.address, hex(access.address))}` "
		        f"({access.value:#x})")

	def found(text: str) -> None:
		nonlocal lost, skipped
		settle()
		problems.append(text)
		lost, skipped = True, 0

	def settle() -> None:
		nonlocal lost, skipped
		if lost and skipped:
			problems[-1] += (f" (and the {skipped} governed access(es) after "
			                 "it, until a sequence could start again)")
		lost, skipped = False, 0

	for access in accesses:
		if access.address not in governed:
			continue
		if live:
			moved, why = advance(live, access)
			if moved:
				live = moved
				continue
			live = [] if not accepting(live) else live
			if not live:
				found(f"{where(access)}: {why or 'no step takes it'}")
				continue
			completed += 1
		live, _ = advance(start, access)
		if live:
			settle()
		elif lost:
			skipped += 1
		else:
			found(f"{where(access)} outside any sequence")
	settle()
	if live:
		if accepting(live):
			completed += 1
		else:
			ended = expected(live)
			problems.append(f"the trace ends inside {ended}")
	return problems, completed


def modes(schema: ast.Schema, resolved: ResolvedSchema,
		accesses: list[Access]) -> tuple[list[str], int]:
	"""Where the trace disagrees with the registers' access modes (26.1274),
	and how many accesses touched no register the schema places.

	Independent of any `sequence`: a write to a register no field of
	which a write reaches, or a read of one no field of which a read
	returns. openmlx4's driver writes `hcr_out_param_h` before every HCR
	command and its schema calls the register `ro` -- one of the two is
	wrong, and a trace says so at the first such line. Each register and
	direction is reported once, at its first line, with how many more.

	And a word whose reserved bits are not at their policy (26.1281): a
	write that sets a must-be-zero bit is the driver's fault, a read
	that returns one is the device's or the schema's -- the trace says
	which register, and `validate` (26.1280) is what the driver would
	have refused it with."""
	from situc.codegen.register_action import reserved_masks

	by_address: dict[int, tuple[str, bool, bool]] = {}
	policy: dict[str, tuple[int, int]] = {}
	for name, struct in resolved.structs.items():
		info = struct.layout.register
		if info is None or info.address is None:
			continue
		placed = [entry.placement for entry in struct.entries
		          if entry.placement.kind != "reserved"
		          and entry.placement.access_mode is not None]
		writable = any(held.access_mode.writable for held in placed
		               if held.access_mode is not None)
		readable = any(held.access_mode.readable for held in placed
		               if held.access_mode is not None)
		by_address[info.address] = (name, writable, readable)
		reserved, ones = reserved_masks(struct)
		if reserved:
			policy[name] = (reserved, ones)
	first: dict[tuple[str, bool, bool], tuple[int, int]] = {}
	elsewhere = 0
	for access in accesses:
		held = by_address.get(access.address)
		if held is None:
			elsewhere += 1
			continue
		name, writable, readable = held
		marks = []
		if (access.write and not writable) or (not access.write
		                                       and not readable):
			marks.append(False)
		reserved, ones = policy.get(name, (0, 0))
		if access.value & reserved != ones:
			marks.append(True)
		for broken in marks:
			key = (name, access.write, broken)
			line, count = first.get(key, (access.line, 0))
			first[key] = (line, count + 1)
	problems = []
	for (name, write, broken), (line, count) in sorted(
			first.items(), key=lambda one: one[1][0]):
		if broken:
			reserved, ones = policy[name]
			what = (f"{'write' if write else 'read'} of `{name}` with its "
			        f"reserved bits {reserved:#x} not at {ones:#x}")
		else:
			what = ("write of `{0}`, though none of its fields takes a write"
			        if write else
			        "read of `{0}`, though none of its fields returns a read"
			        ).format(name)
		more = f" ({count - 1} more like it)" if count > 1 else ""
		problems.append(f"line {line}: {what}{more}")
	return problems, elsewhere

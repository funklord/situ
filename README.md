# situ

**One description, infinite possibilities.**

Every program that talks over a network, saves a file or drives a piece of
hardware has to agree with the other side on exactly what each byte means:
which bytes hold a length, a name or a timestamp, in what order, and where
one field ends and the next begins. That agreement is usually implemented by
hand, as parsing and serialization code written again in every program and
every language that needs it. It is slow to write, and it is a well-known
source of crashes and security holes, because a parser is exactly where
untrusted input meets assumptions about its shape. Situ lets you write the
agreement down once, as a precise description, exact to the bit, and generates
the reading and writing code from it in C, C++, Rust and Python, and PicoLisp.
It also works out what that code can and cannot safely do with each field, and
tells you why.

Formats like these are usually defined in a written standard, such as an
RFC, or in a schema language, such as Protocol Buffers or ASN.1. A situ
description can serve as that definition. The exact parts -- every bit,
every length, every rule a receiver can check -- go into the description,
and the parts only a person can act on, such as why a field exists, stay
beside them as comments in the same file. For most purposes situ is already
a superset of these ways of describing a format, and once it is mature it
will be one outright.

Situ describes structured data of any kind -- binary, text and memory-mapped
registers, mixed freely in one schema -- exactly as it is laid out, whether
the format already exists or is being designed: wire protocols, packet and
file formats, on-disk records, text protocols, device registers. From one
schema it generates accessors in C, C++, Rust and Python, and a smaller set in
PicoLisp.

It is not one more serialization format. Protobuf, FlatBuffers, Cap'n Proto
and SBE each define an encoding of their own and describe only that; ASN.1
needs a separate encoding (DER) to get one canonical form; Kaitai Struct
describes existing formats but only reads them, and Construct parses and
builds them in Python alone; SystemRDL and SVD
describe registers and nothing else. Situ does what each of them does, in one
language, and adds what none of them has:

- **Structured data of any kind, existing or new.** Binary layouts with bit
  fields, mixed byte order, varints, tag-length-value regions, offset tables
  and padding; text such as HTTP, SMTP, JSON and S-expressions, with its
  delimiters and escapes; memory-mapped registers with their side effects --
  in one schema, mixed freely.
- **Capability inference.** For every field the compiler works out what the
  generated code can do with it -- write it in place, reach it without a
  walk, keep a stable address, encode it one way only -- and where it cannot,
  says which choice in the schema took that away, what it costs, and what to
  change to get it back. The missing operation is absent from the generated
  API, not a runtime error.
- **Guarantees you can demand.** `require canonical(udp_header)` fails the
  build if a later edit makes the format ambiguous; `situc map --check` and
  `situc diff` catch a capability lost between two revisions.
- **Canonical encoding by construction.** A positional layout has exactly
  one valid encoding of a value, so a message can be hashed, signed or
  MAC'd as bytes. Protobuf states that its encoding cannot be made
  canonical.
- **Integrity and codecs in the format.** Checksums, MACs, encryption and
  coded regions are declared where they sit, and the generated code
  computes and checks them.
- **Four languages, identical bytes.** C, C++, Rust and Python from one
  layout solver, held to agree with each other by the test suite, and PicoLisp
  reading, validating and building what it can, held to Python. The C,
  C++ and Rust code never allocates; the caller owns the memory.
- **From a view to a protocol engine.** Zero-copy accessors by default, and
  on request: building messages, relations between two messages, stream
  framing, matching replies to requests, and retransmission with timeouts.
- **The tooling around it, generated.** Golden-vector tests, fuzz
  harnesses, a tamper harness for authenticated regions, a Wireshark
  dissector, RFC-style layout diagrams, a language server, a `.proto`
  importer, CMSIS-SVD in and out, and a packed image that lets one small walker read any format
  it was never compiled against.

What a field cannot do is explained rather than left to a crash at run
time:

```
$ situc explain example/http/http.situ request_line.version
request_line.version
  size       Bounded(2, 16)  <- weakened
  offset     Scanned  <- weakened
  access     Sequential  <- weakened
  mutate     Shifting  <- weakened
  ...
blame:
  mutate := Shifting
    a member that ends at a delimiter
    the length is wherever the delimiter turns out to be, so a longer value
    needs more room and the bytes after it have to move to make it
    remedy: `until D max N` bounds the scan, which makes the member statically
    allocatable and turns a missing delimiter into an error instead of a read
    to the end of the buffer
```

Nothing about that is a lint. `offset = Scanned` is why `version()` costs a
scan rather than a load, and every backend emits exactly the operations the
vector supports.

The editor shows the same verdicts on a real message -- here a TCP SYN, every
field at its offset to the bit, and in the Write column what a store would do:
the fields under the checksum go stale with it, and the checksum is computed
rather than written.

![situ-edit-gui with a TCP SYN header open: offset, size, field and value for
each member, bit fields at offsets such as 12.4 and 13.6, a Write column
marking the fields the checksum covers as [tag] and the checksum itself as
[read-only], the options as a nested list that moves, chosen, and under the
fields the header's forty bytes with those of the options
marked](doc/screenshot/situ-edit-gui.png)

And the advisor says what to change, and what each change costs:

![situc advise on example/tcp: an atomic-write requirement the bit-packed
flags fail, with its cause and remedy, then suggestions to bound the option
list and the payload, each with its cost and what it
yields](doc/screenshot/situc-advise.svg)

## The shape of it

A schema is the format, not a description of a language's objects:

```situ
// RFC 768's UDP header, simplified to four fields.
target buffer;
endian big;

struct udp_header {
	u16  source_port;
	u16  destination_port;
	u16  length  [min = 8];
	u16  checksum;
}

require size(udp_header) == 8;
require absolute_static(udp_header);
require canonical(udp_header);
```

The real `example/udp/udp.situ` describes the checksum too, and the region
it covers. `require` is checked at compile time and fails the build. What
comes out is a header of constant-offset accessors --

```c
static inline uint16_t situ_udp_header_length_get(situ_view_t view)
{
	return (uint16_t)(situ_get_be16(view.base + 4u));
}
```

-- plus a **capability map**, which is the schema's cost recorded in a form a
test can compare against:

```
struct udp_header size=8..65535 mutate=Immutable repr=ValueConverted ...
  ...
  udp_header.source_port       offset=AbsoluteStatic(0x00) size=Fixed(2) align=Aligned(8) ...
  udp_header.destination_port  offset=AbsoluteStatic(0x02) size=Fixed(2) align=Aligned(2) ...
  udp_header.length            offset=AbsoluteStatic(0x04) size=Fixed(2) align=Aligned(4) ...
```

A view is a value: a base, a limit and a generation counter. One bounds check
acquires it and every accessor after that is arithmetic. Generated C, C++ and
Rust never allocates, never recurses and uses no VLAs; Python's data model has
no non-allocating spelling and is the stated exception, bounded by the
schema's own `max`. That guarantee belongs to the default layer -- see *How
much of it you take*.

## The capability lattice

Section 11 of `project.md` is the core of the project, and everything else in
the compiler exists to feed it or report its results. A field's **capability
vector** is thirteen axes, each with a domain ordered strongest to weakest.
The layout solver computes them, `require` asserts them, the map commits
them, and every backend emits exactly the operations the vector supports.

| axis | domain, strongest first | what it answers |
|---|---|---|
| `size` | `Fixed(n)` > `Bounded(lo,hi)` > `Unbounded` | how many bytes |
| `offset` | `AbsoluteStatic(n)` > `FrameStatic(n)` > `MessageStatic(n)` > `Dynamic` > `DataPlaced` > `Scanned` | where it is, and what finding it costs |
| `access` | `Random` > `Sequential` | can element N be reached directly |
| `mutate` | `InPlaceFixed` > `InPlaceSlack` > `Shifting` > `RewriteRequired` > `Immutable` | what a write costs |
| `address` | `Stable` > `FrameStable` > `Unstable` | may a pointer to it be held |
| `align` | `Aligned(n)` > `Unaligned` | relative to the message base |
| `repr` | `MemoryIdentical` > `ValueConverted` > `TextConverted` > `ConditionallyConverted(f)` | is the value literally the bytes, and can the conversion fail |
| `atomic` | `AtomicWord` > `NonAtomic` | is single-instruction access possible |
| `canonical` | `Canonical` > `CanonicalGiven(f)` > `NonCanonical` | does one value have exactly one encoding |
| `stage` | `CompileTime` < `ParseTime` < `TransformTime` < `VerifyGated` | when the answer is knowable |
| `auth` | `Uncovered` / `Covered(obligation)` | which obligations cover these bytes |
| `secrecy` | `Public` / `Secret` | may it be printed, does it get a debug accessor, and may it decide layout |
| `effect` | `Pure` > `EffectOnRead` / `EffectOnWrite` / `EffectBoth` | does touching it do something |

**The casing carries meaning.** An axis is lowercase and a value on it is
CamelCase, and that is what `situc map` prints: `offset=AbsoluteStatic(0x00)`,
`align=Aligned(8)`, `size=Bounded(1, 16)`. Several words appear at both
casings for two different things, deliberately -- `Canonical` is where a
field sits on an axis and `canonical` is the predicate a schema asserts;
`Unbounded` is a size and `unbounded` is what a codec's `expansion` says;
`Secret` is a position and `[secret]` is the attribute that puts it there.
Reading a CamelCase name is reading the compiler's answer; writing the
lowercase one is stating a requirement.

Four of them are worth a sentence, because they are the ones other systems
do not distinguish:

- **`repr`.** A big-endian `u32` on a little-endian host is
  `ValueConverted`: the value is not the memory. So "in-place mutation" of it
  is a read-swap-write rather than a store, and a caller cannot take a
  pointer to the value. `TextConverted` goes further -- a decimal parse can
  *fail*, where a byte swap cannot.
- **`offset`.** `MessageStatic` is a constant measured from the message rather
  than from the frame a reader holds; `Dynamic` is arithmetic over values
  already read; `DataPlaced` is one read of an offset the message itself chose,
  so nothing about the frame bounds it; `Scanned` is a search that can fail.
  Four different costs and failure modes, where "not a constant" would be one
  word.
- **`canonical`.** `CanonicalGiven(f)` is the honest answer for a
  byte-order-marked format: more than one encoding exists, exactly one given
  field `f`. The consequence is a rule -- **verify over received bytes, never
  over re-encoded bytes** -- and it is why a schema distinguishes
  `deterministic_writer(X)` from `canonical(X)`.
- **`stage`.** The only axis that increases rather than weakens. `VerifyGated`
  is what makes a sealed region's interior unreachable until a tag verifies,
  and it is a *type* in C++ and Rust rather than a flag.

**A weakening is never silent and never anonymous.** Each carries a blame
chain naming the construct that caused it, and `situc explain` prints it with
the remedy attached, which is what the excerpt at the top of this file is.
`situc advise` ranks those remedies across a whole schema by what they buy.

## Quickstart

```sh
git clone https://github.com/funklord/situ && cd situ
make                                    # build the C runtime

# The part worth seeing first: what a schema costs, and why.
./bin/situc explain example/http/http.situ request_line.version
./bin/situc advise example/http/http.situ

# The part every IDL has.
./bin/situc build --target c --out /tmp/gen example/udp/udp.situ
./bin/situc map example/udp/udp.situ
./bin/situc doc example/udp/udp.situ    # RFC-style byte diagrams
```

`explain` answers "what did this field cost me and why"; `advise` answers
"what should I change", ranked by what it buys and priced by what it costs.
Every command on `example/http` first prints a warning on stderr for the
schema's own `assert canonical(header_field.name)` -- an `assert` records
something the schema knows does not hold, and the compiler says why on every
run -- and then, on stdout:

```
14 suggestion(s), highest-yield class first.

chunked_body.chunks: move this variable-length member after the fixed ones
    its extent is not fixed, so 1 member behind it is Dynamic: `trailer`
    cost: nothing (no bytes move, but a peer already speaking this format
    reads the old order)
    yields: 1 member returns to AbsoluteStatic, and its accessor to base + K
```

`situc` needs Python 3.11 or later and nothing else -- no third-party packages,
by policy, so the toolchain vendors into an embedded build environment as a
directory copy. `bin/situc` works in place or symlinked onto `PATH`;
`python3 -m situc` does the same thing.

### Compiling what it generated

Generated code needs its language's runtime, one thin file each. They are
installed with `situc`, and `situc --print-std-dir` names the directory they
are under, in a checkout and installed alike:

```sh
R=$(situc --print-std-dir)/runtime

cc  -std=c11   -I$R/c            -c udp.c $R/c/situ.c   # or -lsitu
c++ -std=c++17 -I$R/c -I$R/cpp   -c main.cpp            # udp.hpp, header only
cp  $R/rust/situ_rt.rs src/                             # `mod situ_rt; mod udp;`
PYTHONPATH=$R/python python3 main.py                    # or build --single-file
```

Take the runtime from the `situc` that generated the code. With `libsitu-dev`
installed, `situ.h`, `situ.hpp` and `-lsitu` are where a compiler looks by
itself.

`make deb` builds both packages. A build that is installed somewhere has a
number of its own, `1.02-001` after the release `1.02`, in `situc --version`
and the package alike, so a build system can ask for at least one of them.

## What it generates

Every command that takes a single schema takes `--define name=value`, which
sets a declared `const` before the layout is solved -- a deployment constant,
fixed at generation (decision 0050). `situc diff`, which reads two revisions,
does not take it.

| Command | Artifact |
|---|---|
| `situc build` | accessors: C, C++, Rust or Python (`--target`) -- and PicoLisp, which reads, validates and builds ([below](#picolisp)) -- how much of the schema becomes code (`--layer`, defaulting to `view`), the shape they take (`--owned`, `--arena` -- an owned struct whose runs, nested structs and runs of structs are copied into an arena the caller supplies and frees whole, and whose coded regions decode into it, 26.1510, 26.1513, 26.1514 -- `--materialize`, `--single-file`), whether a check walks the message once -- a recursive struct's, and one holding runs of structs or members behind one -- or trades that for smaller code (`--no-one-pass`), what pumps the rung-6 state machine (`--driver`), whether a declaration reaching no code fails the build (`--refuse-ungenerated`), and a make-style list of the schemas the compilation read for a build system that must rebuild when an imported one changes (`--deps`) |
| `situc map` | the capability map; `--check` compares against a committed one and fails on a diff |
| `situc explain` | one field's capability vector and the blame chain behind every weakening |
| `situc advise` | ranked, costed schema changes that would restore what was lost |
| `situc diff` | capability regressions between two revisions of a schema |
| `situc wire` | the byte-level contract -- for a register, its address, reset value and each field's access mode too -- and `--check` against the committed one |
| `situc verify` | whether real bytes conform to the schema -- layout, constraints, expectations and checksums -- generating nothing; the way to adopt one without taking the codegen |
| `situc pack` | the packed layout image: placements, kinds, offsets, sizes, endianness and a bytecode for the expression language, for a walker to read a format it was not compiled against (`--metadata` adds names and capability vectors) |
| `situc doc` | RFC-style byte-layout diagrams and a field reference |
| `situc gen-checks` | tests holding the generated accessors to the map they were generated beside, registers included -- each field's compose and decode, and every clear, set, trigger and update held to the bits it may touch, and `validate` to the reserved bits -- in all four languages |
| `situc gen-tests` | golden-vector tests from a schema and hex vectors |
| `situc gen-fuzz` | a libFuzzer harness per parseable struct, for C or (`--target cpp`) C++ |
| `situc gen-tamper` | the harness that watches a tag's gate refuse: every covered byte and every tag byte flipped one at a time, with refusal required |
| `situc gen-dissector` | a Wireshark dissector in Lua, over the same traversal the code backends use |
| `situc gen-derived` | codec implementations from kernel descriptions -- as a source to link, or with `--inline` as a header to include before `<name>.h` or `<name>.hpp`, so that a checksum is compiled with the check that calls it: IPv4's header in 118 instructions where the linked form takes 237 and link-time optimisation 102 (gcc -O2, 26.1568) |
| `situc gen-codec-tests` | property tests that would falsify a lying codec signature, against the ABI an `impl` binds |
| `situc dump-ast` | the parsed schema, for when a layout surprises you |
| `situc import-proto` | a `.proto` and what it imports (`-I DIR`) read as a description of its wire format, reporting what it could not represent |
| `situc import-svd` | a CMSIS-SVD device description read as registers -- every peripheral, register, field, access mode, reset and enumerated value -- reporting what it could not represent |
| `situc import-ksy` | a Kaitai Struct `.ksy` read as a schema -- types, enums, bit fields, repeats, conditions, switches, sized and placed members -- reporting what it could not represent, and never moving a byte for it: a member it cannot say keeps its bytes, or ends the struct there |
| `situc gen-svd` | a schema's registers as a CMSIS-SVD file, for debuggers and IDE register views; importing it again gives the schema back |
| `situc lsp` | a language server over stdio: diagnostics with the blame chain intact, hover, symbols, code actions carrying the advisor's costs, and go-to-definition |

`situc --help` lists the rest, and `man situc` is the full command reference --
every subcommand, its flags and its exit behaviour. It installs with the rest
of the tool, and reads from `packaging/situc.1` in a source tree. A test holds
it to the parser, so a subcommand that exists and is undocumented fails the
suite rather than going quiet. Section 21 of `project.md` is the authority
above both.

### The other tools

`situc` is the compiler, and three more programs read bytes against a
description at run time rather than generating code from it. None is a
`situc` subcommand and none is meant to be: decision 0026 keeps the compiler
and the interpreter apart, so that under the compiler an offset stays a
constant and an operation stays *absent* rather than refused. The separation
is the point rather than a packaging detail.

```sh
situ-edit      proto.situ capture.bin    # the fields these bytes hold
situ-edit-tui  proto.situ capture.bin    # the same, on a terminal (Python only)
situ-edit-gui  proto.situ capture.bin    # the same, in a window (make gui)
situ-edit-gui --tui proto.situ capture.bin  # that window, on a terminal
make gui-example                         # the window on a real NTP reply
situ-edit      schemas/ unknown.bin      # recognised by the schemas' `identify`

situc pack     proto.situ -o proto.image # the description a walker reads
situ-walk      proto.image <hex>         # every struct, every member it can read
situ-walk dialect strict.image lax.image --vectors corpus.vectors
                                         # where two readers of the format part ways
make walk-c                              # situ-walk-c: the same walk, in C
```

`situ-edit` takes a `.situ` or a packed image; given a schema it runs
`situc pack` first, across a process boundary rather than a link-time one,
which is how 0026's separation survives the convenience.

```
$ situ-edit example/udp/udp.situ capture.bin
udp_header  8 bytes  [ok]
     0 +  2  source_port              4660        [tag]
     2 +  2  destination_port         53          [tag]
     4 +  2  length                   8           [tag]
     6 +  2  checksum                 abcd        [read-only]
     8 +  0  payload                              [moves, tag]
```

`[ok]` on the header line is `validate`: what every check the schema
states says about these bytes, taken as a whole. A message the frame does
not reach reads `[bounds]` and one a check refuses reads `[constraint]`,
each with a line saying what that means -- because the rows under it then
describe what the schema says rather than what the bytes hold.

The bracket on a row is what a write would cost, read out of the image's
capability vectors: `read-only` where the schema lets nobody write, `moves` where the
bytes after it shift, `rewrites` where the field cannot be stored into on its
own and the whole word or region goes back, `tag` where a write invalidates a
checksum or an authentication tag. Nothing is the ordinary case -- an in-place store that
invalidates nothing -- so the marker means something when it is there. A
`--format json` document carries the same as `writable`, `mutate`, `auth` and
`write_cost`. An image packed without `--metadata` carries no vectors, and
every field then reads "the image does not say", which is not permission.

**`situ-walk`** is the interpreter: a table walk over live bytes, which also
serves as a fifth column in the differential check, answering the same
questions as four compiled backends about the same hostile bytes. `man situc`
covers the compiler; this one is documented by `situ-walk` with no arguments.

**`situ-walk-c`** is the same walk in C, for the case decision 0026 was
argued from -- a device whose framing must change without a firmware rebuild,
reading a description out of a fixed arena. `make walk-c` builds it, and a
differential test holds it to the Python walker: every probe the fifth column
makes, this answers. What it declines it declines *by name*.

The same walker is a library for a program to embed: `situ_walk.h` and
`libsitu-walk.a` beside the runtime, and its two source files under
`share/situc/walker/c` for a tree that vendors. A program reading a format it
learns at run time -- a store created with its record layout -- opens the
store's image, finds a struct or a member by the name the schema gives it, and
validates and reads the bytes without code generated for that format. It
allocates nothing and needs nothing from libc.

**`situ-edit` and `situ-edit-tui`** open a capture and a schema and show the
fields, which sounds like every template-driven hex editor and is not one.
010 Editor, Kaitai's IDE and Wireshark all do "open bytes, open a
description, see fields"; none of them carries **capability reasoning**, so
none can grey out a setter that does not exist, say that the field you just
looked at cannot be written in place, or show the blame chain for why
(decision 0034).

A struct with a `parameter` member cannot be read without one. `--arg N`,
repeated once per argument in declaration order, is how a negotiated block
size reaches the layout that depends on it; without it the tool names the
arguments it wants rather than defaulting one, because a view built on a
guessed block size reads the wrong bytes confidently. A nested struct that
takes one is opened with what the struct around it hands it.

A variant is a row naming the arm the message holds. An arm that is one
struct opens as one; an arm that is a run of bytes -- the data of a TLS
extension or a PNG chunk of a kind nothing types -- shows those bytes and
writes them, at another length too, the length that frames them following
(26.1564).

All three edit. `--set name=value` writes a number and `--set-bytes
name=hex` writes a run, where the schema permits it, and `--insert
chunks:1=hex` and `--remove chunks:1` put an element into a run of structs
or take one out -- the count that sizes it, and the new element's CRC,
following, as Edit > Insert Element does in the window and `i` and `x`
in the terminal; in the terminal, Enter
on a field does the same (or opens a nested struct) and `w` writes `--out`, and in the window the value
column is editable on exactly the rows the schema lets anybody write, with
what each write would cost beside it, and a nested struct opens in a
window of its own on a double click, over the same bytes. Under the fields
are the message's bytes, the chosen field's marked, and a byte clicked
chooses its field; `situ-edit --bytes` prints them. The window is Qt
Widgets and drives
`situ-edit --format json` rather than holding a second copy of the rules,
so it is the one of the three with a dependency beyond Python, built on its
own by `make gui`. Through qtty (vendored, fetched by `make gui`) the same
window runs on a terminal; the curses `situ-edit-tui` stays for a machine
with Python and nothing else. Every frontend draws the same rows -- what a
value reads as, what a write costs, which rows can be edited -- because
`editor/view.py` decides them once and the window reads them from the JSON.
An enum field reads `server (4)` and is edited by name: in the window with a
list searched by any part of a name, a closed enum taking only its members;
a number field takes nothing outside what its field can store, and a byte
run no more digits than it holds -- refused at the key, on the window and
through qtty alike.
What that means
is decided by the capability vectors and not by the editor: a member the
schema forbids anyone to write is refused, a value that does not fit its
width is refused, and **a write that would shift the layout on its own is
refused too** -- udp's `length` is a fixed scalar written in place whose
value decides how long the payload is, so storing 40 in an eight-byte
message would leave it claiming a 32-byte payload. That is measured rather
than assumed: the write goes into a copy, the copy is walked again, and every
member's offset and size are compared.

**The marker is the field and the refusal is the write.** `payload` shows
`[moves]` because `mutate = Shifting` says a write to it *may* move what
follows -- that is the member's character. Whether a particular write does is
a different question, and the extent comparison answers it: a run written at
the length it already has moves nothing and is allowed, which is what makes
the tool useful on a file. **Written shorter or longer, the field that sizes
it follows**: a PNG chunk's `data` grown by nine bytes moves `length` by nine
and recomputes the CRC; a UDP payload moves `length` and says the checksum is
stale, since that sum covers a pseudo-header the message does not carry.
Measured again, as always: only a write whose walk moves exactly what follows
the run, reads every other member the same, and leaves a conforming message
conforming is taken -- one that would break an invariant is refused. Inside
a larger message's window it is refused outright, until the invalidation
model can find the parent's lengths too.

A write to a covered field happens either way, since refusing would make the
field uneditable. Where the schema names the codec that computes the
checksum, the editor brings it up to date and says which span it summed; a
cryptographic tag is reported stale instead, because 14.1 puts that
arithmetic with the caller and situ owns no AES-GCM.

Nothing reaches the file without `--out`, which is the safe default for a
tool that edits files in place. The CLI can do everything the TUI can,
deliberately, because an interactive frontend is hard to test and a
scriptable one is not.

## How much of it you take

A schema may describe more of a protocol than you want generated, so how much
becomes code is a choice you make at the command line rather than in the
schema. `situc build --layer` takes it, defaulting to `view`. Six rungs, each
in all four backends:

| `--layer` | what it emits | the new "yes" |
|---|---|---|
| `view` | accessors over bytes you own | *(baseline)* |
| `edit` | build or resize a message whose extent is not fixed | may it allocate? |
| `relate` | predicates over two messages | may it look at two messages? |
| `frame` | a byte stream in, whole messages out | may it hold bytes between calls? |
| `converse` | match a reply to its request | may it hold messages between calls? |
| `drive` | send, receive, retransmit, time out | may it own I/O? |

The ladder is what stops "should situ do X" being asked once per adopter: the
question becomes "at which rung does X live", and it is answered once
(`doc/decision/0032-the-layer-ladder.md`). A rung emits
every file the rung below emits, byte-identical, plus new ones, so moving up
leaves you no already-reviewed file to review again. The rung you pick is the
invariant you get: `view` guarantees the allocation-free property above, and
`edit` is where it is spent.

A relation is a pure predicate over two views, read through the generated
getters rather than the bytes -- so a big-endian `u16` compares correctly
against a little-endian `u32` without the author thinking about it:

```c
situ_err_t situ_rel_response_to(situ_view_t request, situ_view_t response);
```

A `must` may also ask one message's run against the other's fields -- the
server's choice must be one the client offered:

```
relation agreed(h: hello, r: reply) {
	must any(g in h.groups: g.group == r.group);
}
```

`any` and `all` over a run of structs, walked once, in the four relate predicates
(26.1511) -- or over a run inside a struct a member holds, `h.suites.all`
(26.1515); the conversation table keys on the relation's equalities as
before, and the packed image declines such a relation by name.

A rule may hold rules inside it, each walked per element of the one around
it, and read a member of an element's variant arm -- false where another arm
is there. TLS's `chose_offered_group` is three walks deep: every key share the
reply names is a group some supported-groups extension of the hello offers.

```
relation chose_offered_group(hello: client_hello, reply: server_hello) {
	must all(x in reply.extensions.all: x.kind != 51
		|| any(e in hello.extensions.all: e.kind == 10
			&& any(g in e.body.groups.all: g.id == x.body.key_share.group)));
}
```

A `when` keeps one walk per rule, which every reader takes in one pass
(26.1561, 26.1562).

Who asks: at `relate` you do, with the predicate over two views or
`rel_<name>_bytes` over the two messages' bytes, which validates both
first. At `drive` the scheduler does: it holds the request for the resend,
and a reply that matches and breaks a rule is refused with the exchange
left open (26.1518).

**What a relation may say is decided once, not four times.** Python's integers
are arbitrary precision and would compare a `u64` against an `i8` happily; C,
C++ and Rust cannot. It is refused in all four, because a schema one backend
accepts and another does not is a schema that means two things. The walker
answers relations out of the packed image too, so a schema's predicates can be
exercised without generating or compiling anything.

**The ladder is one axis of three.** `--layer` says which invariants the
output holds to; `--owned`, `--materialize` and `--single-file` say what shape
it takes; and `--driver` says what pumps the top rung. The first two compose,
and the ladder explains refusals that used to stand alone: `--materialize`
turns down an uncapped run at `view` because the index would have to be
allocated, and `--layer edit --materialize` is how you ask for it anyway. That rung is sans-I/O
-- it never opens a socket and never reads a clock -- so `--driver` adds the
adapter that does, as an extra file over the same schema: `epoll`, `poll`,
`select`, `ppoll`, `blocking` and `io_uring` in C, `qt` in C++, `tokio` in
Rust, `asyncio` in Python. An unavailable pair is refused naming both, because
`--driver epoll --target python` is a worse asyncio (decision 0033).

Above `relate` a schema has to say more than bytes -- which relation pairs a
request with its reply, what the retry policy is -- because both endpoints
must agree and a command-line flag cannot make them agree. **None of it is
ever inferred.** There is no default timeout and no implicit retransmission;
where a schema states no policy the generated code has none. A deployment may
override a declared *value* at the command line and may never introduce a
*shape*. Rung 6 owns I/O and never owns the clock: time enters as a parameter,
so a timeout bug reproduces every run instead of racing a deadline nobody
wrote down. Which messages a receiver accepts once is the same kind of
agreement: `replay window(m: frame) [counter = m.seq, window = 64]` keeps a
session's last 64 counters, and `[nonce = ..., expires = ..., ahead = T,
unit = ms]` a set of nonces until they expire, in a table the caller sizes
(`capacity = N` states the least it may be), with `expiry = required`,
`optional` or `caller` saying whether a message may state none -- the last
asked of the caller per message, where the rule is the consumer's. Each generates a pure
`check` to ask before the tag -- a replay costs no decryption -- and a
`record` to ask after it, so a forgery records nothing; the state is the
caller's. And one message sent as many datagrams is put back together by
`reassemble pieces(f: frame) by same_message [index = f.head.index, count =
f.head.chunks, piece = f.body, messages = 8, bytes = 65536, timeout = 30000,
unit = ms]`: the relation's equalities say which pieces are one message,
every piece but the last is one stride long, the stride is never taken from
the last piece (whoever sends it would choose the layout), the bounds on what
is held and the clock's unit are stated rather than defaulted, and what is still missing comes back as ranges
for a re-request. `per = f.head.sender, per_max = 1` caps how many messages
one value of a key field holds at once, so one sender opening messages it
never finishes cannot take every slot, and a message the caller has given up
on is forgotten by its key. `count_max = 256` says a message has at most
256 pieces, so a slot keeps a bit a piece rather than a bit a byte of its
capacity. All four backends write the table.

## The language

`doc/grammar.ebnf` is the extracted grammar and section 7 of `project.md` is
the authority; what follows is the working vocabulary.

### Types and structure

**Directives** set how the rest of the file is read:

```situ
target buffer;          // or `mmio`, or `file`
endian big;             // or `little`, `native`
bit_order msb_first;    // or `lsb_first`
strictness = strict;    // or `lenient`
import "std/codecs.situ";      // relative to this file
import std "std/codecs.situ";  // from what situ installed
```

The two import forms resolve differently and neither falls back to the other.
A quoted path is read relative to the importing file, so which file it names
never depends on how `situc` was invoked. `import std "..."` reads from where
situ installed its own schemas, which is what lets a schema name a shipped
codec or format without hard-coding a prefix. That directory mirrors this tree
entry for entry, so one path names the same file whether situ is installed or
run in place: `import std "example/ipv4/ipv4.situ"` works either way.
`situc --print-std-dir` prints it, for a build system that needs the path
outside a schema.

Layers of one stack import together: IPv4's, TCP's and ICMP's examples each
declare the Internet checksum, since a schema read alone says what it uses,
and a declaration written alike in two files is one -- alike being the same
text, byte order and rules. Anything else of one name is refused (26.1543).

Two versions of one protocol declare the same names, a `record` in TLS and in
DTLS, so they are read side by side each in a namespace:

```situ
namespace tls  { import std "example/tls/tls.situ"; }
namespace dtls { import std "example/dtls/dtls.situ"; }
```

and are `tls::record` and `dtls::record` from then on, rules and all. What
either imports from `std` arrives once, outside both.

The examples ship, because they were written to be used and read rather than
only tested against. `example/designed.txt` records which of them situ invented
rather than described: a described schema is held to somebody else's
specification and can be imported on that basis, while a designed one names no
external authority.

**The target is the medium, and it is a bundle of assumptions rather than a
label.** Each brings what is true of its medium and refuses what cannot live
there. (It is not `situc build --target`, which picks the output *language*.
The two share a word and nothing else: `target file;` is where the bytes
live, `--target c` is what reads them.)

| target | what it brings | what it refuses |
|---|---|---|
| `buffer` | bytes somebody else owns; the extent is the caller's | the `mmio` attributes, and a `register` struct |
| `mmio` | `volatile` implicit, `access_width` honoured, a register's width fixed by the bus | anything whose extent the data decides |
| `file` | `effect = EffectOnWrite` on every member: a write is durable and visible to other processes | a `register` struct, the `mmio` attributes, and a top-level extent nothing bounds |

`target file` exists because a file is the one medium whose writes are not
pure stores, and that could not be said. Outside a memory-mapped register
nothing in situ has ever had an effect, so a generated setter for a
file-backed field looked exactly like one for a scratch buffer. Now it does
not:

```situ
target file;
endian little;

struct rec {
	u32  magic;
	u16  n;
	u8   data[n];
}
```

```
struct rec size=6..65541 mutate=Shifting repr=ValueConverted effect=EffectOnWrite
  rec.magic    offset=AbsoluteStatic(0x00) size=Fixed(4) ... effect=EffectOnWrite
  rec.n        offset=AbsoluteStatic(0x04) size=Fixed(2) ... effect=EffectOnWrite
  rec.data     offset=AbsoluteStatic(0x06) size=Bounded(0, 65535) ... effect=EffectOnWrite
```

A file that grows says so, and is not assumed to:

```situ
target file append;     // written, never implied
```

`append` makes the top-level extent growable and every address `Unstable`,
because a resize invalidates every outstanding pointer -- a real lattice
consequence, which is the argument for spelling it rather than implying it.
Most file formats do not grow, so a default that did would be wrong for most
of them. An unbounded top-level extent *without* `append` is refused: "the
first struct is what a reader acquires, so its extent is the file's, and
nothing here decides where it stops".

Sparse files are deliberately absent. A hole reads as zeros cheaply and the
first write into it allocates and may fail, so a write's cost and its
fallibility would depend on *where within a member* it happens -- and no axis
varies a property by position. That is a lattice question before it is a
target question, and inventing an axis to serve a target is the wrong order
(decision 0047).

What `target file` does *not* claim is that access is safe. A mapped file can
fault under a live view -- another process truncates it and a load becomes a
`SIGBUS`, which no bounds check prevents. That is real, and it is not
file-specific: a shared-memory segment another process can shrink has it too,
so it belongs to its own record rather than smuggled in under a target.

**A file format says how it is recognised**, in the same schema, by naming
its own members rather than restating them:

```
identify png(f: png_signature) [media = "image/png"] {
    sufficient f;                   // the signature: certain on its own
    supporting extension "png";     // a hint, never alone
}
```

Each line is `sufficient`, `required` or `supporting`; a bare member is its
own constraint (a preamble, a `[must_eq]`, a closed enum, a bound) and a
comparison narrows one. The verdict is a named level -- certain, likely,
possible -- never a score. `situc identify -s a.situ -s b.situ FILE...`
judges every format from one read of each file's first bytes, and
`--magic` writes the same rules for `file(1)`, `--mime` a shared-mime-info
package for the desktop, and `--c` one C file that judges them all for a
search tool. A text format names a heuristic instead -- `required text
csv;`, or `utf8`, `ascii`, `json` -- since writing one out would mean
inventing a programming language. The first tier reads only
fixed offsets, and refuses an item that would need more.

**Scalars** are spelled by width, and the width need not be a whole byte:

| spelling | meaning |
|---|---|
| `u1` .. `u64`, `i8` .. `i64` | unsigned and signed integers; any width that is not a whole number of bytes is bit-packed, in a run (`u4 digit[n]`) as alone |
| `f16`, `f32`, `f64` | IEEE floats |
| `bit`, `bool` | a single bit |
| `byte` | eight bits with no numeric reading |
| `q16_16`, `uq8_8` | fixed point, signed and unsigned; the width is the sum of the halves |
| `bcd4` | packed binary-coded decimal: four digits in two bytes, a nibble each |

**Structure.** `struct` is the ordinary case; the rest exist for shapes a
struct cannot describe:

| construct | for |
|---|---|
| `struct name { ... }` | members in declaration order |
| `positional { ... }` | a group whose offsets are asserted rather than accumulated |
| `variant v switch (e) { case 1: ... case 4, 8 .. 11: ... default: error }` | one of several layouts, chosen by a field already read, by arithmetic over some or a comparison (`switch (flags & 3)`, `switch (length < 0)`), or by the frame's length with `switch (remaining)` |
| `peek u8 kind;` | a discriminant read at the cursor and not spent, so the arm it selects owns the byte |
| `parameter u8 block_size;` | an argument the *caller* supplies: zero bytes wide, read by every expression a field is read by |
| `let u64 offset = (high << 32) \| low;` | a value the struct's fields assemble, named: zero bytes wide, a getter in every reader, and usable by any expression after it, or as `h.offset` in a size of the struct that holds it as `h` -- computed modulo 2^64 and held to its width, so the four agree. It reads integer fields, varints, enums, whose arms it names, `mode == kind.mono`, and text numbers (0 where the digits are not one), and what a size reads further off: a number of a nested struct, `hdr.len`, an element of a run, `table[k].len`, and a number of a variant's arm, `short.len + long.len`, 0 where there is none. A comparison is 1 or 0, and a token member is compared with one of its arms: `count * ((unit == time_unit.d) * 86400 + ...)` |
| `indexed (base = region) { ... }` | members reached through an offset table |
| `tlv name (tag_decode = ..., value_size = ...)` | a run of tag-length-value items, with the item grammar declared |
| `opaque name [ n ]` | bytes with no described interior |
| `authenticated { ... }` | a region covered by a tag |
| `sealed name (codec) { ... }` | a region nothing may read before the tag verifies |
| `coded name (codec) { ... }` | a region transformed before it is read |
| `register` / `register_block` | an MMIO register with its bus width, access rules and `reset` value |
| `sequence name { lock r max N; write r [f = 1]; poll r [f = 0] max N; read r; unlock r; }` | the order a driver accesses registers in, field values (`[busy = 1]`, a slice `[data[24] = 0]`) on writes, polls and reads, with `any { ... }`, `repeat { ... }`, `either { ... } or { ... }` and other sequences by name; a value bound from the trace (`read boot [addr -> old]`, and a name bound twice held to its value) and a condition on an access over its fields, the bindings and the constants (`write flash_addr where ((addr >> LOG2CHUNK & 1) != (old >> LOG2CHUNK & 1))`), and the same at a sequence's use, on every access to a register inside it (`program [flash_addr [addr[SLOT] -> new]];`, a slice's bit a literal or a `const` that `--define` sets per trace); `situc verify schema --trace FILE` holds a recorded trace (`R|W address value`, hex) to it, and to every register's access mode and reserved bits with or without a sequence |
| `pad_to(n);` | the bytes from here to the next multiple of `n` |
| `pad_random(min, max) u8 fill[];` | a run of unpredictable length, so the extent carries no information |
| `preamble u8[8] = "\x89PNG\r\n\x1a\n";` | fixed bytes the format requires, checked and given no accessor -- anonymous, so there is nothing to name one (decision 0052) |

**Declarations** name a thing the members then use:

| declaration | for |
|---|---|
| `enum name : u8 { a = 1, default = error }` | a named value set; `default` is `error`, or `pass` to admit unknown values |
| `tokens name { helo = "HELO" }` | a set of text keywords of differing length, matched against a delimited member |
| `const name = expr;` | a compile-time constant |
| `const kbps = { 0, 32, 40, 48 };` | a table of numbers, read as `kbps[index]`, which is 0 where the table has no such one |
| `endian_marker name : u16 { little = 0x4949, big = 0x4D4D }` | a byte order the *data* declares |
| `varint_type name { encoding = leb128; max_bits = 64; }` | a variable-length integer encoding |
| `codec name { ... }` and `impl name extern "sym";` | a transform's property signature, and what implements it |
| `relation name(a: t, b: t) { must ...; }` | a predicate over two messages, for request/response pairing |
| `namespace name { ... }` | a block whose types are `name::type`, to keep two of one name apart (0012); an `import` inside it brings a file in under the name |
| `when p.ver == 0 refuse zero_version "..."` | what a message MEANS beyond its layout: an identity a consumer keys on, and a default sentence |
| `registry settings { "net/metric" : count [max = 255, default = "100"] "..."; }` | a keyspace of typed cells: each key's value is a message of a struct, bounded and described, and a key ending in `/` is a family (0070) |
| `policy scope { estate, host }` | words a registry's entries may use for an attribute the consumer owns, `[scope = estate \| host]`, checked and not interpreted (0070) |

**A byte order the data declares** is TIFF's, and it is a construct rather
than a case of `endian native` because the answer is in the bytes rather than
in the machine:

```situ
endian_marker byte_order : u16 {
	little = 0x4949,        // "II"
	big    = 0x4D4D,        // "MM"
}

struct tiff_header [endian = from(byte_order)] {
	endian_marker  byte_order;
	u16            magic       [must_eq = 42];
	u32            ifd_offset;
}
```

It is cheap to support for one reason: endianness never changes extent, so
`offset` and `size` are untouched and only `repr` moves. The format admits two
encodings of one value, so it is not canonical -- but exactly one is valid
*given* the marker, which is what `require deterministic_writer(...)` asserts.

**A varint is decoded rather than declared**, so the type carries the
decoder's own parameters rather than the schema's convenience:

```situ
varint_type sqlite_varint {
	encoding  = be128;      // or another of the table
	max_bits  = 64;
	max_bytes = 9;          // SQLite's ninth byte carries eight bits, not seven
}
```

| `encoding` | what it is | who writes it |
|---|---|---|
| `leb128` | seven bits to a byte, the low ones first | protobuf, DWARF, WebAssembly |
| `be128` | the same, the high ones first | SQLite, MIDI |
| `sleb128` | `leb128` with its sign in the last byte | DWARF, WebAssembly |
| `quic` | the top two bits of the first byte say how many bytes | QUIC, HTTP/3 |
| `der`, `compactsize`, `lenenc`, `cbor`, `websocket` | the first byte is the number, or says how many bytes hold it | X.509, Bitcoin, MySQL, CBOR, WebSocket |
| `hpack`, `lebprefix` | the low `prefix` bits of a byte shared with fields, and more bytes where they are not enough | HPACK; git's packs |
| `bertag` | the same of a BER tag's five bits | X.509, SNMP |
| `ebml`, `ebml_id` | the first set bit says how many bytes; an ID keeps it | Matroska |
| `utf8` | as a code point is written | FLAC |
| `bijective128` | `be128` where no number has two spellings | git's deltas, Bitcoin Core |
| `lacing` | bytes that add up, each 255 but the last | H.264's and H.265's SEI, LZ4, Vorbis's headers |

`transform = zigzag` is the other spelling, for a signed varint. `minimal;`
demands one encoding per value, which is what makes a varint field canonical
rather than merely readable: `validate` refuses a longer spelling, as a member,
in a run and as a `tlv` region's tag or length.

### Where a member ends

This is the question the language spends most of itself on, because it is what
decides the capability vector:

```situ
u8   fixed[4];                        // a count
u8   rest[remaining];                 // to the end of the frame
u8   body[remaining] max 470;         // and no further, or the frame is refused
u8   cipher[remaining]; u8 tag[16];   // the frame less the fixed members after it
peek u8 pad at end;                   // the last byte, read before what it sizes
u8   body[remaining]; u8 padding[pad]; // the frame less a length read before it
u8   exts[total] [holds = ext_list];  // these bytes are a struct: its [remaining] ends here
u8   chunks[sum(lens)];               // what a table of lengths adds up to
u8   chunk[lens[k]];                  // or one length of it, by its index
u8   extra[opt.len];                  // a variant's arm's, 0 where another arm is
part(n = lens[index]) parts[count];   // each of a run handed its own entry of a table
u8   name[]    until ':';             // to a delimiter, written as a character
u8   value[]   until "\r\n" | '\n';    // or to whichever of several comes first
u8   line[]    until "\n" | end;       // or to the end of the frame, if that is first
u8   method[]  until " " max 16;      // bounded, so it stays allocatable
nlattr attrs[] while (nla_len >= 4);  // while a predicate over each element holds
chunk  parts[] while (hdr.kind != 0); // or a field of a struct each element holds
chunk  body[] while (size != 0);      // `hex u32 size until "\r\n"`: HTTP's, digits too
chunk  cs[] while (kind != chunk_type.iend);   // or a member of an enum, of bytes too
entry  pool[] until sum(1 + wide) == slots;    // as many as add up to a number; >= to go past
u8   pixels[n] at file.pixel_offset;  // placed where the data says, from the message
tos  old at 1 from ip;                // from where this struct begins: a second reading
val  far at off from head;            // or one it is carried in, through those between
u32  crc @ 0x1c;                      // assert the offset the solver computed
```

`at E from a`, `a` a struct the member is carried in, makes each struct between
take `a`'s start as a `[stream]` parameter, `a_start`, and hand it on; `a`
hands its own. Reading one of those structs alone, its caller says where `a`
starts: an offset into the message in C, C++, Python and PicoLisp, and in Rust
an address, the message's own plus that offset, since a Rust view holds no
message (26.1601). Wireshark reads it as a preference, or from the struct that
hands it down. A struct carried where no `a` is cannot be read so, and is
refused by name.

`before` is `until`'s other half: `until` is a TERMINATOR and the delimiter
belongs to the member, `before` is a SEPARATOR and it belongs to neither
side. A CRLF is the first; the comma in `{"a":1,"b":2}` is the second.

### Where a member begins

Every text format has bytes that may stand between two tokens and mean
nothing, and the run in front of a token belongs to that token -- because a
struct's members partition its bytes exactly and the member before it is
finished:

```situ
whitespace ' ' | '\t' | '\r' | '\n';    // what this format calls whitespace
u8   kind    skip;                      // that set, if it is there
u8   colon   skip ' ' | '\t';           // or a set of this member's own
```

The set is declared rather than supplied, because the formats disagree:
those four bytes are JSON's by RFC 8259, and HTTP's optional whitespace is
two of them. What a lead costs is the offset -- reaching the member means
reading the whitespace, so it and everything after it are `Scanned`, which
is the price a delimiter already charges.

### Choosing between layouts, and describing a run of items

A `variant` is one of several layouts chosen by a field already read, and it
is where a format stops being a struct:

```situ
// example/icmp/icmp.situ, verbatim.
variant body switch (type) {
	case icmp_type.echo_request:            icmp_echo_id  echo;
	case icmp_type.echo_reply:              icmp_echo_id  reply;
	case icmp_type.redirect:                u8            gateway[4];
	case icmp_type.destination_unreachable: icmp_frag     frag;
	case icmp_type.time_exceeded:           u8            unused[4];
	case icmp_type.parameter_problem:       u8            pointer[4];
}
```

`default:` takes `error`, `opaque` or a member -- three different positions
on an unknown discriminant, stated rather than implied. A `case` may have
several values, and a range of them has both its ends in it:

```situ
// example/tga/tga.situ, abridged.
variant pixels switch (head.kind) {
	case 0: nothing no_pixels;
	case 1 .. 3:
		u8 plain[head.width * head.height * ((head.depth + 7) / 8)];
	case 9 .. 11:
		packets(total = head.width * head.height,
		        size  = (head.depth + 7) / 8) packed;
	default: error;
}
```

A value in two cases is refused, and so is one the field has no bits for.

An arm may be a run, of bytes, numbers or records: `case 9: cause
causes[remaining];`. Its records are counted, asked for by number and stepped
through as any run's are -- `situ_chunk_body_causes_count`, `_at` and `_next`
in C -- and each of the three refuses a message that has another arm.

**A run may end in a pointer.** A DNS name is labels, and may end in a
pointer to an earlier offset of its message where the rest of it is
spelled. A `follow` says so, and how far a reader may go:

```situ
// example/dnsname/dnsname.situ, verbatim.
follow name.labels when (form == 3) at ((rest << 8) | body.pointer_low)
	[hops = 127, total = 255];
```

A pointer may only go strictly backward, so the chain ends; `hops` and
`total` bound how many pointers and how many bytes of name lie behind it,
so a hostile message buys a stated amount of work and no more. `validate`
refuses a pointer forward or to itself, a chain past either bound, and a
name behind a pointer that breaks the label rules. And the struct gains a
`_copy` that writes the name out whole, uncompressed, into a buffer of
`total` bytes -- which always suffices.

**A stream may be cut over many records.** PNG's image is one zlib stream
split across every IDAT chunk. A `join` names the run, which elements it
takes and which member of each, and bounds the result:

```situ
// example/png/png.situ, verbatim.
join png_file.chunks when (kind == chunk_type.idat) take (body.data)
	[max = 268435456];
```

Each backend gains `chunks_join`, which writes the IDAT bodies in order into
the caller's buffer -- refused past the bound, or past the buffer -- for the
caller to inflate -- with the `zlib` decoder generated beside it, say -- and
read as `image_data`, the rows and their filter bytes.

**The field may be a FourCC.** PNG's chunk type, RIFF's chunk id and MP4's
box type are a byte-run enum, and a variant switches on one the same way --
by its members, or by a literal of its width. A `when` compares one with a
member too, `c.kind == chunk_type.ihdr`, and nothing else:

```situ
// example/png/png.situ, verbatim.
variant body[length] switch (kind) {
	case chunk_type.ihdr: ihdr_body                     ihdr;
	case chunk_type.plte: plte_body                     plte;
	case chunk_type.text: text_body                     text;
	case chunk_type.ztxt: ztxt_body                     ztxt;
	case chunk_type.time: time_body                     time;
	default:              u8 data[length];
}
```

**Or the frame's length chooses.** Some formats say which shape follows only
by how long they are: NTP appends no authenticator, an MD5 one or a SHA-1 one,
and the datagram's length is the only witness. `switch (remaining)` reads the
bytes from the variant to the frame's end, and each `case N` arm is held to
being N bytes:

```situ
// example/ntp/ntp.situ, verbatim.
variant authenticator switch (remaining) {
	case 0:  no_authenticator   none;
	case 20: md5_authenticator  md5;
	case 24: sha1_authenticator sha1;
	default: error;
}
```

**A discriminant may be read without being spent.** A `variant` switches on
a field, and a field occupies its bytes -- so an arm normally begins after
the discriminant. Some formats need the byte to belong to the value it
selects, and `peek` is how:

```situ
struct value {
	peek u8  kind  skip;
	variant body switch (kind) {
		case '{':  object   as_object;
		default:   number   as_number;
	}
}
```

The member is read at the cursor and contributes nothing to the struct's
extent, so the arm begins where the discriminant began and owns the byte.
It is `before` for dispatch: a delimiter may belong to the member it ends
or to neither side, and this is that question one construct along. Without
it `{"a":12.5}` hands the number arm `2.5`, because the `1` was spent
choosing it (decision 0057).

The peeked bytes are still the struct's own, so a struct whose arm may be
empty cannot peek past its end: on a message where that arm is chosen the
struct is zero bytes long, and the bytes the peek would read belong to
whatever follows. Put the `peek` and the `variant` in the enclosing
struct instead, where those bytes are in the frame.

A `tlv` region describes a run of tag-length-value items by declaring the
item grammar, which is what lets the compiler reason about a self-describing
format without a parser being written for it:

```situ
// example/protobuf/protobuf.situ, abridged.
tlv fields (
	tag_type       = pb_varint,
	tag_decode     = { field = tag >> 3, wire = tag & 0x7 },
	tag_identity   = field,          // which half of the tag names an item
	value_size     = switch (wire) {
		case 0: self_delimiting,
		case 1: 8,
		case 2: prefixed(pb_varint),
		case 5: 4,
		default: error,              // groups are not supported
	},
	duplicate_tags = allowed,
	known = { 1 : { name = user_id, wire = 0, type = pb_varint }, ... },
);
```

A `known` value of a struct type is held to whole structs, each by its
own checks, or to one over the whole value where the struct's extent varies,
as a protobuf message in a message. One that can hold its own struct is
followed as deep as the struct's `[limit]` or `[depth]` says, and not looked into
where it states neither; a scalar type is read two ways by real formats -- a run of it,
or one integer of at most its width, as CoAP's uint options are -- so it is
held only where `form = run` or `form = number` says which (26.1167).

The entry's `type` is also how the value is read. `find` and the by-name
accessor hand back an item, and a read named after it takes the item to
its value, in the encoding and byte order the schema states:

```c
situ_proto_message_fields_item_t item;
uint64_t id;

if (situ_proto_message_fields_user_id(view, &item) == SITU_OK)
	err = situ_proto_message_fields_value_user_id(&item, &id);
```

An `f32` on a wire of four bytes comes out a `float`, an enum its enum, a
struct a view of it. A value that is a run -- `form = run`, or a repeated
number, packed or not -- has `_next_` in place of `_value_`, which takes a
cursor and hands out one element a call. Both refuse an item of another tag
or wire, and a value that is not of its type (26.1954).

A value's extent is one of five things: a literal count,
`self_delimiting` for a type that carries its own, `prefixed(T)` for a
length that sits before the value on the wire, `error` for a wire type the
schema refuses, or **an expression over the tag's own decoded parts** --
which is CoAP's option header, where the length is the second nibble of the
byte just read:

```situ
tlv options (
	tag_type     = u8,
	tag_decode   = { delta = tag >> 4, length = tag & 0x0F },
	tag_identity = delta,
	value_size   = switch (delta) { default: length },
);
```

An item's identity may be **carried** rather than read, which is CoAP's
option number -- the running sum of every delta ahead of it:

```situ
tag_running  = { number = previous + delta },
tag_identity = number,
```

`previous` is that value for the item before and zero before the first, so a
`known` key matches the number rather than the delta. It is the only state
situ keeps in a layout rather than inside a codec, and the generated `read`
takes it as a parameter: an item reached by offset alone cannot have one.

**Writing an item** needs the tag's encoder, which the schema does not
state: it is derived from `tag_decode`. A part that takes a run of the
tag's bits -- the tag whole, `tag >> 3`, `tag & 0x7` -- is handed to the
writer and placed back; any other part is recomputed as the reader
computes it, and the writer refuses a part that does not fit its bits.
Every walked region whose tag bits are each read by exactly one part
gets one -- a bit nobody reads would be the writer's to choose, which the
schema does not state -- writing one item into a caller's buffer:

```c
/* field 1, wire type 0, the varint 150: writes 08 96 01 */
situ_proto_message_fields_write(out, cap, 1u, 0u, value, 2u, &written);
/* a `known` item whose entry states its parts, by name */
situ_proto_message_fields_write_username(out, cap, name, len, &written);
/* and from its value, where the entry's `type` is a number */
situ_proto_message_fields_put_user_id(out, cap, 150u, &written);
```

`_put_` takes what `_value_` hands out, and a run's takes the whole run --
an array and a count, a slice, an iterable -- and writes it in one item. A
value its type has no spelling for is refused (26.1959).

Items written one after another are a region the builder takes as bytes,
and an unknown item is copied through by the extent every reader gives it,
so a message can be rebuilt with one item changed and the rest
byte-identical. A carried part is the caller's: CoAP's writer takes the
delta, not the option number.

**A region may name the tag that ends it**, which is CoAP's payload marker:
`end = 0xFF` says that where an option would start, `0xFF` ends the options,
and the member after the region -- `u8 payload[remaining]` -- reads the rest.
A region with no `end` reaches the end of its frame, and nothing may follow
it.

**A decoded part may be read on from the bytes after the tag**, which is
CoAP's extended option header: a delta or length nibble of 13 or 14 says the
real value is in one or two bytes that follow, biased by 13 or 269.

```situ
tag_extend = {
	delta  = switch (delta)  { case 13: u8 + 13, case 14: u16 + 269 },
	length = switch (length) { case 13: u8 + 13, case 14: u16 + 269 },
},
```

`example/coap/coap.situ` is the protocol all of those were built for: the
header, the token, the options -- extended ones included -- and the payload.
It **refuses** a nibble of 15 rather than guessing, which RFC 7252 makes a
format error; one decoded part catches it, which is what
`switch (escape) { case 0: length, default: error }` is doing.

`indexed (base = region)` is the other shape a struct cannot describe:
members reached through an offset table rather than laid out in order, which
is what a page format like SQLite's does. `opaque name [n]` is the honest
answer where the interior is not described at all.

### The expression language

Small on purpose, because everything in it has to be evaluable by the layout
solver *and* by four backends *and* by a table walk. Field references,
arithmetic, comparisons, and eight builtins: `min`, `max` and `align_up` over
values; `popcount` over a bitmap; `size`, `offset` and `count` over the layout;
`sum` over a table of lengths. A size, a count, an `at` and an argument read
one element of a run too, `lens[k]` or `table[k].length`, which is 0 where
there is no element `k`; a `when s.k >= s.n refuse ...` refuses the message.
A table of the schema's own, `const kbps = { 0, 32, 40 };`, is read by any
expression, `kbps[index]`, a `when` and a `let` included.
Sizes read a member of an earlier variant's arm the same way, `opt.len`, 0 where
another arm is chosen, and either of them in a struct declared earlier,
`header.table[k].length`.

```situ
u8       body[length - 8];              // arithmetic over a field already read
u8       text[table[pick].length] at table[pick].offset;
reserved u8 [align_up(nla_len, 4) - nla_len] [must_be_zero];
require  size(udp_header) == 8;
require  offset(tcp_header.options) == 20;
```

A length that is the difference of two fields is proved by the bound one of
them states, so what SSH's packet says is what the schema says:

```situ
u32  packet_length;
u8   padding_length [max = packet_length - 1];
u8   payload[packet_length - padding_length - 1];
```

`remaining` is the one keyword that is not an expression: it means "to the
end of the frame", and it is what makes a member's size depend on the buffer
rather than on the message.

`max N` after it says how far the run may reach, for a body whose real bound
lives in the enclosing record and so has no field here to be sized from. The
number counts elements, as the brackets do; `until D max N` counts bytes, as
a scan does. A frame longer than the cap is refused rather than read in part.

That second line is netlink's alignment padding written by hand, and it is
also what `pad_to(4);` says in one member -- `base::Pickle`, cpio and most
RPC framings all spell it the long way. The construct exists because the
long way is a `reserved` run the map labels `<reserved0>`, where `pad_to`
labels it `<pad>` and the wire signature carries it as padding rather than as
bytes that happen to be zero.

### Strictness

`strictness = strict` or `lenient`, at file level, and it is section 14.5's
answer about malleability rather than a parser mood. Lenient makes
`canonical` `NonCanonical` throughout, so the generated code does not hold a
message to one canonical form -- and the map records that, which is the
point. A schema that accepts what the format permits and the author would
rather refuse has said so in the artifact a reviewer diffs, instead of in a
comment.

### Attributes, requirements and invariants

**Attributes** are a closed vocabulary in brackets, and a table says which
member kinds each may appear on -- an attribute in the wrong place is refused
rather than ignored. `[min = 8]`, `[max = N]`, `[must_eq = 0x1f]`,
`[must_be_zero]`, `[preserve]`, `[since = 2]` for a member a later version
added, `[secret]`, `[self_as = 0]` for what a checksum's own bytes read as
while it is computed, `[allow_straddle]` for a bit field that crosses a byte
boundary on purpose, `[require_aligned]` for one that must start on its
natural boundary, `[non_canonical]` for a weakening the lattice cannot
derive and the schema therefore has to state.

The ones whose placement rule is the interesting part:

| attribute | where, and what it says |
|---|---|
| `[equalize]` | on a `variant`: pad every arm to the largest, which buys back a static offset for whatever follows |
| `[allow_unverified_read]` | on a `sealed` region: waive the stage gate |
| `[tag_order = before]` / `[tag_order = after]` | on a `coded` region a tag covers: whether the transform runs before or after the tag is computed |
| `[size = n]` / `[size = remaining]` | on a `coded` region whose codec compresses: the bytes it occupies on the wire, which its output cannot say -- ZIP's compressed size, a PNG chunk's end. Decoding must then give the interior's own size, read from fields outside it: the decoder is handed exactly that room, so more is its refusal (the bomb) and less is refused as a mismatch (26.1498) |
| `[max = N]` | on such a region where no field says how much it decodes to -- a PNG zTXt or iCCP: the most bytes decoding may give, a constant the caller sizes the buffer by, and all the room the decoder is handed (26.1503) |
| `[truncated]` | on a `tag`: its width is deliberately less than the one its codec produces. Refused on a `checksum`, whose width is its code's (0067) |
| `[self_as = 0]` | on a `tag` or `checksum` inside its own coverage: what its bytes read as while the algorithm runs |
| `[endian = little]` | on a `tag` or `checksum` whose codec the schema names, as on a scalar: the order its sum is stored in, where that is not the order of the numbers around it -- SCTP's and iSCSI's CRC-32C, PPP's FCS, InfiniBand's ICRC (26.2061) |
| `[allow_host_dependent]` | on a struct whose layout the *host* decides -- netlink's, where every field is a plain dereference |
| `[fills_frame]` | on a struct its frame holds exactly: a byte after it is refused by every reader, measured as `size(s)` against `remaining` |
| `[time = ms, epoch = unix]` / `[duration = us]` | on a member read as one number, or a `let` assembling one (`let u64 at [time = s / (1 << 32), epoch = ntp] = seconds << 32 \| fraction;`): what time it counts -- an instant since an epoch (`unix`, `ntp`, `gps`, `tai`, `caller` or a date), or an interval -- in any unit: `ns`, `s / 90000`, `s / (1 << 32)`, `ns * 100`, `month`, or a factor the message or the caller states, `ns * hdr.scale`. In the wire signature, so two consumers reading a timestamp differently fail `wire --check` by name, and in every reader as constants beside the member (26.1165) |
| `[ascending = key]` / `[ascending = (a, b)]` / `[ascending]` | on a counted run: each element's key -- one member, or several in turn -- or each element, above the one before -- a sorted index, held by `validate` |
| `[must_be_zero]` / `[must_be_one]` | on a `reserved` run: which way it is reserved, and it is checked |
| `[preserve]` / `[unknown]` | on a `reserved` run: carry the bits through, or accept them, rather than demanding a value |
| `[on_read = clear]` / `[on_write = ...]` | on an `mmio` register field: the side effect access has, which is why `effect` is an axis; `[rw, on_read = set]` is a test-and-set semaphore |
| `[rsvd]` | on a register field: SystemRDL's reserved, which is not `reserved u2 [preserve]` |
| `[timeout_ms = N]` / `[retries = N]` | on a `relation`: the retransmission and timing contract of an exchange, which both endpoints must agree on |
| `[resend_ms = N]` | on a `relation` with `retries`: resend every N milliseconds within the total `timeout_ms`, rather than spending the whole wait on one attempt |
| `[after = REGION]` | on a `relation`: its reply is matched only through that sealed region's gate, so only a reply whose tag verified can end an exchange, and the key may name fields behind it |
| `[resend_part_ms = N]` / `[retries_part = N]` | on a `relation` with `resend_ms`: once the consumer says part of the reply is held, resend N milliseconds after the last send, at most `retries_part` times in all -- the path works, so what is missing was lost rather than slow |

A member may carry an access mode too -- `[rw]`, `[ro]`, `[wo]`, `[w1c]`,
`[w0c]`, `[w1s]`, `[w0s]`, `[rc]`, `[rs]`, `[wo_once]` -- which is the
register vocabulary, and which is where `mutate` and `effect` come from for a
memory-mapped field.

**The rest of the declarations:**

```situ
const header_bytes = 8;
enum operation : u16 { request = 1, reply = 2, }
checksum u8 header_checksum[2] covers(header) [self_as = 0];
require absolute_static(arp_packet);   // fails the build if it does not hold
invariant derived.total == size(derived.a) + size(derived.b);
```

An `invariant`'s right side reads `size`, `count` and `offset` of members, or
`size(s)` of the struct itself for a length that counts the whole message.
`validate` refuses a message that contradicts it, and each language has a
`recompute` that puts it right. `count` of a run of records is how many there
are, whatever ends the run.

**What a message means, beyond what it holds.** `when` states a predicate
over one message, a severity, an identity and a default sentence:

```situ
when frame.ver == 0
	refuse zero_version
	"version 0 was never shipped; a message claiming it is malformed";

when frame.length > 4096
	warn oversized
	"longer than any v1 reader was written to hold";

when frame.ver == 1
	note legacy_framing
	"v1 counts the header in `length`; every later version does not";
```

A rule may read a run's elements, each over its own view:

```situ
when any(r in permit.rules: r.kind == none) && count(permit.rules) > 1
	refuse none_alone "`none` stands alone";
```

`any`, `all`, `count(r in run: pred)` and `count(run)`, the run walked once
however it ends -- by a count, a `while` or a delimiter;
`unique(r in run: r.name)` says no two elements share a key, over a run
whose size bounds how many pairs that is.
A rule's body reads its element's members and constants, and a number of
the struct the run is in, read once before the walk: `s.limit`, or through
a header nested in it, as GIF's `gif.screen.width` is.

`any`, `all` and `count` may name two, the element before and the one in hand,
which is how records in order and extents that do not overlap are stated, and
`sum` adds up what each holds, 63 bits being room for every element a message
can have:

```situ
when !all(a, b in pe_header.sections:
          a.virtual_address + a.virtual_size <= b.virtual_address)
	refuse sections_overlap "sections ascend in memory and share none of it";
when sum(e in central_directory.entries: 30 + e.name_len + e.compressed)
		> central_directory.before
	refuse entries_overlap "two entries are the same bytes of the archive";
```

`after(x in run: later, earlier)` says an element of one kind comes behind one
of another, which is how a format's order is refused; a third predicate is what
the second comes after in turn, so this is image data in two stretches:

```situ
when after(c in png_file.chunks: c.kind == chunk_type.idat,
           c.kind != chunk_type.idat, c.kind == chunk_type.idat)
	refuse split_data "the IDAT chunks follow one another";
```

What it reads of an element is its numbers, a `let` of them included, so a
value that flags put together is asked about by its name, and may end the run
as well: `part each[] until sum(size) == total;`. A body may also read a
scalar of the struct the run is in, read once before the walk, and a
comparison may name one element by its position:

```situ
when !all(r in log.recs: r.value <= log.limit)
	refuse over_limit "a value over the log's own limit";
when log.recs[0].kind != 1
	refuse not_first "a log opens with a kind-1 record";
```

`log.recs[0]` asks element 0 alone, and a log with no records says nothing
about it.

A rule may hold what a sealed region holds to what is outside it. `validate`
may not read ciphertext, so that one is asked when the region is opened, and
the open refuses:

```situ
when sealed_packet.body.padding_length + 2 > sealed_packet.packet_length
	refuse sealed_padding "the padding leaves no room for a message";
```

A body may read one element's member too, through a struct arm its variant
chooses -- PNG bounds every palette by the first chunk's bit depth:

```situ
when !all(p in png_file.chunks: p.kind != chunk_type.plte
          || png_file.chunks[0].body.ihdr.bit_depth >= 8
          || p.length <= 6)
	refuse palette_too_long "PLTE has more entries than the bit depth allows";
```

Where that element or its arm is not there, the body is false for every
element: nothing is read past it.

And each element's own arm, against the first chunk's -- an animation's frame
lies inside the image:

```situ
when png_file.chunks[0].kind == chunk_type.ihdr
	&& !all(c in png_file.chunks: c.kind != chunk_type.fctl
	        || c.body.fctl.x + c.body.fctl.width
	           <= png_file.chunks[0].body.ihdr.width
	        && c.body.fctl.y + c.body.fctl.height
	           <= png_file.chunks[0].body.ihdr.height)
	refuse frame_outside "an animation's frame lies inside the image";
```

A comparison reading an arm is true only where that arm is the one present,
so an element of another kind needs no guard on its discriminant; a `when`
reads its own struct's arm the same way, `m.body.frame.at > m.limit`
(26.1548, 26.1551), and a member of the struct a run of bytes `[holds]`,
`r.held.offset > s.last`, which is there where the run is long enough for one
(26.2009). A truth counts as a number, `(a > 9) + count(...)`, in
every backend; a floating-point field is refused in a rule, a size, a bound's
value or a discriminant, since the four would each round it their own way (26.1552).

`matches(s.field, grammar)` asks a run against a grammar where the rest of
a predicate says to, as `[matches]` asks it always:

```situ
when field.kind == 1 && !matches(field.value, digits)
	refuse not_digits "a kind-1 value is digits";
```

`count(key)` of a run of bytes is its bytes with no terminator among them,
where `size(key)` counts a terminator that is there: a key of exactly 64
digits, ended by a space or by the value's end, is `count(key) == 64`, and
no `size` rule can say it, 64 digits and a space measuring as 65 digits do.

Three severities and no fourth. `refuse` makes a message illegal and
`validate` says so; `warn` and `note` describe one that conforms. All three
come back from the sibling `situ_frame_messages(view, ids, cap, &count)`,
which does not stop at the first -- `validate` short-circuits because for a
verdict the first failure is the answer, and a caller asking what a message
*says* wants all of it.

A predicate reads the message's fields, `size(m)` of a member or `size(s)`
of the struct itself, and `offset(s)`: where the struct sits in the message,
which is zero for the one a reader was handed and a link's own address down
a chain -- so a list that must go forward says so:

```situ
when chain.head.next != 0xFF000000 && chain.head.next <= offset(chain)
	refuse backwards "a section points at or before itself";
```

**The identity is the contract and the text is a default.** The id is always
emitted and costs a small integer; the sentence arrives only under
`--messages`, because text needs a locale, a log format and a flash budget
situ cannot choose for a target it has never seen. A consumer with its own
catalogue keys on `zero_version` and renders its own words. Six descriptions
carry it: the four backends, both walkers, the editor, the Wireshark
dissector (as expert info) and `situc doc`.

**An argument the caller supplies.** `parameter u8 block_size;` is a member
of zero width -- no bytes, no offset -- for a format whose shape follows a
fact the message does not carry: a negotiated cipher suite, a card class, a
block size a volume header does not repeat. Spelling it as a member is the
point: a size, an `at`, a `[since]`, a `require` and an `invariant` all read
fields already.

`[stream]` says the argument is fixed for a stream rather than varying per
message, and is what lets it decide *position* rather than only meaning.
Without it, a parameter reaching a size, an `at` or a scan cap is refused --
because a per-message argument cannot reach a Wireshark dissector at all,
and one that moved a member would leave that description unable to place
anything after it.

**The Wireshark dissector is the first description to take one**, and it
takes a `[stream]` argument from a *preference* -- per-dissector rather
than per-packet, which is the shape of a fact negotiated once. The default
is zero and stays zero until a person sets it: a dissector cannot know the
argument and does not guess. `situc map` and `situc wire` name a parameter
rather than placing it, since it occupies no bytes.

**Every generated view takes its arguments, and all four backends spell
one `arg_n`**: `frame.at(msg, offset, length, *, arg_n)`,
`Frame::new(bytes, arg_n)`, `frame::at(owner, offset, length, arg_n_, out)`
`situ_frame_view(&msg, offset, length, arg_n, &view)` in C. The prefix is C's, which had it
from the start, and the other three took it so that one name serves all
four; C++ adds a trailing underscore on the function's local, its data
member being `arg_n`. Undefaulted everywhere, because a default would be a
guess about somebody else's block size. The framing
helper takes them too -- how far a message reaches can follow an argument,
and a framer that could not be told would answer about a different message.

**The view holds them, in C as well** (26.1521). `situ_frame_view_t` is the
runtime's `situ_view_t` and the struct's arguments, every function of a
`frame` takes it and nothing loose, and a parent that says what it passes --
`piece(lead = lead) pieces[count]` -- hands each `situ_piece_view_t` out
filled in. Until 1.03 C took the arguments one by one behind every call, all
of one type, so two swapped compiled and read the wrong bytes. `view.view`
is the plain one, for a function of the runtime. A function handed bytes
rather than a view, `_required` or a builder, still takes them by name. The
functions ending in `_given` are what the typed ones are made of, not for
calling.

**In a run's argument `index` is the element's own**, counted from 0, so a
table read earlier may say how long each is:

```situ
struct segment { parameter u8 n [stream]; u8 body[n]; }
struct page    { u8 count; u8 lacing[count]; segment(n = lacing[index]) segments[count]; }
```

`max(0, ends[index] - ends[index - 1])` reads a table of ends, `ends[index - 1]`
being 0 for the first. An element of no bytes among others is passed where the
run is counted. A member, a parameter or a constant called `index` is what the
name means where there is one.

**A parameter gets no accessor of its own, in any backend.** It occupies
no bytes, so a generated getter would read at the offset of the member
*after* it, and a setter would write there -- storing over the payload
while leaving the argument unchanged, under a name saying it had set the
argument. The view field, or the argument itself, is the value. Nor does
another struct read it: `s.one.k` is refused, in a `when` as in a size, since
what `s` hands `one` is there to be read instead.

A parameter may be typed by an enum, `parameter suite kind [stream];`, and a
`switch` over it then names every member or says `default`, as over a field
of that type; what a reader is handed is the number (26.1547). A `let` may
read one, so a value assembled from the argument and the message's own fields
has one name everywhere it is used (26.1545).

**Both walkers take it too**: `acquire(image, buffer, struct, args=())` in
Python and `situ_walk_acquire(image, shape, args, count)` in C, each
refusing a count that is not exactly what the struct takes and refusing
again at the point of use, so a view built by hand cannot get a defaulted
answer either. The packed image carries the flag in a free bit of a byte
it already had, so the record did not grow and the committed map and wire
signature are unchanged. `situc verify` supplies one with `--arg n=2`,
in `--define`'s shape, and refuses up front rather than calling a vector
non-conforming when the flag is the thing that is missing.

A struct that takes an argument is a member of another where the parent says
what it hands it, `entry(block = block) e;`, and a struct that can contain
itself writes its own out, `node(b = n) kids[n];`, so each level can hand the
next what it read. A member naming no arguments is refused by name: a nested
view is built by the parent's accessor, which would have nothing to pass.
An argument is arithmetic over the parent's fields and parameters, and may
call `max` and `min`, so a layer can hand the next what it leaves:
HTTP/2's padded HEADERS hands its field block
`max(length - 1 - pad_length, 0)` (example/http2).

`require` is a compile-time assertion about the capability vector; `invariant`
names a field situ *maintains* rather than one it merely checks. Writing a
field an invariant reads leaves the derived one stale in exactly the way a
covered write leaves a tag stale, and the generated API says so.

`assert` is the same check reported as a warning rather than an error.

Two forms take a bound rather than a bare path, and they are not the same
form. `require size(x) == N` is an EXPRESSION: `size` is a builtin that
yields a number, so a comparison is what tests it.
`require max_size(x, N)` is a PREDICATE, and its bound is an argument --
a predicate answers yes or no about one axis, so there is no value for a
comparison to be made against. `aligned(x, n)` is the only other
predicate this compiler discharges that takes one. `bounded_stack(x, n)`
is written the same way and is DEFERRED -- it needs a stack-depth model
of the generated code,
which the compiler does not build, so it parses and reports as unchecked
rather than being discharged either way.

This file said `require max_size(x) <= N`, which the compiler has never
accepted. Settled by the copyright holder 2026-10-25.

The table below lists each predicate by NAME, which is what identifies
it; the two that take a bound say so in what they demand. Putting the
form in the name column instead is what the first draft of this
correction did, and `test_cli.py` refused it -- that table is gated
against a predicate arriving without a row, and the row is keyed on the
bare name.

Every predicate names one axis and the value it insists on. Asked of a struct,
it is asked of everything the struct holds:

| predicate | axis | what it demands |
|---|---|---|
| `absolute_static` | offset | the offset is known at compile time from the message base |
| `aligned` | align | the field starts on the `n`-byte boundary it takes |
| `atomic` | atomic | the access fits in a single instruction |
| `canonical` | canonical | exactly one byte sequence encodes a given value |
| `deterministic` | canonical | every codec the field passes through or holds encodes one input one way |
| `deterministic_writer` | canonical | a writer always emits the same bytes for the same value |
| `frame_static` | offset | the offset is fixed relative to a frame base resolved once at parse time |
| `immutable` | mutate | the field cannot be written at all |
| `in_place` | mutate | the field can be written without moving anything else, and writing it leaves no tag stale |
| `in_place_dirty` | mutate | the field can be written without moving anything else, accepting that a tag covering it must then be recomputed |
| `max_size` | size | the worst-case extent is known and at most the `n` it takes, so a static buffer can hold it |
| `memory_identical` | repr | the bytes are the value: no swap, shift, scale or decode stands between them |
| `no_alloc` | size | nothing under it needs storage rung 1 cannot give (0031, 0032) |
| `no_tag_invalidation` | auth | writing the field invalidates no authentication tag |
| `random_access` | access | element N can be reached without walking the ones before it |
| `stable_address` | address | a pointer to the field stays valid |
| `static` | offset | the offset is known at compile time, from the message or frame base |
| `uncovered` | auth | no authentication tag covers these bytes |
| `verify_gated` | stage | no view into these bytes can be obtained before the tag verifies |

Two the language names and this build cannot decide. They are reported as
notes rather than passing quietly, because a requirement that neither holds
nor fails is the one a reader must not mistake for discharged:

| predicate | why not |
|---|---|
| `bounded_stack` | it needs a stack-depth model of the generated code, which the compiler does not build |
| `no_realloc` | it depends on a runtime value, so it is a SITU_CHECKED check rather than a compile-time discharge, and that machinery is not wired |

### Codecs, in two tiers

A codec is a transform over a region -- a checksum, a line code, a cipher, a
framing rule. What the capability lattice consumes is never an implementation
but a **property signature**: how the length changes, whether an interior
position is still computable, what unit the transform works in, whether the
input survives verbatim, whether it is invertible, deterministic, error
propagating, authenticating. The two tiers differ only in where that signature
comes from.

**Tier 1 is `extern`.** The signature is declared and situ trusts it, because
the implementation is somebody else's:

```situ
// std/codecs.situ, verbatim.
codec aes_gcm_128 {
	tag_bytes   = 16;
	nonce_bytes = 12;
	length_preserving;
	seekable = linear;
	granularity = byte;
	authenticated;
	invertible;
	deterministic;
}
```

The signature is all situ ships. Binding it to an implementation is yours:

```situ
impl aes_gcm_128 extern "my_gcm";   // called as my_gcm_encode/_decode
```

The map marks such a codec `trusted` for exactly that reason, and
`situc gen-codec-tests` emits the property tests that would falsify a lying
one, against the ABI the `impl` binds. `std/codecs.situ` carries 21 such
signatures -- AES-CTR and AES-CBC, ChaCha20, AES-GCM, ChaCha20-Poly1305,
HMAC-SHA256, deflate, lz4, xz, zstd -- and deliberately binds none of them: they are
contracts, and which implementation satisfies one is the adopter's to name.

**Tier 2 is `derived`,** and it is the interesting half. The schema gives a
*kernel description* rather than a signature, and situ computes the signature
and generates the implementation from the same description -- so the two
cannot disagree, which is the whole argument for the tier:

```situ
// Feedback from the input: startable anywhere, and a corrupt bit spoils only
// itself. Change one word to `output` and both answers flip.
codec scrambler_additive {
	kernel = shift_register(taps = 0xB400, width = 16, seed = 0xACE1,
	                        feedback = input);
}
impl scrambler_additive derived;
```

Eight kernel families cover essentially every line code, FEC, scrambler and
framing code in practical use, and a ninth decompresses, which is what bounds the design:

| family | described by | covers |
|---|---|---|
| `table` | input symbol to output symbol, optionally padded to whole groups | both Manchesters, 4b5b, base16/32/64 |
| `polynomial` | a generator polynomial over GF(2) or GF(2^m), plus init, reflection and xorout, with `init` the starting register as the CRC catalogue states it | every CRC variant, Reed-Solomon |
| `linear_block` | a parity-check matrix over GF(2), named or stated as one `parity` row per check bit | Hamming(7,4) by name, any `(n,k)` whose codeword is a byte from its matrix |
| `shift_register` | taps, a feedback source, an initial state, and whether the feedback is complemented | additive and multiplicative scramblers, both NRZI conventions |
| `permutation` | an index mapping | block interleavers |
| `byte_sum` | the bytes added and truncated, negated where they sum to zero | ACPI, SMBIOS, Intel HEX |
| `fletcher` | a sum of the bytes and a sum of that sum after each byte, modulo one number, the second in the high half of `width` | Adler-32, Fletcher-16, a u-blox message |
| `stuffing` | a trigger predicate and an insertion rule | COBS, bit stuffing, SLIP, PPP, SMTP dot-stuffing, H.264's emulation prevention |
| `lz77` | the code laid over copies from the output so far | deflate, zlib, LZ4's block: the decoder alone |

**`lz77` inflates without a library.** A region that states its bytes on the
wire, and how much they decode to, decodes into the caller's buffer, which is
also the window, with 2.5 KB of stack and nothing allocated:

```situ
codec zlib {
	kernel = lz77(code = zlib);
}
impl zlib derived;

struct text {
	coded body(zlib) [size = remaining, max = 8000000] {
		u8 latin1[remaining];
	}
}
```

It accepts what zlib accepts and refuses what zlib refuses, and bytes left
behind the stream as well; about half zlib's speed in C. `impl zlib extern
"..."` binds a faster one, and Python takes it as an argument.
`example/png`, `example/zip` and `example/gzip` use it. It writes no
compressed data.

**Where a family stops is memory rather than difficulty.** A convolutional
code's encoder is a shift register with more output taps and its decoder is
Viterbi; LDPC is belief propagation. Both want working storage proportional
to the message, and generated C, C++ and Rust allocate nothing -- so
soft-decision decoders are tier 1, where the caller owns the buffer and
situ checks the contract. Section 13.4 of `project.md` records the boundary
and the one case that is a trap rather than a gap.

`std/kernels.situ` carries 50 of them: 18 polynomial (16 CRCs and 2
Reed-Solomon codes), 8 table, 7 shift_register (two scramblers, the two NRZI
conventions, SONET, USB 3.0, PRBS23), 8 stuffing, 3 lz77, 2 fletcher, 1 byte_sum, 1 linear_block -- a
Hamming(7, 4) -- 1 permutation, and 1 ones_complement, which is RFC 1071's
checksum: the one IPv4, ICMP, UDP and TCP all carry, and the one that had no
description here while every CRC anybody uses had one. Those counts are held to the schema by a
test, because a number in a README is a claim like any other. Stages compose
into a pipeline, whose properties are the product taken conservatively:

```situ
codec framed   = crc32 |> interleave_16 |> manchester_802_3;
codec usb_line = usb_bit_stuffing |> nrzi_transition_on_zero;
```

**None of it is believed on the strength of having compiled.** The CRCs are
held to the catalogue's published check values, SLIP and PPP to their RFCs'
own vectors, the scramblers to the maximal period a primitive polynomial must
have, and the two NRZI conventions to the two facts a standard states rather
than to the rule a generator would be written from. Beyond the per-codec
oracles, three guards read the generated object file rather than the
declaration: every codec's declared expansion is measured against what its
encoder writes, every stuffing code's `ratio_bounded` against the input its
own comment calls the worst case, and the `error_propagating` axis by
flipping one coded bit and counting how much of the decode it takes with it.

### Authentication and sealing

`authenticated { }` names a region a tag covers, and the tag is a member like
any other:

```situ
// example/packet/packet.situ, abridged.
struct packet {
	authenticated {
		header  hdr;
		u8      nonce[12];
	}

	sealed(aes_gcm_128, nonce = nonce) {
		u16  inner_kind;
		u32  inner_seq;
		u8   session_key[16]  [secret];
		u8   body[hdr.length];
	}

	tag u8[16];        // coverage inferred: every authenticated and
}                      // sealed region in this struct

require verify_gated(packet.sealed);
require in_place_dirty(packet.sealed.inner_seq);
```

Three things follow, and the generated API is where they show up.

**A covered field loses its plain setter.** It gets `set_x()`, which marks the
tag stale, and the message is not transmittable until a `recompute` puts it
right. Two structs of one type in a message, the elements of a run included,
share one mark: put one right before writing the next (26.2133).
`require in_place_dirty(...)` is how a schema asserts it noticed. A
checksum inside its own coverage says what its bytes read as while the
algorithm runs (`[self_as = 0]`, which is RFC 1071's rule), and one that
covers bytes the message does not contain names them (`prefix(...)`, which is
UDP's and TCP's pseudo-header). One that covers every byte of the message ahead
of it, wherever it falls, says `covers(before)` -- PCI VPD's RV byte, which
makes the image sum to zero through itself -- and a write anywhere ahead of
it marks it stale. Kept in a header and covering what its parent places after
it, a checksum says `covers(after)` -- U-Boot's data CRC over the payload --
and one over every byte of the image, its own read as a constant, says
`covers(message)` with its `[self_as]` -- FS2's firmware image CRC.

**The interior of a sealed region does not exist until the tag verifies.**
That is the doom principle as a typestate: parsing attacker-controlled
plaintext before authenticating it is the mistake, so situ makes it
unspellable. C++ gives the interior view no public constructor and Rust a
private field, so in those two the compiler refuses; C and Python check at run
time.

**The cipher is yours; which bytes are which is situ's.** A builder seals a
region through the caller's AEAD, and `<region>_unseal` opens one through the
caller's open: each is handed the nonce, the additional data, the text and
the tag's slot the reader places. A nonce or key held outside the message --
`parameter u8 iv[12]; parameter u8 k[32] [secret];` with `sealed(aead, nonce
= iv, key = k)` -- is an argument of both at the width the schema states,
and is what the primitive gets (26.1512).

A protocol that genuinely must read before it can verify says so, loudly:

```situ
sealed body(sealing_aead) [allow_unverified_read] {
	u16  seq;
}
```

`[allow_unverified_read]` waives the gate -- no gate type, no opener, the
interior on the ordinary view -- and every backend that does so writes a note
saying the accessors run on bytes nobody has authenticated, and that removing
the attribute puts them back out of reach. It is the one construct in this
language whose whole purpose is to give up a guarantee, which is why a schema
that uses it has to write it down. The waiver moves the interior; it does not
widen it: a `[secret]` member inside a waived region still gets no accessor,
and a sibling sealed region in the same struct keeps its gate.

**`[secret]` is three refusals and one accessor.** No debug or format
accessor is generated for the member at all, that being the most common way
key material reaches a log. It gets an eraser instead --
`situ_s_key_zeroize()` in C and C++ through a volatile write the compiler
may not drop, `key_zeroize(&mut self)` in Rust where the borrow checker
refuses a live reader of the bytes being erased, and in Python a clear of
the caller's buffer with a docstring saying what it cannot reach: a copy the
interpreter already made. Where the length is the data's, the erase is
clamped to the frame rather than to what the wire declared.

And a secret may not decide where anything is. Not a length, written as a
name or as arithmetic; not an `at` offset; not a discriminant, whatever the
arms are shaped like, because reading an arm compares it and that is a
branch on secret material; and not its own extent, so a `[secret]` run
ending at a delimiter is refused -- its length would be a function of its
value, readable by anyone counting bytes. Nor through a nested struct, a
version, or a parameter handed to a struct that lays itself out by it. Each
refusal names the field and says which of the two channels it is.

**A codec must earn the right to seal.** It has to declare `authenticated`,
so `sealed(crc32)` is refused rather than handing out the interior on a flag
nothing checked; and a `derived` implementation may not seal at all, because a
table indexed by plaintext leaks it through the cache and situ cannot
discharge that obligation (decision 0019). Which key and which nonce are
fields, not configuration -- `sealed(codec, nonce = n, key = epoch)` names
them, and a conversation key wider than a word is the exact bytes of a field.

`situc gen-tamper` is the harness that watches the gate refuse: it takes the
caller's verifier as a callback and drives it across the schema's own coverage
geometry, flipping every covered byte and every tag byte one at a time with
refusal required. A gate nobody has watched fail is not evidence. It is
written in C by default, and with `--target cpp`, `rust` or `python` in the
language the verifier is written in.

### Text

Situ describes text formats as layouts, which is the part of them that is one:

```situ
// example/http/http.situ, abridged to a token set and three of its structs;
// the grammars are std/grammars.situ's.
tokens request_method {
	get     = "GET",
	head    = "HEAD",
	post    = "POST",
	default = pass,
}

struct request_line {
	request_method    method   until " "     max 16   [encoding = ascii];
	u8                target[] until " "     max 8192 [matches = http_target];
	protocol_version  version  until "\r\n"  max 16   [encoding = ascii];
}

struct status_line {
	protocol_version  version  until " "     max 16  [encoding = ascii];
	decimal  u16              code until " " max 4   [minimal];
	u8       reason[]         until "\r\n"  max 256 [matches = http_field_value];
}

struct header_field {
	u8  name[]   until ':'              [case_insensitive, encoding = ascii,
	                                     matches = http_token];
	u8  value[]  until "\r\n" | '\n'    [trim, matches = http_field_value];
}
```

A radix prefix -- `decimal`, `hex`, `octal` or `scaled` -- says a number is
written as digits rather than laid down as bytes, which is what `cpio`'s
eight-character hex fields, its portable header's octal ones and HTTP's
status codes need. `[padded]` lets a fixed width's digits stop at a NUL or a
space, which is ustar's tar header: `octal u32 mode[8] [padded]` reads
`0000644` and a NUL as 420. The scalar beside it gives the
value's domain rather than its width in the buffer, so `decimal i16 offset
until ','` is a signed number whose text is one to six bytes and whose sign
costs a byte a fixed width cannot pay -- the leading `-` is part of the
digits, and `[minimal]` refuses a second spelling of the same value.
Each rule `[minimal]` holds is also the schema's to state alone:
`[leading_zeros = refused]`, `[hex_case = upper]` or `lower` for the one
case above radix ten, and the two spellings situ otherwise refuses,
`[plus_sign]` for `+7` and `[negative_zero]` for `-0` (26.1166).

And a number may take **as many bytes as another field says**: CFF's
offsets, DER's INTEGER, a CoAP option's.

```situ
u8          offset_size  [min = 1, max = 4];
number u32  offset[offset_size];                // 0x000102 reads as 258
number i64  serial[length]  [minimal];          // no byte it does not need
```

The byte order is the scope's or its own `[endian = ...]`, a signed one is
two's complement at whatever width it has, no bytes are 0, and one past its
type is refused.

`scaled` is the fourth radix, and it reads a number that may carry a point
and an exponent:

```situ
scaled i64  price  until ",";     // "12.5e3" reads as 125 and 2
```

**Exactly, and never as a float.** The accessors are `_significand` and
`_exponent`, so the value is `significand * 10^exponent` with no rounding
anywhere -- because rounding is where four backends would drift, `0.1` has
no exact double, and C's `strtod` answers differently depending on the
reader's locale. A consumer that wants a double computes one and owns the
error. The pair reflects the bytes rather than the value, so `1.50` reads
`(150, -2)` and `1.5` reads `(15, -1)`: normalising them would be a
rewriting rather than a reading. All four backends read it, and so does the
walker; `[minimal]` is refused on one, because `10` and `1e1` are one
value that no local rule separates, and what a canonical decimal spelling
is has not been settled (decision 0056). `[leading_zeros = refused]` is
the one spelling rule it takes: JSON's integer part, where `0.5` and `0e3`
are numbers and `01` and `00.5` are not (26.1205).

`[encoding = ascii | utf8 | utf16le | utf16be]` says what a run holds and
gets a validity check that rejects a lone surrogate the way the UTF-8 one
rejects an overlong form. `[trim]`,
`[case_insensitive]`, `[nul_terminated]`, `[quoted = "\""]` and
`[escape = "\\"]` describe the rest, and each is a real claim: a
case-insensitive token is `NonCanonical` on the lattice, because
`Content-Length` and `content-length` are one value with two spellings, and
the generated comparison folds case the way the schema says.

`[chars = "A-Za-z0-9.:-"]` says which bytes a run may hold, and is
narrower than any encoding: a host name, an HTTP token (RFC 9110's
`tchar`), a DNS label, a base64 or hex body. It is written as a regular
expression's bracket is, without the brackets -- characters, `a-z`
ranges, a `-` literal at either end -- and there is no negation, because a
class says what a reader accepts. Every reader checks it byte by byte
against one 256-bit table, and the wire signature carries it in one
canonical spelling, so two ways of typing a class are one contract and a
narrower one is reported as the tightening it is.

Where a class is not enough -- a host name is labels of letters, digits
and inner hyphens, joined by dots -- a **grammar** says which byte strings
a run may be:

```situ
grammar label    = "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
grammar hostname = "<label>(\\.<label>)*";

struct named {
	u8 n;
	u8 host[n] [matches = hostname];
}
```

It is a regular language over bytes -- alternation, grouping, `? * + {m,n}`,
classes, `.` for any byte and `<name>` for a grammar declared before it --
and it checks rather than parses: accepted or refused, with no tree and no
offsets inside, which is what keeps it on this side of the line drawn
below. situc compiles it to its minimal DFA and refuses one past 1024
states, so the check is one table step a byte with the table's size
stated; every reader runs that same table.

String literals know `\n \t \r \0 \\ \"` and `\xNN`, so a frame delimiter
outside ASCII -- SLIP's 0xC0 -- can be written.

A **token set** says a field's value is one of a named vocabulary, which is
what a byte run plus a comparison in the caller used to be:

```situ
tokens verb [case_insensitive] {
	helo = "HELO",
	ehlo = "EHLO",
	quit = "QUIT",
	default = error,
}

struct command {
	verb  keyword  until " "  max 16;
}
```

The arms may differ in length, which is what separates it from
`enum m : u8[k]`, and the difference is about extent rather than spelling:
an enum decides how wide its member is, so unequal arms would mean trying
each in turn -- a search. A token set decides nothing, because the delimiter
already ended the member, so it is a comparison against a list. A length
ends it as well as a delimiter does -- `verb keyword[n];`, or
`[remaining]` where the word is the whole of its frame, as a settings
cell's `on` is -- and the span is compared whole, so a prefix of an arm is
no spelling.
`verb::which(...)` reports *which* arm matched, `default = pass` admits an
unknown spelling as an extension point, and the case fold never consults a
locale, so a wire vocabulary does not move with the reader's environment.
All four backends generate it, each in its own idiom -- C and C++ walk a
table, Rust is `eq_ignore_ascii_case`, Python folds the arms at generation
time and looks them up in a dict -- and all four compare the length, which
is what a `strncmp`, a `starts_with` or a `startswith` would not
(decision 0055).

**Where situ stops is a parse.** A field whose *text* contains an expression
language is not a layout, and situ describes the layout around it rather than
generating a parser for it. Section 8.6.5 is where that line is drawn --
"what stays out is a parse: nesting, matched brackets and a tree" -- and
`doc/decision/0020-delimited-data.md` argues it. A `grammar` stays on this
side because it is a check: a regular language decides a run's bytes in one
pass with no tree to build (26.1473).

### Registers

`target mmio` changes what a schema means: offsets are bus addresses, reads
and writes may have side effects, and a partial access may be forbidden.

```situ
register ctrl_reg @ 0x00 {
	width        = 32;
	access_width = 32;          // partial access forbidden implicitly
	volatile;
	no_rmw;                     // reads have side effects; RMW unsafe

	bit       enable  [rw];
	bit       start   [wo, on_write = trigger];
	u3        mode    [rw];
	bit       busy    [ro];
	bit       error   [w1c];
	reserved  u25     [preserve];
}
```

The access attributes are the hardware's vocabulary -- `[ro]`, `[rw]`, `[wo]`,
`[wo_once]`, `[w1c]`, `[w0c]`, `[w1s]`, `[w0s]`, `[rc]`, `[rs]` -- and a
`reserved` run carries the policy the datasheet states, `[preserve]` or
`[must_be_zero]`, which the generated validator enforces: each register
with such a run gets `validate(word)`, refusing a word -- a read from a bus
with nothing on it, a composed word -- whose reserved bits are not at their
policy. A `[w1c]` field
gets `clear_error()` rather than a setter, and like every write-to-act
operation it writes each other field at the value that leaves it alone --
reading the register first where reading is free -- so clearing a flag
does not switch off the enable beside it. An `[rw]` field in a register
that reads freely gets `update_x(value)` too: the read-modify-write
`write(with_x(read()))` would spell, except that pending `[w1c]` flags are
written back as 0 rather than as the 1 that clears them. A register with a
`[w0c]` or `[w0s]` field or a `[must_be_one]` run has a `QUIET` word
(`quiet` in C++), each such field at the value that leaves it alone: a whole
word composed from it rather than from 0 clears no flag by accident. For a
register map still being designed, `situc advise` suggests moving flags out
of a register that cannot be read freely, where every clear writes the
settings beside them as 0, and acting on a written one rather than a zero. `register_block` groups
registers that share bus settings.

### Registries: keyed cells, compiled and walked

A settings store, a configuration database, a property list: a keyspace
where each key's value is a short message of its own -- `on`, `14d`,
`4+2`, `host 2947`. A `registry` declares one, each cell's value a message
of a struct, so it is parsed by the same readers as any other message:

```situ
policy scope { estate, host }

struct duration {
	decimal u32  count[remaining]  [minimal];
	time_unit    unit[1];
	let u64 value = count * ((unit == time_unit.d) * 86400
	                       + (unit == time_unit.h) * 3600 + ...);
}

registry settings {
	"archive/gone"  : duration [min = 1, max = 315360000, default = "14d",
	                            scope = estate, safe = lower]
	                  "how long a keeper may be silent";
	"stream/grant/" : count [max = 3, scope = estate];
}
```

A key ending in `/` is a family, whose instances add one word. `min` and
`max` bound the cell's value -- its type's `let value`, or its one number --
and `min_size`/`max_size` its bytes; `safe` says which of two values
written apart stands; `default` is held to be a cell of its type when the
schema is compiled. Every other attribute is a word of a `policy` the
schema declares, checked and not interpreted.

All four backends generate the table with `find`, `check`, `value` and
`safer`, and both walkers read the same rows from an image. Those rows are
declarative -- no solved offset in them -- so a program can write them at
runtime, over an image of the cell types, and a schema editor in a GUI
needs no compiler to add a setting (decision 0070). The wire signature
carries the keyspace -- each key, its cell type, bounds, default and safe
direction -- so `situc wire --check` calls a removed key or a changed cell
type breaking and a narrowed bound the tightening it is.

### Versions

A version byte in a header is a promise, and section 19 is where keeping it
becomes a compile error rather than an `if`. `[since = N]` marks a member a
later revision added -- a number, a run, a struct, a run of structs -- and
`[version = f]` on the struct names the field that says which revision a
message is:

```situ
struct disk { u32 number; u8 state; }

struct reading [version = ver] {
	u8   ver;
	u16  value;
	u8   count [since = 2];
	disk disks[count] [since = 2];
	u8   note[] until "\n" [since = 3];
}
```

In an older message such a member takes no bytes, and its accessor says that
it is not there: `SITU_ERR_VERSION`, `Err(Error::Version)`, `VersionError`.
Members are only ever added at the end, which the compiler holds a schema to.

A record inside a message has no version of its own to spend a byte on, so the
message hands it down, as an argument:

```situ
struct drive [version = rev] {
	parameter u8 rev;
	u16 temperature;
	u32 written [since = 2];
}

struct status [version = ver] {
	u8 ver;
	u8 count;
	drive(rev = ver) drives[count];
}
```

The wire signature and the capability map are the two committed artifacts that
make a change reviewable:

```sh
situc wire --check  proto.situ   # did a field move?
situc map  --check  proto.situ   # did a field get more expensive to reach?
situc diff old.situ new.situ     # what changed between two revisions
```

`wire` records the byte-level contract and `map` records the cost; they are
different questions, which is why there are two files (decision 0041).

### Documentation, generated from the layout

`situc doc` emits RFC-style byte diagrams and a field reference from the same
layout the accessors come from, so the picture cannot drift from the code:

```
struct udp_header
-----------------

Size: 8 to 65535 bytes.

 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          source_port          |        destination_port       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             length            |          checksum[2]          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/                      payload[length - 8]                      /
/                           (variable)                          /
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Field                Offset  Size          Type           Notes
-------------------  ------  ------------  -------------  --------------------
source_port          0       2 bytes       u16            big endian; covered..
destination_port     2       2 bytes       u16            big endian; covered..
length               4       2 bytes       u16            big endian; min = 8..
checksum[2]          6       2 bytes       u8             self_as = 0
payload[length - 8]  8       [length - 8]  u8             covered by checksum

Region  Offset  Size     Kind           Covered by
------  ------  -------  -------------  ----------
summed  0       8 bytes  authenticated  checksum
```

(The Notes column is cut here to fit; it runs to 98 columns in the real
output, and it is where `[min]`, `[must_eq]`, `[self_as]`, the byte order and
the covering tag all end up.)

The regions are a second table because they are not a partition: an
`authenticated` region names bytes its own members already account for, so
the field table above sums to the struct and this one deliberately does not.
A `sealed` or `coded` region is bytes on the wire and appears in both.

The Wireshark dissector (`situc gen-dissector`) comes off the same traversal,
which is why a schema that parses in C parses in Wireshark.

### The tests you do not write

Five of the subcommands generate test code, and the argument for each is that
it asks a question a hand-written test would have to be remembered to ask:

- `gen-checks` holds the accessors to the capability map they were generated
  beside -- every member the map calls writable has a setter, and every
  member it calls unwritable says why.
- `gen-tests` turns hex vectors into golden tests, so a corpus somebody else
  produced becomes a build failure when the schema stops describing it --
  in C, C++, Rust, Python or PicoLisp (`--target`). A vector may also say
  that its bytes are no message: `refused` under it, and why where you know,
  `refused constraint`.
- `gen-fuzz` emits a libFuzzer harness per parseable struct, for the C
  accessors and -- `--target cpp` -- for the C++ ones. `make fuzz` runs those
  and a third set over the embedded walker, all under ASan: three sets
  because the layout has three readings that can run off a buffer, and the
  two that had no harness both had defects the first time they got one.
- `gen-tamper` drives the caller's verifier across the schema's own coverage
  geometry, flipping every covered byte and every tag byte with refusal
  required. A gate nobody has watched fail is not evidence.
- `gen-codec-tests` emits the property tests that would falsify a codec
  signature that lies, against the ABI its `impl` binds.

All five derive from the schema, so adding a worked example adds coverage
without anybody writing a test.

**Diagnostics are a product here, not a finish.** Section 17 makes message
quality part of what situ is for, and `test/unit/test_diagnostics.py`
compares the rendered text against exactly what it should say: a regression
in the wording of a blame chain fails the build. That is why a refusal in this tree usually names what *would* have
been accepted -- a message that only says no leaves the reader to infer the
boundary, and they infer it in the direction of "nothing works".

## Four backends, one layout

C is the reference; C++, Rust and Python emit a different surface over
identical bytes. The layout solver, the capability lattice and the traversal
are shared, and the runtime arithmetic lives once, in C:

- **C** -- header-only accessors, C11, warning-clean under
  `-Wall -Wextra -Werror -Wconversion -Wsign-conversion`, cross-built for
  aarch64 and run under emulation (little-endian; the big-endian target is
  compile-only, for the reason in decision 0004).
- **C++** -- what C can only document, this enforces: a byte run carries its
  length, an error is `[[nodiscard]]`, and a sealed region's view has no public
  constructor, so it cannot be made except by the function that verifies the
  tag.
- **Rust** -- `no_std`, allocation-free. Invalidation is the borrow checker
  rather than a generation counter.
- **Python** -- views over `memoryview`, with the generation check of section
  12.3 that a release build of C cannot afford. A run of fixed records also
  has `<run>_table()`, every element as a tuple at once through `struct`, for
  a table too long to read a view at a time: a PE file's 236,427 unwind
  entries in 0.25 s rather than 6.1 (26.1550).

What differs between them is not the bytes but how much of the lattice each
language can *enforce* rather than document:

| | C | C++ | Python | Rust |
|---|---|---|---|---|
| bounds | run time | run time | run time | run time |
| invalidation | generation, checked in `SITU_CHECKED` | as C | generation, always | **borrow checker** |
| a length that cannot be lost | `_COUNT` macro | `span` | `memoryview` | slice |
| an error that cannot be dropped | no | `[[nodiscard]]` | exception | `Result` |
| the stage gate | a struct anyone can fill in | **no public constructor** | a run-time token | **private field** |

The two in bold are refused by a compiler rather than reported by a runtime,
and they are the argument for having written those backends.

Four backends are worth nothing if they disagree, so several checks exist to
make disagreement fail rather than ship. The differential one generates a
driver per backend *from the layout*, feeds all four the same pseudo-random
buffers -- drawn from several alphabets and mostly short, because uniform
noise never enters a text protocol's parse paths -- and diffs the answers. It
writes as well as reads: every writable scalar takes a pattern, and the buffer
afterwards is the assertion, because a byte order reversed in a setter is
invisible to a read pass over bytes nobody wrote. `situ-walk` joins it as a
fifth column, answering out of the packed image whether a table walk agrees
with four compiled backends about hostile bytes.

Beside it: every schema is generated *and compiled* in every backend, because
generating is not compiling; every schema's dissector is executed over bytes,
because parsing is not running; and two checks compare each backend against the
capability map rather than against each other -- one asking that every member
the map calls writable has a setter, the other that every member it calls
unwritable says why. A backend that silently omits an operation the map
promises is invisible to a backend-versus-backend check unless the four happen
to disagree.

### PicoLisp

`--target picolisp` is a fifth, younger and smaller: reading, `validate`,
`messages` -- the names of the rules that hold -- and builders of structs of
numbers and bytes, and golden-vector tests (`situc gen-tests --target
picolisp`, run as `pil <name>_vectors.l -bye`); no sealed regions or
relations. A message is a list of bytes. Each accessor takes it and the offset of
its struct, 0 where left out:

```
target buffer;
endian big;

enum unit : u8 { celsius = 1, percent = 2 }

struct sample { u32 at; i16 value; }
struct reading {
	u8     name_len [max = 32];
	u8     name[name_len] [chars = "a-z0-9_"];
	unit   kind;
	u8     count;
	sample samples[count];
}
```

```
(load "reading.l")

(setq Msg (append
   (4) (mapcar char (chop "room"))
   (1 2)
   (0 0 0 60 0 215)
   (0 0 0 120 255 251) ) )
(println (situ_reading_validate Msg))
(prinl (pack (mapcar char (situ_reading_name Msg))))
(println (situ_reading_kind Msg))
(for I (situ_reading_samples:count Msg)
   (let At (situ_reading_samples:at Msg 0 (dec I))
      (println (situ_sample_at Msg At) (situ_sample_value Msg At)) ) )
(println (situ_sample_build 180 -7))
```

```
T
room
1
60 215
120 -5
(0 0 0 180 255 249)
```

A nested struct, an arm of a variant and an element of a run are handed out as
the offset to read them at, and NIL where they are not there: another arm is
the one selected, or the message ends first. A run has `:count`, and `:at` or
`:value` by index; one of bytes is a list, and `:len` is how many it says. A
struct's `:extent` is how many bytes it takes, and its `parameter`s follow the
offset, `(situ_a_data_data Msg At Size)`. A variant that states its size is
read in the message `:frame` hands out, cut where it ends. A member placed by
`at` is its offset, or its bytes for a run, and NIL where the message does not
hold it; `:place` is where it is said to stand, and `:args` what a struct
taking arguments is handed: `(apply situ_partition_table_validate (cons Msg
(situ_disk_table Msg) (situ_disk_table:args Msg)))` (26.1586). `validate` is there
only where it asks everything the schema states, rules over a run's elements
among it; one that asks how much of the frame is left takes a message that ends
there. A member whose byte order an `endian_marker` states is read in the
order the marker's value says, and a builder takes the marker's value and writes
each member so, `(situ_tiff_header_build 18761 8)` for TIFF's little-endian
header (26.1609, 26.1611). A byte-run enum, PNG's `chunk_type : u8[4]`, is
its bytes, and `:word` the number an arm or a rule compares, the run read first
byte most significant; and a `join` is the run's `:join`, the bytes it takes as
a list, NIL past its `[max]`: `(situ_png_file_chunks:join Msg)` is the IDAT
stream (26.1613). Whatever a struct is missing the file says
where it would have been, and why: `# No validate for record: record.body,
which it cannot read.` (26.1560). A member named like one of its struct's own
functions, `size` beside `situ_section_header_size`, takes a trailing `_`, as
in the other languages (26.1559).

A `tlv` region is a list of its items, each `(KEY AT SIZE TAG PART...)`, and a
`known` name the list of its values, NIL for one that is not of its type; a
struct's value is its bytes, and so is a float's. `:write` makes an item of its
parts and its value's bytes, `:put_NAME` of its value, and a builder takes them
appended (26.1961):

```
(situ_coap_options:uri_path Msg)                     # ((97) (98))
(situ_proto_message_fields:user_id Msg)              # (150)
(situ_proto_message_build
   (append
      (situ_proto_message_fields:put_user_id 150)
      (situ_proto_message_fields:write_username '(97 98 99)) ) )
```

## Is your format worth a schema?

Situ is worth its cost above a floor, and the floor is not a field count. Nine
projects evaluated it against real trees and wrote the result up in
`suggestion/`; five said yes, three said no, and the ninth recorded its verdict
in its own tree. What follows is their reasoning rather than an argument from
this side.

**The wrong axis is size.** A five-field record read by two implementations in
two languages is above the floor. A forty-field format parsed once into native
objects, in one language, by one program, may be below it.

**Four things decide it, and any one is usually enough:**

- **More than one implementation reads the bytes.** Two languages, two teams,
  or a client and a server built separately. What the schema replaces is the
  agreement nobody wrote down, and that agreement is what drifts.
- **The format will be versioned.** If a version byte is already in your
  header, you have promised something you will later have to keep. Section 19
  is where that promise becomes a compile error instead of an `if (version !=
  1) return false;` that turns into a branch, and then two branches.
- **You hold a buffer and take fields out of it -- especially to write them
  back.** This is what situ optimises: zero-copy reads, in-place mutation, and
  a derived account of when those are impossible. A program that parses once
  into native objects and never writes a byte pays for all of that and uses
  none of it.
- **Getting it wrong is dangerous.** Attacker-controlled input, a parser
  running as root, or bytes under a MAC. Situ's bounds and its verify gate are
  worth most exactly where a mistake is worst.

**Below all four, write the twenty lines.** A single private record, read in
one language by one program that never mutates it, is twenty-five lines of
`offset += N` and they work. `example/keystore` is deliberately that shape,
so you can see the floor rather than infer it -- and it shows what changes the
answer, which is the version bump re-laying the bytes and the sealed body
nothing may read before the tag verifies.

**One trap worth naming, because it is invisible from outside.** The layer
situ fits may not be the layer that is hard. A project whose index format is
stanzas of `Key: value` found situ described that layer well -- and that layer
was fifteen lines that had never had a bug, while the difficulty was an
expression grammar inside one field's *text*, which situ does not generate and
should not. Check that the part situ would take is the part costing you
something.

### Using a schema as a specification, generating nothing

Some projects cannot take the usual bargain. A codebase whose callers hold
owned structs that outlive the buffer cannot swap in zero-copy views without
rewriting the callers; a build that must not gain a code generator cannot run
one. Both are real, and both were reported by projects that evaluated situ and
said no.

There is a smaller bargain available, and it is worth more than nothing:

```sh
situc wire --check   proto.situ                 # the layout contract
situc map --check    proto.situ                 # the capability contract
situc verify         proto.situ corpus.vectors  # do real bytes conform?
```

Keep the hand-written codec. Commit the schema, the `.situ.wire` and the
`.situ.map` beside it, and run those three in CI. The first two fail when an
edit moves a field or changes what a field costs to reach. The third is the
one that matters most and the one the other two cannot do: it takes bytes
your existing implementation produced and asks whether the schema actually
describes them, which is the check that catches a schema that was wrong from
the day it was written.

**Run all three, and `wire --check` is the one not to drop.** They are not
substitutes, which is measured rather than claimed: a field order swapped
with both artifacts regenerated passes the first two and fails only
`verify`; a `[max]` added to a field passes `verify` and `map --check` and
fails only `wire --check`, because a value domain is not a capability and
the map does not report one. A project whose fields are bounded parameters
-- a register, an NV setting, anything a device may reject -- is a project
whose contract lives in the signature.

`verify` generates nothing and compiles nothing -- the accessors are built and
run in memory -- so the only thing that enters your tree is the schema and two
text files a reviewer can read.

## What a generated reader prevents

Every CVE the NVD lists for seven parsers -- libpng, c-ares, Mbed TLS,
Mosquitto, nghttp2, libzip and minizip, 266 of them -- was read against the
examples here and sorted by hand into `test/cve/verdict.tsv`, each with the
struct, rule or relation that answers it. Of the 199 in scope 33 (17%) are
prevented and 17 (9%) narrowed: a reader generated from the example refuses
the input the advisory describes, or bounds it so the fault needs the
caller's own code as well. Among them:

- libpng copying a palette longer than the image's bit depth allows over a
  fixed buffer (CVE-2015-8126), or a tRNS chunk longer than the palette
  (CVE-2004-0597) -- `palette_too_long`, `trns_body`;
- Mbed TLS reading past a PSK hint or an ECDHE point trusting their lengths
  (CVE-2018-9989, CVE-2018-9988), and accepting a ServerHello key share in a
  group the client never offered (CVE-2026-25832) -- the last a relation
  between two messages, `chose_offered_group`;
- c-ares chasing compression pointers without bound (CVE-2026-69184), and
  minizip taking an entry name with a `..` segment (CVE-2014-9485).

The rest is the caller's, and named: cryptography 37, object lifetimes 27,
text after it leaves the message 19, pixels 16, protocol state 14,
authorization 14, and fewer of others -- what a program does with a message
it has read, which a description of the message cannot reach. The other 67
are other products, writers' tools and builds. `project.md` 26.1538 is the
reading, and a test holds the table to the schemas it names, so a renamed
rule cannot go on claiming a CVE.

## What it will not do

- Not tied to one encoding. There is no "situ format" the way there is a
  protobuf one, and that is the point rather than a gap: every schema defines
  its own encoding exactly, whether the format already exists or is being
  designed.
- For the same reason, no serialization of language-native objects -- no
  reflection, no object graphs, no interning. The schema describes the data,
  not one language's idea of it.
- No implicit schema evolution, and no *silent* unknown-field retention.
  Compatibility is explicit, and unknown fields are refused by default,
  because carrying bytes nobody validated is a malleability surface (section
  14.5). Retaining them on request and re-serialising them in place is on the
  roadmap at the lowest priority: a format that needs it has a smell.
- No allocation in generated C, C++ or Rust at the default layer. Callers
  supply memory, and `--layer edit` is the explicit way to ask for more.
  Python allocates because its data model gives it no other spelling, bounded
  by the schema's own `max`.
- No *unbounded* recursion or allocation in the code it generates. These are
  bugs rather than limits: no reader can do either safely, since a reader
  with no bound has no stack or memory to budget. A recursive struct
  states how deep it is followed -- `struct value [depth = 64]` is how
  `example/json` holds a value inside an array inside an object -- and one
  that states nothing is refused, because a reader with no bound has no
  stack to budget. `[depth = N]` is the format's own limit and a deeper
  message is malformed; `[limit = N]` is this reader's cap and a deeper
  message is well formed and refused anyway, with an error class of its
  own so that a receiver does not log its own configuration as an attack
  (decision 0054). A format that sets no maximum, such as a list that ends
  on a sentinel, states `[limit]` alone, and no nesting of it is ever
  called malformed (26.1047). The bound is also the stack: a compiled reader
  recurses, taking up to 512 bytes a level, and `situc build` says so where
  that comes to more than a megabyte. Python answers `DepthError` where its
  own frames run out first (26.1585).
- No parser inside a field. A field whose text holds an expression language
  is not a layout; situ describes the layout around it (section 8.6.5). A
  regular `grammar` checks a field's bytes and builds nothing.
- **No transform that has to allocate.** Deflate and LZ4 decode into the
  caller's buffer, bounded by the schema, so situ generates them. A codec whose
  working storage grows with the message, as a soft-decision decoder's does,
  stays tier 1: situ checks the contract and the caller supplies the
  implementation. xz and zstd are the caller's too, as decoders not written
  here rather than as ones that could not be.
- **No cryptographic algorithm of its own, yet.** A `checksum` that names the
  codec computing it -- `checksum u8 crc[4] covers(body) is crc32;` -- gets
  generated `_compute` and `_check` functions in all four backends (decision
  0053), because situ generates that codec from a kernel description. A
  `tag` cannot name one: a MAC or an AEAD tag is the caller's function
  (section 14.1), and situ checks where it sits, what it covers and that it
  was checked, not the cryptography. That is a gap to close once there is a
  need and a design, not a boundary (section 14).
- No behaviour the schema did not state. Situ describes conversations where a
  schema says so, and generates the machinery only when `--layer` asks for it,
  but it never supplies a fact nobody declared -- no default timeout, no
  implicit retransmission, no inferred correlation.

## Building and testing

```sh
make            # the C runtime
make test       # pytest and the generated C
make check      # everything before a commit: style, types, test, aarch64
make bench      # what the offset cache costs and saves, in all four backends
make fuzz       # every harness, under libFuzzer and ASan: the C
                # accessors, the C++ accessors and the walker
make fuzz-generated   # just the C accessors
make fuzz-cpp         # just the C++ accessors
make fuzz-walker      # just the embedded walker
make hooks      # install the commit-message hook from tool/hooks/
make walk-c     # build situ-walk-c, the embedded walker
make deb        # situc and libsitu-dev, with debhelper
make help       # everything else
```

Or with [fmake](https://github.com/funklord/fmake), which needs no build
file and nothing beyond the Python standard library; from a clone of it:

    python3 ../fmake/fmake    # libsitu.a and situ-walk-c

**Check which `fmake` you have**: the version says which build, and the
`content hash` line under it whether two copies are the same source --
from 1.01-004 on, an installed copy and its own clone print the same one:

    fmake --version                      # the installed one
    python3 ../fmake/fmake --version     # a clone's

The installed one has been behind what this tree needs; 1.01-004 builds
it.

`fmake.toml` says only what finding `main()` cannot: that runtime/c is a
static archive and is the deliverable, since nothing in the tree links it,
and that walker/c's program is called situ-walk-c rather than `c`.

That covers `make` and `make walk-c`. **fmake also understands `.situ`**,
so the generated C suite needs no configuration either:

    python3 ../fmake/fmake test    # all twelve, and they pass

It runs situc for a schema when something includes the header that schema
would write -- and for the two commands whose output is the schema's own
code, `build` and `gen-derived`, which is what `test_kernels` needs. The
other thirty-odd schemas are skipped rather than compiled, and the
`gen-checks` family is left alone on the grounds that a build system
conjuring test programs nobody asked for is inventing work.

**What stays with make is the rest of `make test` and all of `make
check`.** `test-py` is pytest over the compiler, which is most of this
project and is not C at all. The Makefile also compiles each generated
test twice, once checked and once released, to prove the checked
assertions compile out -- that is a build rather than a configuration, and
fmake is not attempting it. So `make check` is still what has to pass
before a commit; fmake builds this tree and runs its C tests, which is a
different and smaller claim.

`test` and `check` are not the same target and the difference matters.
`make test` is pytest plus the generated C. **It is not quick**: about 18,000
tests, most of which compile and run generated code in four languages -- a
fresh clone on a stock Debian container reached about 2% in fifteen minutes.
To see the suite work, run a slice:

```sh
python3 -m pytest -q test/unit/test_parser.py test/unit/test_layout.py \
    test/unit/test_wellformed.py        # the compiler's front end, seconds
python3 -m pytest -q test/unit -k udp   # every backend over one schema,
                                        # about two minutes
```

`make test` is the one to run before trusting a change, and it runs the
Python suite in eight pieces: `make -j8 -Otarget test` runs them at once
(about an hour on a many-core machine), `TEST_SHARDS=N` changes how many. `make check` is what has to pass before a commit: it adds `style`
(indentation, ASCII, and project.md's own claims), `typecheck` (mypy over
`situc`, `walker`, `editor`, `tool` and `test`, and `--strict` over
`runtime/python`) and `cross-test` (the generated accessors on aarch64 under
emulation).

CMake is the other entry point, not a wrapper around that one:

```sh
cmake -B build && cmake --build build && cmake --install build
```

A project that already uses CMake can run the compiler as a build step rather
than checking generated code in:

```cmake
add_subdirectory(third_party/situ situ)
situ_generate(packet_schema SCHEMA packet.situ TARGET c)
target_link_libraries(my_app PRIVATE packet_schema)
```

The schema is a dependency of the target, so editing it regenerates what reads
it.

The Python suite needs `pytest` and `mypy` (`apt install python3-pytest
mypy`): `situc` itself needs nothing beyond Python, its tests do. Everything
the suite drives a toolchain for is *skipped* rather than failed when that
toolchain is absent -- `test/unit/conftest.py` turns a test that stops on a
missing compiler into a skip naming it: `gcc`, `g++`
and `rustc` for compiling and running generated code, `lua5.4` and `luac5.4`
(every emitted dissector is executed against a stub of the Wireshark API, and
four of them over packets whose fields are then compared with the layout),
`doxygen` (the emitted C and C++ comments are extracted and read back), and
`aarch64-linux-gnu-gcc` with `qemu-aarch64`. `make test-c` and
`make cross-test` are the two steps that need their toolchain rather than
skipping: they build and run the generated C directly.

**A full `make check` writes about 1.6 GB of temporary build output**, in
roughly 1900 directories under pytest's `tmp_path` root, and pytest keeps the
last three runs -- so budget around 5 GB on whatever filesystem `/tmp` is on.
Most of it is the four-backend differential and the walker compiling every
schema in every backend, which is the check the rest of this file's claims
rest on; it grows when an example is added and not otherwise. Interrupting a
run leaves its tree behind, because a killed pytest never reaches its
cleanup and the pruner retires the next run rather than that one.

There is no autoformatter. Tabs carry indent level and spaces carry alignment,
which `black` and `ruff format` cannot be configured to leave alone, so
`tool/style_gate.py` under `make style` is the enforcement instead
(decision 0003). `make lint` is kept as an alias for it.

## Layout

```
project.md       the specification, and the authority on intent
doc/decision/    append-only decision records, numbered, with alternatives
doc/grammar.ebnf extracted from section 7, held in sync by a test
situc/           the compiler: Python 3.11+, standard library only, mypy clean
runtime/         one runtime per backend, each thin; the arithmetic lives in C
std/             codec signatures, kernel descriptions, and the packed image's
                 own schema
example/         one directory per protocol, each with at least one `require`
suggestion/      what other projects said when they evaluated situ, and the
                 replies; correspondence rather than a backlog
test/            unit, generated-C, cross-architecture, golden diagnostics,
                 a Wireshark stub, and the schemas written to be awkward
tool/            the style gate, the commit-msg hook, the benchmark, the sweep
walker/          the interpreter behind `situ-walk`, and `walker/c` behind
                 `situ-walk-c`; shares nothing with situc but the image format
editor/          the document model behind `situ-edit`, and its frontends
```

## Distribution and the packed image

Every construct the language offers is reachable in all four backends.

`situc` runs from the tree or from a directory copy, which is the
distribution the no-dependency policy is for: there is no wheel and no PyPI
release, and vendoring is a `cp -r`. `VERSION` at the root is the one place
the version is stated -- `situc --version` and the Debian packaging both read
it, so the three cannot disagree -- and `make deb` builds `situc` and
`libsitu-dev` with debhelper. The packages are unsigned and the C ABI is not
promised stable.

**What 1.x aims to keep -- an aim, not yet a promise.** Within 1.x:

1. a schema one release accepts, every later one accepts, and the same bytes
   mean the same;
2. `situc wire` states the same contract for it;
3. what the generated code declares in C, C++, Rust and Python stays, under
   its name and signature, while more may be added and a copy may gain
   members;
4. an accessor's answer changes only where it was wrong.

The project is too young to rule out breaking any of these, even in a minor
release, and we hope to stabilize soon. Every break is named in
`CHANGELOG.md`, and a test holds the schemas 1.0 shipped with to all four, so
none happens unnoticed. One kind is already expected: a member named like an
accessor its class has takes a trailing `_` in the language that has the
name, so a method a later release adds can rename a member that took its
name. Never aimed at: the text of a generated file, a diagnostic or the map;
the C ABI, so generated code and its runtime come from one `situc`; a packed
image read by a walker of another format version; a malformed message staying
accepted.

`situc pack` emits a packed layout image, for a device whose framing has to
change without a firmware rebuild: ship a description of the new format, load
it, parse. The format is itself a situ schema (`std/image.situ`), read through
generated accessors, so everything this repository does to a schema it also
does to the image. `situc pack --coverage` says what any given image contains,
and `walker.report.SUPPORTED` is the subset the walker renders. Note what an
interpreter cannot do, which is make an operation *absent*: under a walker the
capability map stops being the shape of the interface and becomes data a
caller may consult.

## Reading further

`man situc` is the command reference and `doc/grammar.ebnf` is the grammar.
Beyond those, `project.md` is long and is meant to be. Useful entry points:

- **Section 11**, the capability lattice: the core of the project. Every other
  part of the compiler exists to feed it or to report its results.
- **Section 13**, codecs and the kernel families; **section 14**, the
  cryptographic model and the stage gate.
- **Section 26.31**, the per-construct survey of what each backend does with
  what: re-derived from generated output rather than remembered, because it
  has been wrong four times and says so.
- **Section 0**, on how the document is kept honest: seven claims in it are
  held to the code by tests that fail when they drift. Every one was added
  after finding drift, and each found more than expected.
- `example/README.md` for what each worked example is there to prove.

`CHANGELOG.md` is for somebody about to regenerate: what a newer `situc` makes
the same schema read, accept or offer differently.

The worked examples under `example/` are the schemas to read first:
`example/udp` for the smallest complete one, `example/ipv4` for bit packing,
`example/dns` and `example/dnsname` for a variant and a walk, `example/http`
for a text protocol, `example/sqlite` for an offset table, `example/ble` for a
count of records that each say how long they are, `example/netlink` for a
format whose byte order is the sending machine's, `example/cpio` and
`example/ustar` for numbers written as digits, `example/register` for
memory-mapped hardware, and `example/packet` for authenticated and sealed
regions. `example/README.md` says what each one is there to prove.

Most carry a `.vectors` file, and where the bytes came from matters more than
that they exist. Wherever it can be, a vector is bytes some *other*
implementation wrote, with that implementation named: ImageMagick for `bmp`,
glibc's `struct arphdr` for `arp`, lwIP's SNTP client for `ntp`, the Linux
Bluetooth stack for `ble`, GNU cpio for `cpio`, GNU tar for `ustar`,
Wireshark's text2pcap and editcap for `pcap`, libtiff for `tiff`, git for
`gitidx`, and for
`netlink` the reply a `NETLINK_ROUTE` socket gave to a dump request. Where nothing else writes the format, the bytes are laid out by
hand from the specification's own field list (`tcp` and `udp`, both
pseudo-headers), and the one file that is situ's own output, `packet`'s, says
so in its first paragraph: a vector that agrees only with its own compiler has
demonstrated nothing and is not counted as though it had. Vectors from
outside have disagreed with a schema on arrival, which is what they are for.
Under its bytes a vector states what is in them, a field to a line: `length =
1500`, `head.flags.check = 4`, and of an element of a run
`records[0].size = 44`.

## Licence

GPL-3.0-or-later -- see LICENSE. Code situ generates, and the runtime
under `runtime/` it needs, may be used under any terms -- see
LICENSE-EXCEPTION.

Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>

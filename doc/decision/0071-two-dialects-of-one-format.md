# 0071: two dialects of one format, and where they part ways

Status: accepted -- decided by the copyright holder 2026-12-02 ("decide to
do the dialect idea"); first rung built as 26.1225
Date: 2026-12-02

## Context

The holder's observation (inbox 20261202T1154Z): every form of
communication has framing, terseness, prior agreements and timing, and
each side reads a field by its own definition of it -- a truce means
nothing if one party defines it as continued killing. The question put to
situ was whether a byte-exact schema language has an analogue.

It has two, and situ already holds one of them. **Within a description**,
section 17.0 makes every reading two parties could disagree on -- byte
order, bit order, a non-minimal varint, an unknown enum -- an error until
the schema states the agreement, and 26.207 and 0049 refuse an operation
the target languages define differently, because a rule only some readers
can follow is not an agreement. The description is the contract written
in a language every party reads one way.

**Between descriptions** situ had nothing. Deployed formats have several
readers that do not share a description: a proxy and the server behind
it, a lax JSON parser and RFC 8259, two vendors of one protocol. The
failures that matter live where they part: HTTP request smuggling is a
front end and a back end framing one request differently; a parser
differential is a certificate or a JSON document two libraries read as
two different things. `situc diff` and `situc wire` compare two
*revisions* -- can a new sender talk to an old receiver -- which is a
question about the description, not about which bytes two readers of the
same revision disagree on.

## Decision

**A dialect is a description.** Each reader's reading of the format is
written as its own schema, with the same struct names where it reads the
same thing. Nothing is added to the language: a lax parser is the strict
schema with `[leading_zeros = allowed]`, a reader that counts a length
over its header is the schema with that length's arithmetic.

**`situ-walk dialect left.image right.image` asks both the same bytes**,
each description packed with `situc pack --metadata`, and reports two
kinds of disagreement:

- *acceptance* -- one takes the bytes and the other refuses them;
- *meaning* -- both take them and read something different out of them,
  which neither side can see from where it stands, and which is reported
  first.

The reading is the walker's listing, the lines the six-reader
differential compares, so a dialect needs no code generated and no
compiler. It is the walker's command and not `situc`'s because `situc`
compiles and emits and never walks an image (0026, as amended, held by
`test_the_compiler_does_not_import_the_walker`); comparing two readings
is consuming. The walker cannot import `situc` either, so it reads a
vectors file for its messages only, and `situc verify` keeps the
expectations. Lines are matched by what they name and only lines both
dialects render are compared: a member one describes and the other does
not is a difference of description.

**The inputs are a search**, the caller's vectors and seeded mutations of
them (a byte changed, cut, said twice, borrowed from elsewhere in the
corpus), and each disagreement is shrunk to as few bytes as still show
it. The seed is fixed, so a run is reproducible. A clean run is a claim
about what was tried and the report says how much.

## Options rejected

- **Dialects inside one schema** (`dialect lax { ... }` overriding
  attributes). Shorter where two readers differ in one attribute, and a
  new construct for every axis two readers can differ on; two files need
  nothing, and the first case that wants the short form can still have
  it, written over this.
- **Deciding disagreement symbolically**, from the two capability maps or
  layouts. It would prove absence rather than search for presence, and
  it has to understand every construct two dialects might express
  differently; the walker already reads every construct the six readers
  agree on. Kept as the next rung where a construct's two readings can be
  compared exactly -- two constraints on one field, two lengths of one
  run.
- **Generated code as the reader.** `situc verify` reads through the
  generated Python, which has no canonical listing of everything it
  reads; the walker's listing is the one the differential already holds
  every backend to.

## Consequences

Exits 1 on any disagreement, so a pair of dialects that must agree --
a front end and the back end it guards -- can be a gate. What the search
cannot reach (a disagreement no mutation of the seeds produces) it does
not report; better seeds are the remedy, and the report names its count.

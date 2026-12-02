# 0072: an exact envelope around an inexact payload

Status: accepted -- decided by the copyright holder 2026-12-02 ("make the
exact envelope, inexact payload pattern a decision")
Date: 2026-12-02

## Context

The holder asked whether situ has to stay in the *exact* column -- whether
someone could specify an inexact format with it (inbox 20261202T1235Z put
situ there, beside stores and processes suited to approximate, associative
or probabilistic data).

"Exact" in situ is a property of the description, not of the format. Much
that a reader would call loose is described exactly today: optional members
and variants, varints, delimiters and `until X | end`, `[trim]`,
`[leading_zeros = allowed]`, unknown enum values passed through
(`default = pass`),
TLV and opaque regions, and since 0071 a lenient reader written as a second
description. Each names the freedom it allows, so every reader that follows
the description allows the same freedom.

What no description can hold is content whose reading is not decided by the
bytes and a stated rule: natural language, a heuristic that recovers a
damaged record, a classifier's verdict, a format whose meaning depends on
context outside the message. There situ's guarantees have nothing to stand
on. Constant offsets, an operation absent rather than refused, six readers
that must agree (26.33, 0026), capability inference and design advice are all
consequences of a reading that is a function of the bytes. Two readers of a
guess can disagree without either being wrong, so there is nothing to hold
them to.

## Decision

**situ stays exact, and an inexact format is described as an exact envelope
around an inexact payload.** The schema states everything that can be
stated -- where the payload starts and ends, its framing, its length or
terminator, its version and kind, the checks around it -- and marks the
payload as a region situ carries but does not interpret. What reads the
payload is someone else's code, and the boundary between the two is a byte
range the schema fixes exactly.

The pattern uses what the language already has; nothing new is added:

- **an opaque run** (`u8 text[size]`, `u8 rest[remaining]`, a delimited
  run): situ gives its bounds and a view of its bytes, and says nothing about
  what they mean;
- **an extern codec** (section 13.1, tier 1) where the payload has a
  transform -- decompression, decryption -- whose output is still not
  situ's to read: the property signature is all the compiler knows, as
  for any extern;
- **`[holds = X]`** where part of the payload *is* exact after all: the
  envelope narrows, and the exact part is described as usual.

**The boundary is stated in the schema's prose, not inferred.** A schema
using this pattern says in a comment on the opaque member what reads it and
why situ does not, so the next reader takes the opaque region as a
decision and not as a description left unfinished.

## Options rejected

- **Widen situ to inexact formats**: approximate fields, tolerance
  annotations, probabilistic or "best effort" parsing. It would buy coverage
  of formats situ cannot speak for, at the cost of every guarantee above,
  for every schema, because a reader that may guess cannot be held to
  another. That is a change to situ's aims, not a feature.
- **A dedicated `inexact` or `payload` keyword.** An opaque run already says
  "bytes situ does not interpret", and every backend, the walker and the
  capability map already handle it. A keyword would add a second spelling
  of one thing (*one word per concept*). It can still come if a schema
  shows something the comment cannot carry, e.g. a tool that must find
  every such boundary mechanically.
- **Refuse such formats.** Most real formats with inexact content -- mail,
  HTTP, a log record, a sensor frame with a free-text note -- have an exact
  envelope worth describing, and that envelope is where parsers fail:
  lengths, framing, smuggling (0071). Refusing the format leaves that part
  hand-written too.

## Consequences

The scope statement in section 1 and the non-goals in section 2 stand; this
record says where their edge is and what to do at it. An inexact payload is
a deliberate opaque region, and the envelope around it gets everything a
schema gets -- generated readers in four languages, checks, fuzzing,
`situc wire`/`diff`, and `situ-walk dialect` to find where two readers of the
envelope disagree.
